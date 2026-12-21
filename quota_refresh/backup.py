"""Offline PostgreSQL and STATE backup. Only restore archives from a trusted operator."""
import hashlib
import hmac
import io
import json
import os
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
from urllib.parse import unquote, urlsplit
from uuid import UUID

from . import auth
from .catalog import app_release
from .profiles import RUNNER, STATE, slug


BACKUP_FORMAT = "quota-refresh-backup-v1"
MAX_MANIFEST_BYTES = 10 * 1024 * 1024
MAX_MEMBERS = 50000
MAX_FILE_BYTES = 8 << 30
MAX_TOTAL_BYTES = 16 << 30
MAGIC = b"QRBK2"
OPENSSL_SALTED_MAGIC = b"Salted__"
AGE_MAGIC = b"age-encryption.org/v1"
CHUNK = 128 * 1024
RESCUE_PREFIX = ".qr-rescue-"


def _child_env():
    return {k: os.environ[k] for k in ("PATH", "HOME", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP",
                                       "LANG", "LC_ALL", "SSL_CERT_FILE") if k in os.environ}


def _parse_libpq(dsn):
    """Dependency-free conninfo fallback. libpq uses backslash escapes, not shell quoting."""
    if dsn.startswith(("postgres://", "postgresql://")):
        parsed = urlsplit(dsn)
        out = {}
        if parsed.fragment or re.search(r"%(?![0-9a-fA-F]{2})", dsn):
            raise ValueError("无效 PostgreSQL URI")
        for k in ("username", "password"):
            val = getattr(parsed, k)
            if val is not None:
                out["user" if k == "username" else k] = unquote(val)
        hosts, ports = [], []
        for hp in parsed.netloc.rsplit("@", 1)[-1].split(","):
            match = re.fullmatch(r"(?:\[([^\]]+)\]|([^:]*))(?::([0-9]*))?", hp)
            if not match:
                raise ValueError("无效 PostgreSQL host/port")
            hosts.append(unquote(match[1] or match[2] or ""))
            ports.append(match[3] or "")
        if any(hosts):
            out["host"] = ",".join(hosts)
        if any(ports):
            out["port"] = ",".join(ports)
        if parsed.path[1:]:
            out["dbname"] = unquote(parsed.path[1:])
        for pair in filter(None, parsed.query.split("&")):
            k, sep, v = pair.partition("=")
            key = unquote(k).lower()
            if not sep or not re.fullmatch("[a-z_][a-z_0-9]*", key):
                raise ValueError("无效 PostgreSQL URI 参数")
            out[key] = unquote(v)  # '+' is literal in a libpq URI.
        return out
    result = {}
    i = 0
    while i < len(dsn):
        if dsn[i].isspace():
            i += 1
            continue
        m = re.match(r"([A-Za-z_][A-Za-z_0-9]*)\s*=\s*", dsn[i:])
        if not m:
            raise ValueError("无效 PostgreSQL 连接参数")
        i += m.end()
        quoted = dsn[i:i+1] == "'"
        i += int(quoted)
        value = []
        while i < len(dsn):
            ch = dsn[i]
            i += 1
            if quoted and ch == "'":
                if i < len(dsn) and not dsn[i].isspace():
                    raise ValueError("无效 PostgreSQL 引号")
                break
            if not quoted and ch.isspace():
                break
            if ch == "\\":
                if i == len(dsn):
                    raise ValueError("无效 PostgreSQL 转义")
                ch = dsn[i]
                i += 1
            value.append(ch)
        else:
            if quoted:
                raise ValueError("无效 PostgreSQL 引号")
        result[m[1].lower()] = "".join(value)
    return result


def _make_libpq(**opts):
    def quote(value):
        return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"
    return " ".join(k + "=" + quote(v) for k, v in opts.items())


# Authentication options added by future libpq releases stay private by default.
_PG_ARGV_FIELDS = frozenset({
    "host", "hostaddr", "port", "dbname", "user", "sslmode", "sslrootcert", "sslcert", "sslcrl",
    "connect_timeout", "application_name", "target_session_attrs", "channel_binding", "gssencmode", "krbsrvname",
})


def _pg_tool_options(dsn=None, password_file=None):
    """Split libpq arguments from private service entries. Only the first result may enter argv."""
    raw = str(os.environ.get("QR_DSN", "dbname=qrefresh") if dsn is None else dsn)
    pw_file = os.environ.get("QR_DB_PASSWORD_FILE") if password_file is None else password_file
    try:
        from psycopg.conninfo import conninfo_to_dict, make_conninfo
    except ImportError:
        conninfo_to_dict, make_conninfo = _parse_libpq, _make_libpq
    try:
        opts = conninfo_to_dict(raw.lstrip())
        if "\0" in raw or any("\0" in str(v) for v in opts.values()):
            raise ValueError
        public = {k: v for k, v in opts.items() if k in _PG_ARGV_FIELDS}
        private = {k: v for k, v in opts.items() if k not in _PG_ARGV_FIELDS}
        safe = make_conninfo(**public)
    except Exception:
        raise ValueError("无法安全解析 PostgreSQL DSN，请检查连接参数") from None
    if pw_file:
        private["password"] = Path(pw_file).read_text(encoding="utf-8").rstrip("\r\n")
    if any(not re.fullmatch(r"[a-z_][a-z_0-9]*", k) or any(c in v for c in "\0\r\n")
           for k, v in private.items()):
        raise ValueError("PostgreSQL 私有连接参数包含无效字段或换行")
    if "service" in private and len(private) > 1:
        raise ValueError("请将私有连接参数统一放入指定的 PostgreSQL service，不能嵌套 service")
    return (["--dbname", safe] if safe else []), private


@contextmanager
def _pg_tools(work, dsn, password_file):
    args, private = _pg_tool_options(dsn, password_file)
    env = _child_env()
    if not private or "service" in private:
        if private:
            env["PGSERVICE"] = private["service"]
        yield args, env
        return
    # service values are literal, not conninfo-quoted. Create with 0600 before the first write.
    service = work / "pg_service.conf"
    fd = os.open(service, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            _chmod_private(service)
            f.write("[qr_backup]\n")
            for key, value in private.items():
                f.write(f"{key}={value}\n")
        env.update(PGSERVICEFILE=str(service), PGSERVICE="qr_backup")
        yield args, env
    finally:
        service.unlink(missing_ok=True)


def _chmod_private(path, mode=0o600):
    os.chmod(path, mode)
    if os.name == "posix" and stat.S_IMODE(os.stat(path).st_mode) != mode:
        raise OSError("无法设置私有文件权限")


def _space(path, size):
    if shutil.disk_usage(path).free < size + (1 << 20):
        raise OSError("恢复暂存空间不足")


def _keys(salt):
    password = os.environ.get("QR_BACKUP_PASSPHRASE", "")
    if not password:
        raise ValueError("请通过 QR_BACKUP_PASSPHRASE 或 --passphrase-file 提供备份口令")
    material = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000, dklen=64)
    return material[:32].hex(), material[32:]


def _openssl(source, target, key, decrypt=False):
    tool = shutil.which("openssl")
    if not tool:
        raise ValueError("未找到 openssl")
    cmd = [tool, "enc", "-d" if decrypt else "-e", "-aes-256-cbc", "-salt", "-pbkdf2",
           "-md", "sha256", "-iter", "200000", "-pass", "env:QR_ENC_KEY", "-in", str(source), "-out", str(target)]
    res = subprocess.run(cmd, env=dict(_child_env(), QR_ENC_KEY=key), capture_output=True, timeout=300)
    if res.returncode:
        raise ValueError("OpenSSL 加解密失败")
    _chmod_private(target)


def _age(source, target, decrypt=False):
    opt = "QR_BACKUP_AGE_IDENTITY" if decrypt else "QR_BACKUP_AGE_RECIPIENT"
    val = os.environ.get(opt, "").strip()
    tool = shutil.which("age")
    if not tool or not val or "\n" in val:
        raise ValueError(f"请安装 age 并设置 {opt}")
    cmd = [tool] + (["-d", "-i"] if decrypt else ["-r"]) + [val, "-o", str(target), str(source)]
    if subprocess.run(cmd, env=_child_env(), capture_output=True, timeout=300).returncode:
        raise ValueError("age 加解密失败")
    _chmod_private(target)


def _encrypt_file(plain_path, enc_path):
    if not os.environ.get("QR_BACKUP_PASSPHRASE"):
        if not os.environ.get("QR_BACKUP_AGE_RECIPIENT"):
            raise ValueError("请设置 QR_BACKUP_PASSPHRASE、--passphrase-file 或 QR_BACKUP_AGE_RECIPIENT")
        _age(plain_path, enc_path)
        return "age"
    salt = os.urandom(16)
    key, mac_key = _keys(salt)
    header = MAGIC + salt
    mac = hmac.new(mac_key, header, "sha256")
    with tempfile.TemporaryDirectory(dir=enc_path.parent) as tmp:
        cipher = Path(tmp) / "cipher"
        _openssl(plain_path, cipher, key)
        with cipher.open("rb") as src, enc_path.open("wb") as out:
            out.write(header)
            for data in iter(lambda: src.read(CHUNK), b""):
                mac.update(data)
                out.write(data)
            out.write(mac.digest())
    _chmod_private(enc_path)
    return "QRBK2"


def _detect_encryption(in_path):
    with open(in_path, "rb") as fh:
        head = fh.read(32)
    if head.startswith(MAGIC):
        return "QRBK2"
    if head.startswith(AGE_MAGIC):
        return "age"
    if head.startswith(OPENSSL_SALTED_MAGIC) or head.startswith(b"QRBK"):
        raise ValueError("拒绝未认证或未知版本的加密归档，请使用原版本离线迁移")
    return ""


def _decrypt_file(in_path, plain_path, kind):
    if kind == "age":
        return _age(in_path, plain_path, decrypt=True)
    cipher = plain_path.with_name("verified-cipher")
    with open(in_path, "rb") as src, cipher.open("xb") as out:
        header = src.read(len(MAGIC) + 16)
        if kind != "QRBK2" or not header.startswith(MAGIC) or len(header) != len(MAGIC) + 16:
            raise ValueError("加密归档头无效")
        key, mac_key = _keys(header[len(MAGIC):])
        mac = hmac.new(mac_key, header, "sha256")
        remaining = os.fstat(src.fileno()).st_size - len(header) - mac.digest_size
        if remaining <= 0:
            raise ValueError("加密归档不完整")
        while remaining:
            data = src.read(min(CHUNK, remaining))
            if not data:
                raise ValueError("加密归档不完整")
            mac.update(data)
            out.write(data)
            remaining -= len(data)
        if not hmac.compare_digest(mac.digest(), src.read(mac.digest_size + 1)):
            raise ValueError("备份 MAC 认证失败，请检查口令或文件完整性")
    _openssl(cipher, plain_path, key, decrypt=True)
    cipher.unlink()


def _dump(dest, tools):
    args, env = tools
    tool = shutil.which("pg_dump")
    if not tool:
        raise ValueError("未找到 pg_dump，请安装 postgresql-client")
    # No --create: plain dumps must run inside psql's single transaction.
    cmd = [tool, "--format=plain", "--no-owner", "--no-privileges", "--clean", "--if-exists",
           "--file", str(dest), *args]
    if subprocess.run(cmd, env=env, capture_output=True, timeout=600).returncode or not dest.stat().st_size:
        raise OSError("pg_dump 导出失败")
    _chmod_private(dest)


class _DigestReader:
    def __init__(self, src):
        self.src = src
        self.sha = hashlib.sha256()

    def read(self, size):
        data = self.src.read(size)
        self.sha.update(data)
        return data


def _pack(tf, path, name):
    _validate_member_path(name)
    with path.open("rb") as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            raise ValueError("文件类型或大小超出备份范围")
        info = tarfile.TarInfo(name)
        info.mode, info.size = 0o600, st.st_size
        reader = _DigestReader(src)
        tf.addfile(info, reader)
        if os.fstat(src.fileno()).st_mtime_ns != st.st_mtime_ns or src.read(1):
            raise OSError("文件在备份期间发生变化，请停止服务后重试")
        return {"path": name, "size": info.size, "sha256": reader.sha.hexdigest(), "mode": "0600"}


def _walk_error(error):
    raise error


def _state_files(root):
    if not root.exists():
        return
    for folder, dirs, files in os.walk(root, onerror=_walk_error):
        base = Path(folder)
        dirs[:] = sorted(d for d in dirs if d != "tmp" and not d.startswith((RESCUE_PREFIX, ".qr-restore-"))
                         and not (base / d).is_symlink())
        for name in sorted(files):
            p = base / name
            if (not p.is_symlink() and p.is_file() and not name.endswith((".tmp", ".lock"))
                    and not name.startswith("ssh_tickets.sqlite3")):
                yield p


def create_backup(out_path, *, encrypt=False, dsn=None, password_file=None, state_dir=None, runner=None):
    if not str(out_path or "").strip():
        raise ValueError("请指定有效的 --out 文件路径")
    dest = Path(out_path).expanduser().absolute()
    root = Path(STATE if state_dir is None else state_dir)
    if (root.is_symlink() or dest.is_symlink() or dest.is_dir()
            or dest.resolve().is_relative_to(root.resolve())):
        raise ValueError("请使用 STATE 之外的普通文件作为备份路径，拒绝符号链接")
    if root.exists() and not root.is_dir():
        raise ValueError("STATE 必须是目录")
    if _is_worker_active():
        raise ValueError("请先停止 quota-refresh-worker 及所有写入方再备份")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with auth._key_file_lock(root=root), tempfile.TemporaryDirectory(dir=dest.parent, prefix=".qr-backup-") as tmp:
        if auth.pending_key_paths(root):
            raise ValueError("console.key 轮换未完成，请先完成恢复")
        work = Path(tmp)
        _chmod_private(work, 0o700)
        dump = work / "database.sql"
        with _pg_tools(work, dsn, password_file) as tools:
            _dump(dump, tools)
        plain = work / "backup.tar.gz"
        with tarfile.open(plain, "w:gz") as tf:
            db = _pack(tf, dump, dump.name)
            total = db["size"]
            files = []
            for path in _state_files(root):
                item = _pack(tf, path, "state/" + path.relative_to(root).as_posix())
                files.append(item)
                total += item["size"]
                if len(files) + 2 > MAX_MEMBERS or total > MAX_TOTAL_BYTES:
                    raise ValueError("归档文件数量或总大小超过上限")
            meta = dict(format=BACKUP_FORMAT, created_at=int(time.time()), app_release=app_release(),
                        runner=RUNNER if runner is None else str(runner), db_dump=dump.name,
                        db_dump_bytes=db["size"], db_dump_sha256=db["sha256"], state_file_count=len(files))
            raw = json.dumps(dict(meta, state_files=files), ensure_ascii=False).encode()
            if len(raw) > MAX_MANIFEST_BYTES or total + len(raw) > MAX_TOTAL_BYTES:
                raise ValueError("归档或 manifest 超过大小上限")
            info = tarfile.TarInfo("manifest.json")
            info.mode, info.size = 0o600, len(raw)
            tf.addfile(info, io.BytesIO(raw))
        _chmod_private(plain)
        final = work / "backup.enc" if encrypt else plain
        method = _encrypt_file(plain, final) if encrypt else "none"
        if _is_worker_active() or auth.pending_key_paths(root):
            raise ValueError("备份期间检测到 worker 活动或密钥轮换，请停写后重试")
        os.replace(final, dest)
    return dict(meta, output=str(dest), encrypted=encrypt, encryption=method, archive_bytes=dest.stat().st_size,
                security_warning="备份含 OAuth 刷新令牌与 console.key，等同全部账号凭据，请加密并保持 0600。")


def _validate_member_path(name):
    if (not isinstance(name, str) or not name or "\\" in name or ":" in name
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise ValueError("归档路径包含非法字符")
    path = PurePosixPath(name)
    if (path.is_absolute() or ".." in path.parts or path.as_posix() != name
            or (name not in ("database.sql", "manifest.json", "state") and not name.startswith("state/"))
            or any(p.startswith(RESCUE_PREFIX) or p.endswith((" ", ".")) for p in path.parts)):
        raise ValueError("归档路径不规范或越界")
    return path.as_posix()


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("manifest.json 包含重复字段")
    return result


def _check_manifest(meta, actual):
    if not isinstance(meta, dict) or meta.get("format") != BACKUP_FORMAT or meta.get("db_dump") != "database.sql":
        raise ValueError("缺少有效 manifest.json 或格式版本不匹配")
    size = meta.get("db_dump_bytes")
    if (type(size) is not int or size <= 0 or
            actual.get("database.sql") != (size, meta.get("db_dump_sha256"))):
        raise ValueError("database.sql 大小或 SHA-256 校验失败")
    listed, count = meta.get("state_files"), meta.get("state_file_count")
    if not isinstance(listed, list) or type(count) is not int or count != len(listed) or len(actual) != count + 1:
        raise ValueError("STATE 文件数量与清单不一致")
    seen = set()
    for entry in listed:
        if not isinstance(entry, dict):
            raise ValueError("无效 STATE 文件清单")
        name = _validate_member_path(entry.get("path"))
        if name in seen or not name.startswith("state/") or type(entry.get("size")) is not int:
            raise ValueError("STATE 清单包含重复或无效条目")
        if actual.get(name) != (entry["size"], entry.get("sha256")):
            raise ValueError("STATE 文件大小或 SHA-256 校验失败")
        seen.add(name)
    # A pristine installation can have no credentials. Only an explicit empty list AND count qualify.
    return {"manifest": meta, "db_dump_bytes": size, "state_file_count": count}


def validate_backup_archive(tar_path, *, stage=None):
    """Consume once. Only the private files hashed in this pass may reach psql or STATE."""
    if stage:
        (stage / "state").mkdir(mode=0o700)
    seen, parents, actual, meta, total = set(), set(), {}, None, 0
    try:
        with tarfile.open(tar_path, "r|gz") as tf:
            for member in tf:
                name = _validate_member_path(member.name)
                total += member.size
                if (len(seen) >= MAX_MEMBERS or not 0 <= member.size <= MAX_FILE_BYTES
                        or total > MAX_TOTAL_BYTES or member.issparse()):
                    raise ValueError("归档成员数量、类型或展开大小超过上限")
                ancestors = {p.as_posix() for p in PurePosixPath(name).parents}
                if name in seen or (name in parents and not member.isdir()) or any(p in actual for p in ancestors):
                    raise ValueError("归档包含重复或冲突路径")
                seen.add(name)
                parents.update(ancestors)
                if member.isdir() and member.size == 0 and name.split("/")[0] == "state":
                    continue
                if not member.isfile() or name == "state":
                    raise ValueError("拒绝链接、设备、特殊成员或 STATE 根文件")
                with tf.extractfile(member) as fh:
                    if name == "manifest.json":
                        if member.size > MAX_MANIFEST_BYTES:
                            raise ValueError("manifest.json 体积超过上限")
                        meta = json.loads(fh.read().decode("utf-8"), object_pairs_hook=_unique_object)
                        continue
                    reader = _DigestReader(fh)
                    if stage:
                        _space(stage, member.size)
                        target = stage / name
                        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                        with target.open("xb") as out:
                            _chmod_private(target)
                            shutil.copyfileobj(reader, out, CHUNK)
                        if target.stat().st_size != member.size:
                            raise ValueError("暂存文件不完整")
                    else:
                        while reader.read(CHUNK):
                            pass
                    actual[name] = (member.size, reader.sha.hexdigest())
    except (tarfile.TarError, EOFError, FileExistsError, RecursionError) as err:
        raise ValueError("无法读取备份归档或路径冲突") from err
    return _check_manifest(meta, actual)


def _is_worker_active():
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return False
    res = subprocess.run([systemctl, "is-active", "--quiet", "quota-refresh-worker"],
                         env=_child_env(), capture_output=True, timeout=5)
    return res.returncode == 0


def _load_sql(path, tools, *, reset_sessions):
    args, env = tools
    tool = shutil.which("psql")
    if not tool:
        raise ValueError("未找到 psql，请安装 postgresql-client")
    cmd = [tool, "-X", "--single-transaction", "--set", "ON_ERROR_STOP=1", *args, "--file", str(path)]
    if reset_sessions:
        cmd.extend(["--command", """DELETE FROM public.admin_sessions;
            DO $$ BEGIN IF to_regclass('public.login_sessions') IS NOT NULL THEN
                DELETE FROM public.login_sessions;
            END IF; END $$;"""])
    if subprocess.run(cmd, env=env, capture_output=True, timeout=600).returncode:
        raise OSError("psql 单事务恢复失败")


def _verify_accounts(root, accounts):
    """Inspect only local files. Profile construction would create missing directories."""
    from .db import _SESSION_DIRS, _session_dir_complete

    folders = dict(_SESSION_DIRS)
    prefixes = {"codex": "codex:", "antigravity": "google:", "claude": "claude:"}
    if not isinstance(accounts, list):
        raise ValueError("无效的账号校验结果")
    for row in accounts:
        if not isinstance(row, dict) or not isinstance(row.get("runner"), str):
            raise ValueError("缺少账号运行器信息")
        if row["runner"] != RUNNER:
            continue
        name = slug(row.get("name") or "")
        generation = row.get("generation")
        prefix = prefixes.get(row.get("provider"))
        account = root / "accounts" / name
        marker = account / ".login-id"
        if (not prefix or not isinstance(generation, str) or not generation.strip()
                or not marker.is_file() or marker.is_symlink() or marker.stat().st_size > 4096
                or marker.read_text(encoding="utf-8").strip() != generation):
            raise ValueError(f"账号 {name} 的 STATE 缺失或 .login-id 与数据库 generation 不符")
        home = account  # legacy flat profiles have no provider-prefixed generation
        if ":" in generation:
            if not generation.startswith(prefix):
                raise ValueError(f"账号 {name} 的凭据代次与厂商不符")
            try:
                session = UUID(generation.removeprefix(prefix))
            except ValueError:
                raise ValueError(f"账号 {name} 的凭据代次格式无效") from None
            home = account / folders[prefix] / str(session)
        if not _session_dir_complete(prefix, home):
            raise ValueError(f"账号 {name} 的凭据文件缺失或结构无效")


def _verify_restored_state(root, tools):
    args, env = tools
    sql = """SELECT json_build_object(
                'secrets', COALESCE(json_agg(totp_secret), '[]'::json),
                'fingerprint', (SELECT fingerprint FROM public.console_key_meta WHERE id=1),
                'accounts', (SELECT COALESCE(json_agg(json_build_object(
                    'name', name, 'provider', provider, 'runner', runner, 'generation', generation)), '[]'::json)
                    FROM public.accounts WHERE trashed_at IS NULL AND
                    status NOT IN ('awaiting_login','needs_login','unavailable','identity_mismatch')))
             FROM public.admin_users WHERE totp_secret IS NOT NULL"""
    check = subprocess.run([shutil.which("psql"), "-XAtq", "--set", "ON_ERROR_STOP=1", *args, "-c", sql],
                           env=env, capture_output=True, timeout=60)
    if check.returncode:
        raise OSError("无法核验恢复后的 TOTP 和账号凭据")
    metadata = json.loads(check.stdout)
    if not isinstance(metadata, dict) or not isinstance(metadata.get("secrets"), list):
        raise ValueError("无效的 TOTP 校验结果")
    key_path = root / auth.CONSOLE_KEY_FILE
    fingerprint = metadata.get("fingerprint")
    if key_path.exists() or key_path.is_symlink() or metadata["secrets"] or fingerprint:
        if not key_path.is_file() or key_path.is_symlink():
            raise ValueError("console.key 缺失或无效；含管理员凭据或密钥指纹的共享库备份须在管理台主节点恢复")
        key = key_path.read_text(encoding="utf-8").strip()
        if len(key) < 32 or (fingerprint and auth.console_key_fingerprint(key) != fingerprint):
            raise ValueError("console.key 指纹与恢复的数据库不匹配")
        for secret in metadata["secrets"]:
            if not auth.decrypt_totp_secret(secret, key=key):
                raise ValueError("console.key 与 TOTP 不匹配")
    _verify_accounts(root, metadata.get("accounts"))


def _check_state(root, exclude=None):
    if any(p.is_symlink() for p in (root, *root.parents)) or (root.exists() and not root.is_dir()):
        raise ValueError("拒绝 STATE 目标符号链接或非目录")
    size = 0
    if root.exists():
        for base, dirs, files in os.walk(root, onerror=_walk_error):
            dirs[:] = [d for d in dirs if Path(base) / d != exclude]
            for entry in dirs + files:
                p = Path(base) / entry
                if p.is_symlink() or not (p.is_dir() or p.is_file()):
                    raise ValueError("拒绝 STATE 内的符号链接或特殊文件")
                size += p.stat().st_size
    return size


def _apply_restore(root, work, tools, rescue_parent):
    """Keep the rescue copy outside STATE. Top-level renames also work at a volume mount."""
    incoming = work / "state"
    if auth.pending_key_paths(incoming):
        raise ValueError("归档中存在未完成的密钥轮换")
    auth.revoke_ssh_sessions(state_dir=incoming)
    for folder, _, _ in os.walk(incoming, onerror=_walk_error):
        _chmod_private(folder, 0o700)
    size = _check_state(root, exclude=work)
    _space(rescue_parent, size)
    rescue = Path(tempfile.mkdtemp(dir=rescue_parent, prefix=RESCUE_PREFIX))
    _chmod_private(rescue, 0o700)
    old_sql = rescue / "database.sql"
    old_state = work / "previous"
    old_state.mkdir(mode=0o700)
    _dump(old_sql, tools)
    _space(rescue, size)
    existed = root.exists()
    root.mkdir(mode=0o700, exist_ok=True)
    _chmod_private(root, 0o700)
    previous = [p for p in root.iterdir() if p != work]
    saved = rescue / "state"
    saved.mkdir(mode=0o700)
    for p in previous:
        if p.is_dir():
            shutil.copytree(p, saved / p.name, symlinks=True)
        else:
            shutil.copy2(p, saved / p.name, follow_symlinks=False)
    for base, _, files in os.walk(saved, onerror=_walk_error):
        _chmod_private(base, 0o700)
        for file in files:
            _chmod_private(Path(base) / file)
    installed = []
    db_started = False
    try:
        for p in previous:
            os.replace(p, old_state / p.name)
        db_started = True
        _load_sql(work / "database.sql", tools, reset_sessions=True)
        for p in incoming.iterdir():
            target = root / p.name
            os.replace(p, target)
            installed.append(target)
        _verify_restored_state(root, tools)
    except BaseException as error:
        failures = []
        try:
            for p in reversed(installed):
                os.replace(p, incoming / p.name)
            for p in old_state.iterdir():
                os.replace(p, root / p.name)
            if not existed:
                root.rmdir()
        except OSError:
            failures.append("STATE")
        if db_started:
            try:
                _load_sql(old_sql, tools, reset_sessions=False)
            except Exception:
                failures.append("PostgreSQL")
        if failures:
            raise OSError(f"自动回退未完成（{', '.join(failures)}），请保持停机并核对 {rescue}") from error
        raise
    return rescue


def restore_backup(in_path, *, dry_run=False, force=False, dsn=None, password_file=None, state_dir=None):
    if bool(dry_run) == bool(force):
        raise ValueError("请先 --dry-run 校验，停机后单独指定 --force 执行恢复")
    src = Path(in_path).expanduser().absolute()
    if not src.is_file():
        raise ValueError("备份文件不存在")
    root = Path(STATE if state_dir is None else state_dir).absolute()
    if (".." in root.parts or root == root.parent or src.is_symlink()
            or src.resolve().is_relative_to(root.resolve())):
        raise ValueError("请使用独立 STATE 目录，并将归档移至该目录之外")
    _check_state(root)
    active = _is_worker_active()
    if force and active:
        raise ValueError("请先停止 quota-refresh-worker 再执行恢复")
    # Use a sibling if possible. For a mounted/private STATE use a private child on the same device.
    parent = root.parent
    if root.exists() and (root.stat().st_dev != parent.stat().st_dev or not os.access(parent, os.W_OK)):
        parent = root
    kind = _detect_encryption(src)
    _space(parent, src.stat().st_size * (2 if kind else 0))
    with tempfile.TemporaryDirectory(dir=parent, prefix=".qr-restore-") as tmp:
        work = Path(tmp)
        _chmod_private(work, 0o700)
        archive = src
        if kind:
            archive = work / "decrypted.tar.gz"
            _decrypt_file(src, archive, kind)
        checked = validate_backup_archive(archive, stage=work)
        manifest = checked.pop("manifest")
        if manifest.get("runner") != RUNNER:
            raise ValueError("归档运行器与本机 QR_RUNNER 不一致，请选择对应运行器的备份")
        result = dict(checked, input=str(src), encrypted=bool(kind), encryption=kind or "none",
                      worker_active=active, dry_run=dry_run, valid=True,
                      **{k: manifest.get(k) for k in ("format", "created_at", "app_release", "runner")})
        if dry_run:
            result["next_step"] = "停止服务后单独使用 --force 恢复。空 STATE 会移走所有现有凭据。"
            return result
        with _pg_tools(work, dsn, password_file) as tools:
            rescue = _apply_restore(root, work, tools, src.parent)
        return dict(result, restored=True, restored_state_files=result["state_file_count"],
                    rescue=str(rescue), next_step="请妥善保管救援副本，启动服务并运行 quota-refresh doctor 核验。")

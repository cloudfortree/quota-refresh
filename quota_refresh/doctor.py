"""Check deployed components against their native interfaces without spending quota."""
import http.client
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import auth
from .auth import certificate_info, console_key, public_listener_config
from .db import connect, lock, now, one
from .errors import redact_secrets
from .login import Busy, exclusive
from .profiles import BIN, RUNNER, STATE, Profile, clean_cli_env, format_account_display
from .providers import Codex


DISK_FAIL_BYTES = 256 * 1024 * 1024       # 256 MiB
DISK_WARN_BYTES = 1024 * 1024 * 1024      # 1 GiB
DISK_WARN_FREE_RATIO = 0.10               # 10%
TLS_WARN_DAYS = 30
CLOCK_WARN_SECONDS = 5.0
CLOCK_FAIL_SECONDS = 30.0
DB_SIZE_WARN_BYTES = 5 * 1024 * 1024 * 1024  # 5 GiB

OUTBOUND_PROBE_URLS = (
    ("OpenAI", "https://api.openai.com"),
    ("Anthropic", "https://api.anthropic.com"),
    ("Google", "https://www.googleapis.com"),
)


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def _fmt_bytes(num_bytes):
    val = float(max(0, int(num_bytes or 0)))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{int(val)} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} TiB"


def _add_check(checks, cid, title, status, detail, hint=""):
    checks.append({
        "id": cid,
        "title": title,
        "status": status,
        "detail": redact_secrets(str(detail or "")),
        "hint": redact_secrets(str(hint or "")),
    })


def _check_disk_space(state_path=None):
    target = Path(state_path) if state_path is not None else STATE
    probe = target
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    usage = shutil.disk_usage(probe)
    total = int(usage.total)
    free = int(usage.free)
    ratio = (free / total) if total > 0 else 1.0
    info = {
        "path": str(probe),
        "total_bytes": total,
        "free_bytes": free,
        "free_percent": round(ratio * 100.0, 2),
    }
    detail = f"{probe} 剩余 {_fmt_bytes(free)} / {_fmt_bytes(total)}（{ratio * 100:.1f}%）"
    if free < DISK_FAIL_BYTES:
        return "fail", detail, "磁盘剩余空间低于 256 MiB，请排查大文件或日志占用并扩容（自检不会自动清理文件）", info
    if free < DISK_WARN_BYTES or ratio < DISK_WARN_FREE_RATIO:
        return "warn", detail, "磁盘剩余空间低于 1 GiB 或 10%，建议排查 /var/lib/quota-refresh 与日志占用", info
    return "ok", detail, "", info


def _check_tls_certificate(cfg, *, now_ts=None):
    cert_path = (cfg.tls_cert if cfg is not None else "") or os.environ.get("QR_TLS_CERT", "").strip()
    if not cert_path:
        return "ok", "未配置内置 TLS 证书（SSH 隧道或由反向代理终止）", "", None
    info = certificate_info(cert_path)
    if not info:
        return "fail", f"无法读取或解析证书文件：{cert_path}", "检查 QR_TLS_CERT 路径与 qrefresh 读权限，或执行 quota-refresh gen-tls 重新生成", None
    ts = int(time.time()) if now_ts is None else int(now_ts)
    exp = info.get("expires_at")
    if exp is None:
        return "warn", f"已加载证书 {cert_path}，但未能解析到期时间", "检查证书 PEM 完整性并确认 openssl/ssl 支持", info
    days_left = (int(exp) - ts) / 86400.0
    info_out = dict(info, days_left=round(days_left, 1))
    if days_left <= 0:
        return "fail", f"TLS 证书已过期（{abs(days_left):.1f} 天前，{cert_path}）", "请立即续期或执行 quota-refresh gen-tls 重新签发并重启 worker", info_out
    if days_left < TLS_WARN_DAYS:
        return "warn", f"TLS 证书将于 {days_left:.1f} 天后到期（{cert_path}）", "请尽快续期或重新签发证书并重启 worker", info_out
    return "ok", f"TLS 证书有效，剩余 {days_left:.0f} 天（{cert_path}）", "", info_out


def _check_claude_cli(work_dir, clean_env):
    claude_bin = BIN / "claude"
    if not claude_bin.exists():
        return "fail", f"未找到 Claude CLI：{claude_bin}", "运行 sh deploy/install-clients.sh 安装受信任版本的 Claude Code CLI", None
    if os.name != "nt" and not os.access(claude_bin, os.X_OK):
        return "fail", f"Claude CLI 不可执行：{claude_bin}", f"检查文件权限（chmod 0755 {claude_bin}）", None
    proc = subprocess.run(
        [str(claude_bin), "--version"],
        capture_output=True,
        text=True,
        timeout=10,
        cwd=work_dir,
        env=clean_env,
    )
    ver = (proc.stdout or proc.stderr or "").strip().splitlines()
    ver_line = ver[0].strip() if ver else ""
    if proc.returncode != 0 or not ver_line:
        return "fail", f"Claude CLI --version 执行失败（退出码 {proc.returncode}）", "重新运行 sh deploy/install-clients.sh 检查二进制完整性", None
    return "ok", ver_line, "", ver_line


def _check_outbound_network(timeout=5):
    opener = urllib.request.build_opener()
    unreachable = []
    ok_names = []
    for label, url in OUTBOUND_PROBE_URLS:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "quota-refresh-doctor/1.0"})
        try:
            with opener.open(req, timeout=timeout):
                ok_names.append(label)
        except urllib.error.HTTPError:
            # Receiving any HTTP status (e.g. 401/403/404/405) proves DNS, TCP and TLS succeeded.
            ok_names.append(label)
        except (urllib.error.URLError, OSError) as exc:
            unreachable.append(f"{label}({type(getattr(exc, 'reason', exc)).__name__})")
    if unreachable:
        return (
            "warn",
            f"可达：{', '.join(ok_names) or '无'}；异常：{', '.join(unreachable)}",
            "检查服务器出站 443 端口、DNS 解析或 HTTPS_PROXY 配置",
        )
    return "ok", f"出站 HTTPS 探测正常（{', '.join(ok_names)}）", ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _direct_opener(*handlers):
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(), *handlers)


def _console_port():
    return int(os.environ.get("QR_CONSOLE_PORT") or "8765")


def checked_console():
    port = _console_port()
    require(port != 0, "worker-only 运行器未启用管理台")
    origin = auth.console_origin(os.environ.get("QR_CONSOLE_ORIGIN") or f"http://127.0.0.1:{port}")
    browser = _direct_opener()
    with browser.open(origin + "/health", timeout=10) as response:
        require(response.status == 200 and response.read(3) == b"ok", "Console health check failed")
        instance = response.headers.get("X-QR-Instance")
    key = console_key()
    require(instance == auth.console_instance_id(key), "管理台实例不匹配，已停止发送凭据")
    return origin, browser, key


def wait_ready(*, since=0, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        try:
            with connect() as db:
                runner = one(db, "SELECT last_seen FROM runners WHERE name=%s", (RUNNER,))
            require(runner and int(runner["last_seen"]) >= max(since, now() - 180), "运行器尚未注册新心跳")
            if _console_port() != 0:
                checked_console()
            return
        except Exception as exc:
            if time.monotonic() >= deadline:
                raise ValueError("等待心跳与管理台就绪超时：" + redact_secrets(str(exc))) from None
            time.sleep(1)


def _check_local_listener(accounts):
    origin, browser, key = checked_console()

    def fetch(path, authenticated=False):
        headers = {"X-Console-Key": key} if authenticated else {}
        with browser.open(urllib.request.Request(origin + path, headers=headers), timeout=10) as response:
            return response.read().decode()

    require("管理登录" in fetch("/"), "Console sign-in unavailable")
    require("调度总览" in fetch("/", True), "Authenticated dashboard unavailable")
    for row in accounts[:2]:
        html = fetch("/account?" + urllib.parse.urlencode({"name": row["id"]}), True)
        require("额度池、窗口与续订" in html or "调度参数" in html, "Account page unavailable")
    return f"{origin} 健康且登录页/面板可用"


def _check_public_listener():
    cfg = public_listener_config()
    if not cfg.enabled:
        return "ok", "disabled (SSH tunnel only)", ""
    problems = cfg.problems()
    if cfg.blocking():
        return "fail", "refused to start: " + "; ".join(problems), "请配置 TLS 或受信任的 HTTPS 反向代理"
    scheme = "https" if cfg.tls else "http"
    host = "127.0.0.1" if cfg.bind == "0.0.0.0" else cfg.bind
    if ":" in host:
        host = "[::1]" if host == "::" else f"[{host}]"
    headers = {}
    if cfg.transport == "proxy":
        require(host in ("127.0.0.1", "[::1]", "localhost"), "反代探测需要回环监听地址")
        headers["X-Forwarded-Proto"] = "https"
        headers["Host"] = next((urllib.parse.urlsplit(url).netloc for url in cfg.origins
                                if url.startswith("https://")), f"{host}:{cfg.port}")
    base = f"{scheme}://{host}:{cfg.port}"
    if cfg.tls:
        origin = next((urllib.parse.urlsplit(o) for o in cfg.origins if o.startswith("https://")),
                      urllib.parse.urlsplit(base))
        headers["Host"] = origin.netloc
        context = ssl.create_default_context()
        context.load_verify_locations(cafile=cfg.tls_cert)

        class LocalTLSConnection(http.client.HTTPConnection):
            def connect(self):
                # Connect to the local listener only. The public name drives SNI and
                # certificate verification, without resolving the domain or following redirects.
                super().connect()
                self.sock = context.wrap_socket(self.sock, server_hostname=origin.hostname)

        def fetch(path):
            conn = LocalTLSConnection(host.strip("[]"), cfg.port, timeout=10)
            try:
                conn.request("GET", path, headers=headers)
                with conn.getresponse() as response:
                    require(response.status == 200, f"Public TLS listener returned HTTP {response.status}")
                    return response.read()
            finally:
                conn.close()
    else:
        opener = _direct_opener()

        def fetch(path):
            with opener.open(urllib.request.Request(base + path, headers=headers), timeout=10) as response:
                return response.read()

    require(fetch("/health") == b"ok", "Public listener health check failed")
    page = fetch("/").decode()
    require("管理登录" in page and "公网入口" in page, "Public listener does not show the full login page")
    return ("warn" if problems else "ok"), f"{base} healthy ({cfg.transport})", "; ".join(problems)


def _check_admins(db, cfg, checks):
    rows = db.execute("SELECT role, totp_secret FROM admin_users WHERE NOT disabled").fetchall()
    admins = [r for r in rows if r["role"] == "admin"]
    eligible = broken = missing = 0
    for row in rows:
        secret = row.get("totp_secret")
        if secret:
            try:
                if not auth.decrypt_totp_secret(secret):
                    raise ValueError
            except Exception:
                broken += 1
                continue
        else:
            missing += 1
        if row["role"] == "admin" and (secret or not cfg.require_totp):
            eligible += 1
    hint = "通过 SSH 入口创建管理员、核对 console.key 并绑定 TOTP"
    _add_check(checks, "public_admins", "活跃管理员", "ok" if admins else "fail", f"{len(admins)} 个", hint if not admins else "")
    _add_check(checks, "totp_decrypt", "活跃账号 TOTP 解密", "fail" if broken else "ok",
               f"已核验 {len(rows) - missing} 个，异常 {broken} 个", hint if broken else "")
    status = "fail" if not eligible or broken else "warn" if missing or not cfg.require_totp else "ok"
    policy = "强制 TOTP，未绑定账号无法公网登录" if cfg.require_totp else "QR_PUBLIC_REQUIRE_TOTP=0，未绑定账号可仅凭密码登录"
    _add_check(checks, "public_totp_admins", "公网管理员 TOTP 绑定", status,
               f"{policy}。可登录管理员 {eligible}/{len(admins)}，活跃账号中 {missing} 个未绑定",
               hint if status != "ok" else "")


def inspect_installation(*, check_network=False):
    report = {}
    checks = []
    accounts = []
    acc = None
    worker_only = (os.environ.get("QR_CONSOLE_PORT") or "").strip() == "0"
    pub_cfg = None
    pub_cfg_err = ""
    try:
        pub_cfg = None if worker_only else public_listener_config()
    except ValueError as exc:
        pub_cfg_err = str(exc)

    # 1. PostgreSQL + runner + clock skew + DB size + accounts + public TOTP admins
    db_ok = False
    try:
        with connect() as db:
            py_before = time.time()
            pg_ver = one(db, "SELECT current_setting('server_version') AS version")["version"]
            report["postgresql"] = pg_ver
            _add_check(checks, "postgresql", "PostgreSQL 连接", "ok", f"PostgreSQL {pg_ver}")
            db_ok = True

            # Clock skew vs PostgreSQL
            try:
                pg_epoch_row = one(db, "SELECT EXTRACT(EPOCH FROM NOW()) AS pg_now")
                py_after = time.time()
                py_mid = (py_before + py_after) / 2.0
                skew = py_mid - float(pg_epoch_row["pg_now"])
                report["clock_skew_seconds"] = round(skew, 3)
                abs_skew = abs(skew)
                if abs_skew > CLOCK_FAIL_SECONDS:
                    _add_check(
                        checks, "clock_skew", "时钟偏差", "fail",
                        f"本机与 PostgreSQL 时钟相差 {skew:+.1f} 秒（阈值 >30s）",
                        "TOTP 动态口令与窗口重置依赖精确时钟，请检查 NTP/chrony（timedatectl status）",
                    )
                elif abs_skew > CLOCK_WARN_SECONDS:
                    _add_check(
                        checks, "clock_skew", "时钟偏差", "warn",
                        f"本机与 PostgreSQL 时钟相差 {skew:+.1f} 秒（阈值 >5s）",
                        "建议检查 NTP 时间同步服务（timedatectl status）",
                    )
                else:
                    _add_check(checks, "clock_skew", "时钟偏差", "ok", f"偏差 {skew:+.2f} 秒")
            except Exception as exc:
                _add_check(checks, "clock_skew", "时钟偏差", "warn", f"无法比对数据库时钟：{exc}", "确认 PostgreSQL 正常响应")

            # Database size (read-only)
            try:
                sz_row = one(db, "SELECT pg_database_size(current_database()) AS size_bytes")
                sz = int(sz_row["size_bytes"] or 0)
                report["database_size_bytes"] = sz
                if sz >= DB_SIZE_WARN_BYTES:
                    _add_check(
                        checks, "database_size", "数据库体积", "warn",
                        f"当前数据库体积 {_fmt_bytes(sz)}",
                        "检查 prune-history 定时清理任务是否正常运行，必要时手动执行 quota-refresh prune",
                    )
                else:
                    _add_check(checks, "database_size", "数据库体积", "ok", _fmt_bytes(sz))
            except Exception as exc:
                _add_check(checks, "database_size", "数据库体积", "warn", f"无法读取数据库体积：{exc}", "")

            # Runner heartbeat
            runner = one(db, "SELECT * FROM runners WHERE name=%s", (RUNNER,))
            report["runner"] = runner
            if not runner:
                _add_check(
                    checks, "runner_heartbeat", "运行器心跳", "fail",
                    f"未找到运行器 {RUNNER} 的心跳记录",
                    "确认服务已启动：sudo systemctl status quota-refresh-worker",
                )
            else:
                age = int(now()) - int(runner.get("last_seen") or 0)
                if age > 300:
                    _add_check(
                        checks, "runner_heartbeat", "运行器心跳", "fail",
                        f"运行器 {RUNNER} 心跳已离线 {age} 秒（>300s）",
                        "检查 worker 服务状态与日志：sudo journalctl -u quota-refresh-worker -n 50",
                    )
                elif age >= 180:
                    _add_check(
                        checks, "runner_heartbeat", "运行器心跳", "warn",
                        f"运行器 {RUNNER} 心跳延迟 {age} 秒（>=180s）",
                        "检查服务器负载与 worker 日志：sudo systemctl status quota-refresh-worker",
                    )
                else:
                    _add_check(checks, "runner_heartbeat", "运行器心跳", "ok", f"运行器 {RUNNER} 在线（{max(0, age)} 秒前上报）")

            # Accounts, probe policies, maintenance job summary (backward-compatible fields)
            acc = one(db, "SELECT name FROM accounts WHERE provider='codex' AND runner=%s AND trashed_at IS NULL ORDER BY name LIMIT 1", (RUNNER,))
            raw_accounts = db.execute(
                """SELECT a.name, a.provider, a.label, a.identity, a.status, s.data AS snap
                   FROM accounts a LEFT JOIN snapshots s ON s.id=a.last_snapshot
                   WHERE a.trashed_at IS NULL ORDER BY a.name"""
            ).fetchall()
            trashed_count = one(db, "SELECT COUNT(*) AS c FROM accounts WHERE trashed_at IS NOT NULL")["c"]
            accounts = [
                {"id": r["name"], "display_name": format_account_display(r, r["snap"]), "status": r["status"]}
                for r in raw_accounts
            ]
            report["accounts"] = accounts
            report["trashed_accounts"] = trashed_count
            report["probe_policies"] = db.execute(
                "SELECT provider,enabled,probe_seconds,min_probe_seconds,accel_ratios,last_probe_at FROM probe_policies ORDER BY provider"
            ).fetchall()
            job = one(db, """SELECT r.result,r.finished_at FROM job_runs r JOIN jobs j ON r.job=j.name
                      WHERE j.entry='prune-history' AND j.runner=%s ORDER BY r.id DESC LIMIT 1""", (RUNNER,))
            report["maintenance"] = job

            # Public listener + active admin without TOTP check (Wave 1 S-1 linkage)
            if pub_cfg_err:
                _add_check(
                    checks, "public_totp_admins", "公网管理员 TOTP 绑定", "fail",
                    f"公网配置格式无效：{pub_cfg_err}",
                    "检查 /etc/quota-refresh/env 中的 QR_PUBLIC_* 配置",
                )
            elif pub_cfg is not None and pub_cfg.enabled:
                try:
                    _check_admins(db, pub_cfg, checks)
                except Exception as exc:
                    _add_check(checks, "public_totp_admins", "公网管理员 TOTP 绑定", "fail",
                               f"无法核验管理员表：{type(exc).__name__}", "确认已执行 quota-refresh init")
            else:
                _add_check(checks, "public_totp_admins", "公网管理员 TOTP 绑定", "ok", "公网入口未启用（仅 SSH 隧道）")
    except Exception as exc:
        report["postgresql"] = f"error: {type(exc).__name__}"
        _add_check(
            checks, "postgresql", "PostgreSQL 连接", "fail",
            f"数据库连接失败：{exc}",
            "检查 PostgreSQL 服务状态、QR_DSN 与 QR_DB_PASSWORD_FILE 权限",
        )

    # 2. Disk free space (read-only)
    try:
        st, det, hint, disk_info = _check_disk_space(STATE)
        report["disk"] = disk_info
        _add_check(checks, "disk_space", "磁盘剩余空间", st, det, hint)
    except Exception as exc:
        _add_check(checks, "disk_space", "磁盘剩余空间", "warn", f"无法检查磁盘空间：{exc}", "")

    # 3. TLS certificate expiry (read-only)
    try:
        st, det, hint, cert_info = ("ok", "worker-only，跳过证书检查", "", None) if worker_only else _check_tls_certificate(pub_cfg)
        if cert_info is not None:
            report["tls_certificate"] = cert_info
        _add_check(checks, "tls_certificate", "TLS 证书有效期", st, det, hint)
    except Exception as exc:
        _add_check(checks, "tls_certificate", "TLS 证书有效期", "warn", f"无法检查 TLS 证书：{exc}", "")

    # 4. Native CLIs: Codex schema, Antigravity flags/version, Claude CLI --version (zero quota)
    with tempfile.TemporaryDirectory(prefix="quota-schema-") as temp:
        clean_env = clean_cli_env(Path(temp))

        # Codex CLI schema
        try:
            subprocess.run(
                [BIN / "codex", "app-server", "generate-json-schema", "--out", temp],
                check=True, timeout=45, capture_output=True, cwd=temp, env=clean_env,
            )
            base = Path(temp) / "v2"

            def schema(name):
                return json.loads((base / (name + ".json")).read_bytes())

            limits = schema("GetAccountRateLimitsResponse")
            require({"ordinaryUsageAllowed", "rateLimitResetCredits", "rateLimitsByLimitId"} <= limits["properties"].keys(),
                    "Codex quota response changed")
            require({"creditId", "idempotencyKey"} <= schema("ConsumeAccountRateLimitResetCreditParams")["properties"].keys(),
                    "Codex redemption parameters changed")
            require({"id", "status", "expiresAt", "resetType"} <= limits["definitions"]["RateLimitResetCredit"]["properties"].keys(),
                    "Codex reset credit fields changed")
            for name in ("LoginAccountResponse", "ThreadStartParams", "TurnStartParams", "TurnCompletedNotification"):
                require(schema(name), "Missing native schema: " + name)
            report["codex_schema"] = "quota, credit, device login, thread and turn schemas present"
            _add_check(checks, "codex_cli", "Codex CLI 协议 Schema", "ok", report["codex_schema"])
        except Exception as exc:
            report["codex_schema"] = f"error: {redact_secrets(str(exc))}"
            _add_check(
                checks, "codex_cli", "Codex CLI 协议 Schema", "fail",
                f"Codex CLI 检查失败：{exc}",
                "运行 sh deploy/install-clients.sh 核对固定版本 Codex CLI",
            )

        # Antigravity CLI flags + version
        try:
            agy = subprocess.run([BIN / "agy", "--help"], capture_output=True, text=True, timeout=10, cwd=temp, env=clean_env)
            require(
                agy.returncode == 0 and all(
                    flag in agy.stdout + agy.stderr for flag in ("--output-format", "--settings", "--model", "--print-timeout")
                ),
                "Antigravity CLI flags unavailable",
            )
            agy_ver = subprocess.check_output(
                [BIN / "agy", "--version"], text=True, timeout=10, cwd=temp, env=clean_env
            ).strip()
            report["antigravity_version"] = agy_ver
            _add_check(checks, "antigravity_cli", "Antigravity CLI", "ok", agy_ver)
        except Exception as exc:
            report["antigravity_version"] = f"error: {redact_secrets(str(exc))}"
            _add_check(
                checks, "antigravity_cli", "Antigravity CLI", "fail",
                f"Antigravity CLI 检查失败：{exc}",
                "运行 sh deploy/install-clients.sh 核对固定版本 Antigravity CLI",
            )

        # Claude CLI executable + --version (zero quota)
        try:
            st, det, hint, claude_ver = _check_claude_cli(temp, clean_env)
            if claude_ver is not None:
                report["claude_version"] = claude_ver
            _add_check(checks, "claude_cli", "Claude CLI", st, det, hint)
        except Exception as exc:
            _add_check(
                checks, "claude_cli", "Claude CLI", "fail",
                f"Claude CLI 检查失败：{exc}",
                "运行 sh deploy/install-clients.sh 安装或修复 Claude Code CLI",
            )

    # 5. Read-only Codex account/read (when a local Codex account exists)
    if db_ok and acc:
        try:
            profile = Profile(acc["name"])
            with connect() as db, lock(db, acc["name"], wait=True):
                for attempt in range(10):
                    try:
                        with exclusive(profile), Codex(profile).rpc() as rpc:
                            result = rpc.call("account/read", {"refreshToken": False})
                            require(isinstance(result.get("requiresOpenaiAuth"), bool), "Unexpected account/read response")
                            report["codex_account_read"] = "signed_in" if result.get("account") else "awaiting_login"
                        break
                    except Busy:
                        if attempt == 9:
                            raise
                        time.sleep(1)
            _add_check(checks, "codex_account_read", "Codex 本地只读会话", "ok", report["codex_account_read"])
        except Exception as exc:
            report["codex_account_read"] = f"error: {redact_secrets(str(exc))}"
            _add_check(
                checks, "codex_account_read", "Codex 本地只读会话", "fail",
                f"Codex account/read 失败：{exc}",
                "检查对应账号本地目录权限与 Codex CLI 运行状态",
            )

    # 6. Local SSH console probe
    try:
        report["console"] = "worker-only，跳过管理台探测" if worker_only else _check_local_listener(accounts)
        _add_check(checks, "console_local", "本地管理台入口", "ok", report["console"])
    except Exception as exc:
        report["console"] = f"error: {redact_secrets(str(exc))}"
        _add_check(
            checks, "console_local", "本地管理台入口", "fail",
            f"本地管理台检查失败：{exc}",
            "确认 quota-refresh-worker 监听端口（QR_CONSOLE_PORT）与 console.key 状态",
        )

    # 7. Optional public listener probe
    try:
        st, pub_summary, hint = ("ok", "worker-only，跳过公网探测", "") if worker_only else _check_public_listener()
        report["public_console"] = pub_summary
        _add_check(checks, "public_console", "公网管理台入口", st, pub_summary, hint)
    except Exception as exc:
        report["public_console"] = f"error: {redact_secrets(str(exc))}"
        _add_check(
            checks, "public_console", "公网管理台入口", "fail",
            f"公网管理台检查失败：{exc}",
            "检查 QR_PUBLIC_*、TLS 证书与防火墙/监听端口状态",
        )

    # 8. Optional outbound network probe (opt-in via --check-network, warn only)
    if check_network:
        st, det, hint = _check_outbound_network()
        _add_check(checks, "outbound_network", "出站网络连通性", st, det, hint)

    n_ok = sum(1 for c in checks if c["status"] == "ok")
    n_warn = sum(1 for c in checks if c["status"] == "warn")
    n_fail = sum(1 for c in checks if c["status"] == "fail")
    overall = "fail" if n_fail else ("warn" if n_warn else "ok")
    report["status"] = overall
    report["summary"] = {"ok": n_ok, "warn": n_warn, "fail": n_fail, "total": len(checks)}
    report["checks"] = checks
    return report


def format_checklist(report):
    """Render doctor report into a human-readable checklist with status icons and remediation hints."""
    icons = {"ok": "✅", "warn": "⚠️", "fail": "❌"}
    summary = report.get("summary") or {}
    overall = str(report.get("status") or "ok").upper()
    lines = [
        f"Quota Refresh 自检报告 [{overall}]"
        f"（通过 {summary.get('ok', 0)} · 警告 {summary.get('warn', 0)} · 失败 {summary.get('fail', 0)} / 共 {summary.get('total', 0)} 项）"
    ]
    for item in report.get("checks") or ():
        st = item.get("status", "ok")
        ico = icons.get(st, "•")
        title = item.get("title") or item.get("id") or ""
        detail = item.get("detail") or ""
        lines.append(f"{ico} {title}: {detail}")
        hint = (item.get("hint") or "").strip()
        if hint and st != "ok":
            lines.append(f"   建议: {hint}")
    return "\n".join(lines)

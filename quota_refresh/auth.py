"""Console authentication for two simultaneous connection methods.

Listener model (both can run at the same time and share one console process):

- SSH listener (`QR_CONSOLE_PORT`, loopback only, `QR_AUTH_MODE=ssh` default): reached through an
  authenticated SSH port-forward. Single-use HMAC tickets (`/auth/ssh?ticket=...`), the console-key
  fallback form and `X-Console-Key` CLI headers. Logout rotates a shared epoch so every SSH cookie dies.
- Public listener (`QR_PUBLIC_PORT`): reached directly over a public IP or a domain name, either with
  built-in TLS (`QR_TLS_CERT`/`QR_TLS_KEY`, self-signed IP-SAN or a real domain certificate) or behind
  a TLS-terminating reverse proxy / tunnel (`QR_TRUST_PROXY=1`). Always uses full account login:
  stdlib `scrypt` passwords, offline RFC 6238 TOTP, optional free Cloudflare Turnstile, PostgreSQL
  sessions, RBAC roles, persistent brute-force throttling and `Host`/`Origin` pinning against
  DNS rebinding.

`QR_AUTH_MODE=full` keeps the legacy behaviour of running full login on the main listener.
"""
import base64
from contextlib import contextmanager, nullcontext as _nullctx
from dataclasses import dataclass, field
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
import hashlib
import hmac
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from typing import NamedTuple
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit
import urllib.request

from . import profiles
from .errors import redact_obj, redact_secrets
from .qr_svg import qr_svg_data_uri


MAX_SSH_TICKET_TTL = 600
DEFAULT_SSH_TICKET_TTL = 300
MIN_BOOTSTRAP_TOKEN_TTL = 60
DEFAULT_BOOTSTRAP_TOKEN_TTL = 600
MAX_BOOTSTRAP_TOKEN_TTL = 1800
PENDING_TOTP_TTL = 900
SSH_IDLE_TTL = 43200
SSH_ABS_TTL = 604800
SSH_REFRESH_INTERVAL = 300
SERVER_CLI_PATH = "/usr/local/bin/quota-refresh"
WIN_INSTALLED_SCRIPT_EXPR = r"$env:LOCALAPPDATA\QuotaRefresh\quota-refresh.ps1"
POSIX_INSTALLED_SCRIPT_EXPR = "$HOME/.local/bin/quota-refresh.sh"
_SSH_TICKET_RE = re.compile(r"[0-9]{1,12}\.[A-Za-z0-9_-]{8,48}\.[0-9a-f]{32}")
_BOOTSTRAP_TOKEN_RE = re.compile(r"bt1\.[0-9]{1,12}\.[A-Za-z0-9_-]{12,48}\.[0-9a-f]{32}")
_SSH_COOKIE_RE = re.compile(r"v2\.([0-9]{1,12})\.([0-9]{1,12})\.([0-9a-f]{64})")
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
_SCRYPT_SEM = threading.BoundedSemaphore(2)
TOTP_STEP = 30
TOTP_DIGITS = 6
TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
# Persistent (DB-backed) throttle windows: survive console child restarts.
IP_FAILURE_LIMIT = 10
USER_FAILURE_LIMIT = 20
FAILURE_WINDOW_SECONDS = 900

DEFAULT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
COPY_CSP = DEFAULT_CSP + "; script-src 'self'"
PREVIEW_HOST_CSP = DEFAULT_CSP + "; frame-src 'self'"
COPY_PREVIEW_HOST_CSP = COPY_CSP + "; frame-src 'self'"
PROBE_PREVIEW_CSP = (
    "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; "
    "connect-src 'none'; script-src 'none'; frame-src 'none'; object-src 'none'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
)
PROBE_PREVIEW_FULL_CSP = (
    "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data: blob:; font-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; "
    "worker-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
)
TURNSTILE_LOGIN_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; "
    "connect-src https://challenges.cloudflare.com; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

ALL_SCOPES = frozenset({"read", "operate", "admin"})
ROLE_SCOPES = {
    "viewer": frozenset({"read"}),
    "operator": frozenset({"read", "operate"}),
    "admin": ALL_SCOPES,
}
ROLE_TITLES = {"viewer": "只读查看", "operator": "运维操作", "admin": "管理员"}

FULL_AUTH_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS admin_users (
    id bigserial PRIMARY KEY,
    username text UNIQUE NOT NULL,
    password_hash text NOT NULL,
    totp_secret text,
    last_totp_step bigint NOT NULL DEFAULT 0,
    role text NOT NULL DEFAULT 'admin' CHECK (role IN ('viewer', 'operator', 'admin')),
    disabled boolean NOT NULL DEFAULT false,
    created_at bigint NOT NULL,
    last_login_at bigint,
    auth_version integer NOT NULL DEFAULT 1
);
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS totp_secret text;
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS last_totp_step bigint NOT NULL DEFAULT 0;
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS last_login_at bigint;
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS auth_version integer NOT NULL DEFAULT 1;
CREATE TABLE IF NOT EXISTS admin_sessions (
    token_sha256 text PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    csrf_token text NOT NULL,
    issued_at bigint NOT NULL,
    idle_expires_at bigint NOT NULL,
    abs_expires_at bigint NOT NULL,
    client_ip text NOT NULL DEFAULT '',
    user_agent text NOT NULL DEFAULT '',
    auth_listener text NOT NULL DEFAULT 'unknown',
    mfa_verified boolean NOT NULL DEFAULT FALSE,
    auth_version integer NOT NULL DEFAULT 0
);
ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS auth_listener text NOT NULL DEFAULT 'unknown';
ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS mfa_verified boolean NOT NULL DEFAULT FALSE;
ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS auth_version integer NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS admin_sessions_expiry ON admin_sessions(idle_expires_at);
CREATE TABLE IF NOT EXISTS console_key_meta (
    id smallint PRIMARY KEY CHECK (id = 1),
    fingerprint text NOT NULL,
    rotated_at bigint NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS auth_audit_log (
    id bigserial PRIMARY KEY,
    at bigint NOT NULL,
    username text NOT NULL DEFAULT '',
    event text NOT NULL,
    client_ip text NOT NULL DEFAULT '',
    detail jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS auth_audit_recent ON auth_audit_log(id DESC);
CREATE INDEX IF NOT EXISTS auth_audit_failures ON auth_audit_log(event, at);
"""

_TICKET_LOCK = threading.Lock()
_DUMMY_HASH = None
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{2,48}$")
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
# Dedicated PostgreSQL advisory locks (transaction scoped). Ordering rule: BOOTSTRAP before CONSOLE_KEY.
CONSOLE_KEY_LOCK = "qr-console-key"
BOOTSTRAP_LOCK = "qr-admin-bootstrap"
CONSOLE_KEY_FILE = "console.key"
CONSOLE_KEY_PENDING_FILE = ".console.key.pending"
_ROTATION = threading.local()
_RECOVERY_LOCK = threading.Lock()
_RECOVERY_LAST = [0.0]
_RECOVERY_INTERVAL = 5.0


BOOTSTRAP_CLOSED_MESSAGE = "管理员已存在，首次初始化入口已关闭。"


class BootstrapClosed(ValueError):
    """An initial administrator already exists (bootstrap is a one-shot transition)."""


class ConsoleKeyRotationPending(RuntimeError):
    """Rotation outcome could not be confirmed; the candidate key is kept for automatic recovery."""


@dataclass(frozen=True)
class AuthPrincipal:
    subject: str
    role: str
    auth_mode: str
    csrf_token: str
    via_api_key: bool = False
    scopes: frozenset = frozenset()
    user_id: int = None
    session_hash: str = ""
    refresh_cookie: str = ""

    def can(self, scope):
        return scope in self.scopes


class TotpDecryptError(ValueError):
    """Raised when an encrypted TOTP secret cannot be decrypted (e.g. console.key changed or corrupted)."""


class SshCookieCheck(NamedTuple):
    valid: bool
    needs_refresh: bool
    iat: int
    csrf: str
    epoch: str
    key_fingerprint: str


@dataclass
class AuthResponse:
    status: int
    body: str = ""
    headers: dict = None
    is_json: bool = False
    csp: str = ""
    bootstrap_closed: bool = False

    def __post_init__(self):
        if self.headers is None:
            self.headers = {}


def console_key_fingerprint(key):
    """Irreversible fingerprint of a console key (stored in `console_key_meta`, safe to log)."""
    return hashlib.sha256(b"qr-console-key-fp:" + str(key).encode("utf-8")).hexdigest()


def _read_key_fd(path):
    """Read a key file and `fstat()` the SAME descriptor: content and signature always match."""
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        st = os.fstat(fd)
        chunks = []
        total = 0
        while total < 8192:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    value = b"".join(chunks).decode("utf-8", errors="replace").strip()
    return value, (str(path), st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


def _read_key_value(path):
    try:
        value, _sig = _read_key_fd(path)
    except FileNotFoundError:
        return None
    return value


def pending_key_paths(root):
    """Include pre-upgrade candidates so a restart across an upgrade is safe."""
    return sorted(p for p in root.glob(CONSOLE_KEY_PENDING_FILE + "*")
                  if p.name == CONSOLE_KEY_PENDING_FILE or p.name.startswith(CONSOLE_KEY_PENDING_FILE + "."))


@contextmanager
def _key_file_lock(*, blocking=True, root=None):
    """Outer lock for all writers. Never unlink the lock inode, even after a crash."""
    if getattr(_ROTATION, "held", False):
        raise ConsoleKeyRotationPending("当前操作已持有 console.key 轮换锁")
    root = profiles.STATE if root is None else root
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(root / ".console.key.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except (BlockingIOError, PermissionError):
            if blocking:
                raise
            yield False
            return
        _ROTATION.held = True
        yield True
    finally:
        _ROTATION.held = False
        os.close(fd)


def _maybe_recover_pending():
    """Lazily resolve an interrupted rotation when a candidate is present."""
    if getattr(_ROTATION, "held", False) or not pending_key_paths(profiles.STATE):
        return
    with _RECOVERY_LOCK:
        now_mono = time.monotonic()
        if now_mono - _RECOVERY_LAST[0] < _RECOVERY_INTERVAL:
            return
        _RECOVERY_LAST[0] = now_mono
    recover_console_key_rotation()


def _console_key_with_sig():
    _maybe_recover_pending()
    state_dir = profiles.STATE
    path = state_dir / CONSOLE_KEY_FILE
    if not path.exists():
        if pending_key_paths(state_dir):
            raise ConsoleKeyRotationPending("console.key 缺失且存在待恢复候选密钥，拒绝生成新密钥")
        state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(mode="w", dir=state_dir, delete=False) as file:
            temp_name = file.name
            file.write(secrets.token_urlsafe(32))
            file.flush()
        try:
            os.chmod(temp_name, 0o600)
            os.link(temp_name, path)
        except FileExistsError:
            pass
        except OSError:
            if not path.exists():
                os.replace(temp_name, path)
        finally:
            if os.path.exists(temp_name):
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
    value, sig = _read_key_fd(path)
    if len(value) < 32:
        raise RuntimeError("Console key is incomplete")
    return value, sig


def console_key():
    return _console_key_with_sig()[0]


def _cached_state_key(holder):
    """Shared `key` property logic: cache keyed by the fstat signature of the descriptor actually read."""
    path = profiles.STATE / CONSOLE_KEY_FILE
    try:
        st = os.stat(path)
        sig = (str(path), st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    except OSError:
        sig = None
    c_sig, c_val = holder._key_cache
    if c_val and sig is not None and c_sig == sig and not pending_key_paths(profiles.STATE):
        return c_val
    val, read_sig = _console_key_with_sig()
    holder._key_cache = (read_sig, val)
    return val


def console_instance_id(key=None):
    """Non-secret, per-install identifier used to verify SSH tunnel targets before sending tickets."""
    raw = (key or console_key()).encode("utf-8")
    return hashlib.sha256(b"qr-instance-id:" + raw).hexdigest()[:16]


def extract_cookie(raw, target):
    jar = SimpleCookie()
    try:
        jar.load(raw or "")
        item = jar.get(target)
        if item and item.value:
            return item.value
    except CookieError:
        pass
    for part in (raw or "").split(";"):
        k, sep, v = part.strip().partition("=")
        if sep and k == target:
            return v.strip().strip('"')
    return ""


def sanitize_next_path(raw_next):
    candidate = (raw_next or "/").strip()
    decoded = unquote(candidate)
    if (not candidate.startswith("/") or decoded.startswith("//") or "\\" in decoded
            or any(ord(c) < 32 or ord(c) == 127 for c in decoded)):
        return "/"
    parsed = urlsplit(candidate)
    if parsed.scheme or parsed.netloc or parsed.path.startswith("/auth/"):
        return "/"
    return candidate


def parse_host_authority(raw_host):
    """Parse a Host header into (host_without_brackets, port_or_None, is_ip). None when malformed."""
    text = (raw_host or "").strip()
    if not text or len(text) > 300 or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return None
    if text.startswith("["):
        end = text.find("]")
        if end <= 1:
            return None
        addr_part, rest = text[1:end], text[end + 1:]
        port = None
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return None
            port = int(rest[1:])
            if not 1 <= port <= 65535:
                return None
        try:
            ip = ipaddress.ip_address(addr_part)
        except ValueError:
            return None
        if ip.version != 6:
            return None
        return str(ip), port, True
    if text.count(":") > 1:
        return None
    host_part, sep, port_raw = text.partition(":")
    port = None
    if sep:
        if not port_raw.isdigit():
            return None
        port = int(port_raw)
        if not 1 <= port <= 65535:
            return None
    try:
        return str(ipaddress.ip_address(host_part)), port, True
    except ValueError:
        pass
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host_part) or ".." in host_part or host_part.startswith(("-", ".")):
        return None
    return host_part.lower(), port, False


def _is_loopback_ip(value):
    try:
        return ipaddress.ip_address(str(value).strip("[]")).is_loopback
    except ValueError:
        return False


def _is_private_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


def _trusted_proxy_peer(value):
    """Forwarded headers are honoured only from loopback or operator-listed proxy networks."""
    try:
        ip = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    for piece in (os.environ.get("QR_TRUSTED_PROXIES") or "").split(","):
        piece = piece.strip()
        if not piece:
            continue
        try:
            if ip in ipaddress.ip_network(piece, strict=False):
                return True
        except ValueError:
            continue
    return False


def _env_flag(name, default=False):
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def public_require_totp(env=None):
    """Whether the public listener requires TOTP (default True; only explicit 0/false/no/off relaxes it)."""
    source = os.environ if env is None else env
    raw = str(source.get("QR_PUBLIC_REQUIRE_TOTP", "") or "").strip().lower()
    if not raw:
        return True
    return raw not in ("0", "false", "no", "off")


def _fsync_dir(path):
    if os.name != "posix":
        return
    try:
        dfd = os.open(str(path), os.O_RDONLY)
    except OSError as exc:
        raise OSError(f"无法打开目录执行 fsync ({path}): {exc}") from exc
    try:
        os.fsync(dfd)
    except OSError as exc:
        raise OSError(f"目录 fsync 失败 ({path})，请核实文件持久性: {exc}") from exc
    finally:
        os.close(dfd)


# ---------------------------------------------------------------------------
# Password hashing (stdlib scrypt) and offline RFC 6238 TOTP (encrypted at rest)
# ---------------------------------------------------------------------------


def validate_username(username):
    clean = (username or "").strip()
    if not USERNAME_RE.fullmatch(clean):
        raise ValueError("管理员用户名需为 2–48 位字母、数字或 _ . -")
    return clean


def validate_password(password):
    if not isinstance(password, str) or not (10 <= len(password) <= 256) or "\x00" in password:
        raise ValueError("管理员密码长度需在 10–256 个字符之间")
    return password


def hash_password(password):
    validate_password(password)
    salt = secrets.token_bytes(16)
    with _SCRYPT_SEM:
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_DKLEN)
    s_b64 = base64.urlsafe_b64encode(salt).decode("ascii").rstrip("=")
    d_b64 = base64.urlsafe_b64encode(dk).decode("ascii").rstrip("=")
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${s_b64}${d_b64}"


def _pad_b64(val):
    return val + "=" * (-len(val) % 4)


def verify_password(password, encoded):
    if not isinstance(password, str) or not encoded or "\x00" in password or len(password) > 512:
        return False
    parts = str(encoded).split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        if n > 65536 or r > 16 or p > 4:
            return False
        salt = base64.urlsafe_b64decode(_pad_b64(parts[4]))
        expected = base64.urlsafe_b64decode(_pad_b64(parts[5]))
        with _SCRYPT_SEM:
            dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected))
        return secrets.compare_digest(dk, expected)
    except (ValueError, TypeError):
        return False


def dummy_password_check(password):
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("dummy-anti-enumeration-secret")
    verify_password(password or "x", _DUMMY_HASH)


def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def format_totp_secret(secret_b32):
    clean = re.sub(r"\s+", "", (secret_b32 or "")).upper()
    return " ".join(clean[i:i + 4] for i in range(0, len(clean), 4))


def totp_provisioning_uri(username, secret_b32, issuer="QuotaRefresh"):
    clean = re.sub(r"\s+", "", secret_b32).upper()
    label_txt = quote(f"{issuer}:{username}")
    params = urlencode({"secret": clean, "issuer": issuer, "algorithm": "SHA1",
                        "digits": str(TOTP_DIGITS), "period": str(TOTP_STEP)})
    return f"otpauth://totp/{label_txt}?{params}"


def _totp_at_step(secret_b32, step):
    clean = re.sub(r"[\s=-]+", "", (secret_b32 or "")).upper()
    padded = clean + "=" * (-len(clean) % 8)
    key = base64.b32decode(padded, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", int(step)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return f"{code_int:0{TOTP_DIGITS}d}"


def totp_code_now(secret_b32, now_ts=None):
    ts = int(time.time()) if now_ts is None else int(now_ts)
    return _totp_at_step(secret_b32, ts // TOTP_STEP)


def verify_totp_code(secret_b32, raw_code, *, now_ts=None, last_step=0):
    code = re.sub(r"\s+", "", str(raw_code or ""))
    if not code.isdigit() or len(code) != TOTP_DIGITS or not secret_b32:
        return None
    ts = int(time.time()) if now_ts is None else int(now_ts)
    cur_step = ts // TOTP_STEP
    floor_step = int(last_step or 0)
    try:
        for delta in (0, -1, 1):
            cand_step = cur_step + delta
            if cand_step <= floor_step:
                continue
            expected = _totp_at_step(secret_b32, cand_step)
            if secrets.compare_digest(code.encode("ascii"), expected.encode("ascii")):
                return cand_step
    except (ValueError, TypeError):
        return None
    return None


def _stream_xor(data_bytes, master_key_bytes, nonce_bytes):
    out = bytearray(len(data_bytes))
    counter = 0
    pos = 0
    while pos < len(data_bytes):
        block = hmac.new(master_key_bytes, nonce_bytes + b":enc:" + struct.pack(">I", counter), hashlib.sha256).digest()
        take = min(len(block), len(data_bytes) - pos)
        for i in range(take):
            out[pos + i] = data_bytes[pos + i] ^ block[i]
        pos += take
        counter += 1
    return bytes(out)


def encrypt_totp_secret(secret_b32, key=None):
    if not secret_b32:
        return None
    master = hashlib.sha256((key or console_key()).encode("utf-8") + b":totp-wrap").digest()
    nonce = secrets.token_bytes(16)
    pt = re.sub(r"\s+", "", secret_b32).upper().encode("ascii")
    ct = _stream_xor(pt, master, nonce)
    tag = hmac.new(master, nonce + b":mac:" + ct, hashlib.sha256).hexdigest()[:32]
    return f"v1:{nonce.hex()}:{ct.hex()}:{tag}"


def decrypt_totp_secret(stored, key=None):
    if not stored:
        return None
    if not str(stored).startswith("v1:"):
        return str(stored)
    parts = str(stored).split(":")
    if len(parts) != 4:
        raise TotpDecryptError("TOTP 密钥密文格式损坏")
    try:
        nonce = bytes.fromhex(parts[1])
        ct = bytes.fromhex(parts[2])
    except ValueError:
        raise TotpDecryptError("TOTP 密钥密文编码无效") from None
    master = hashlib.sha256((key or console_key()).encode("utf-8") + b":totp-wrap").digest()
    expected_tag = hmac.new(master, nonce + b":mac:" + ct, hashlib.sha256).hexdigest()[:32]
    if not secrets.compare_digest(parts[3].encode("ascii"), expected_tag.encode("ascii")):
        raise TotpDecryptError("TOTP 密钥解密失败（认证标签不匹配，可能因 console.key 已变更）")
    try:
        return _stream_xor(ct, master, nonce).decode("ascii")
    except UnicodeDecodeError:
        raise TotpDecryptError("TOTP 密钥解密内容损坏") from None


def create_pending_totp_token(username, secret_b32, *, actor="", ttl=PENDING_TOTP_TTL, key=None, now_ts=None):
    """Create an encrypted, authenticated, short-lived pending TOTP binding token bound to user & actor."""
    clean_user = validate_username(username)
    clean_secret = re.sub(r"\s+", "", str(secret_b32 or "")).upper()
    if not clean_secret:
        raise ValueError("TOTP 密钥不能为空")
    eff_ttl = max(60, min(int(ttl), 1800))
    ts = int(time.time()) if now_ts is None else int(now_ts)
    payload = {
        "u": clean_user,
        "s": clean_secret,
        "a": str(actor or ""),
        "exp": ts + eff_ttl,
        "n": secrets.token_urlsafe(12).replace(".", "_"),
    }
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    master = hashlib.sha256((key or console_key()).encode("utf-8") + b":totp-pending").digest()
    nonce = secrets.token_bytes(16)
    ct = _stream_xor(raw, master, nonce)
    tag = hmac.new(master, nonce + b":mac:" + ct, hashlib.sha256).hexdigest()[:32]
    ct_b64 = base64.urlsafe_b64encode(ct).decode("ascii").rstrip("=")
    return f"p1.{nonce.hex()}.{ct_b64}.{tag}"


def inspect_pending_totp_token(token, *, expected_username="", expected_actor="", key=None, now_ts=None):
    """Verify and decrypt a pending TOTP binding token without consuming its one-time nonce."""
    raw_tok = str(token or "").strip()
    parts = raw_tok.split(".")
    if len(parts) != 4 or parts[0] != "p1":
        raise ValueError("待确认的 TOTP 绑定会话无效，请重新发起绑定。")
    try:
        nonce = bytes.fromhex(parts[1])
        ct = base64.urlsafe_b64decode(_pad_b64(parts[2]))
    except ValueError:
        raise ValueError("待确认的 TOTP 绑定会话已损坏，请重新发起绑定。") from None
    if len(nonce) != 16 or len(parts[3]) != 32:
        raise ValueError("待确认的 TOTP 绑定会话格式无效，请重新发起绑定。")
    master = hashlib.sha256((key or console_key()).encode("utf-8") + b":totp-pending").digest()
    expected_tag = hmac.new(master, nonce + b":mac:" + ct, hashlib.sha256).hexdigest()[:32]
    if not secrets.compare_digest(parts[3].encode("ascii"), expected_tag.encode("ascii")):
        raise ValueError("待确认的 TOTP 绑定签名校验失败，请重新发起绑定。")
    try:
        doc = json.loads(_stream_xor(ct, master, nonce).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("待确认的 TOTP 绑定内容已损坏，请重新发起绑定。") from None
    if not isinstance(doc, dict) or not doc.get("u") or not doc.get("s") or not doc.get("n"):
        raise ValueError("待确认的 TOTP 绑定内容不完整，请重新发起绑定。")
    ts = int(time.time()) if now_ts is None else int(now_ts)
    exp = int(doc.get("exp") or 0)
    if ts > exp or exp > ts + 1860:
        raise ValueError("待确认的 TOTP 绑定已过期（有效期 15 分钟），请重新点击「开启/重置 TOTP」。")
    if expected_username and doc["u"] != expected_username:
        raise ValueError("待确认的 TOTP 绑定目标账号不匹配，请重新发起绑定。")
    if expected_actor and doc.get("a") != expected_actor:
        raise ValueError("待确认的 TOTP 绑定操作者不匹配，请重新发起绑定。")
    if _is_once_nonce_used(f"totp-pending:{doc['n']}", ts):
        raise ValueError("该 TOTP 绑定会话已生效或已失效，请勿重复提交。")
    return {
        "username": doc["u"],
        "secret": doc["s"],
        "actor": doc.get("a") or "",
        "exp": exp,
        "nonce": doc["n"],
    }


def consume_pending_totp_nonce(nonce, exp, now_ts=None):
    ts = int(time.time()) if now_ts is None else int(now_ts)
    return _consume_once_nonce(f"totp-pending:{nonce}", int(exp), ts)


# ---------------------------------------------------------------------------
# Optional free Cloudflare Turnstile, TLS helpers and public listener config
# ---------------------------------------------------------------------------


def verify_turnstile(response_token, client_ip="", secret_key=""):
    secret = (secret_key or "").strip()
    if not secret:
        return True
    token = (response_token or "").strip()
    if not token or len(token) > 4096:
        return False
    payload = {"secret": secret, "response": token}
    if client_ip:
        payload["remoteip"] = client_ip
    req = urllib.request.Request(
        TURNSTILE_VERIFY_URL,
        data=urlencode(payload).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "quota-refresh/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            doc = json.loads(resp.read(65536).decode("utf-8"))
        return bool(isinstance(doc, dict) and doc.get("success") is True)
    except (OSError, ValueError):
        return False


def generate_self_signed_tls(cert_path, key_path, ips=(), days=3650, dns_names=()):
    """Generate a zero-cost ECDSA P-256 certificate with IP (and optional DNS) SANs."""
    cert_p = Path(cert_path)
    key_p = Path(key_path)
    cert_p.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    key_p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    san_ips = ["127.0.0.1", "::1"]
    for raw in ips or ():
        for piece in str(raw).split(","):
            piece = piece.strip()
            if piece:
                s = str(ipaddress.ip_address(piece))
                if s not in san_ips:
                    san_ips.append(s)
    san_dns = ["localhost"]
    for raw in dns_names or ():
        for piece in str(raw).split(","):
            piece = piece.strip().lower().rstrip(".")
            if not piece:
                continue
            parsed = parse_host_authority(piece)
            if parsed is None or parsed[2] or parsed[1] is not None:
                raise ValueError(f"Invalid DNS name for certificate: {piece}")
            if piece not in san_dns:
                san_dns.append(piece)
    san_ext = ",".join([*(f"IP:{x}" for x in san_ips), *(f"DNS:{x}" for x in san_dns)])

    with tempfile.NamedTemporaryFile(dir=key_p.parent, delete=False) as tmp_key, \
            tempfile.NamedTemporaryFile(dir=cert_p.parent, delete=False) as tmp_cert:
        tk, tc = Path(tmp_key.name), Path(tmp_cert.name)
    try:
        os.chmod(tk, 0o600)
        cmd = [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-sha256", "-days", str(max(1, int(days))), "-nodes",
            "-keyout", str(tk), "-out", str(tc),
            "-subj", "/CN=QuotaRefresh Console",
            "-addext", f"subjectAltName={san_ext}",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature",
            "-addext", "extendedKeyUsage=serverAuth",
        ]
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=20)
        os.chmod(tk, 0o600)
        os.chmod(tc, 0o644)
        tk.replace(key_p)
        tc.replace(cert_p)
    finally:
        for leftover in (tk, tc):
            if leftover.exists():
                try:
                    leftover.unlink()
                except OSError:
                    pass
    info = certificate_info(cert_p) or {}
    return {
        "cert": str(cert_p),
        "key": str(key_p),
        "san_ips": san_ips,
        "san_dns": san_dns,
        "days": int(days),
        "sha256_fingerprint": info.get("sha256_fingerprint", ""),
    }


def build_tls_context(cert_path, key_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def certificate_info(cert_path):
    """Best-effort leaf certificate summary for the settings page (no secrets involved)."""
    path = Path(cert_path)
    try:
        pem = path.read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return None
    match = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
    if not match:
        return None
    out = {"path": str(path)}
    try:
        der = ssl.PEM_cert_to_DER_cert(match.group(0))
        digest = hashlib.sha256(der).hexdigest().upper()
        out["sha256_fingerprint"] = ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))
    except ValueError:
        return None
    try:
        decoded = ssl._ssl._test_decode_cert(str(path))  # noqa: SLF001 - stdlib helper, read-only
        out["not_after"] = decoded.get("notAfter", "")
        out["san"] = [f"{kind}:{value}" for kind, value in decoded.get("subjectAltName", ())]
        issuer = dict(x[0] for x in decoded.get("issuer", ()) if x)
        subject = dict(x[0] for x in decoded.get("subject", ()) if x)
        out["issuer"] = issuer.get("organizationName") or issuer.get("commonName", "")
        out["self_signed"] = issuer == subject
        try:
            out["expires_at"] = int(ssl.cert_time_to_seconds(out["not_after"]))
        except (ValueError, TypeError):
            pass
    except (AttributeError, ssl.SSLError, OSError, ValueError, TypeError):
        pass
    return out


def _parse_origin_list(raw):
    origins = []
    for piece in (raw or "").split(","):
        piece = piece.strip().rstrip("/")
        if not piece:
            continue
        parsed = urlsplit(piece)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.path or parsed.query \
                or parsed.fragment or parsed.username or parsed.password:
            raise ValueError(f"Invalid trusted origin '{piece}' (expected scheme://host[:port])")
        if parse_host_authority(parsed.netloc) is None:
            raise ValueError(f"Invalid trusted origin host '{piece}'")
        origins.append(f"{parsed.scheme}://{parsed.netloc.lower()}")
    return origins


def validate_bind_address(value, default="127.0.0.1"):
    text = (value or "").strip() or default
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValueError(f"Invalid bind address '{text}' (use an IP literal such as 127.0.0.1, 0.0.0.0 or ::)") from None


@dataclass
class PublicListenerConfig:
    port: int = 0
    bind: str = "0.0.0.0"
    tls_cert: str = ""
    tls_key: str = ""
    trust_proxy: bool = False
    trusted_proxies: str = ""
    origins: list = field(default_factory=list)
    allow_bare_ip: bool = True
    allow_http: bool = False
    turnstile_site_key: str = ""
    turnstile_secret_key: str = ""
    require_totp: bool = True

    @property
    def enabled(self):
        return self.port > 0

    @property
    def tls(self):
        return bool(self.tls_cert and self.tls_key)

    @property
    def transport(self):
        if self.tls:
            return "tls"
        if self.trust_proxy:
            return "proxy"
        return "http"

    def problems(self):
        out = []
        if not self.enabled:
            return out
        if self.transport == "http" and not self.allow_http:
            out.append("公网入口未配置 TLS 证书（QR_TLS_CERT/QR_TLS_KEY），也未声明位于 HTTPS 反向代理之后（QR_TRUST_PROXY=1）；"
                       "为避免明文暴露登录密码，公网入口不会启动。")
        if self.trust_proxy and not self.tls and not _is_loopback_ip(self.bind):
            out.append("QR_TRUST_PROXY=1 时建议 QR_PUBLIC_BIND=127.0.0.1，只允许本机反向代理/隧道接入，避免伪造 X-Forwarded-* 头。")
        if not self.allow_bare_ip and not self.origins:
            out.append("已关闭裸 IP 访问但未配置 QR_PUBLIC_ORIGINS，公网入口将拒绝所有请求。")
        return out

    def blocking(self):
        if not self.enabled:
            return False
        if self.transport == "http" and not self.allow_http:
            return True
        if self.trust_proxy and not self.tls and not _is_loopback_ip(self.bind) and not self.trusted_proxies and not self.allow_http:
            return True
        return False

    def access_urls(self, public_ips=()):
        urls = list(self.origins)
        if self.allow_bare_ip and self.enabled:
            scheme = "https" if self.transport in ("tls", "proxy") else "http"
            for ip in public_ips:
                host = f"[{ip}]" if ":" in ip else ip
                url = f"{scheme}://{host}:{self.port}"
                if url not in urls:
                    urls.append(url)
        return urls


def public_listener_config(env=None):
    env = os.environ if env is None else env
    raw_port = str(env.get("QR_PUBLIC_PORT", "") or "0").strip()
    port = int(raw_port) if raw_port.isdigit() else 0
    if port and not 1 <= port <= 65535:
        raise ValueError("QR_PUBLIC_PORT must be between 1 and 65535")
    raw_origins = env.get("QR_PUBLIC_ORIGINS", "") or env.get("QR_TRUSTED_ORIGINS", "")
    origins = _parse_origin_list(raw_origins)
    bare_raw = str(env.get("QR_ALLOW_BARE_IP", "") or "").strip().lower()
    allow_bare = (bare_raw in ("1", "true", "yes", "on")) if bare_raw else not origins
    tls_cert = str(env.get("QR_TLS_CERT", "") or "").strip()
    tls_key = str(env.get("QR_TLS_KEY", "") or "").strip()
    trust_proxy = str(env.get("QR_TRUST_PROXY", "") or "").strip().lower() in ("1", "true", "yes", "on")
    default_bind = "127.0.0.1" if (trust_proxy and not (tls_cert and tls_key)) else "0.0.0.0"
    return PublicListenerConfig(
        port=port,
        bind=validate_bind_address(env.get("QR_PUBLIC_BIND", ""), default_bind),
        tls_cert=tls_cert,
        tls_key=tls_key,
        trust_proxy=trust_proxy,
        trusted_proxies=str(env.get("QR_TRUSTED_PROXIES", "") or "").strip(),
        origins=origins,
        allow_bare_ip=allow_bare,
        allow_http=str(env.get("QR_PUBLIC_ALLOW_HTTP", "") or "").strip().lower() in ("1", "true", "yes", "on"),
        turnstile_site_key=str(env.get("QR_TURNSTILE_SITE_KEY", "") or "").strip(),
        turnstile_secret_key=str(env.get("QR_TURNSTILE_SECRET_KEY", "") or "").strip(),
        require_totp=public_require_totp(env),
    )


def firewall_hint(cfg=None, *, port=None):
    """Build ufw / firewalld / iptables / nftables reference commands for the configured QR_PUBLIC_PORT."""
    if cfg is None:
        cfg = public_listener_config()
    eff_port = int(port) if port is not None else (cfg.port if cfg.enabled else 9443)
    if not 1 <= eff_port <= 65535:
        raise ValueError("Firewall port must be between 1 and 65535")
    ufw_cmd = f"sudo ufw allow {eff_port}/tcp"
    firewalld_cmd = f"sudo firewall-cmd --permanent --add-port={eff_port}/tcp && sudo firewall-cmd --reload"
    iptables_cmd = (
        "reject_line=$(sudo iptables -L INPUT --line-numbers -n | awk '$2==\"REJECT\"{print $1; exit}')\n"
        f"if [ -n \"$reject_line\" ]; then\n"
        f"    sudo iptables -I INPUT \"$reject_line\" -p tcp --dport {eff_port} -m conntrack --ctstate NEW -j ACCEPT\n"
        f"else\n"
        f"    sudo iptables -A INPUT -p tcp --dport {eff_port} -m conntrack --ctstate NEW -j ACCEPT\n"
        "fi"
    )
    nftables_cmd = f"sudo nft add rule inet filter input tcp dport {eff_port} ct state new accept"

    lines = []
    if not cfg.enabled:
        lines.append(f"# 注意：当前未配置 QR_PUBLIC_PORT（公网入口关闭），以下按示例端口 {eff_port}/tcp 输出。")
    elif cfg.trust_proxy and not cfg.tls and _is_loopback_ip(cfg.bind):
        lines.append(
            f"# 注意：当前公网入口仅监听回环 {cfg.bind}:{eff_port}（位于反向代理/隧道之后），"
            "通常无需对外放行该端口（若用 Caddy 请放行 80/443，Cloudflare Tunnel 无需任何入站端口）。"
        )
    else:
        lines.append(f"# 当前公网入口配置：{cfg.bind}:{eff_port}（传输模式：{cfg.transport}）")
    lines.extend([
        "",
        f"# 1) ufw (Debian / Ubuntu):",
        ufw_cmd,
        "",
        f"# 2) firewalld (RHEL / Rocky / Fedora):",
        firewalld_cmd,
        "",
        f"# 3) iptables（若 INPUT 链末尾含默认 REJECT 规则，自动插在其前）:",
        iptables_cmd,
        "",
        f"# 4) nftables:",
        nftables_cmd,
        "",
        f"# 安全提醒：同时在云厂商安全组 / 网络防火墙放行 TCP {eff_port}；严禁对公网开放 8765 / 1455 / 5432。",
    ])
    return {
        "port": eff_port,
        "enabled": bool(cfg.enabled),
        "bind": cfg.bind,
        "transport": cfg.transport,
        "ufw": ufw_cmd,
        "firewalld": firewalld_cmd,
        "iptables": iptables_cmd,
        "nftables": nftables_cmd,
        "text": "\n".join(lines),
    }


# ---------------------------------------------------------------------------
# SSH one-click bootstrap tickets
# ---------------------------------------------------------------------------


def _read_logout_epoch():
    # Tickets, pending bootstrap proofs and cookies share the same atomic replacement.
    epoch = _read_key_value(profiles.STATE / ".ssh-logout-epoch")
    if epoch == "":
        raise RuntimeError("SSH 注销代次文件为空")
    return epoch


def _ticket_secret(key):
    # A restore replaces the nonce database. Bind outstanding tickets to the logout epoch
    # so an older copy of the nonce database cannot make a used ticket valid again.
    secret = (key or console_key()).encode("utf-8")
    epoch = _read_logout_epoch()
    if epoch is None:
        return secret
    return hmac.digest(secret, b"qr-one-time:" + epoch.encode("utf-8"), "sha256")


def issue_ssh_ticket(ttl=DEFAULT_SSH_TICKET_TTL, key=None):
    ttl = max(10, min(int(ttl), MAX_SSH_TICKET_TTL))
    secret = _ticket_secret(key)
    exp = int(time.time()) + ttl
    nonce = secrets.token_urlsafe(12).replace(".", "_")
    mac = hmac.new(secret, f"ssh-ticket:{exp}:{nonce}".encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return f"{exp}.{nonce}.{mac}"


def console_origin(origin):
    base = origin.rstrip("/")
    parsed = urlsplit(base)
    if (parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost")
            or parsed.username is not None or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
            or parsed.port is None or not 1 <= parsed.port <= 65535):
        raise ValueError("SSH console origin must be an HTTP loopback origin with a port")
    return base


def issue_ssh_login_url(origin="http://127.0.0.1:8765", ttl=DEFAULT_SSH_TICKET_TTL, next_path="/", key=None):
    base = console_origin(origin)
    query = {"ticket": issue_ssh_ticket(ttl=ttl, key=key)}
    safe_next = sanitize_next_path(next_path)
    if safe_next != "/":
        query["next"] = safe_next
    return f"{base}/auth/ssh?{urlencode(query)}"


def _consume_once_nonce(nonce_key, exp, now_ts, *, check_legacy_json=False):
    state_dir = profiles.STATE
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    ledger_path = state_dir / "ssh_tickets.json"
    # SQLite's unique constraint spans independent HTTP workers and sentinel restarts.
    with _TICKET_LOCK:
        if check_legacy_json and ledger_path.exists():
            try:
                raw = json.loads(ledger_path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict) or nonce_key in raw:
                    return False
            except (OSError, ValueError, TypeError):
                return False
        path = state_dir / "ssh_tickets.sqlite3"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
        try:
            db = sqlite3.connect(path, timeout=5)
            try:
                with db:
                    db.execute("CREATE TABLE IF NOT EXISTS used(nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)")
                    db.execute("DELETE FROM used WHERE expires<?", (now_ts,))
                    db.execute("INSERT INTO used VALUES(?,?)", (nonce_key, exp))
            finally:
                db.close()
        except (sqlite3.Error, OSError):
            return False
        return True


def _is_once_nonce_used(nonce_key, now_ts):
    path = profiles.STATE / "ssh_tickets.sqlite3"
    if not path.exists():
        return False
    with _TICKET_LOCK:
        try:
            db = sqlite3.connect(path, timeout=5)
            try:
                row = db.execute("SELECT expires FROM used WHERE nonce=?", (nonce_key,)).fetchone()
                return bool(row and int(row[0]) >= int(now_ts))
            finally:
                db.close()
        except (sqlite3.Error, OSError):
            return False


def _consume_ticket_nonce(nonce, exp, now_ts):
    return _consume_once_nonce(nonce, exp, now_ts, check_legacy_json=True)


def issue_bootstrap_token(ttl=DEFAULT_BOOTSTRAP_TOKEN_TTL, key=None, now_ts=None):
    """Issue a short-lived one-time HMAC token for public `/auth/bootstrap` (replaces raw console.key)."""
    eff_ttl = max(MIN_BOOTSTRAP_TOKEN_TTL, min(int(ttl), MAX_BOOTSTRAP_TOKEN_TTL))
    secret = _ticket_secret(key)
    ts = int(time.time()) if now_ts is None else int(now_ts)
    exp = ts + eff_ttl
    nonce = secrets.token_urlsafe(16).replace(".", "_")
    mac = hmac.new(secret, f"bootstrap-token:{exp}:{nonce}".encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return f"bt1.{exp}.{nonce}.{mac}"


def _verify_bootstrap_token_parts(token, key=None, now_ts=None):
    if not token or not isinstance(token, str):
        return None
    clean = token.strip()
    if not _BOOTSTRAP_TOKEN_RE.fullmatch(clean):
        return None
    parts = clean.split(".")
    if len(parts) != 4 or parts[0] != "bt1":
        return None
    exp_raw, nonce, sig = parts[1], parts[2], parts[3]
    if not exp_raw.isdigit() or not (12 <= len(nonce) <= 48) or len(sig) != 32:
        return None
    exp = int(exp_raw)
    ts = int(time.time()) if now_ts is None else int(now_ts)
    if exp <= ts or exp > ts + MAX_BOOTSTRAP_TOKEN_TTL:
        return None
    secret = _ticket_secret(key)
    expected = hmac.new(secret, f"bootstrap-token:{exp}:{nonce}".encode("ascii"), hashlib.sha256).hexdigest()[:32]
    if not secrets.compare_digest(sig.encode("ascii"), expected.encode("ascii")):
        return None
    if _is_once_nonce_used(f"bootstrap:{nonce}", ts):
        return None
    return nonce, exp


def verify_and_consume_bootstrap_token(token, key=None, now_ts=None):
    ts = int(time.time()) if now_ts is None else int(now_ts)
    parsed = _verify_bootstrap_token_parts(token, key=key, now_ts=ts)
    if parsed is None:
        return False
    nonce, exp = parsed
    return _consume_once_nonce(f"bootstrap:{nonce}", exp, ts)


def verify_and_consume_ssh_ticket(ticket, key=None):
    if not ticket or not isinstance(ticket, str):
        return False
    if not _SSH_TICKET_RE.fullmatch(ticket):
        return False
    parts = ticket.split(".")
    if len(parts) != 3:
        return False
    exp_raw, nonce, sig = parts
    if not exp_raw.isdigit() or not (8 <= len(nonce) <= 48) or len(sig) != 32:
        return False
    exp = int(exp_raw)
    now_ts = int(time.time())
    if exp <= now_ts or exp > now_ts + MAX_SSH_TICKET_TTL:
        return False
    secret = _ticket_secret(key)
    expected = hmac.new(secret, f"ssh-ticket:{exp}:{nonce}".encode("ascii"), hashlib.sha256).hexdigest()[:32]
    if not secrets.compare_digest(sig.encode("ascii"), expected.encode("ascii")):
        return False
    return _consume_ticket_nonce(nonce, exp, now_ts)


def _extract_ticket_candidate(raw):
    """Extract (ticket_token, optional_next_path) when raw is a single-use SSH ticket or /auth/ssh URL."""
    text = str(raw or "").strip()
    if not text or len(text) > 2048:
        return "", ""
    if _SSH_TICKET_RE.fullmatch(text):
        return text, ""
    url_match = re.search(r"https?://[^\s\"'<>]+", text, re.I)
    candidate_url = url_match.group(0) if url_match else (text if text.startswith("/auth/ssh?") else "")
    if candidate_url:
        parsed = urlsplit(candidate_url)
        if parsed.path.rstrip("/") == "/auth/ssh" and parsed.query:
            qs = parse_qs(parsed.query, keep_blank_values=False)
            tok = (qs.get("ticket") or [""])[0].strip()
            nxt = (qs.get("next") or [""])[0].strip()
            if _SSH_TICKET_RE.fullmatch(tok):
                return tok, (sanitize_next_path(nxt) if nxt else "")
    return "", ""


def _clean_hint_path(raw):
    text = str(raw or "").strip()
    if not text or len(text) > 260:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return ""
    if not (re.match(r"^[A-Za-z]:[/\\]", text) or text.startswith(("\\\\", "/"))):
        return ""
    return text


def client_hint_disabled(env=None):
    """`QR_DISABLE_CLIENT_HINT=1` stops recording/using local client script absolute paths in STATE."""
    source = os.environ if env is None else env
    return str(source.get("QR_DISABLE_CLIENT_HINT", "") or "").strip().lower() in ("1", "true", "yes", "on")


def clear_ssh_client_hint():
    """Delete the recorded client script path hints. Returns True when a hint file was removed."""
    path = profiles.STATE / "ssh_client_hint.json"
    with _TICKET_LOCK:
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        _fsync_dir(profiles.STATE)
    return True


def load_ssh_client_hint():
    """Read local script absolute-path hints recorded over SSH (consumed ONLY on loopback SSH login)."""
    if client_hint_disabled():
        return {}
    path = profiles.STATE / "ssh_client_hint.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(doc, dict):
        return {}
    out = {}
    for k in ("installed_ps1", "installed_sh", "client_ps1", "client_sh", "installed_script", "client_script"):
        cleaned = _clean_hint_path(doc.get(k, ""))
        if cleaned:
            out[k] = cleaned
    if doc.get("last_kind") in ("ps1", "sh"):
        out["last_kind"] = doc["last_kind"]
    return out


def record_ssh_client_hint(*, client_script="", installed_script=""):
    if client_hint_disabled():
        return {}
    clean_client = _clean_hint_path(client_script)
    clean_inst = _clean_hint_path(installed_script)
    if not clean_client and not clean_inst:
        return {}
    state_dir = profiles.STATE
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = state_dir / "ssh_client_hint.json"
    with _TICKET_LOCK:
        merged = load_ssh_client_hint()
        sample = (clean_inst or clean_client).lower()
        kind = "sh" if sample.endswith(".sh") else ("ps1" if sample.endswith(".ps1") else "")
        if clean_inst:
            merged["installed_script"] = clean_inst
            if kind == "ps1":
                merged["installed_ps1"] = clean_inst
            elif kind == "sh":
                merged["installed_sh"] = clean_inst
        if clean_client:
            merged["client_script"] = clean_client
            if kind == "ps1":
                merged["client_ps1"] = clean_client
            elif kind == "sh":
                merged["client_sh"] = clean_client
        if kind:
            merged["last_kind"] = kind
        merged["updated_at"] = int(time.time())
        temp = state_dir / f".ssh_client_hint.{secrets.token_hex(6)}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(merged, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
                handle.flush()
            os.replace(temp, path)
        finally:
            if temp.exists():
                try:
                    temp.unlink()
                except OSError:
                    pass
        return merged


# ---------------------------------------------------------------------------
# PostgreSQL admin users, sessions and audit helpers
# ---------------------------------------------------------------------------


def record_auth_audit(db, username, event, client_ip="", detail=None):
    from psycopg.types.json import Jsonb
    db.execute(
        "INSERT INTO auth_audit_log(at, username, event, client_ip, detail) VALUES(%s, %s, %s, %s, %s)",
        (int(time.time()), redact_secrets(username)[:64], redact_secrets(event)[:64],
         redact_secrets(client_ip)[:64], Jsonb(redact_obj(detail or {}))),
    )


def _tx(db):
    return db.transaction() if callable(getattr(db, "transaction", None)) else _nullctx()


def _advisory_xact_lock(db, name):
    """Blocking, transaction-scoped PostgreSQL advisory lock (released on COMMIT/ROLLBACK)."""
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 41))", (name,))


def _try_advisory_xact_lock(db, name):
    row = db.execute("SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 41)) AS ok", (name,)).fetchone()
    if row is None:  # non-PostgreSQL doubles without lock support
        return True
    return bool(row.get("ok") if isinstance(row, dict) else row[0])


def _key_meta_available(db):
    row = db.execute("SELECT to_regclass('console_key_meta') AS t").fetchone()
    if not row:
        return False
    return bool(row.get("t") if isinstance(row, dict) else row[0])


def _db_key_fingerprint(db):
    """Committed console-key fingerprint, or None when metadata is not tracked (legacy / sandbox)."""
    if not _key_meta_available(db):
        return None
    row = db.execute("SELECT fingerprint FROM console_key_meta WHERE id=1").fetchone()
    if not row:
        return None
    return str(row.get("fingerprint") if isinstance(row, dict) else row[0]) or None


def _write_key_meta(db, fingerprint):
    db.execute(
        """INSERT INTO console_key_meta(id, fingerprint, rotated_at) VALUES(1, %s, %s)
           ON CONFLICT(id) DO UPDATE SET fingerprint=EXCLUDED.fingerprint, rotated_at=EXCLUDED.rotated_at""",
        (fingerprint, int(time.time())),
    )


def _check_candidate(path, expected, operation):
    # The fingerprint in the name binds the random operation ID to exactly one key.
    name = CONSOLE_KEY_PENDING_FILE
    if operation:
        name += f".{operation}.{console_key_fingerprint(expected)}"
    if (path.name != name or path.is_symlink() or _read_key_value(path) != expected):
        raise ConsoleKeyRotationPending("候选密钥内容或操作代次不匹配，已停止轮换，请检查 STATE")


def _promote_pending(db, pending_path, key_path, expected_key, operation):
    fp = _db_key_fingerprint(db)
    if fp != console_key_fingerprint(expected_key):
        # Only a legacy candidate without registered metadata can rely on ciphertext evidence.
        if fp is not None or operation or not _ciphertexts_decrypt_with(db, expected_key):
            raise ConsoleKeyRotationPending("提升前数据库密钥代次不匹配，已保留候选密钥")
    _check_candidate(pending_path, expected_key, operation)
    os.replace(pending_path, key_path)
    _fsync_dir(key_path.parent)


def _discard_pending(db, path, expected, operation, current, expected_fp):
    # Never discard the last usable key, including after a failed compensation.
    fp = _db_key_fingerprint(db)
    if (fp != expected_fp or not current or _read_key_value(path.parent / CONSOLE_KEY_FILE) != current
            or (fp is not None and fp != console_key_fingerprint(current))):
        raise ConsoleKeyRotationPending("当前 console.key 与数据库指纹不一致，候选密钥已保留")
    _check_candidate(path, expected, operation)
    path.unlink()
    _fsync_dir(path.parent)


def _ciphertexts_decrypt_with(db, key):
    rows = db.execute("SELECT id, totp_secret FROM admin_users ORDER BY id").fetchall() or ()
    hit = False
    for row in rows:
        stored = row.get("totp_secret") if isinstance(row, dict) else row[1]
        if not stored or not str(stored).startswith("v1:"):
            continue
        try:
            decrypt_totp_secret(stored, key=key)
            hit = True
        except TotpDecryptError:
            return False
    return hit


def _recover_locked(db):
    """Called under the STATE file lock and PostgreSQL CONSOLE_KEY_LOCK, in that order."""
    key_path = profiles.STATE / CONSOLE_KEY_FILE
    current = _read_key_value(key_path)
    db_fp = _db_key_fingerprint(db)
    candidates = []
    for path in pending_key_paths(profiles.STATE):
        key = _read_key_value(path)
        op = ""
        if path.name != CONSOLE_KEY_PENDING_FILE:
            op = path.name[len(CONSOLE_KEY_PENDING_FILE) + 1:].split(".")[0]
            if not re.fullmatch("[0-9a-f]{32}", op):
                raise ConsoleKeyRotationPending("发现未知代次的候选密钥，请检查 STATE")
        _check_candidate(path, key, op)
        candidates.append((path, key, op))

    result = "clean"
    for path, key, op in candidates:
        if not key or len(key) < 32 or current == key:
            continue
        committed = db_fp == console_key_fingerprint(key)
        if not db_fp and not op:
            committed = _ciphertexts_decrypt_with(db, key) and not (current and _ciphertexts_decrypt_with(db, current))
        if committed:
            _promote_pending(db, path, key_path, key, op)
            current = key
            revoke_ssh_sessions()
            result = "completed"
            break
    if db_fp and (not current or console_key_fingerprint(current) != db_fp):
        raise ConsoleKeyRotationPending("console.key 与已登记的数据库指纹不一致，未找到可提升的候选密钥")
    for path, key, op in candidates:
        if path.exists():
            _discard_pending(db, path, key, op, current, db_fp)
            if result != "completed":
                result = "completed" if current == key else "rolled_back"
    return result


def recover_console_key_rotation(db=None, *, blocking=False):
    """Check the registered fingerprint on every startup, even without candidate files."""
    try:
        with _key_file_lock(blocking=blocking) as acquired:
            if not acquired:
                return "busy"
            if db is None:
                from .db import connect
            with (connect() if db is None else _nullctx(db)) as conn, _tx(conn):
                if blocking:
                    _advisory_xact_lock(conn, CONSOLE_KEY_LOCK)
                elif not _try_advisory_xact_lock(conn, CONSOLE_KEY_LOCK):
                    return "busy"
                return _recover_locked(conn)
    except ConsoleKeyRotationPending as exc:
        logging.error("console.key 恢复待处理: %s", redact_secrets(exc))
        raise
    except Exception as exc:
        logging.error("console.key 恢复延后: %s", redact_secrets(exc))
        return "deferred"


KEY_VERIFIED_STATES = frozenset({"clean", "completed", "rolled_back"})


def require_console_key_verified(db=None, *, blocking=False, context="console"):
    """Fail-closed key fingerprint check for console listeners and admin/rotation commands."""
    state = recover_console_key_rotation(db, blocking=blocking)
    if state not in KEY_VERIFIED_STATES:
        raise ConsoleKeyRotationPending(
            f"console.key 指纹核验未能完成（状态：{state}），已暂停 {context}，请待轮换结束或恢复数据库后重试"
        )
    return state


def _locked_encryption_key(db, explicit=None):
    """Key to encrypt TOTP secrets with, resolved while CONSOLE_KEY_LOCK is held."""
    _recover_locked(db)
    key_path = profiles.STATE / CONSOLE_KEY_FILE
    current = _read_key_value(key_path)
    db_fp = _db_key_fingerprint(db)
    if db_fp is not None:
        for candidate in (current, explicit):
            if candidate and console_key_fingerprint(candidate) == db_fp:
                return candidate
        raise ValueError("服务器主密钥（console.key）与数据库记录的密钥指纹不一致，请先完成密钥轮换恢复后重试")
    if explicit:
        return explicit
    return current if current and len(current) >= 32 else console_key()


def _bump_auth_version(db, user_id, *, keep_hash="", keep_public=True, keep_mfa=None):
    """Atomically invalidate other sessions of a user and move the kept session to the new version."""
    row = db.execute(
        "UPDATE admin_users SET auth_version=auth_version+1 WHERE id=%s RETURNING auth_version", (user_id,),
    ).fetchone()
    new_version = (row.get("auth_version") if isinstance(row, dict) else row[0]) if row else None
    if keep_hash and not keep_public:
        db.execute("DELETE FROM admin_sessions WHERE user_id=%s AND token_sha256=%s AND auth_listener='public'",
                   (user_id, keep_hash))
    db.execute("DELETE FROM admin_sessions WHERE user_id=%s AND token_sha256<>%s", (user_id, keep_hash or ""))
    if keep_hash and new_version is not None:
        if keep_mfa is None:
            db.execute("UPDATE admin_sessions SET auth_version=%s WHERE user_id=%s AND token_sha256=%s",
                       (new_version, user_id, keep_hash))
        else:
            db.execute("UPDATE admin_sessions SET auth_version=%s, mfa_verified=%s WHERE user_id=%s AND token_sha256=%s",
                       (new_version, bool(keep_mfa), user_id, keep_hash))
    return new_version


def create_admin_user(db, username, password, *, role="admin", enable_totp=False, actor="local", client_ip="local",
                      bootstrap_only=False):
    """Create an admin user. `bootstrap_only=True` serialises with BOOTSTRAP_LOCK and refuses when any user exists."""
    clean_user = validate_username(username)
    if role not in ROLE_SCOPES:
        raise ValueError("角色必须为 viewer、operator 或 admin")
    pw_hash = hash_password(password)
    raw_totp = generate_totp_secret() if enable_totp else None
    now_ts = int(time.time())
    with _key_file_lock(), _tx(db):
        _advisory_xact_lock(db, BOOTSTRAP_LOCK)
        _advisory_xact_lock(db, CONSOLE_KEY_LOCK)
        if not bootstrap_only and db.execute("SELECT 1 AS ok FROM admin_users WHERE username=%s", (clean_user,)).fetchone():
            raise ValueError("该管理员用户名已存在")
        enc_totp = encrypt_totp_secret(raw_totp, key=_locked_encryption_key(db)) if raw_totp else None
        if bootstrap_only and db.execute("SELECT 1 AS ok FROM admin_users LIMIT 1").fetchone():
            raise BootstrapClosed(BOOTSTRAP_CLOSED_MESSAGE)
        row = db.execute(
            """INSERT INTO admin_users(username, password_hash, totp_secret, role, disabled, created_at)
               VALUES(%s, %s, %s, %s, false, %s) RETURNING id, username, role, created_at, auth_version""",
            (clean_user, pw_hash, enc_totp, role, now_ts),
        ).fetchone()
        record_auth_audit(db, actor, "admin_created", client_ip,
                          {"target": clean_user, "role": role, "totp": bool(raw_totp), "bootstrap": bool(bootstrap_only)})
    out = dict(row)
    if raw_totp:
        out["totp_secret"] = raw_totp
        out["totp_uri"] = totp_provisioning_uri(clean_user, raw_totp)
    return out


def set_admin_password(db, username, new_password, *, client_ip="local", actor="", keep_hash=""):
    clean_user = validate_username(username)
    pw_hash = hash_password(new_password)
    with _tx(db):
        row = db.execute(
            "UPDATE admin_users SET password_hash=%s WHERE username=%s RETURNING id",
            (pw_hash, clean_user),
        ).fetchone()
        if not row:
            raise ValueError("找不到该管理员账号")
        # A password change ends every other device session of that user (auth_version bump).
        _bump_auth_version(db, row["id"], keep_hash=keep_hash)
        record_auth_audit(db, actor or clean_user, "password_changed", client_ip, {"target": clean_user})
    return row["id"]


def configure_admin_totp(db, username, *, enable=True, client_ip="local", actor="", keep_hash=""):
    clean_user = validate_username(username)
    raw_totp = generate_totp_secret() if enable else None
    with _key_file_lock(), _tx(db):
        _advisory_xact_lock(db, CONSOLE_KEY_LOCK)
        enc_totp = encrypt_totp_secret(raw_totp, key=_locked_encryption_key(db)) if raw_totp else None
        row = db.execute(
            "UPDATE admin_users SET totp_secret=%s, last_totp_step=0 WHERE username=%s RETURNING id",
            (enc_totp, clean_user),
        ).fetchone()
        if not row:
            raise ValueError("找不到该管理员账号")
        # Revoke other device sessions whenever 2FA settings are disabled or rotated. Disabling TOTP
        # never keeps a public-listener session that no longer has an MFA factor behind it.
        _bump_auth_version(db, row["id"], keep_hash=keep_hash, keep_public=bool(enable))
        record_auth_audit(db, actor or clean_user, "totp_rotated" if enable else "totp_disabled", client_ip, {"target": clean_user})
    if not raw_totp:
        return {"username": clean_user, "totp_enabled": False}
    return {
        "username": clean_user,
        "totp_enabled": True,
        "totp_secret": raw_totp,
        "totp_secret_grouped": format_totp_secret(raw_totp),
        "totp_uri": totp_provisioning_uri(clean_user, raw_totp),
    }


def commit_admin_totp(db, username, secret_b32, matched_step, *, client_ip="local", actor="", keep_hash="", key=None):
    """Persist a verified TOTP secret (Stage 2 of two-phase binding), revoke other sessions, and audit."""
    clean_user = validate_username(username)
    clean_secret = re.sub(r"\s+", "", str(secret_b32 or "")).upper()
    if not clean_secret:
        raise ValueError("TOTP 密钥不能为空")
    step_val = int(matched_step or 0)
    if step_val <= 0:
        raise ValueError("无效的 TOTP 验证步进")
    with _key_file_lock(), _tx(db):
        _advisory_xact_lock(db, CONSOLE_KEY_LOCK)
        enc_totp = encrypt_totp_secret(clean_secret, key=_locked_encryption_key(db, key))
        row = db.execute(
            "UPDATE admin_users SET totp_secret=%s, last_totp_step=%s WHERE username=%s RETURNING id",
            (enc_totp, step_val, clean_user),
        ).fetchone()
        if not row:
            raise ValueError("找不到该管理员账号")
        # The operator just proved possession of the new factor with a valid OTP.
        _bump_auth_version(db, row["id"], keep_hash=keep_hash, keep_mfa=True)
        record_auth_audit(
            db,
            actor or clean_user,
            "totp_rotated",
            client_ip,
            {"target": clean_user, "verified": True},
        )
    return {"username": clean_user, "totp_enabled": True}


def _write_pending_key(pending_path, new_key):
    """Durably write the candidate key (0600, fsync file + directory) before the DB commit."""
    pending_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(pending_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(new_key + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(str(pending_path), 0o600)
    _fsync_dir(pending_path.parent)


def _probe_rotation_committed(db, new_fp, old_fp):
    """Called after reacquiring the transaction lock, so the previous COMMIT has settled."""
    fp = _db_key_fingerprint(db)
    if fp == new_fp:
        return True
    if fp == old_fp:
        return False
    return None


def rotate_console_key(db, *, actor="cli", client_ip="local", connect_fn=None):
    """The file lock spans every transaction, including lost COMMIT replies and compensation."""
    if getattr(getattr(db, "info", None), "transaction_status", 0) != 0:
        raise ValueError("console.key 轮换需要独立的顶层数据库事务")
    with _key_file_lock():
        return _rotate_console_key_locked(db, actor=actor, client_ip=client_ip, connect_fn=connect_fn)


def _rotate_console_key_locked(db, *, actor, client_ip, connect_fn):
    key_path = profiles.STATE / CONSOLE_KEY_FILE
    operation = secrets.token_hex(16)
    new_key = secrets.token_urlsafe(32)
    originals = []  # (id, original ciphertext, new ciphertext)
    pending_written = False
    new_fp = console_key_fingerprint(new_key)
    commit_error = None
    try:
        with _tx(db):
            _advisory_xact_lock(db, CONSOLE_KEY_LOCK)
            _recover_locked(db)
            old_key = console_key()
            while new_key == old_key:
                new_key = secrets.token_urlsafe(32)
                new_fp = console_key_fingerprint(new_key)
            old_fp = console_key_fingerprint(old_key)
            db_fp = _db_key_fingerprint(db)
            if db_fp is not None and db_fp != old_fp:
                raise ValueError("console.key 与数据库记录的密钥指纹不一致，已拒绝轮换；请先恢复正确的 console.key")
            db.execute(
                """CREATE TABLE IF NOT EXISTS console_key_meta (
                       id smallint PRIMARY KEY CHECK (id = 1), fingerprint text NOT NULL,
                       rotated_at bigint NOT NULL DEFAULT 0)"""
            )
            rows = db.execute("SELECT id, username, totp_secret FROM admin_users ORDER BY id FOR UPDATE").fetchall()
            for row in rows or ():
                stored = row["totp_secret"]
                if not stored:
                    continue
                plain = decrypt_totp_secret(stored, key=old_key)
                new_enc = encrypt_totp_secret(plain, key=new_key)
                db.execute("UPDATE admin_users SET totp_secret=%s WHERE id=%s", (new_enc, row["id"]))
                originals.append((row["id"], stored, new_enc))
            _write_key_meta(db, new_fp)
            record_auth_audit(db, actor, "console_key_rotated", client_ip,
                              {"reencrypted_totp_users": len(originals), "key_fingerprint": new_fp[:16]})
            # Candidate key is durable BEFORE COMMIT: a crash after COMMIT is recoverable.
            pending_path = key_path.with_name(f"{CONSOLE_KEY_PENDING_FILE}.{operation}.{new_fp}")
            _write_pending_key(pending_path, new_key)
            pending_written = True
    except Exception as exc:
        if not pending_written:
            raise
        commit_error = exc

    # A broken connection may have committed. Wait for its xact lock before inspecting
    # committed metadata. A failed probe never authorizes removal of the candidate.
    other = None
    try:
        if commit_error and (connect_fn is not None or getattr(db, "closed", False)):
            if connect_fn is None:
                from .db import connect as connect_fn
            other = connect_fn()
        conn = other if other is not None else db
        replace_error = None
        with _tx(conn):
            _advisory_xact_lock(conn, CONSOLE_KEY_LOCK)
            committed = _probe_rotation_committed(conn, new_fp, db_fp)
            if committed is None or (not committed and not commit_error):
                raise ConsoleKeyRotationPending("轮换代次与数据库指纹不一致，已保留候选密钥")
            if _read_key_value(key_path) != old_key:
                raise ConsoleKeyRotationPending("轮换期间原密钥已变更，已保留候选密钥")
            if not committed:
                _discard_pending(conn, pending_path, new_key, operation, old_key, db_fp)
            else:
                try:
                    _promote_pending(conn, pending_path, key_path, new_key, operation)
                except OSError as exc:
                    # If rename succeeded but directory fsync failed, reverting the DB
                    # would strand the already-installed key.
                    if _read_key_value(key_path) != old_key:
                        raise ConsoleKeyRotationPending(f"console.key 已替换，请核实持久性: {exc}") from exc
                    _check_candidate(pending_path, new_key, operation)
                    if _db_key_fingerprint(conn) != new_fp:
                        raise ConsoleKeyRotationPending("数据库指纹已变更，拒绝补偿") from exc
                    for row_id, orig_stored, new_enc in originals:
                        conn.execute("UPDATE admin_users SET totp_secret=%s WHERE id=%s AND totp_secret=%s",
                                     (orig_stored, row_id, new_enc))
                    conn.execute("UPDATE console_key_meta SET fingerprint=%s WHERE id=1 AND fingerprint=%s",
                                 (old_fp, new_fp))
                    record_auth_audit(conn, actor, "console_key_rotate_rolled_back", client_ip,
                                      {"reencrypted_totp_users": len(originals)})
                    replace_error = exc
        if replace_error:
            # Compensation has committed. Verify the restored fingerprint before cleanup.
            with _tx(conn):
                _advisory_xact_lock(conn, CONSOLE_KEY_LOCK)
                _discard_pending(conn, pending_path, new_key, operation, old_key, old_fp)
    except ConsoleKeyRotationPending:
        raise
    except Exception as exc:
        if commit_error and not pending_path.exists() and _read_key_value(key_path) == old_key:
            raise
        raise ConsoleKeyRotationPending(
            f"console.key 提交或文件持久性待核实，操作 {operation}，请保留 STATE 并重新执行恢复: {redact_secrets(exc)}"
        ) from exc
    finally:
        if other is not None and other is not db:
            other.close()
    if not committed:
        raise commit_error
    if replace_error:
        raise OSError(f"替换 console.key 失败，已回滚数据库 TOTP 密文保持一致: {replace_error}") from replace_error

    revoke_ssh_sessions()
    return {
        "rotated": True,
        "instance_id": console_instance_id(new_key),
        "reencrypted_totp_users": len(originals),
        "ssh_sessions_revoked": True,
        "note": "console.key rotated; existing TOTP secrets re-encrypted and old SSH sessions invalidated.",
    }


def set_admin_status(db, username, *, disabled=False, role=None, client_ip="local", actor=""):
    clean_user = validate_username(username)
    if role is not None and role not in ROLE_SCOPES:
        raise ValueError("无效的角色名称")
    may_lose_admin = bool(disabled or (role is not None and role != "admin"))
    with (db.transaction() if hasattr(db, "transaction") else _nullctx()):
        active_admins = (
            db.execute("SELECT id FROM admin_users WHERE role='admin' AND NOT disabled ORDER BY id FOR UPDATE").fetchall()
            if may_lose_admin else None
        )
        current = db.execute("SELECT id, role, disabled FROM admin_users WHERE username=%s FOR UPDATE", (clean_user,)).fetchone()
        if not current:
            raise ValueError("找不到该管理员账号")
        losing_admin = may_lose_admin and current["role"] == "admin" and not current["disabled"]
        if losing_admin and not any(r["id"] != current["id"] for r in active_admins or ()):
            raise ValueError("至少需要保留一个启用状态的管理员（admin）账号")
        new_role = role if role is not None else current["role"]
        db.execute("UPDATE admin_users SET disabled=%s, role=%s WHERE id=%s", (bool(disabled), new_role, current["id"]))
        if disabled or new_role != current["role"]:
            db.execute("UPDATE admin_users SET auth_version=auth_version+1 WHERE id=%s RETURNING auth_version",
                       (current["id"],))
            db.execute("DELETE FROM admin_sessions WHERE user_id=%s", (current["id"],))
        record_auth_audit(db, actor, "user_disabled" if disabled else "user_updated", client_ip,
                          {"target": clean_user, "role": new_role})
        return current["id"]


def delete_admin_user(db, username, *, client_ip="local", actor=""):
    clean_user = validate_username(username)
    with (db.transaction() if hasattr(db, "transaction") else _nullctx()):
        active_admins = db.execute(
            "SELECT id FROM admin_users WHERE role='admin' AND NOT disabled ORDER BY id FOR UPDATE"
        ).fetchall()
        current = db.execute("SELECT id, role, disabled FROM admin_users WHERE username=%s FOR UPDATE", (clean_user,)).fetchone()
        if not current:
            raise ValueError("找不到该管理员账号")
        if current["role"] == "admin" and not current["disabled"]:
            if not any(r["id"] != current["id"] for r in active_admins or ()):
                raise ValueError("至少需要保留一个启用状态的管理员（admin）账号")
        db.execute("DELETE FROM admin_users WHERE id=%s", (current["id"],))
        record_auth_audit(db, actor, "admin_deleted", client_ip, {"target": clean_user})


def list_admin_users(db):
    rows = db.execute(
        """SELECT id, username, role, disabled, (totp_secret IS NOT NULL) AS has_totp, created_at, last_login_at
           FROM admin_users ORDER BY id"""
    ).fetchall()
    return [dict(r) for r in rows]


def list_active_sessions(db, *, current_hash=""):
    now_ts = int(time.time())
    rows = db.execute(
        """SELECT s.token_sha256, s.user_id, u.username, u.role, s.issued_at,
                  s.idle_expires_at, s.abs_expires_at, s.client_ip, s.user_agent,
                  s.auth_listener, s.mfa_verified, s.auth_version
           FROM admin_sessions s JOIN admin_users u ON u.id = s.user_id
           WHERE s.idle_expires_at > %s AND s.abs_expires_at > %s AND NOT u.disabled
             AND s.auth_version = u.auth_version
           ORDER BY s.issued_at DESC LIMIT 100""",
        (now_ts, now_ts),
    ).fetchall()
    out = []
    for r in rows:
        h = r["token_sha256"]
        out.append({
            "session_prefix": h[:16],
            "auth_listener": r.get("auth_listener", "unknown"),
            "mfa_verified": bool(r.get("mfa_verified")),
            "auth_version": r.get("auth_version", 0),
            "username": r["username"],
            "role": r["role"],
            "issued_at": r["issued_at"],
            "expires_at": min(r["idle_expires_at"], r["abs_expires_at"]),
            "client_ip": r["client_ip"],
            "user_agent": r["user_agent"],
            "is_current": bool(current_hash and secrets.compare_digest(h, current_hash)),
        })
    return out


def revoke_session_prefix(db, prefix, *, client_ip="local", actor=""):
    clean = (prefix or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{12,64}", clean):
        raise ValueError("无效的会话标识")
    deleted = db.execute(
        "DELETE FROM admin_sessions WHERE token_sha256 LIKE %s RETURNING token_sha256",
        (clean + "%",),
    ).fetchall()
    if deleted:
        record_auth_audit(db, actor, "session_revoked", client_ip, {"count": len(deleted), "prefix": clean[:16]})
    return len(deleted)


def revoke_other_sessions(db, keep_hash="", *, user_id=None, client_ip="local", actor=""):
    if user_id is not None and keep_hash:
        rows = db.execute(
            "DELETE FROM admin_sessions WHERE user_id=%s AND token_sha256<>%s RETURNING token_sha256",
            (user_id, keep_hash),
        ).fetchall()
    elif keep_hash:
        rows = db.execute(
            "DELETE FROM admin_sessions WHERE token_sha256<>%s RETURNING token_sha256",
            (keep_hash,),
        ).fetchall()
    elif user_id is not None:
        rows = db.execute("DELETE FROM admin_sessions WHERE user_id=%s RETURNING token_sha256", (user_id,)).fetchall()
    else:
        rows = db.execute("DELETE FROM admin_sessions RETURNING token_sha256").fetchall()
    if rows:
        record_auth_audit(db, actor, "bulk_sessions_revoked", client_ip, {"count": len(rows)})
    return len(rows)


# ---------------------------------------------------------------------------
# Rate limiter and session stores
# ---------------------------------------------------------------------------


class LoginRateLimiter:
    """Sliding-window limiter blocking brute-force password/OTP guessing within one process."""

    def __init__(self, max_failures=8, window_seconds=300):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets = {}

    def allow(self, client_key):
        cutoff = time.monotonic() - self.window_seconds
        with self._lock:
            hits = [t for t in self._buckets.get(client_key, ()) if t > cutoff]
            if hits:
                self._buckets[client_key] = hits
            else:
                self._buckets.pop(client_key, None)
            return len(hits) < self.max_failures

    def begin(self, client_key):
        """Reserve an attempt atomically, including concurrent verifier calls."""
        now_m = time.monotonic()
        with self._lock:
            self._buckets = {
                k: [t for t in v if t > now_m - self.window_seconds]
                for k, v in self._buckets.items() if v and v[-1] > now_m - self.window_seconds
            }
            hits = self._buckets.setdefault(client_key, [])
            if len(hits) >= self.max_failures:
                return False
            hits.append(now_m)
            return True

    def release_one(self, client_key):
        with self._lock:
            hits = self._buckets.get(client_key)
            if hits:
                hits.pop()
                if not hits:
                    self._buckets.pop(client_key, None)

    def record_failure(self, client_key):
        now_m = time.monotonic()
        cutoff = now_m - self.window_seconds
        with self._lock:
            hits = [t for t in self._buckets.get(client_key, ()) if t > cutoff]
            hits.append(now_m)
            self._buckets[client_key] = hits

    def reset(self, client_key):
        with self._lock:
            self._buckets.pop(client_key, None)


class InMemorySessionStore:
    """Ephemeral session store for injected verifiers and unit tests."""

    ephemeral_memory = True

    def __init__(self, idle_ttl=43200, abs_ttl=604800, *, default_listener=None):
        self.idle_ttl = idle_ttl
        self.abs_ttl = abs_ttl
        self.default_listener = default_listener
        self._lock = threading.Lock()
        self._sessions = {}

    def create_session(self, subject, role="admin", scopes=None, *, user_id=None, client_ip="", user_agent="",
                       auth_listener=None, mfa_verified=None, auth_version=None):
        raw_token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        csrf = secrets.token_hex(32)
        now_ts = int(time.time())
        role_cap = ROLE_SCOPES.get(role, frozenset())
        eff_scopes = (frozenset(scopes) & role_cap) if scopes is not None else role_cap
        record = {
            "user_id": user_id,
            "subject": subject,
            "role": role,
            "scopes": eff_scopes,
            "csrf_token": csrf,
            "session_hash": digest,
            "idle_expires_at": now_ts + self.idle_ttl,
            "abs_expires_at": now_ts + self.abs_ttl,
            "client_ip": client_ip,
            "user_agent": (user_agent or "")[:200],
            # None means "not tracked" (ephemeral per-backend store); Postgres sessions always track these.
            "auth_listener": auth_listener if auth_listener is not None else self.default_listener,
            "mfa_verified": None if mfa_verified is None else bool(mfa_verified),
            "auth_version": auth_version,
        }
        with self._lock:
            self._sessions = {k: v for k, v in self._sessions.items()
                              if now_ts < min(v["idle_expires_at"], v["abs_expires_at"])}
            self._sessions[digest] = record
        return raw_token, csrf

    def resolve_session(self, raw_token):
        if not raw_token or len(raw_token) > 256:
            return None
        try:
            digest = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        except UnicodeEncodeError:
            return None
        now_ts = int(time.time())
        with self._lock:
            rec = self._sessions.get(digest)
            if not rec:
                return None
            if now_ts >= rec["idle_expires_at"] or now_ts >= rec["abs_expires_at"]:
                self._sessions.pop(digest, None)
                return None
            rec["idle_expires_at"] = min(rec["abs_expires_at"], now_ts + self.idle_ttl)
            return dict(rec)

    def revoke_session(self, raw_token):
        if not raw_token or len(raw_token) > 256:
            return
        try:
            digest = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        except UnicodeEncodeError:
            return
        with self._lock:
            self._sessions.pop(digest, None)

    def has_active(self):
        now_ts = int(time.time())
        with self._lock:
            self._sessions = {k: v for k, v in self._sessions.items()
                              if now_ts < min(v["idle_expires_at"], v["abs_expires_at"])}
            return bool(self._sessions)


class PostgresSessionStore:
    """Zero-idle-RAM persistent session store backed by PostgreSQL `admin_sessions`."""

    ephemeral_memory = False

    def __init__(self, connect_fn=None, idle_ttl=43200, abs_ttl=604800, *, default_listener="unknown"):
        if connect_fn is None:
            from .db import connect as default_connect
            connect_fn = default_connect
        self._connect = connect_fn
        self.idle_ttl = idle_ttl
        self.abs_ttl = abs_ttl
        self.default_listener = default_listener or "unknown"

    def create_session(self, subject, role="admin", scopes=None, *, user_id=None, client_ip="", user_agent="",
                       auth_listener=None, mfa_verified=False, auth_version=None):
        """Persist a session bound to its login listener, MFA strength and the user's auth_version.

        `auth_version` should be the value observed during credential verification so a concurrent
        password/TOTP/role change makes the new session stale immediately. When omitted, the current
        version is used. Only explicit OTP success grants MFA strength.
        """
        if user_id is None:
            raise ValueError("PostgresSessionStore requires user_id")
        raw_token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        csrf = secrets.token_hex(32)
        now_ts = int(time.time())
        listener = str(auth_listener or self.default_listener or "unknown")[:16]
        with self._connect() as db:
            db.execute("DELETE FROM admin_sessions WHERE idle_expires_at<=%s OR abs_expires_at<=%s", (now_ts, now_ts))
            row = db.execute(
                """INSERT INTO admin_sessions(token_sha256, user_id, csrf_token, issued_at, idle_expires_at,
                                              abs_expires_at, client_ip, user_agent, auth_listener,
                                              mfa_verified, auth_version)
                   SELECT %s, u.id, %s, %s, %s, %s, %s, %s, %s,
                          %s::boolean,
                          COALESCE(%s::integer, u.auth_version)
                   FROM admin_users u WHERE u.id=%s AND NOT u.disabled
                   RETURNING token_sha256""",
                (digest, csrf, now_ts, now_ts + self.idle_ttl, now_ts + self.abs_ttl,
                 (client_ip or "")[:64], (user_agent or "")[:200], listener,
                 mfa_verified is True,
                 None if auth_version is None else int(auth_version), user_id),
            ).fetchone()
            if not row:
                raise ValueError("管理员账号不存在或已停用")
        return raw_token, csrf

    def resolve_session(self, raw_token):
        if not raw_token or len(raw_token) > 256:
            return None
        try:
            digest = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        except UnicodeEncodeError:
            return None
        now_ts = int(time.time())
        with self._connect() as db:
            row = db.execute(
                """SELECT s.token_sha256, s.user_id, s.csrf_token, s.idle_expires_at, s.abs_expires_at,
                          s.auth_listener, s.mfa_verified, s.auth_version,
                          u.username, u.role, u.disabled, u.auth_version AS user_auth_version,
                          (u.totp_secret IS NOT NULL) AS user_has_totp
                   FROM admin_sessions s JOIN admin_users u ON u.id = s.user_id
                   WHERE s.token_sha256 = %s""",
                (digest,),
            ).fetchone()
            if not row:
                return None
            stale = row.get("auth_version") != row.get("user_auth_version")
            if row["disabled"] or stale or now_ts >= row["idle_expires_at"] or now_ts >= row["abs_expires_at"]:
                db.execute("DELETE FROM admin_sessions WHERE token_sha256=%s", (digest,))
                return None
            new_idle = min(row["abs_expires_at"], now_ts + self.idle_ttl)
            if new_idle - row["idle_expires_at"] >= 60:
                db.execute("UPDATE admin_sessions SET idle_expires_at=%s WHERE token_sha256=%s", (new_idle, digest))
            role = row["role"]
            return {
                "user_id": row["user_id"],
                "subject": row["username"],
                "role": role,
                "scopes": ROLE_SCOPES.get(role, frozenset()),
                "csrf_token": row["csrf_token"],
                "session_hash": digest,
                "auth_listener": str(row.get("auth_listener") or "unknown"),
                "mfa_verified": bool(row.get("mfa_verified")),
                "auth_version": row.get("auth_version"),
                "user_has_totp": bool(row.get("user_has_totp")),
            }

    def revoke_session(self, raw_token):
        if not raw_token or len(raw_token) > 256:
            return
        try:
            digest = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        except UnicodeEncodeError:
            return
        with self._connect() as db:
            db.execute("DELETE FROM admin_sessions WHERE token_sha256=%s", (digest,))

    def has_active(self):
        return False


# ---------------------------------------------------------------------------
# Login page rendering helpers (CSS lives in console_ui.STYLE)
# ---------------------------------------------------------------------------


def _auth_shell(escape_fn, *, eyebrow, title, subtitle, badges, alert_html, body_html, footer_html=""):
    badge_html = "".join(f'<span class="badge {cls}">{escape_fn(text)}</span>' for cls, text in badges)
    return (
        '<div class="auth-shell"><div class="auth-card">'
        '<div class="auth-brand"><span class="auth-logo" aria-hidden="true">QR</span>'
        f'<div><div class="auth-eyebrow">{escape_fn(eyebrow)}</div><h2 class="auth-title">{escape_fn(title)}</h2></div></div>'
        f'<p class="auth-sub">{escape_fn(subtitle)}</p>'
        f'<div class="pill-row">{badge_html}</div>'
        f'{alert_html}{body_html}'
        f'{footer_html}'
        '</div></div>'
    )


# ---------------------------------------------------------------------------
# Auth backends
# ---------------------------------------------------------------------------


class AuthBackend:
    """Upgrade interface decoupling HTTP console routes from authentication transport."""

    mode = "base"
    mode_badge = ""
    listener = "main"
    captcha_mode = "off"
    trust_proxy = False

    def keep_alive(self):
        return False

    def allowed_request(self, headers):
        raise NotImplementedError

    def allowed_transport(self, headers, *, is_tls=False, peer=None):
        return True

    def authenticate(self, headers):
        raise NotImplementedError

    def client_ip(self, peer, headers):
        peer = str(peer or "")
        if self.trust_proxy and _trusted_proxy_peer(peer):
            forwarded = (headers.get("X-Forwarded-For") or "").split(",")
            candidate = forwarded[-1].strip() if forwarded and forwarded[-1].strip() else ""
            if not candidate:
                candidate = (headers.get("CF-Connecting-IP") or headers.get("X-Real-IP") or "").strip()
            try:
                return str(ipaddress.ip_address(candidate.strip("[]")))
            except ValueError:
                pass
        return peer or "127.0.0.1"

    def is_https(self, headers, is_tls=False, peer=None):
        if is_tls:
            return True
        if self.trust_proxy and peer is not None and _trusted_proxy_peer(peer):
            proto = (headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
            return proto == "https"
        return False

    def connection_info(self, headers, is_tls=False, peer=None):
        parsed = parse_host_authority(headers.get("Host", ""))
        host = parsed[0] if parsed else ""
        host_kind = "loopback" if host in LOOPBACK_HOSTS else ("ip" if parsed and parsed[2] else "domain")
        return {"kind": self.listener, "mode": self.mode, "host": headers.get("Host", ""), "host_kind": host_kind,
                "https": self.is_https(headers, is_tls, peer=peer)}

    def verify_csrf(self, principal, form):
        if principal is None:
            return False
        if principal.via_api_key:
            return True
        submitted = (form.get("csrf") or "").encode("utf-8")
        return bool(submitted and secrets.compare_digest(submitted, principal.csrf_token.encode("utf-8")))

    def render_login_page(self, page_fn, escape_fn, *, error="", next_path="/", is_tls=False, headers=None, peer=None):
        raise NotImplementedError

    def login_csp(self):
        return DEFAULT_CSP

    def handle_auth_get(self, path, params, headers, page_fn, escape_fn, *, is_tls=False, peer=None):
        if path == "/auth/status":
            principal = self.authenticate(headers)
            payload = json.dumps({
                "mode": self.mode,
                "listener": self.listener,
                "authenticated": principal is not None,
                "subject": principal.subject if principal else None,
                "role": principal.role if principal else None,
                "scopes": sorted(principal.scopes) if principal else [],
                "tls": bool(self.is_https(headers, is_tls, peer=peer)),
                "captcha": self.captcha_mode,
                "require_totp": bool(getattr(self, "public", False) and getattr(self, "require_totp", False)),
                "supported_modes": ["ssh", "full"],
            }, ensure_ascii=False)
            resp_headers = {}
            if principal is not None and principal.refresh_cookie:
                resp_headers["Set-Cookie"] = principal.refresh_cookie
            return AuthResponse(200, payload, headers=resp_headers, is_json=True)
        return None

    def handle_auth_post(self, path, form, headers, client_ip, page_fn, escape_fn, *, is_tls=False, peer=None):
        raise NotImplementedError


class SshTunnelAuthBackend(AuthBackend):
    """SSH-tunnel loopback authentication with one-click signed bootstrap tickets."""

    mode = "ssh"
    listener = "ssh"
    mode_badge = "SSH 隧道直连"

    def __init__(
        self,
        port,
        *,
        key=None,
        session_seed=None,
        rate_limiter=None,
        idle_ttl=SSH_IDLE_TTL,
        abs_ttl=SSH_ABS_TTL,
        refresh_interval=SSH_REFRESH_INTERVAL,
    ):
        self.port = port
        self._explicit_key = key
        self._key_cache = (None, "")
        self.seed = session_seed or os.environ.get("QR_SESSION_SEED") or secrets.token_hex(16)
        self.cookie_name = f"qr_admin_{port}"
        self.rate_limiter = rate_limiter or LoginRateLimiter()
        self.idle_ttl = max(1, int(idle_ttl))
        self.abs_ttl = max(self.idle_ttl, int(abs_ttl))
        self.refresh_interval = max(1, int(refresh_interval))
        if self._explicit_key is None:
            _ = self.key

    @property
    def key(self):
        if self._explicit_key is not None:
            return self._explicit_key
        return _cached_state_key(self)

    @key.setter
    def key(self, value):
        self._explicit_key = value
        self._key_cache = (None, "")

    def _logout_epoch(self):
        # Each verification and post-signing check observes the current atomic replacement.
        return _read_logout_epoch() or "0"

    def _rotate_logout_epoch(self):
        revoke_ssh_sessions()

    revoke_all_sessions = _rotate_logout_epoch

    def _csrf_token(self, *, epoch=None, key=None):
        ep = self._logout_epoch() if epoch is None else epoch
        secret = (self.key if key is None else key).encode("utf-8")
        return hmac.new(
            secret, f"form-token:{self.port}:{self.seed}:{ep}".encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def _cookie_sig(self, epoch, issued_at, last_active, *, key=None):
        secret = (self.key if key is None else key).encode("utf-8")
        return hmac.new(
            secret,
            f"admin-session:{self.port}:{self.seed}:{epoch}:{int(issued_at)}:{int(last_active)}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def _tokens(self, *, issued_at=None, last_active=None, now_ts=None, epoch=None, key=None):
        ts = int(time.time()) if now_ts is None else int(now_ts)
        iat = ts if issued_at is None else int(issued_at)
        la = iat if last_active is None else int(last_active)
        ep = self._logout_epoch() if epoch is None else epoch
        use_key = self.key if key is None else key
        sig = self._cookie_sig(ep, iat, la, key=use_key)
        csrf_val = self._csrf_token(epoch=ep, key=use_key)
        return f"v2.{iat}.{la}.{sig}", csrf_val

    def _verify_cookie(self, token, *, now_ts=None):
        """Verify an SSH cookie. Returns `SshCookieCheck(valid, needs_refresh, iat, csrf, epoch, key_fingerprint)`.

        `epoch` / `key_fingerprint` are the exact auth generation used for verification so a refresh
        can be bound to it (never re-signed with a newer epoch or key).
        """
        invalid = SshCookieCheck(False, False, 0, "", "", "")
        if not token or not isinstance(token, str):
            return invalid
        match = _SSH_COOKIE_RE.fullmatch(token.strip())
        if not match:
            return invalid
        iat = int(match.group(1))
        la = int(match.group(2))
        sig = match.group(3)
        ts = int(time.time()) if now_ts is None else int(now_ts)
        if iat <= 0 or la < iat or iat > ts + 60 or la > ts + 60:
            return invalid
        if ts - iat >= self.abs_ttl or ts - la >= self.idle_ttl:
            return invalid
        key = self.key
        epoch = self._logout_epoch()
        expected = self._cookie_sig(epoch, iat, la, key=key)
        if not secrets.compare_digest(sig.encode("ascii"), expected.encode("ascii")):
            return invalid
        needs_refresh = (ts - la) >= self.refresh_interval
        return SshCookieCheck(True, needs_refresh, iat, self._csrf_token(epoch=epoch, key=key), epoch,
                              console_key_fingerprint(key))

    def allowed_request(self, headers):
        host = headers.get("Host", "")
        if not re.fullmatch(r"(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?", host, re.I):
            return False
        origin = headers.get("Origin")
        return origin is None or origin == f"http://{host}"

    def _refresh_cookie_for(self, check, *, issued_at, now_ts):
        """Sign a refreshed cookie bound to the VERIFIED epoch/key; give up if either changed meanwhile."""
        verified_key = self.key
        if console_key_fingerprint(verified_key) != check.key_fingerprint:
            return ""
        cookie_val, _ = self._tokens(issued_at=issued_at, last_active=now_ts, now_ts=now_ts,
                                     epoch=check.epoch, key=verified_key)
        # Re-check after signing: a logout/revoke/rotation between verify and issue cancels the refresh.
        if self._logout_epoch() != check.epoch or console_key_fingerprint(self.key) != check.key_fingerprint:
            return ""
        return f"{self.cookie_name}={cookie_val}; HttpOnly; SameSite=Strict; Path=/"

    def authenticate(self, headers, *, now_ts=None):
        ts = int(time.time()) if now_ts is None else int(now_ts)
        header_key = headers.get("X-Console-Key", "")
        if header_key and secrets.compare_digest(header_key.encode("utf-8"), self.key.encode("utf-8")):
            return AuthPrincipal(subject="cli-key", role="admin", auth_mode="ssh", csrf_token=self._csrf_token(),
                                 via_api_key=True, scopes=ALL_SCOPES)
        token = extract_cookie(headers.get("Cookie", ""), self.cookie_name)
        check = self._verify_cookie(token, now_ts=ts)
        if check.valid:
            refresh_hdr = self._refresh_cookie_for(check, issued_at=check.iat, now_ts=ts) if check.needs_refresh else ""
            return AuthPrincipal(subject="ssh-operator", role="admin", auth_mode="ssh", csrf_token=check.csrf,
                                 via_api_key=False, scopes=ALL_SCOPES, refresh_cookie=refresh_hdr)
        return None

    def _session_cookie_header(self, clear=False, *, issued_at=None, last_active=None, now_ts=None):
        if clear:
            return f"{self.cookie_name}=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"
        cookie_val, _ = self._tokens(issued_at=issued_at, last_active=last_active, now_ts=now_ts)
        return f"{self.cookie_name}={cookie_val}; HttpOnly; SameSite=Strict; Path=/"

    def render_login_page(self, page_fn, escape_fn, *, error="", next_path="/", is_tls=False, headers=None, peer=None):
        headers = headers or {}
        safe_next = sanitize_next_path(next_path)
        alert = f'<div class="alert alert-err">{escape_fn(error)}</div>' if error else ""
        host_hdr = (headers.get("Host") or "").strip()
        loopback_origin = (
            f"http://{host_hdr}"
            if re.fullmatch(r"(?:localhost|127\.0\.0\.1):[0-9]{1,5}", host_hdr, re.I)
            else f"http://127.0.0.1:{self.port}"
        )
        hint = load_ssh_client_hint()
        ps1_inst = hint.get("installed_ps1") or WIN_INSTALLED_SCRIPT_EXPR
        sh_inst = hint.get("installed_sh") or POSIX_INSTALLED_SCRIPT_EXPR
        cmd_lines = [
            "# 任意终端直接运行（Windows PowerShell / CMD / Linux / macOS，~/.local/bin 在 PATH 时）：",
            "quota-refresh console",
            "",
            "# Windows（完整绝对路径，PowerShell 与 CMD 均可直接粘贴运行）：",
            f'pwsh -NoProfile -File "{ps1_inst}" console',
            "",
            "# Linux / macOS（固定用户目录绝对路径）：",
            f'"{sh_inst}" console',
        ]
        repo_lines = []
        if hint.get("client_ps1") and hint["client_ps1"] != ps1_inst:
            repo_lines.append(f'pwsh -NoProfile -File "{hint["client_ps1"]}" console')
        if hint.get("client_sh") and hint["client_sh"] != sh_inst:
            repo_lines.append(f'"{hint["client_sh"]}" console')
        if repo_lines:
            cmd_lines.extend(["", "# 当前设备仓库脚本绝对路径", *repo_lines])
        cmd_block = escape_fn("\n".join(cmd_lines))
        native_ssh_block = escape_fn(
            f'ssh -o ClearAllForwardings=yes -o ForwardAgent=no -o ForwardX11=no -- <user@server> "sudo -u qrefresh -H {SERVER_CLI_PATH} console-url --origin {loopback_origin}"\n'
            f"# 或已在远程服务器终端内执行：\n"
            f"sudo -u qrefresh -H {SERVER_CLI_PATH} console-url --origin {loopback_origin}"
        )
        public_cfg = None
        try:
            public_cfg = public_listener_config()
        except ValueError:
            public_cfg = None
        public_hint = ""
        if public_cfg is not None and public_cfg.enabled and not public_cfg.blocking():
            urls = public_cfg.origins or [f"https://<公网IP>:{public_cfg.port}"]
            public_hint = (
                '<div class="auth-alt"><span class="muted">其他连接方式：</span>'
                f'公网登录入口已启用，可直接访问 <code>{escape_fn(urls[0])}</code> 使用管理员账号登录。</div>'
            )
        body = (
            '<section class="auth-step">'
            '<div class="auth-step-head"><span class="step-no">1</span><h3>一键快捷进入（自动建立或复用隧道）</h3></div>'
            '<p>当前通过本机回环端口访问。在任意目录下运行客户端脚本，即可自动复用活跃 SSH 隧道（或重连）、签发单次链接并在浏览器打开：</p>'
            f'<pre class="cmd-box">{cmd_block}</pre>'
            '<details class="panel"><summary>无本地脚本？使用系统原生 ssh + 服务端绝对路径签发链接</summary>'
            f'<pre class="cmd-box">{native_ssh_block}</pre>'
            '<p class="muted small">输出的链接可在浏览器直接打开，也可直接粘贴到下方步骤 2 登录框中。</p>'
            '</details>'
            '</section>'
            '<section class="auth-step">'
            '<div class="auth-step-head"><span class="step-no">2</span><h3>粘贴单次链接 / 票据 / 管理密钥进入</h3></div>'
            '<form method="post" action="/session" class="stack-form">'
            f'<input type="hidden" name="next" value="{escape_fn(safe_next)}">'
            '<label>单次登录链接、一次性票据或管理密钥 <input type="password" name="key" autocomplete="current-password" required '
            'placeholder="粘贴 console-url 完整链接 / ticket，或 console-key 密钥"></label>'
            f'<p class="muted small">支持粘贴 <code>{SERVER_CLI_PATH} console-url</code> 输出的完整链接（默认 {DEFAULT_SSH_TICKET_TTL} 秒单次有效），'
            f'或 <code>sudo -u qrefresh -H {SERVER_CLI_PATH} console-key</code> 输出的持久密钥。</p>'
            '<button type="submit" class="btn-block">登录管理台</button>'
            '</form></section>'
        )
        html = _auth_shell(
            escape_fn,
            eyebrow="Quota Refresh 管理台",
            title="管理登录 · SSH 隧道",
            subtitle="连接方式：SSH 端口转发直连（仅本机回环监听，无需额外公网端口）。",
            badges=[("badge-teal", "SSH 隧道直连"), ("badge-info", "本机回环 127.0.0.1"), ("badge-muted", "QR_AUTH_MODE=ssh")],
            alert_html=alert,
            body_html=body,
            footer_html=public_hint,
        )
        return page_fn("管理登录", html)

    def handle_auth_get(self, path, params, headers, page_fn, escape_fn, *, is_tls=False, peer=None):
        base = super().handle_auth_get(path, params, headers, page_fn, escape_fn, is_tls=is_tls, peer=peer)
        if base is not None:
            return base
        if path == "/auth/ssh":
            ticket = (params.get("ticket") or [""])[0]
            dest = sanitize_next_path((params.get("next") or ["/"])[0])
            if verify_and_consume_ssh_ticket(ticket, key=self.key):
                return AuthResponse(
                    int(HTTPStatus.SEE_OTHER),
                    headers={"Location": dest, "Set-Cookie": self._session_cookie_header()},
                )
            html = self.render_login_page(
                page_fn,
                escape_fn,
                error=f"SSH 单次登录票据已过期或已被使用（默认有效 {DEFAULT_SSH_TICKET_TTL} 秒）。请重新运行本机脚本或在下方粘贴新链接 / 管理密钥。",
                next_path=dest,
                is_tls=is_tls,
                headers=headers,
            )
            return AuthResponse(403, html)
        return None

    def handle_auth_post(self, path, form, headers, client_ip, page_fn, escape_fn, *, is_tls=False, peer=None):
        if path == "/session":
            dest = sanitize_next_path(form.get("next", "/"))
            rate_key = client_ip or "127.0.0.1"
            if not self.rate_limiter.allow(rate_key):
                html = self.render_login_page(
                    page_fn,
                    escape_fn,
                    error="登录凭证尝试失败次数过多，请稍后再试或在本机运行 quota-refresh 脚本直接打开。",
                    next_path=dest,
                    is_tls=is_tls,
                    headers=headers,
                )
                return AuthResponse(429, html)
            raw_credential = (form.get("key") or "").strip()
            ticket_cand, ticket_next = _extract_ticket_candidate(raw_credential)
            if ticket_cand:
                if verify_and_consume_ssh_ticket(ticket_cand, key=self.key):
                    self.rate_limiter.reset(rate_key)
                    final_dest = ticket_next if (dest == "/" and ticket_next) else dest
                    return AuthResponse(
                        int(HTTPStatus.SEE_OTHER),
                        headers={"Location": final_dest, "Set-Cookie": self._session_cookie_header()},
                    )
                self.rate_limiter.record_failure(rate_key)
                html = self.render_login_page(
                    page_fn,
                    escape_fn,
                    error=f"单次登录链接或票据已过期或已被使用（单次有效，默认 {DEFAULT_SSH_TICKET_TTL} 秒）。请重新获取或输入管理密钥。",
                    next_path=dest,
                    is_tls=is_tls,
                    headers=headers,
                )
                return AuthResponse(403, html)
            submitted = raw_credential.encode("utf-8")
            if not secrets.compare_digest(submitted, self.key.encode("utf-8")):
                self.rate_limiter.record_failure(rate_key)
                html = self.render_login_page(
                    page_fn,
                    escape_fn,
                    error="登录凭证校验未通过（可输入单次登录链接、票据或管理密钥）。",
                    next_path=dest,
                    is_tls=is_tls,
                    headers=headers,
                )
                return AuthResponse(403, html)
            self.rate_limiter.reset(rate_key)
            return AuthResponse(
                int(HTTPStatus.SEE_OTHER),
                headers={"Location": dest, "Set-Cookie": self._session_cookie_header()},
            )
        if path == "/auth/logout":
            principal = self.authenticate(headers)
            if not self.verify_csrf(principal, form):
                return AuthResponse(403)
            self._rotate_logout_epoch()
            return AuthResponse(
                int(HTTPStatus.SEE_OTHER),
                headers={"Location": "/", "Set-Cookie": self._session_cookie_header(clear=True)},
            )
        return None


class FullAuthBackend(AuthBackend):
    """Full account login: scrypt + offline TOTP + optional free Turnstile + RBAC sessions."""

    mode = "full"

    def __init__(
        self,
        port,
        *,
        verifier=None,
        session_store=None,
        connect_fn=None,
        trusted_origins=None,
        allow_bare_ip=None,
        rate_limiter=None,
        turnstile_site_key=None,
        turnstile_secret_key=None,
        key=None,
        public=False,
        trust_proxy=None,
        allow_http=None,
        allow_api_key=None,
        persistent=False,
        require_totp=None,
    ):
        self.port = port
        self._explicit_key = key
        self._key_cache = (None, "")
        self.verifier = verifier
        self.public = bool(public)
        self.listener = "public" if self.public else "main"
        self.mode_badge = "公网登录入口" if self.public else "完整账号认证"
        if connect_fn is None:
            from .db import connect as default_connect
            connect_fn = default_connect
        self._connect = connect_fn
        self.session_listener = "public" if self.public else "local"
        if session_store is not None:
            self.session_store = session_store
        elif persistent and verifier is None:
            self.session_store = PostgresSessionStore(connect_fn=self._connect, default_listener=self.session_listener)
        else:
            self.session_store = InMemorySessionStore()
        self.rate_limiter = rate_limiter or LoginRateLimiter()
        if isinstance(trusted_origins, (list, tuple)):
            raw_origins = ",".join(trusted_origins)
        else:
            raw_origins = trusted_origins if trusted_origins is not None else (
                os.environ.get("QR_PUBLIC_ORIGINS", "") or os.environ.get("QR_TRUSTED_ORIGINS", ""))
        self.trusted_origins = {o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip()}
        if allow_bare_ip is None:
            env_bare = os.environ.get("QR_ALLOW_BARE_IP", "").strip().lower()
            self.allow_bare_ip = (env_bare not in ("0", "false", "no", "off")) if env_bare else (not self.trusted_origins)
        else:
            self.allow_bare_ip = bool(allow_bare_ip)
        self.trust_proxy = _env_flag("QR_TRUST_PROXY") if trust_proxy is None else bool(trust_proxy)
        self.allow_http = _env_flag("QR_PUBLIC_ALLOW_HTTP") if allow_http is None else bool(allow_http)
        self.allow_api_key = (not self.public) if allow_api_key is None else bool(allow_api_key)
        self.require_totp = (public_require_totp() if self.public else False) if require_totp is None else bool(require_totp)
        self.turnstile_site_key = (
            turnstile_site_key if turnstile_site_key is not None else os.environ.get("QR_TURNSTILE_SITE_KEY", "")
        ).strip()
        self.turnstile_secret_key = (
            turnstile_secret_key if turnstile_secret_key is not None else os.environ.get("QR_TURNSTILE_SECRET_KEY", "")
        ).strip()
        self.captcha_mode = "turnstile" if (self.turnstile_site_key and self.turnstile_secret_key) else "off"
        self.persistent = persistent

    @property
    def is_public(self):
        return self.public

    @property
    def key(self):
        if self._explicit_key is not None:
            return self._explicit_key
        return _cached_state_key(self)

    @key.setter
    def key(self, value):
        self._explicit_key = value
        self._key_cache = (None, "")

    @property
    def api_csrf(self):
        return hmac.new(self.key.encode("utf-8"), b"api-form-token", hashlib.sha256).hexdigest()

    @staticmethod
    def ensure_schema(db):
        db.execute(FULL_AUTH_SCHEMA_SQL)

    def login_csp(self):
        return TURNSTILE_LOGIN_CSP if self.captcha_mode == "turnstile" else DEFAULT_CSP

    def _cookie_spec(self, headers, *, is_tls=False, peer=None):
        secure = self.is_https(headers, is_tls=is_tls, peer=peer)
        name = "__Host-qr_session" if secure else f"qr_full_{self.port}"
        attrs = "Secure; HttpOnly; SameSite=Strict; Path=/" if secure else "HttpOnly; SameSite=Strict; Path=/"
        return name, attrs

    def allowed_transport(self, headers, *, is_tls=False, peer=None):
        """Require native TLS or HTTPS from a trusted proxy peer on the public listener unless allow_http is set."""
        if not self.public or self.allow_http or is_tls:
            return True
        if self.trust_proxy:
            return self.is_https(headers, is_tls=False, peer=peer)
        return False

    def allowed_request(self, headers, *, is_tls=None, peer=None):
        if peer is not None and not self.allowed_transport(headers, is_tls=bool(is_tls), peer=peer):
            return False
        raw_host = headers.get("Host", "")
        parsed = parse_host_authority(raw_host)
        if parsed is None:
            return False
        norm_host, _port, is_ip = parsed
        origin = headers.get("Origin")
        if origin is not None and origin.rstrip("/") == "null":
            return False
        same_origin = origin is None or origin in (f"http://{raw_host}", f"https://{raw_host}")
        if norm_host in LOOPBACK_HOSTS:
            return same_origin
        if is_ip and self.allow_bare_ip:
            return same_origin
        allowed_netlocs = {urlsplit(o).netloc.lower() for o in self.trusted_origins if "://" in o}
        if raw_host.lower() not in allowed_netlocs:
            return False
        return origin is None or (origin.rstrip("/") in self.trusted_origins and urlsplit(origin).netloc.lower() == raw_host.lower())

    def keep_alive(self):
        if getattr(self.session_store, "ephemeral_memory", False):
            check = getattr(self.session_store, "has_active", None)
            return check() if check is not None else True
        return False

    def connection_info(self, headers, is_tls=False, peer=None):
        info = super().connection_info(headers, is_tls, peer=peer)
        info["captcha"] = self.captcha_mode
        info["proxy"] = self.trust_proxy and not is_tls
        return info

    def _has_any_db_admin(self):
        if self.verifier is not None:
            return True
        try:
            with self._connect() as db:
                row = db.execute("SELECT 1 AS ok FROM admin_users LIMIT 1").fetchone()
                return bool(row)
        except Exception:
            # Unknown: never reveal the bootstrap form when the database cannot be read.
            return True

    def _throttled(self, db, username, client_ip, now_ts):
        cutoff = now_ts - FAILURE_WINDOW_SECONDS
        ip_row = db.execute(
            "SELECT COUNT(*) AS n FROM auth_audit_log WHERE event='login_failed' AND client_ip=%s AND at>%s",
            ((client_ip or "")[:64], cutoff),
        ).fetchone()
        if ip_row and ip_row["n"] >= IP_FAILURE_LIMIT:
            return True
        if username:
            user_row = db.execute(
                "SELECT COUNT(*) AS n FROM auth_audit_log WHERE event='login_failed' AND username=%s AND at>%s",
                (username[:64], cutoff),
            ).fetchone()
            if user_row and user_row["n"] >= USER_FAILURE_LIMIT:
                return True
        return False

    def _bootstrap_actor(self, user_id, version):
        return f"bootstrap:{self.session_listener}:{user_id}:{version}:{_read_logout_epoch() or '0'}"

    def _verify_against_db(self, username, password, otp="", client_ip="", *, bootstrap=None):
        now_ts = int(time.time())
        with self._connect() as db:
            any_admin = db.execute("SELECT 1 AS ok FROM admin_users WHERE NOT disabled LIMIT 1").fetchone()
            if not any_admin:
                return "unconfigured"
            if self._throttled(db, username, client_ip, now_ts):
                record_auth_audit(db, username, "login_throttled", client_ip)
                return "throttled"
            # Read the security version BEFORE the credential row: any password/TOTP/role change that
            # races with this login bumps it and makes the resulting session stale immediately.
            ver_row = db.execute("SELECT auth_version FROM admin_users WHERE username=%s", (username,)).fetchone()
            seen_version = ver_row.get("auth_version") if isinstance(ver_row, dict) else None
            row = db.execute(
                """SELECT id, username, password_hash, totp_secret, last_totp_step, role, disabled
                   FROM admin_users WHERE username=%s""",
                (username,),
            ).fetchone()
            if not row or row["disabled"]:
                dummy_password_check(password)
                record_auth_audit(db, username, "login_failed", client_ip, {"reason": "unknown_or_disabled"})
                return None
            if bootstrap is not None:
                # A bootstrap proof is valid for the original provisional factor only.
                expected = self._bootstrap_actor(row["id"], seen_version)
                if (bootstrap["actor"] != expected or row["last_totp_step"] or not row["totp_secret"]):
                    return None
            elif not verify_password(password, row["password_hash"]):
                record_auth_audit(db, username, "login_failed", client_ip, {"reason": "bad_password"})
                return None
            matched_step = None
            if row["totp_secret"]:
                try:
                    secret_b32 = decrypt_totp_secret(row["totp_secret"], key=self.key)
                except TotpDecryptError:
                    record_auth_audit(db, row["username"], "totp_decrypt_failed", client_ip, {"listener": self.listener})
                    raise
                if bootstrap is not None and not secrets.compare_digest(bootstrap["secret"], secret_b32):
                    return None
                matched_step = verify_totp_code(secret_b32, otp, now_ts=now_ts, last_step=row["last_totp_step"])
                if matched_step is None:
                    record_auth_audit(db, username, "login_failed", client_ip, {"reason": "bad_or_replayed_totp"})
                    return None
                if bootstrap is not None and not consume_pending_totp_nonce(bootstrap["nonce"], bootstrap["exp"]):
                    return None
                claimed = db.execute(
                    """UPDATE admin_users SET last_totp_step=%s, last_login_at=%s
                       WHERE id=%s AND last_totp_step<%s RETURNING id""",
                    (matched_step, now_ts, row["id"], matched_step),
                ).fetchone()
                if not claimed:
                    record_auth_audit(db, username, "login_failed", client_ip, {"reason": "totp_race_replay"})
                    return None
            else:
                if self.public and self.require_totp:
                    record_auth_audit(db, row["username"], "login_blocked_no_totp", client_ip, {"listener": self.listener})
                    return "totp_required"
                db.execute("UPDATE admin_users SET last_login_at=%s WHERE id=%s", (now_ts, row["id"]))
            record_auth_audit(db, row["username"], "login_ok", client_ip,
                              {"role": row["role"], "listener": self.listener})
            return {"user_id": row["id"], "subject": row["username"], "role": row["role"],
                    "mfa_verified": matched_step is not None, "auth_version": seen_version}

    def session_policy_ok(self, sess):
        """Enforce listener binding and MFA strength recorded on a persisted session.

        Postgres sessions always carry these fields; ephemeral in-memory sessions created without
        them (None) are tied to one backend instance and are not re-checked.
        """
        listener = sess.get("auth_listener")
        if self.public and listener is not None and listener != "public":
            return False
        if self.public and self.require_totp:
            mfa = sess.get("mfa_verified")
            if mfa is not None and not mfa:
                return False
            if "user_has_totp" in sess and not sess.get("user_has_totp"):
                return False
        return True

    def authenticate(self, headers):
        header_key = headers.get("X-Console-Key", "")
        if header_key and self.allow_api_key:
            try:
                if secrets.compare_digest(header_key.encode("utf-8"), self.key.encode("utf-8")):
                    return AuthPrincipal(subject="cli-key", role="admin", auth_mode="full", csrf_token=self.api_csrf,
                                         via_api_key=True, scopes=ALL_SCOPES)
            except (OSError, RuntimeError):
                pass
        for candidate_name in ("__Host-qr_session", f"qr_full_{self.port}"):
            raw_tok = extract_cookie(headers.get("Cookie", ""), candidate_name)
            if not raw_tok:
                continue
            try:
                sess = self.session_store.resolve_session(raw_tok)
            except Exception:
                sess = None
            if sess and not self.session_policy_ok(sess):
                sess = None
            if sess:
                return AuthPrincipal(
                    subject=sess["subject"],
                    role=sess["role"],
                    auth_mode="full",
                    csrf_token=sess["csrf_token"],
                    via_api_key=False,
                    scopes=sess["scopes"],
                    user_id=sess.get("user_id"),
                    session_hash=sess.get("session_hash", ""),
                )
        return None

    def render_login_page(self, page_fn, escape_fn, *, error="", next_path="/", is_tls=False, headers=None, peer=None):
        headers = headers or {}
        safe_next = sanitize_next_path(next_path)
        https_ok = self.is_https(headers, is_tls=is_tls, peer=peer)
        parsed = parse_host_authority(headers.get("Host", ""))
        is_loopback = bool(parsed and parsed[0] in LOOPBACK_HOSTS)
        host_kind = "本机回环" if is_loopback else ("公网 IP" if parsed and parsed[2] else "域名")
        badges = [("badge-teal", "公网登录入口" if self.public else "完整账号登录")]
        if https_ok:
            badges.append(("badge-ok", f"HTTPS 加密 · {host_kind}"))
        elif is_loopback:
            badges.append(("badge-info", "本机回环连接"))
        else:
            badges.append(("badge-amber", "明文 HTTP · 请启用 TLS"))
        badges.append(("badge-info", "Cloudflare Turnstile 人机验证") if self.captcha_mode == "turnstile"
                      else ("badge-muted", "零外联 · 离线 TOTP"))
        alert = f'<div class="alert alert-err">{escape_fn(error)}</div>' if error else ""

        bootstrap_block = ""
        if self.verifier is None and not self._has_any_db_admin():
            totp_label = (
                "生成离线双因素密钥（公网初始化须验证首次 TOTP）"
                if self.public
                else "同时生成离线双因素动态口令（TOTP，强烈建议开启）"
            )
            bootstrap_block = f"""
            <section class="auth-step auth-warn">
                <div class="auth-step-head"><span class="step-no">!</span><h3>首次初始化管理员</h3></div>
                <p class="small">尚未创建任何管理员。推荐通过 SSH 隧道进入「安全」页创建，或在服务器执行
                <code>sudo -u qrefresh -H {SERVER_CLI_PATH} admin create admin --totp</code>。若需在此完成初始化，请先在服务器签发一次性短时效令牌（默认 {DEFAULT_BOOTSTRAP_TOKEN_TTL} 秒有效，不再接受长期 <code>console-key</code>，创建后本入口永久关闭）：</p>
                <pre class="cmd-box">sudo -u qrefresh -H {SERVER_CLI_PATH} admin bootstrap-token</pre>
                <form method="post" action="/auth/bootstrap" class="stack-form">
                    <input type="hidden" name="next" value="{escape_fn(safe_next)}">
                    <label>一次性初始化令牌（<code>admin bootstrap-token</code>）
                        <input type="password" name="bootstrap_token" autocomplete="off" required placeholder="粘贴 bt1.... 一次性初始化令牌"></label>
                    <label>新管理员用户名 <input name="username" value="admin" maxlength="48" required></label>
                    <label>设置管理员密码（至少 10 位）
                        <input type="password" name="password" minlength="10" autocomplete="new-password" required></label>
                    <label class="check"><input type="checkbox" name="enable_totp" checked> {totp_label}</label>
                    <button type="submit" class="btn-block">创建初始管理员</button>
                </form>
            </section>
            """

        turnstile_html = ""
        if self.captcha_mode == "turnstile":
            turnstile_html = (
                f'<div class="turnstile-box"><div class="cf-turnstile" data-sitekey="{escape_fn(self.turnstile_site_key)}" '
                'data-theme="auto"></div></div>'
                '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
            )
        otp_hint = (
            "（公网登录默认必填；未绑定请先经 SSH 入口启用）"
            if (self.public and self.require_totp)
            else "（已启用 TOTP 时必填）"
        )
        body = f"""
        {bootstrap_block}
        <section class="auth-step">
            <form method="post" action="/auth/login" class="stack-form">
                <input type="hidden" name="next" value="{escape_fn(safe_next)}">
                <label>管理员账号 <input name="username" autocomplete="username" maxlength="48" required placeholder="管理员用户名"></label>
                <label>登录密码 <input type="password" name="password" autocomplete="current-password" required placeholder="登录密码"></label>
                <label>动态口令 <span class="muted small">{otp_hint}</span>
                    <input name="otp" inputmode="numeric" maxlength="10" autocomplete="one-time-code" placeholder="6 位动态验证码"></label>
                {turnstile_html}
                <button type="submit" class="btn-block">验证并进入工作台</button>
            </form>
        </section>
        """
        footer = (
            '<div class="auth-alt"><span class="muted">其他连接方式：</span>已配置 SSH 的设备可运行 '
            f'<code>&amp; "{escape_fn(WIN_INSTALLED_SCRIPT_EXPR)}" console</code>（Windows）或 '
            f'<code>"{escape_fn(POSIX_INSTALLED_SCRIPT_EXPR)}" console</code>（Linux / macOS）经隧道快捷进入。</div>'
        )
        html = _auth_shell(
            escape_fn,
            eyebrow="Quota Refresh 管理台",
            title="管理登录 · " + ("公网入口" if self.public else "账号登录"),
            subtitle=("连接方式：公网 IP / 域名直连。登录失败会按来源 IP 与账号持久限流，连续失败将临时锁定。"
                      if self.public else "使用管理员账号、密码与动态口令登录。"),
            badges=badges,
            alert_html=alert,
            body_html=body,
            footer_html=footer,
        )
        return page_fn("管理登录", html)

    def _login_error(self, page_fn, escape_fn, status, message, dest, is_tls, headers, extra_headers=None, peer=None):
        html = self.render_login_page(page_fn, escape_fn, error=message, next_path=dest, is_tls=is_tls, headers=headers, peer=peer)
        return AuthResponse(status, html, headers=extra_headers or {}, csp=self.login_csp())

    def handle_auth_post(self, path, form, headers, client_ip, page_fn, escape_fn, *, is_tls=False, peer=None):
        cookie_name, cookie_attrs = self._cookie_spec(headers, is_tls=is_tls, peer=peer)
        ua = headers.get("User-Agent", "")

        if path == "/auth/bootstrap/confirm" and self.verifier is None:
            dest = sanitize_next_path(form.get("next", "/"))
            rate_key = f"boot:{client_ip}"
            if not self.rate_limiter.begin(rate_key):
                return self._login_error(page_fn, escape_fn, 429, "尝试过于频繁，请稍后再试。", dest, is_tls, headers, peer=peer)
            try:
                pending = inspect_pending_totp_token(form.get("pending_token"), key=self.key)
                verified = self._verify_against_db(pending["username"], "", form.get("otp", "").strip(),
                                                   client_ip, bootstrap=pending)
            except ValueError:
                verified = None
            if not isinstance(verified, dict) or not verified.get("mfa_verified"):
                return self._login_error(page_fn, escape_fn, 403, "初始化凭证或动态口令无效。请使用账号、密码和动态口令登录。",
                                         dest, is_tls, headers, peer=peer)
            self.rate_limiter.reset(rate_key)
            raw_token, _csrf = self.session_store.create_session(
                **verified, client_ip=client_ip, user_agent=ua, auth_listener=self.session_listener,
            )
            return AuthResponse(int(HTTPStatus.SEE_OTHER),
                                headers={"Location": dest, "Set-Cookie": f"{cookie_name}={raw_token}; {cookie_attrs}"})

        if path == "/auth/bootstrap" and self.verifier is None:
            dest = sanitize_next_path(form.get("next", "/"))
            if not self.rate_limiter.begin(f"boot:{client_ip}"):
                return self._login_error(page_fn, escape_fn, 429, "尝试过于频繁，请稍后再试。", dest, is_tls, headers, peer=peer)
            raw_tok = (form.get("bootstrap_token") or form.get("setup_key") or "").strip()
            now_ts = int(time.time())
            try:
                active_key = self.key
            except (OSError, RuntimeError):
                return self._login_error(page_fn, escape_fn, 503, "服务器密钥不可用。", dest, is_tls, headers, peer=peer)
            parsed_tok = _verify_bootstrap_token_parts(raw_tok, key=active_key, now_ts=now_ts)
            if parsed_tok is None:
                return self._login_error(
                    page_fn,
                    escape_fn,
                    403,
                    f"一次性初始化令牌无效或已过期（不再接受长期 console-key）。请在服务器执行 "
                    f"sudo -u qrefresh -H {SERVER_CLI_PATH} admin bootstrap-token 获取新令牌，或直接执行 admin create --totp。",
                    dest,
                    is_tls,
                    headers,
                    peer=peer,
                )
            enable_totp = "enable_totp" in form
            if self.public and not enable_totp:
                self.rate_limiter.release_one(f"boot:{client_ip}")
                return self._login_error(
                    page_fn,
                    escape_fn,
                    400,
                    "公网初始化必须勾选开启 TOTP 并验证首次动态口令。",
                    dest,
                    is_tls,
                    headers,
                    peer=peer,
                )
            try:
                validate_username(form.get("username", ""))
                validate_password(form.get("password", ""))
            except ValueError as exc:
                self.rate_limiter.release_one(f"boot:{client_ip}")
                return self._login_error(page_fn, escape_fn, 400, str(exc), dest, is_tls, headers, peer=peer)
            nonce, exp = parsed_tok
            if not _consume_once_nonce(f"bootstrap:{nonce}", exp, now_ts):
                return self._login_error(
                    page_fn,
                    escape_fn,
                    403,
                    f"该一次性初始化令牌已被使用，请重新执行 {SERVER_CLI_PATH} admin bootstrap-token 签发新令牌。",
                    dest,
                    is_tls,
                    headers,
                    peer=peer,
                )
            try:
                with self._connect() as db:
                    created = create_admin_user(
                        db, form.get("username", ""), form.get("password", ""),
                        role="admin", enable_totp=enable_totp, actor="bootstrap", client_ip=client_ip,
                        bootstrap_only=True,
                    )
                self.rate_limiter.reset(f"boot:{client_ip}")
                if not enable_totp:  # local account-only listener
                    raw_token, _csrf = self.session_store.create_session(
                        subject=created["username"], role="admin", scopes=ALL_SCOPES,
                        user_id=created["id"], client_ip=client_ip, user_agent=ua,
                        auth_listener=self.session_listener, mfa_verified=False,
                    )
            except BootstrapClosed:
                return AuthResponse(403, BOOTSTRAP_CLOSED_MESSAGE, bootstrap_closed=True)
            except ValueError as exc:
                return self._login_error(page_fn, escape_fn, 400, str(exc), dest, is_tls, headers, peer=peer)
            if created.get("totp_secret"):
                pending_token = create_pending_totp_token(
                    created["username"], created["totp_secret"], key=active_key,
                    actor=self._bootstrap_actor(created["id"], created["auth_version"]),
                )
                qr_uri = qr_svg_data_uri(created["totp_uri"])
                notice = _auth_shell(
                    escape_fn,
                    eyebrow="Quota Refresh 管理台",
                    title="请立即保存离线 TOTP 密钥",
                    subtitle=f"账号 {created['username']} 已创建，尚未登录。密钥仅展示一次，请在 15 分钟内验证首次动态口令。",
                    badges=[("badge-ok", "初始管理员已创建")],
                    alert_html="",
                    body_html=(
                        '<p>在 Google Authenticator / Microsoft Authenticator / 1Password 等验证器中扫码或手动录入：</p>'
                        f'<div class="totp-qr-wrap"><img class="totp-qr" src="{escape_fn(qr_uri)}" width="196" height="196" alt="TOTP 二维码"></div>'
                        f'<pre class="cmd-box">{escape_fn(format_totp_secret(created["totp_secret"]))}</pre>'
                        f'<p class="small muted">标准 URI：<code>{escape_fn(created["totp_uri"])}</code></p>'
                        '<form method="post" action="/auth/bootstrap/confirm" class="stack-form">'
                        f'<input type="hidden" name="pending_token" value="{escape_fn(pending_token)}">'
                        f'<input type="hidden" name="next" value="{escape_fn(dest)}">'
                        '<label>首次动态口令<input name="otp" inputmode="numeric" pattern="[0-9]{6}" '
                        'autocomplete="one-time-code" required></label>'
                        '<button type="submit" class="btn-block">验证并登录</button></form>'
                    ),
                )
                return AuthResponse(200, page_fn("确认双因素密钥", notice))
            return AuthResponse(int(HTTPStatus.SEE_OTHER),
                                headers={"Location": dest, "Set-Cookie": f"{cookie_name}={raw_token}; {cookie_attrs}"})

        if path in ("/auth/login", "/session"):
            dest = sanitize_next_path(form.get("next", "/"))
            username = (form.get("username") or "").strip()[:64]
            rate_key = client_ip
            if not self.rate_limiter.begin(rate_key):
                return self._login_error(page_fn, escape_fn, 429, "登录失败次数过多，已触发临时登录频率限制，请稍后再试。",
                                         dest, is_tls, headers, {"Retry-After": str(self.rate_limiter.window_seconds)}, peer=peer)
            if self.captcha_mode == "turnstile":
                if not verify_turnstile(form.get("cf-turnstile-response", ""), client_ip=client_ip,
                                        secret_key=self.turnstile_secret_key):
                    return self._login_error(page_fn, escape_fn, 403, "人机验证未通过或已过期，请重试。", dest, is_tls, headers, peer=peer)
            try:
                if self.verifier is not None:
                    verified = self.verifier(username=username, password=form.get("password", ""),
                                             otp=form.get("otp", "").strip())
                else:
                    verified = self._verify_against_db(username=username, password=form.get("password", ""),
                                                       otp=form.get("otp", "").strip(), client_ip=client_ip)
            except TotpDecryptError:
                self.rate_limiter.release_one(rate_key)
                return self._login_error(
                    page_fn,
                    escape_fn,
                    503,
                    "无法解密该账号的 TOTP 密钥，可能因为服务器主密钥（console.key）已变更或损坏。"
                    "请先通过 SSH 隧道进入「安全」页重新绑定 TOTP，或在服务器恢复原 console.key 后重试。",
                    dest,
                    is_tls,
                    headers,
                    peer=peer,
                )
            except Exception:
                return AuthResponse(503, page_fn("管理登录", "认证服务暂时不可用"), csp=self.login_csp())
            if verified == "unconfigured":
                self.rate_limiter.release_one(rate_key)
                return self._login_error(page_fn, escape_fn, 503, "尚未初始化管理员账号，请使用首次初始化面板或命令行创建管理员。",
                                         dest, is_tls, headers, peer=peer)
            if verified == "totp_required":
                self.rate_limiter.release_one(rate_key)
                return self._login_error(
                    page_fn,
                    escape_fn,
                    403,
                    "公网登录已启用默认强制双因素认证（TOTP），当前账号尚未绑定 TOTP。"
                    f"请先经 SSH 隧道进入「安全」页完成绑定，或在服务器执行 sudo -u qrefresh -H {SERVER_CLI_PATH} admin totp <用户名> 启用后再从公网登录。",
                    dest,
                    is_tls,
                    headers,
                    peer=peer,
                )
            if verified == "throttled":
                return self._login_error(page_fn, escape_fn, 429, "该来源或账号近 15 分钟失败次数过多，已临时锁定，请稍后再试。",
                                         dest, is_tls, headers, {"Retry-After": str(FAILURE_WINDOW_SECONDS)}, peer=peer)
            if not isinstance(verified, dict) or not verified:
                return self._login_error(page_fn, escape_fn, 403, "账号、密码或双因素动态口令校验未通过。", dest, is_tls, headers, peer=peer)
            self.rate_limiter.reset(rate_key)
            role = verified.get("role", "viewer")
            scopes = (
                frozenset(verified["scopes"]) & ROLE_SCOPES.get(role, frozenset())
                if verified.get("scopes") is not None
                else ROLE_SCOPES.get(role, frozenset())
            )
            raw_token, _csrf = self.session_store.create_session(
                subject=verified.get("subject") or username, role=role, scopes=scopes,
                user_id=verified.get("user_id"), client_ip=client_ip, user_agent=ua,
                auth_listener=self.session_listener,
                mfa_verified=verified.get("mfa_verified") is True,
                auth_version=verified.get("auth_version"),
            )
            return AuthResponse(int(HTTPStatus.SEE_OTHER),
                                headers={"Location": dest, "Set-Cookie": f"{cookie_name}={raw_token}; {cookie_attrs}"})

        if path == "/auth/logout":
            principal = self.authenticate(headers)
            if not self.verify_csrf(principal, form):
                return AuthResponse(403)
            for candidate_name in ("__Host-qr_session", f"qr_full_{self.port}"):
                raw_tok = extract_cookie(headers.get("Cookie", ""), candidate_name)
                if raw_tok:
                    try:
                        self.session_store.revoke_session(raw_tok)
                    except Exception:
                        pass
            return AuthResponse(int(HTTPStatus.SEE_OTHER),
                                headers={"Location": "/", "Set-Cookie": f"{cookie_name}=; Max-Age=0; {cookie_attrs}"})
        return None


def revoke_ssh_sessions(*, state_dir=None):
    """Rotate the shared SSH logout epoch: every SSH-tunnel cookie becomes invalid immediately."""
    state_dir = profiles.STATE if state_dir is None else state_dir
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = state_dir / ".ssh-logout-epoch"
    temp = state_dir / f".ssh-logout-epoch.{secrets.token_hex(6)}.tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(secrets.token_hex(16) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        _fsync_dir(state_dir)
    finally:
        if temp.exists():
            try:
                temp.unlink()
            except OSError:
                pass


def build_auth_backend(port, *, mode=None, **kwargs):
    """Backend for the main (`QR_CONSOLE_PORT`) listener."""
    selected = (mode or os.environ.get("QR_AUTH_MODE") or "ssh").strip().lower()
    if selected in ("ssh", "hybrid"):
        return SshTunnelAuthBackend(port, **kwargs)
    if selected == "full":
        kwargs.setdefault("persistent", True)
        return FullAuthBackend(port, **kwargs)
    raise ValueError(f"Unsupported QR_AUTH_MODE '{selected}' (expected 'ssh', 'hybrid' or 'full')")


def build_public_backend(config=None, **kwargs):
    """Backend for the public (`QR_PUBLIC_PORT`) listener: always full login, never console-key headers."""
    cfg = config or public_listener_config()
    kwargs.setdefault("persistent", True)
    return FullAuthBackend(
        cfg.port,
        trusted_origins=list(cfg.origins),
        allow_bare_ip=cfg.allow_bare_ip,
        trust_proxy=cfg.trust_proxy and not cfg.tls,
        allow_http=cfg.allow_http,
        turnstile_site_key=cfg.turnstile_site_key,
        turnstile_secret_key=cfg.turnstile_secret_key,
        public=True,
        allow_api_key=False,
        require_totp=cfg.require_totp,
        **kwargs,
    )

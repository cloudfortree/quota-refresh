"""Zero-dependency outbound alerting subsystem (stdlib urllib only).

Supports generic Webhook (JSON POST), Telegram, Bark, ntfy, WeCom, and Feishu,
with strict URL validation, privacy/secret redaction, persistent cooldown deduplication
(`alert_deliveries`), and safe fail-isolated hooks for scheduler events.
"""
import base64
from contextlib import contextmanager
import functools
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .errors import redact_obj, redact_secrets
from .profiles import RUNNER, normalize_plan_badge, provider_title, short_account_id
from .settings import load_settings


ALERTS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alert_deliveries (
    event_type text NOT NULL,
    scope_key text NOT NULL,
    last_sent_at bigint NOT NULL,
    last_status text NOT NULL DEFAULT 'ok',
    last_detail text NOT NULL DEFAULT '',
    claim_token text NOT NULL DEFAULT '',
    claim_expires_at bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (event_type, scope_key)
);
ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS claim_token text NOT NULL DEFAULT '';
ALTER TABLE alert_deliveries ADD COLUMN IF NOT EXISTS claim_expires_at bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS alert_deliveries_sent ON alert_deliveries(last_sent_at);
"""

ALERT_CHANNELS = {
    "webhook": "通用 Webhook（JSON POST）",
    "telegram": "Telegram Bot",
    "bark": "Bark（iOS 推送）",
    "ntfy": "ntfy",
    "wecom": "企业微信机器人（WeCom）",
    "feishu": "飞书机器人（Feishu）",
}

ALERT_EVENT_TYPES = {
    "account_error": ("alert_on_account_error", "账号新转入需重新登录或不可用"),
    "card_expiry": ("alert_on_card_expiry", "重置卡 / 限额重置 24h 内到期（未开自动兑换）"),
    "runner_offline": ("alert_on_runner_offline", "运行器心跳离线超过 5 分钟"),
    "price_sync_failed": ("alert_on_price_failure", "价表同步连续失败（>= 3 次）"),
    "global_reset_confirmed": ("alert_on_global_reset", "全球提前重置已确认"),
    "doctor_fail": ("alert_on_doctor_fail", "每日 doctor 自检出现 fail"),
}

DEFAULT_TIMEOUT_SECONDS = 10
ERROR_BACKOFF_SECONDS = 300
CLAIM_LEASE_SECONDS = 120
PERIODIC_ALERT_CHECK_SECONDS = 300
RUNNER_OFFLINE_THRESHOLD_SECONDS = 300
CARD_EXPIRY_HORIZON_SECONDS = 86400
PRICE_FAIL_THRESHOLD = 3
# Channels with a documented JSON reply whose business success field must be present.
STRICT_JSON_CHANNELS = frozenset({"wecom", "feishu", "telegram", "bark"})

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b")
_HEADER_LINE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]{0,63})\s*:\s*(.+)$")
_LEGACY_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}$", re.I)


class AlertTargetRejected(ValueError):
    """The alert URL or one of its resolved addresses violates the outbound destination policy."""


def periodic_alerts_active(cfg):
    """Whether periodic (runner-offline / card-expiry) alert checks need a scheduler wakeup."""
    if not isinstance(cfg, dict) or not cfg.get("alert_enabled"):
        return False
    return bool(cfg.get("alert_on_runner_offline", True) or cfg.get("alert_on_card_expiry", True))


def ensure_schema(db):
    db.execute(ALERTS_SCHEMA_SQL)


@contextmanager
def _savepoint_if_in_tx(db):
    """Wrap optional DB work in a PostgreSQL SAVEPOINT if the caller holds an open transaction."""
    info = getattr(db, "info", None)
    in_tx = getattr(info, "transaction_status", 0) == 2  # PQTRANS_INTRANS
    tx = getattr(db, "transaction", None)
    if in_tx and callable(tx):
        with tx():
            yield
    else:
        yield


def _load_settings_safe(db):
    if db is None:
        return load_settings(None)
    try:
        return load_settings(db)
    except Exception:
        return load_settings(None)


def _env_truthy(source, name):
    return str(source.get(name, "") or "").strip().lower() in ("1", "true", "yes", "on")


def alert_destination_policy(env=None):
    """Server-side outbound alert destination policy (never configurable from the web console).

    - `QR_ALERT_ALLOW_HTTP=1`: allow plain `http://` targets (default HTTPS only).
    - `QR_ALERT_ALLOW_PRIVATE=1`: allow RFC 1918 / ULA / CGNAT private networks (self-hosted ntfy/Bark).
    - `QR_ALERT_ALLOWED_HOSTS=host,.suffix,10.0.0.0/8`: explicit hosts, domain suffixes or CIDRs that
      may resolve to non-public addresses and may use `http://`.
    """
    source = os.environ if env is None else env
    hosts, suffixes, networks = set(), [], []
    for piece in str(source.get("QR_ALERT_ALLOWED_HOSTS", "") or "").split(","):
        item = piece.strip().lower().rstrip(".")
        if not item:
            continue
        if "/" in item:
            try:
                networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                continue
            continue
        if item.startswith("*."):
            suffixes.append(item[1:])
        elif item.startswith("."):
            suffixes.append(item)
        else:
            try:
                networks.append(ipaddress.ip_network(item.strip("[]"), strict=False))
            except ValueError:
                hosts.add(item)
    return {
        "allow_http": _env_truthy(source, "QR_ALERT_ALLOW_HTTP"),
        "allow_private": _env_truthy(source, "QR_ALERT_ALLOW_PRIVATE"),
        "hosts": frozenset(hosts),
        "suffixes": tuple(suffixes),
        "networks": tuple(networks),
    }


def _host_allowlisted(host, policy):
    name = str(host or "").strip("[]").lower().rstrip(".")
    if not name:
        return False
    if name in policy["hosts"] or any(name.endswith(sfx) for sfx in policy["suffixes"]):
        return True
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return False
    return any(ip in net for net in policy["networks"] if net.version == ip.version)


def _literal_ip(host):
    """Parse IP literals including legacy IPv4 shorthands (`127.1`, `0x7f.1`, `2130706433`) without DNS."""
    name = str(host or "").strip("[]")
    try:
        return ipaddress.ip_address(name)
    except ValueError:
        pass
    if _LEGACY_IPV4_RE.fullmatch(name):
        try:
            return ipaddress.ip_address(socket.inet_aton(name))
        except (OSError, ValueError):
            return None
    return None


def check_alert_ip(ip_value, policy, *, host=""):
    """Raise `AlertTargetRejected` unless the address is an allowed outbound alert destination."""
    ip = ipaddress.ip_address(str(ip_value).split("%", 1)[0].strip("[]"))
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_multicast:
        raise AlertTargetRejected(f"告警目标解析到不可用地址（{ip}）")
    if any(ip in net for net in policy["networks"] if net.version == ip.version):
        return ip
    if host and _host_allowlisted(host, policy):
        return ip
    if ip.is_loopback or ip.is_link_local:
        raise AlertTargetRejected(
            f"告警目标解析到回环或链路本地地址（{ip}）；如确需发送到本机服务，"
            "请在服务器环境变量 QR_ALERT_ALLOWED_HOSTS 中显式列出该主机或网段"
        )
    if not ip.is_global or ip.is_reserved:
        if policy["allow_private"] and ip.is_private and not ip.is_reserved:
            return ip
        if policy["allow_private"] and ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
            return ip
        raise AlertTargetRejected(
            f"告警目标解析到内网、保留或非公网地址（{ip}）；自建内网渠道请在服务器设置 "
            "QR_ALERT_ALLOW_PRIVATE=1 或 QR_ALERT_ALLOWED_HOSTS"
        )
    return ip


def validate_alert_url(raw_url, *, env=None):
    """Validate an alert URL against the outbound destination policy without any DNS lookups.

    Defaults: HTTPS only, no userinfo/fragment, no loopback/private/link-local/unspecified/
    multicast/reserved IP literals or `localhost`. Resolved addresses are re-checked at send time.
    """
    text = str(raw_url or "").strip()
    if not text:
        return ""
    if len(text) > 2048:
        raise ValueError("告警 Webhook URL 长度不能超过 2048 字符")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in text):
        raise ValueError("告警 Webhook URL 不能包含换行、空白或控制字符")
    parsed = urllib.parse.urlsplit(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("告警 URL 仅允许 https://（或显式放行的 http://）协议")
    if "@" in (parsed.netloc or "") or parsed.username is not None or parsed.password is not None:
        raise ValueError("告警 URL 不允许包含用户名或密码（userinfo），请改用 Secret / Token 字段")
    if "#" in text:
        raise ValueError("告警 URL 不允许包含 # 片段")
    host = parsed.hostname
    if not host or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in host):
        raise ValueError("告警 URL 必须包含有效主机名")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("告警 URL 端口格式无效") from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("告警 URL 端口必须在 1–65535 之间")
    policy = alert_destination_policy(env)
    allowlisted = _host_allowlisted(host, policy)
    if scheme == "http" and not (policy["allow_http"] or allowlisted):
        raise ValueError("告警 URL 默认仅允许 https://；如需明文 http，请在服务器设置 QR_ALERT_ALLOW_HTTP=1 或将主机加入 QR_ALERT_ALLOWED_HOSTS")
    lowered = host.lower().rstrip(".")
    if not allowlisted and (lowered == "localhost" or lowered.endswith(".localhost")):
        raise ValueError("告警 URL 默认不允许回环主机；如需发送到本机服务，请在 QR_ALERT_ALLOWED_HOSTS 中显式列出")
    literal = _literal_ip(host)
    if literal is not None:
        check_alert_ip(literal, policy, host=host)
    return text


def resolve_alert_addresses(url, *, env=None, resolver=None):
    """Resolve the URL host and check EVERY returned address; returns the vetted IP strings."""
    clean = validate_alert_url(url, env=env)
    if not clean:
        raise AlertTargetRejected("告警 URL 为空")
    parsed = urllib.parse.urlsplit(clean)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    policy = alert_destination_policy(env)
    literal = _literal_ip(host)
    if literal is not None:
        return [str(check_alert_ip(literal, policy, host=host))]
    lookup = resolver or socket.getaddrinfo
    try:
        infos = lookup(host, port, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise AlertTargetRejected(f"告警目标域名解析失败（{type(exc).__name__}）") from None
    vetted = []
    for info in infos or ():
        addr = info[4][0]
        ip = check_alert_ip(addr, policy, host=host)
        if str(ip) not in vetted:
            vetted.append(str(ip))
    if not vetted:
        raise AlertTargetRejected("告警目标域名未解析到任何地址")
    return vetted


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that dials only pre-vetted IPs while keeping the original Host header."""

    def __init__(self, host, *, pinned_ips=(), **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ips = tuple(pinned_ips)

    def _dial(self):
        last = None
        for ip in self._pinned_ips:
            try:
                return socket.create_connection((ip, self.port), self.timeout, self.source_address)
            except OSError as exc:
                last = exc
        raise last or OSError("no vetted alert address")

    def connect(self):
        self.sock = self._dial()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to pre-vetted IPs with SNI and certificate checks bound to the original host."""

    def __init__(self, host, *, pinned_ips=(), **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ips = tuple(pinned_ips)

    _dial = _PinnedHTTPConnection._dial

    def connect(self):
        raw = self._dial()
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ips):
        super().__init__()
        self._pinned_ips = tuple(pinned_ips)

    def http_open(self, req):
        return self.do_open(functools.partial(_PinnedHTTPConnection, pinned_ips=self._pinned_ips), req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ips):
        self._qr_context = ssl.create_default_context()
        super().__init__(context=self._qr_context)
        self._pinned_ips = tuple(pinned_ips)

    def https_open(self, req):
        return self.do_open(functools.partial(_PinnedHTTPSConnection, pinned_ips=self._pinned_ips), req,
                            context=self._qr_context)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: credentials/custom headers must not be replayed to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            fp.close()
        raise urllib.error.HTTPError(req.full_url, code, "alert redirect refused", headers, None)


def _open_alert_request(req, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Single outbound seam: vet all resolved IPs, dial only those IPs, refuse redirects and env proxies.

    `QR_ALERT_USE_PROXY=1` opts into environment proxies (the proxy then performs DNS resolution,
    so only the locally resolved addresses are checked).
    """
    vetted = resolve_alert_addresses(req.full_url)
    if _env_truthy(os.environ, "QR_ALERT_USE_PROXY"):
        opener = urllib.request.build_opener(_NoRedirectHandler())
    else:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirectHandler(),
            _PinnedHTTPHandler(vetted), _PinnedHTTPSHandler(vetted),
        )
    return opener.open(req, timeout=timeout)


def validate_alert_text_field(value, *, max_len=512, label="字段"):
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > max_len:
        raise ValueError(f"{label}长度不能超过 {max_len} 字符")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError(f"{label}不能包含换行或控制字符")
    return text


def mask_alert_url(raw_url):
    """Return a host-only masked summary without exposing path secrets, tokens, or query keys."""
    text = str(raw_url or "").strip()
    if not text:
        return ""
    try:
        parsed = urllib.parse.urlsplit(text)
        host = parsed.hostname or ""
        if not host:
            return "已配置（••••••）"
        host_disp = f"[{host}]" if ":" in host else host
        port_part = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme.lower()}://{host_disp}{port_part}/••••••"
    except ValueError:
        return "已配置（••••••）"


def mask_secret(raw_secret):
    return "已配置（••••••••）" if str(raw_secret or "").strip() else ""


def _redact_emails(text):
    def _repl(match):
        local = match.group(1)
        prefix = local[:1] if local else ""
        return f"{prefix}***@***"
    return _EMAIL_RE.sub(_repl, text)


def redact_alert_text(text, *, extra_secrets=()):
    """Scrub secrets, tokens, configured webhook URLs/keys, and any full email addresses."""
    out = redact_secrets("" if text is None else str(text))
    for secret in extra_secrets or ():
        s = str(secret or "").strip()
        if s and len(s) >= 4:
            out = out.replace(s, "[REDACTED]")
    out = _redact_emails(out)
    return out


def _public_id_prefix(value, keep=8):
    """Shorten internal account/card identifiers before they leave the server."""
    text = str(value or "")
    return text if len(text) <= keep else text[:keep] + "…"


def _account_prefix(name):
    return _public_id_prefix(short_account_id(name or ""))


def public_dedupe_key(event_type, scope_key):
    """Opaque, stable dedupe key for receivers; never reveals the internal scope (account/card IDs)."""
    raw = f"{event_type}\x00{scope_key}".encode("utf-8", errors="replace")
    return hashlib.sha256(b"qr-alert-dedupe:" + raw).hexdigest()[:16]


def safe_account_label(account, snap=None):
    """Privacy-safe account summary using provider, redacted label, plan badge, and short ID prefix."""
    acct = account if isinstance(account, dict) else {}
    snap_d = snap if isinstance(snap, dict) else {}
    prov = provider_title(acct.get("provider") or "")
    aid = _account_prefix(acct.get("name") or "")
    badge = normalize_plan_badge(acct.get("provider") or "", acct.get("plan_tag") or snap_d.get("plan"))
    raw_label = str(acct.get("label") or "").strip()
    clean_label = redact_alert_text(raw_label) if raw_label else ""
    parts = [prov]
    if clean_label:
        parts.append(clean_label)
    if badge:
        parts.append(badge)
    core = " · ".join(parts)
    return f"{core} [{aid}]" if aid else core


def _apply_auth_header(headers, secret):
    raw = str(secret or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\0")):
        return
    match = _HEADER_LINE_RE.fullmatch(raw)
    if match:
        hdr_name = match.group(1)
        hdr_val = match.group(2).strip()
        if hdr_name.lower() not in ("host", "content-length", "transfer-encoding"):
            headers[hdr_name] = hdr_val
            return
    low = raw.lower()
    if low.startswith(("bearer ", "basic ", "token ")):
        headers["Authorization"] = raw
    else:
        headers["Authorization"] = f"Bearer {raw}"


def _encode_header_value(text):
    clean = " ".join(str(text or "").split())[:200]
    try:
        clean.encode("ascii")
        return clean
    except UnicodeEncodeError:
        b64 = base64.b64encode(clean.encode("utf-8")).decode("ascii")
        return f"=?utf-8?b?{b64}?="


def build_channel_request(
    channel,
    url,
    *,
    secret="",
    chat_id="",
    event_type,
    severity="warning",
    title,
    message,
    scope_key="",
    now_ts=None,
    meta=None,
):
    """Build (endpoint_url, headers, body_bytes) for a supported alert channel preset."""
    chan = str(channel or "webhook").strip().lower()
    if chan not in ALERT_CHANNELS:
        raise ValueError(f"不支持的告警渠道：{chan}")
    ts = int(time.time()) if now_ts is None else int(now_ts)
    clean_url = validate_alert_url(url) if str(url or "").strip() else ""
    clean_secret = validate_alert_text_field(secret, max_len=512, label="Secret / Token")
    clean_chat = validate_alert_text_field(chat_id, max_len=128, label="Chat ID / Target")

    extra = (clean_url, clean_secret, clean_chat)
    safe_title = redact_alert_text(title, extra_secrets=extra)
    safe_msg = redact_alert_text(message, extra_secrets=extra)

    def scrub_field(value):
        if isinstance(value, str):
            return redact_alert_text(value, extra_secrets=extra)
        if isinstance(value, dict):
            return {scrub_field(str(k)): scrub_field(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [scrub_field(v) for v in value]
        return value

    safe_meta = scrub_field(redact_obj(meta or {}))
    headers = {
        "User-Agent": "quota-refresh-alerts/1.0",
        "Content-Type": "application/json; charset=utf-8",
    }

    if chan == "webhook":
        if not clean_url:
            raise ValueError("通用 Webhook 渠道必须填写有效的 http(s) Webhook URL")
        _apply_auth_header(headers, clean_secret)
        payload = {
            "source": "quota-refresh",
            "event": scrub_field(str(event_type)),
            "severity": scrub_field(str(severity)),
            "title": safe_title,
            "message": safe_msg,
            "dedupe_key": public_dedupe_key(event_type, scope_key),
            "timestamp": ts,
            "meta": safe_meta,
        }
        return clean_url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    if chan == "telegram":
        if not clean_chat:
            raise ValueError("Telegram 渠道必须填写 Chat ID")
        parsed = urllib.parse.urlsplit(clean_url or "https://api.telegram.org")
        path = parsed.path.rstrip("/")
        if path.lower().endswith("/sendmessage"):
            endpoint = clean_url
        elif re.search(r"/bot[^/]+$", path, re.I):
            endpoint = parsed._replace(path=path + "/sendMessage").geturl()
        elif clean_secret:
            if not re.fullmatch(r"[a-zA-Z0-9:_-]+", clean_secret):
                raise ValueError("Telegram Bot Token 含无效字符")
            endpoint = parsed._replace(path=path + f"/bot{clean_secret}/sendMessage").geturl()
        else:
            raise ValueError("Telegram 渠道需填写完整 Bot URL 或 Bot Token")
        endpoint = validate_alert_url(endpoint)
        payload = {
            "chat_id": clean_chat,
            "text": f"[Quota Refresh] {safe_title}\n\n{safe_msg}",
            "disable_web_page_preview": True,
        }
        return endpoint, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    if chan == "bark":
        if not clean_url:
            raise ValueError("Bark 渠道必须填写有效的 Bark 推送 URL")
        _apply_auth_header(headers, clean_secret)
        payload = {
            "title": safe_title,
            "body": safe_msg,
            "group": "quota-refresh",
        }
        if severity == "critical":
            payload["level"] = "timeSensitive"
        if clean_chat:
            payload["device_key"] = clean_chat
        return clean_url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    if chan == "ntfy":
        if not clean_url:
            raise ValueError("ntfy 渠道必须填写有效的 ntfy Topic URL")
        endpoint = clean_url
        parsed = urllib.parse.urlsplit(clean_url)
        if clean_chat and parsed.path in ("", "/"):
            endpoint = validate_alert_url(parsed._replace(path="/" + urllib.parse.quote(clean_chat, safe="")).geturl())
        headers = {
            "User-Agent": "quota-refresh-alerts/1.0",
            "Content-Type": "text/plain; charset=utf-8",
            "Title": _encode_header_value(safe_title),
            "Priority": "4" if severity == "critical" else ("3" if severity == "warning" else "2"),
            "Tags": "rotating_light" if severity == "critical" else ("warning" if severity == "warning" else "information_source"),
        }
        _apply_auth_header(headers, clean_secret)
        body = f"{safe_title}\n\n{safe_msg}".encode("utf-8")
        return endpoint, headers, body

    if chan == "wecom":
        if not clean_url:
            raise ValueError("企业微信渠道必须填写 Webhook URL")
        payload = {
            "msgtype": "markdown",
            "markdown": {"content": f"### {safe_title}\n{safe_msg}"},
        }
        return clean_url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    if chan == "feishu":
        if not clean_url:
            raise ValueError("飞书渠道必须填写 Webhook URL")
        payload = {
            "msgtype": "text",
            "content": {"text": f"{safe_title}\n{safe_msg}"},
        }
        if clean_secret:
            ts_str = str(ts)
            string_to_sign = f"{ts_str}\n{clean_secret}".encode("utf-8")
            sign = base64.b64encode(hmac.new(string_to_sign, b"", digestmod=hashlib.sha256).digest()).decode("ascii")
            payload["timestamp"] = ts_str
            payload["sign"] = sign
        return clean_url, headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

    raise ValueError(f"不支持的告警渠道：{chan}")


def _parse_reply_json(raw_reply):
    try:
        doc = json.loads((raw_reply or b"").decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _check_channel_reply(channel, raw_reply, extra_secrets=()):
    """Require the documented JSON business-success field for WeCom / Feishu / Telegram / Bark."""
    if channel not in STRICT_JSON_CHANNELS:
        return
    names = {"wecom": "企业微信", "feishu": "飞书", "telegram": "Telegram", "bark": "Bark"}
    doc = _parse_reply_json(raw_reply)
    if doc is None:
        raise RuntimeError(f"{names[channel]} 返回了非 JSON 响应（可能是登录页或代理错误页），无法确认发送成功")
    if channel == "wecom":
        if doc.get("errcode") != 0 or isinstance(doc.get("errcode"), bool):
            errmsg = redact_alert_text(doc.get("errmsg", ""), extra_secrets=extra_secrets)
            raise RuntimeError(f"企业微信返回错误 errcode={doc.get('errcode')} ({errmsg})")
    elif channel == "feishu":
        code = doc.get("code") if "code" in doc else doc.get("StatusCode")
        if code != 0 or isinstance(code, bool):
            msg = redact_alert_text(doc.get("msg") or doc.get("StatusMessage") or "", extra_secrets=extra_secrets)
            raise RuntimeError(f"飞书返回错误 code={code} ({msg})")
    elif channel == "telegram":
        if doc.get("ok") is not True:
            desc = redact_alert_text(doc.get("description", ""), extra_secrets=extra_secrets)
            raise RuntimeError(f"Telegram 返回错误：{desc or '缺少 ok=true'}")
    elif channel == "bark":
        if doc.get("code") != 200 or isinstance(doc.get("code"), bool):
            msg = redact_alert_text(doc.get("message", ""), extra_secrets=extra_secrets)
            raise RuntimeError(f"Bark 返回错误 code={doc.get('code')} ({msg})")


def _deliver_http(endpoint_url, headers, body, *, channel, timeout=DEFAULT_TIMEOUT_SECONDS, extra_secrets=()):
    req = urllib.request.Request(endpoint_url, data=body, headers=headers, method="POST")
    try:
        with _open_alert_request(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            if status is None and callable(getattr(resp, "getcode", None)):
                status = resp.getcode()
            status = int(status or 200)
            raw_reply = resp.read(8192) or b""
    except AlertTargetRejected as exc:
        raise RuntimeError(redact_alert_text(str(exc), extra_secrets=extra_secrets)) from None
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        try:
            exc.close()
        except Exception:
            pass
        if 300 <= code < 400:
            raise RuntimeError(
                f"告警目标返回重定向 HTTP {code}，已拒绝跟随（避免把凭据转发到其他地址）；请填写最终目标地址"
            ) from None
        raise RuntimeError(f"告警目标返回 HTTP {code}") from None
    except urllib.error.URLError as exc:
        reason = redact_alert_text(getattr(exc, "reason", exc), extra_secrets=extra_secrets)
        raise RuntimeError(f"告警网络请求失败：{reason}") from None
    except OSError as exc:
        reason = redact_alert_text(exc, extra_secrets=extra_secrets)
        raise RuntimeError(f"告警发送失败：{reason}") from None

    if 300 <= status < 400:
        raise RuntimeError(f"告警目标返回重定向 HTTP {status}，已拒绝跟随；请填写最终目标地址")
    if not 200 <= status < 300:
        raise RuntimeError(f"告警目标返回异常状态码 HTTP {status}")
    _check_channel_reply(channel, raw_reply, extra_secrets)
    return status


class AlertClaimError(RuntimeError):
    """No delivery is allowed without a durable claim."""


def claim_alert_delivery(db, event_type, scope_key, now_ts, cooldown_seconds, *, lease_seconds=CLAIM_LEASE_SECONDS):
    """Atomically claim the right to send one alert BEFORE any network I/O.

    Returns a claim token when this caller may send, `None` when another sender holds a live lease
    or the ok-cooldown / error-backoff window is still active.
    """
    if db is None:
        raise AlertClaimError("告警认领失败，数据库不可用")
    ts = int(now_ts)
    window_ok = max(1, int(cooldown_seconds))
    window_err = min(window_ok, ERROR_BACKOFF_SECONDS)
    token = secrets.token_hex(16)
    try:
        with _savepoint_if_in_tx(db):
            row = db.execute(
                """INSERT INTO alert_deliveries(event_type, scope_key, last_sent_at, last_status, last_detail,
                                                claim_token, claim_expires_at)
                   VALUES(%s, %s, %s, 'pending', '', %s, %s)
                   ON CONFLICT(event_type, scope_key) DO UPDATE SET
                   last_sent_at=EXCLUDED.last_sent_at, last_status='pending', last_detail='',
                   claim_token=EXCLUDED.claim_token, claim_expires_at=EXCLUDED.claim_expires_at
                   WHERE alert_deliveries.last_sent_at <= EXCLUDED.last_sent_at AND (
                       (alert_deliveries.last_status = 'pending' AND alert_deliveries.claim_expires_at <= %s)
                       OR (alert_deliveries.last_status = 'ok' AND alert_deliveries.last_sent_at <= %s)
                       OR (alert_deliveries.last_status NOT IN ('ok', 'pending') AND alert_deliveries.last_sent_at <= %s))
                   RETURNING claim_token""",
                (event_type, scope_key, ts, token, ts + int(lease_seconds), ts, ts - window_ok, ts - window_err),
            ).fetchone()
    except Exception as exc:
        raise AlertClaimError(f"告警认领失败，已停止本次发送 ({type(exc).__name__})") from exc
    if not row:
        return None
    got = row.get("claim_token") if isinstance(row, dict) else row[0]
    return token if got == token else None


def finish_alert_delivery(db, event_type, scope_key, token, status, detail=""):
    """Record the outcome ONLY if this caller still owns the claim (a slow sender never overwrites newer state)."""
    if db is None or not token:
        return False
    try:
        with _savepoint_if_in_tx(db):
            row = db.execute(
                """UPDATE alert_deliveries SET last_status=%s, last_detail=%s, claim_token='', claim_expires_at=0
                   WHERE event_type=%s AND scope_key=%s AND claim_token=%s RETURNING scope_key""",
                (status, redact_alert_text(detail)[:200], event_type, scope_key, token),
            ).fetchone()
    except Exception as exc:
        logging.warning("Failed to persist alert delivery record: %s", type(exc).__name__)
        return False
    return bool(row)


def notify_alert(
    db,
    event_type,
    scope_key,
    title,
    message,
    *,
    severity="warning",
    meta=None,
    now_ts=None,
    force=False,
    raise_on_error=False,
    settings=None,
):
    """Send an outbound alert with cooldown deduplication; never interrupts callers unless raise_on_error=True."""
    ts = int(time.time()) if now_ts is None else int(now_ts)
    cfg = settings if isinstance(settings, dict) else _load_settings_safe(db)
    if cfg.get("alert_target_invalid"):
        error = "保存的告警目标不符合当前策略，请重新配置渠道、地址和凭据"
        logging.error(error)
        if raise_on_error:
            raise ValueError(error)
        return {"sent": False, "reason": "invalid_target"}
    if not force:
        if not cfg.get("alert_enabled"):
            return {"sent": False, "reason": "disabled"}
        ev_info = ALERT_EVENT_TYPES.get(event_type)
        if ev_info and not cfg.get(ev_info[0], True):
            return {"sent": False, "reason": "event_disabled"}

    channel = str(cfg.get("alert_channel") or "webhook").strip().lower()
    url = str(cfg.get("alert_url") or "").strip()
    secret = str(cfg.get("alert_secret") or "").strip()
    chat_id = str(cfg.get("alert_chat_id") or "").strip()
    cooldown_sec = max(60, int(cfg.get("alert_cooldown_minutes", 60) or 60) * 60)
    scope = str(scope_key or event_type)[:160]

    # The claim UPSERT checks cooldown, lease and backoff in the same statement.
    if not force:
        try:
            claim = claim_alert_delivery(db, event_type, scope, ts, cooldown_sec)
        except AlertClaimError as exc:
            logging.error("%s", redact_secrets(exc))
            if raise_on_error:
                raise ValueError(str(exc)) from None
            return {"sent": False, "reason": "claim_failed"}
        if not claim:
            return {"sent": False, "reason": "cooldown", "event": event_type, "scope": scope}

    def _finish(status, detail):
        if not force:
            finish_alert_delivery(db, event_type, scope, claim, status, detail)

    try:
        endpoint, headers, body = build_channel_request(
            channel,
            url,
            secret=secret,
            chat_id=chat_id,
            event_type=event_type,
            severity=severity,
            title=title,
            message=message,
            scope_key=scope,
            now_ts=ts,
            meta=meta,
        )
        status_code = _deliver_http(
            endpoint, headers, body, channel=channel, extra_secrets=(url, secret, chat_id, endpoint)
        )
    except Exception as exc:
        safe_err = redact_alert_text(str(exc), extra_secrets=(url, secret, chat_id))
        logging.warning("Outbound alert failed (%s/%s): %s", redact_secrets(channel), redact_secrets(event_type), safe_err)
        _finish("error", f"{channel}:{safe_err}"[:200])
        if raise_on_error:
            raise ValueError(safe_err) from None
        return {"sent": False, "reason": "error", "error": safe_err}

    _finish("ok", f"{channel}:HTTP {status_code}")
    return {"sent": True, "channel": channel, "event": event_type, "scope": scope, "status_code": status_code}


def send_test_alert(db, *, actor="", now_ts=None):
    ts = int(time.time()) if now_ts is None else int(now_ts)
    cfg = _load_settings_safe(db)
    actor_disp = redact_alert_text(actor or "admin")
    return notify_alert(
        db,
        "test",
        f"test:{RUNNER}",
        "告警通道测试成功",
        f"这是一条来自 Quota Refresh（运行器 {RUNNER}）的测试告警，由管理员 {actor_disp} 触发。",
        severity="info",
        meta={"runner": RUNNER, "test": True},
        now_ts=ts,
        force=True,
        raise_on_error=True,
        settings=cfg,
    )


def notify_account_status_change(db, account, *, prev_status, new_status, error_text="", snap=None, now_ts=None):
    """Trigger Event 1 ONLY on a fresh transition into needs_login or unavailable."""
    if new_status not in ("needs_login", "unavailable") or prev_status == new_status:
        return {"sent": False, "reason": "no_transition"}
    label = safe_account_label(account, snap)
    status_cn = "需要重新登录" if new_status == "needs_login" else "账号不可用（已停重试）"
    safe_err = redact_alert_text(error_text)[:240]
    msg = f"账号 {label} 状态已变为「{status_cn}」。"
    if safe_err:
        msg += f"\n原因：{safe_err}"
    msg += "\n请打开管理台重新授权或排查订阅状态。"
    return notify_alert(
        db,
        "account_error",
        f"{account.get('name', '')}:{new_status}",
        f"账号{status_cn}：{label}",
        msg,
        severity="critical" if new_status == "unavailable" else "warning",
        meta={"account_prefix": _account_prefix(account.get("name", "")), "provider": account.get("provider", ""), "status": new_status},
        now_ts=now_ts,
    )


def check_expiring_cards_for_account(db, account, snap, *, now_ts=None, horizon_seconds=CARD_EXPIRY_HORIZON_SECONDS):
    """Trigger Event 2 when a Codex reset card or Claude limit-reset expires within 24h and auto-redeem is OFF."""
    if not isinstance(account, dict) or not isinstance(snap, dict):
        return []
    if account.get("redeem") or not account.get("enabled", True) or account.get("trashed_at") is not None:
        return []
    prov = account.get("provider") or ""
    if prov not in ("codex", "claude"):
        return []
    cfg = _load_settings_safe(db)
    if not cfg.get("alert_enabled") or not cfg.get("alert_on_card_expiry", True):
        return []
    ts = int(time.time()) if now_ts is None else int(now_ts)
    label = safe_account_label(account, snap)
    results = []
    for card in snap.get("cards") or ():
        if not isinstance(card, dict) or not card.get("id"):
            continue
        ctype = card.get("type")
        if prov == "codex" and (ctype != "codexRateLimits" or card.get("status") != "available"):
            continue
        if prov == "claude":
            uses = card.get("uses_left")
            if ctype != "claudeLimitReset" or card.get("status") != "available" or (isinstance(uses, int) and uses <= 0):
                continue
        exp = card.get("expires")
        if not (isinstance(exp, int) and not isinstance(exp, bool)):
            continue
        remaining = exp - ts
        if not (0 < remaining <= horizon_seconds):
            continue
        hours_left = max(1, int(round(remaining / 3600)))
        kind_cn = "Codex 重置卡" if prov == "codex" else "Claude 限额重置"
        cid_short = _public_id_prefix(card["id"])
        res = notify_alert(
            db,
            "card_expiry",
            f"{account.get('name', '')}:{card['id']}",
            f"{kind_cn}将于约 {hours_left} 小时内到期",
            f"账号 {label} 的{kind_cn}（{cid_short}）将在约 {hours_left} 小时后过期，且当前未开启自动兑换。\n"
            "如需避免作废，请打开管理台开启自动兑换或手动使用。",
            severity="warning",
            meta={"account_prefix": _account_prefix(account.get("name", "")), "provider": prov, "card_id": cid_short, "hours_left": hours_left},
            now_ts=ts,
            settings=cfg,
        )
        results.append(res)
        if res.get("reason") == "error":
            break
    return results


def check_runner_offline(db, *, now_ts=None, threshold_seconds=RUNNER_OFFLINE_THRESHOLD_SECONDS):
    """Trigger Event 3 when any registered runner heartbeat is older than 5 minutes (300s)."""
    cfg = _load_settings_safe(db)
    if not cfg.get("alert_enabled") or not cfg.get("alert_on_runner_offline", True):
        return []
    ts = int(time.time()) if now_ts is None else int(now_ts)
    try:
        with _savepoint_if_in_tx(db):
            rows = db.execute("SELECT name, last_seen FROM runners ORDER BY name").fetchall() or ()
    except Exception:
        return []
    results = []
    for row in rows:
        name = row.get("name") or ""
        last_seen = int(row.get("last_seen") or 0)
        age = ts - last_seen
        if name and age > threshold_seconds:
            mins = max(1, age // 60)
            res = notify_alert(
                db,
                "runner_offline",
                f"runner:{name}",
                f"运行器离线：{name}",
                f"运行器 {name} 已超过 {mins} 分钟（{age} 秒）未上报心跳。\n"
                "请检查服务器上的 quota-refresh-worker 服务状态与数据库连接。",
                severity="critical",
                meta={"runner": name, "offline_seconds": age},
                now_ts=ts,
                settings=cfg,
            )
            results.append(res)
            if res.get("reason") == "error":
                break
    return results


def notify_price_sync_failed(db, runner, failing_sources, *, now_ts=None, min_failures=PRICE_FAIL_THRESHOLD):
    """Trigger Event 4 when one or more price catalog sources fail consecutively >= 3 times."""
    if not isinstance(failing_sources, dict) or not failing_sources:
        return []
    cfg = _load_settings_safe(db)
    if not cfg.get("alert_enabled") or not cfg.get("alert_on_price_failure", True):
        return []
    ts = int(time.time()) if now_ts is None else int(now_ts)
    results = []
    for src_name, info in sorted(failing_sources.items()):
        fails = int((info or {}).get("fail_count") or 0)
        if fails < min_failures:
            continue
        err_name = redact_alert_text((info or {}).get("error") or "sync_error")[:120]
        res = notify_alert(
            db,
            "price_sync_failed",
            f"{runner}:{src_name}",
            f"价表同步连续失败：{src_name}",
            f"运行器 {runner} 的价表来源「{src_name}」已连续失败 {fails} 次（最近错误：{err_name}）。\n"
            "请检查服务器出站网络或上游价表页面变更。",
            severity="warning",
            meta={"runner": runner, "source": src_name, "fail_count": fails},
            now_ts=ts,
            settings=cfg,
        )
        results.append(res)
        if res.get("reason") == "error":
            break
    return results


def notify_global_reset_confirmed(db, provider, *, event_id=None, affected_accounts=0, now_ts=None):
    """Trigger Event 5 when a cross-account global early reset is confirmed."""
    ts = int(time.time()) if now_ts is None else int(now_ts)
    ptitle = provider_title(provider)
    scope = f"{provider}:{event_id}" if event_id is not None else f"{provider}:{ts // 3600}"
    return notify_alert(
        db,
        "global_reset_confirmed",
        scope,
        f"已确认 {ptitle} 全球提前重置",
        f"检测到 {ptitle} 跨账号/跨工作区提前额度重置已确认（已命中 {int(affected_accounts or 0)} 个账号），"
        "调度器正在按低耗比例退避自动追查其余账号并唤醒新周期。",
        severity="info",
        meta={"provider": provider, "event_id": event_id, "affected_accounts": int(affected_accounts or 0)},
        now_ts=ts,
    )


def notify_doctor_fail(db, report, *, now_ts=None):
    """Trigger Event 6 when doctor self-check reports one or more `fail` checks."""
    if not isinstance(report, dict):
        return {"sent": False, "reason": "invalid_report"}
    checks = [c for c in (report.get("checks") or ()) if isinstance(c, dict) and c.get("status") == "fail"]
    if not checks:
        return {"sent": False, "reason": "no_failures"}
    fail_ids = sorted(str(c.get("id") or "unknown") for c in checks)
    lines = []
    for c in checks[:8]:
        title = redact_alert_text(c.get("title") or c.get("id") or "")
        detail = redact_alert_text(c.get("detail") or "")[:160]
        hint = redact_alert_text(c.get("hint") or "")[:160]
        line = f"- {title}: {detail}"
        if hint:
            line += f"（建议：{hint}）"
        lines.append(line)
    return notify_alert(
        db,
        "doctor_fail",
        f"doctor:{RUNNER}:{','.join(fail_ids)}",
        f"每日自检发现 {len(checks)} 项失败（{RUNNER}）",
        "Quota Refresh 自检存在失败项：\n" + "\n".join(lines),
        severity="critical",
        meta={"runner": RUNNER, "failed_checks": fail_ids},
        now_ts=now_ts,
    )


def periodic_check_marker_key(runner):
    """`console_settings` key (outside `settings.DEFAULTS`, so never surfaced as a preference)."""
    return f"alert_periodic_check:{runner or RUNNER}"


def record_periodic_check(db, runner, now_ts):
    """Persist when this runner last ran periodic alert checks (monotonic, never moves backwards)."""
    if db is None:
        return
    try:
        from psycopg.types.json import Jsonb
        with _savepoint_if_in_tx(db):
            db.execute(
                """INSERT INTO console_settings(key, value, updated_at, updated_by) VALUES(%s, %s, %s, %s)
                   ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at
                   WHERE console_settings.updated_at <= EXCLUDED.updated_at""",
                (periodic_check_marker_key(runner), Jsonb(int(now_ts)), int(now_ts), "alerts"),
            )
    except Exception as exc:
        logging.warning("Failed to persist periodic alert marker: %s", type(exc).__name__)


def check_periodic_alerts(db, runner, *, now_ts=None):
    """Run lightweight periodic alert checks from the worker heartbeat (fail-isolated)."""
    cfg = _load_settings_safe(db)
    if not cfg.get("alert_enabled"):
        return []
    ts = int(time.time()) if now_ts is None else int(now_ts)
    if periodic_alerts_active(cfg):
        # Marker read by the idle sentinel (ALERT_DUE_SQL) to schedule the next low-frequency check.
        record_periodic_check(db, runner, ts)
    out = []
    had_error = False
    if cfg.get("alert_on_runner_offline", True):
        try:
            runner_res = check_runner_offline(db, now_ts=ts)
            out.extend(runner_res)
            had_error = any(r.get("reason") == "error" for r in runner_res)
        except Exception as exc:
            logging.warning("Periodic runner_offline alert check skipped: %s", type(exc).__name__)
    if cfg.get("alert_on_card_expiry", True) and not had_error:
        try:
            with _savepoint_if_in_tx(db):
                rows = db.execute(
                    """SELECT a.name, a.provider, a.label, a.plan_tag, a.enabled, a.redeem, a.trashed_at, s.data AS snap
                       FROM accounts a JOIN snapshots s ON s.id = a.last_snapshot
                       WHERE a.runner=%s AND a.enabled AND a.trashed_at IS NULL
                         AND NOT a.redeem AND a.provider IN ('codex', 'claude')""",
                    (runner,),
                ).fetchall() or ()
            for row in rows:
                card_res = check_expiring_cards_for_account(db, row, row.get("snap"), now_ts=ts)
                out.extend(card_res)
                if any(r.get("reason") == "error" for r in card_res):
                    break
        except Exception as exc:
            logging.warning("Periodic card_expiry alert check skipped: %s", type(exc).__name__)
    return out

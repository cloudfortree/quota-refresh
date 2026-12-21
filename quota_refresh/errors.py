"""Structured provider & renewal error classification across Codex, Antigravity, and Claude.

Separates permanent/subscription-level unavailability (which must immediately halt retries and
pending tasks) from re-authentication requirements, single-action model/card errors, and genuine
transient/rate-limit errors, while extracting safe HTTP status codes and upstream error codes.
"""
import json
import re
from urllib.parse import unquote

STOPPED_DUE_AT = 32_503_680_000  # 3000-01-01T00:00:00Z: halts automatic polling until manual action.
DEFAULT_MAX_RETRY_FAILURES = 12

_SAFE_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{2,64}$")
_HTTP_PATTERNS = (
    re.compile(r"\bfailed:\s*([45]\d\d)\b", re.I),
    re.compile(r"\bHTTP(?:/[0-9.]+)?\s+([45]\d\d)\b", re.I),
    re.compile(r'"(?:http_)?status"\s*:\s*([45]\d\d)\b', re.I),
    re.compile(r"\bstatus(?:_code)?\s*[=:]\s*([45]\d\d)\b", re.I),
)
_JSON_CODE_PATTERNS = (
    re.compile(r'"(?:error_)?code"\s*:\s*"([A-Za-z0-9_.-]{2,64})"'),
    re.compile(r'"reason"\s*:\s*"([A-Za-z0-9_.-]{2,64})"'),
    re.compile(r'"type"\s*:\s*"([A-Za-z0-9_.-]{2,64})"'),
)
_BRACKET_TAG_RE = re.compile(r"\[([^\[\]]{2,96})\]\s*$")
_GENERIC_JSON_TYPES = frozenset({
    "error", "errors", "invalid_request_error", "api_error", "http_error", "internal_error", "null",
})

_REDACTED = "[REDACTED]"
_REDACTED_DEPTH = "[REDACTED_DEPTH]"
_MAX_REDACT_DEPTH = 12
# Sensitive key names as word tuples: matched case-insensitively in snake_case, camelCase,
# kebab-case and UPPER_CASE forms (e.g. refresh_token / refreshToken / refresh-token / REFRESH_TOKEN).
_SENSITIVE_KEY_WORDS = (
    ("refresh", "token"), ("access", "token"), ("id", "token"), ("session", "token"),
    ("auth", "token"), ("bot", "token"), ("bootstrap", "token"),
    ("client", "secret"), ("totp", "secret"), ("alert", "secret"),
    ("setup", "key"), ("console", "key"), ("api", "key"), ("x", "console", "key"), ("private", "key"),
    ("ssl", "password"), ("oauth", "client", "secret"), ("device", "key"),
    ("password",), ("passwd",), ("passphrase",), ("secret",), ("ticket",),
)
# Backwards-compatible flat listing (snake_case canonical spellings).
_SENSITIVE_FIELD_NAMES = tuple("_".join(words) for words in _SENSITIVE_KEY_WORDS) + ("apikey", "x-console-key")
_SENSITIVE_NORMALIZED = frozenset("".join(words) for words in _SENSITIVE_KEY_WORDS)
_SENSITIVE_FIELD_SET = frozenset(_SENSITIVE_FIELD_NAMES)
_SENSITIVE_KEY_ALT = "|".join(
    r"[_-]?".join(re.escape(w) for w in words)
    for words in sorted(_SENSITIVE_KEY_WORDS, key=lambda ws: -len("".join(ws)))
)
# `code` is only treated as a secret when the value looks like an OAuth authorization code
# (long, mixed case/digits or slash) so upstream error codes like `invalid_grant` stay readable.
_AUTH_CODE_VALUE_RE = re.compile(r"(?=[^\s]*\d)(?=[^\s]*[A-Z/])[A-Za-z0-9._~/+=-]{20,}")

# key<sep>value where value may be double/single/escaped-quoted (possibly truncated / unclosed) or bare.
_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?P<key>" + _SENSITIVE_KEY_ALT + r"|code)"
    r"(?P<kq>\\?[\"'])?(?P<sep>\s*[=:]\s*)"
    r"(?P<val>\\\"(?:(?!\\\").)*(?:\\\")?"
    r"|\"(?:[^\"\\\r\n]|\\.)*\"?"
    r"|'(?:\\\\'|[^'\\\r\n]|\\.)*'?"
    r"|(?:\\[^\r\n]|[^\s\\&;,}\)\]'\"<>])+)"
)


def _kv_repl(match):
    key, val = match.group("key"), match.group("val")
    head = match.group(0)[: match.start("val") - match.start(0)]
    if val.startswith('\\"'):
        inner, open_q, close_q = val[2:], '\\"', ('\\"' if val.endswith('\\"') and len(val) >= 4 else "")
        inner = inner[:-2] if close_q else inner
    elif val[:1] in ('"', "'"):
        q = val[0]
        closed = len(val) >= 2 and val.endswith(q) and not val.endswith("\\" + q)
        inner, open_q, close_q = (val[1:-1] if closed else val[1:]), q, (q if closed else "")
    else:
        inner, open_q, close_q = val, "", ""
    if not inner or inner.startswith("[REDACTED"):
        return match.group(0)
    if key.lower() == "code" and not _AUTH_CODE_VALUE_RE.fullmatch(inner):
        return match.group(0)
    return f"{head}{open_q}{_REDACTED}{close_q}"


# Callback parameters are opaque even if short, lowercase or percent-encoded.
_CALLBACK_QUERY = re.compile(
    r"(?i)(?:[/_-](?:oauth2?)?callback|/oauth2?(?:/redirect)?|/redirect|/cb)/?\?(?:\\(?![\"'])|[^\s\"'<>\\])*"
)
_BARE_CALLBACK_QUERY = re.compile(
    r"(?i)(?<![A-Za-z0-9_./\-?&])(?:\?(?:\\(?![\"'])|[^\s\"'<>\\])+|\b(?:code|state|%63ode|%73tate)=(?:\\(?![\"'])|[^\s\"'<>\\])*&(?:\\(?![\"'])|[^\s\"'<>\\])+)"
)
_QUERY_PAIR = re.compile(r"([?&]|^)([^?&=#\s\"'<>\\]+)=((?:\\(?![\"'])|[^&#\s\"'<>\\])*)")
_SENSITIVE_QUERY_KEYS = frozenset({"key", "token", "sig", "signature", "accesskey"})
_OAUTH_CALLBACK_COMPANIONS = frozenset({"state", "scope", "authuser", "session_state", "hd", "prompt", "id_token", "access_token"})
_URL_QUERY_PARAM_RE = re.compile(r"([?&])([^?&=#\s\"'<>\\]+)=((?:\\(?![\"'])|[^&#\s\"'<>\\])+)")


def _scrub_callback(match):
    def scrub_pair(pair):
        if unquote(pair[2]).lower() in {"code", "state", "id_token", "access_token"}:
            return f"{pair[1]}{pair[2]}={_REDACTED}"
        return pair[0]
    return _QUERY_PAIR.sub(scrub_pair, match[0])


def _scrub_bare_callback(match):
    text = match[0]
    keys = {unquote(m[2]).lower() for m in _QUERY_PAIR.finditer(text)}
    if "code" not in keys or not (keys & _OAUTH_CALLBACK_COMPANIONS):
        return text
    return _scrub_callback(match)


def _scrub_sensitive_query_param(match):
    sep, raw_key, raw_val = match.group(1), match.group(2), match.group(3)
    if not raw_val or raw_val.startswith("[REDACTED"):
        return match.group(0)
    decoded_key = unquote(raw_key)
    norm = normalize_key_name(decoded_key)
    if norm in _SENSITIVE_QUERY_KEYS or is_sensitive_key(decoded_key, unquote(raw_val)):
        return f"{sep}{raw_key}={_REDACTED}"
    return match.group(0)


_SECRET_PATTERNS = (
    (_CALLBACK_QUERY, _scrub_callback),
    (_BARE_CALLBACK_QUERY, _scrub_bare_callback),
    # Sensitive URI query parameters (including values with commas or percent-encoding).
    (_URL_QUERY_PARAM_RE, _scrub_sensitive_query_param),
    # In libpq keyword form, punctuation is data. An escaped space (both raw `\ ` and
    # JSON-escaped `\\ `) does not end an unquoted value; stop cleanly before JSON quotes.
    (re.compile(r"(?i)(?<![a-z0-9_?&])((?:password|sslpassword|oauth_client_secret)\s*=\s*)"
                r"(?![\"'\s]|\\\"|\[REDACTED\])(?:\\\\[ ']|\\(?![\"\r\n])[^\r\n]|[^\s\\\"'])+"), r"\1" + _REDACTED),
    # HTTP Authorization / custom console headers and auth cookies.
    (re.compile(r"(?i)(Authorization(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?(?:Bearer|Basic|Token)\s+)[^\s\"',;}{]+"), r"\1" + _REDACTED),
    (re.compile(r"(?i)(\bX-Console-Key\s*[:=]\s*)[^\s\"',;}{&]+"), r"\1" + _REDACTED),
    (re.compile(r"(?i)((?:__Host-qr_session|qr_admin_\d+|qr_full_\d+)\s*=\s*)[^\s;,\"']+"), r"\1" + _REDACTED),
    # Connection-string / URL userinfo passwords: postgresql://user:pass@host/db, https://u:p@host.
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]*:)[^\s@/\"'<>]+(@)"), r"\1" + _REDACTED + r"\2"),
    # otpauth://totp/...?secret=BASE32 TOTP provisioning URIs.
    (re.compile(r"(?i)(otpauth://[^\s\"'<>]*?[?&]secret=)[^&\s\"'<>#]+"), r"\1" + _REDACTED),
    # Webhook query keys (WeCom `?key=`, generic `?token=` / `?sig=`).
    (re.compile(r"(?i)([?&](?:key|token|sig|signature|access_key)=)[^&\s\"'<>#]+"), r"\1" + _REDACTED),
    # Telegram bot token embedded in URL paths or text.
    (re.compile(r"(?<![A-Za-z0-9])(bot)?\d{6,12}:[A-Za-z0-9_-]{30,}"), r"\1" + _REDACTED),
    # Google OAuth client secrets.
    (re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{8,}"), _REDACTED),
    # SSH single-use tickets (`<exp>.<nonce>.<mac>`).
    (re.compile(r"(?<![A-Za-z0-9.])[0-9]{9,12}\.[A-Za-z0-9_-]{8,48}\.[0-9a-f]{32}(?![A-Za-z0-9])"), _REDACTED),
    # Sensitive key=value / key: value / "key": "value" / 'key': 'value' pairs (any key spelling).
    (_KV_RE, _kv_repl),
    # Standalone Bearer token values.
    (re.compile(r"(?i)(\bBearer\s+)(?!\[REDACTED)[A-Za-z0-9._~+/=-]{8,}"), r"\1" + _REDACTED),
    # Vendor / OAuth / JWT token formats.
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{8,}"), _REDACTED),
    (re.compile(r"\bsk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{16,}"), _REDACTED),
    (re.compile(r"\bya29\.[A-Za-z0-9._-]{10,}"), _REDACTED),
    (re.compile(r"(?<![A-Za-z0-9_])1//[A-Za-z0-9._-]{10,}"), _REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?"), _REDACTED),
    # Internal wrapped TOTP / pending TOTP / bootstrap tokens.
    (re.compile(r"\bv1:[0-9a-f]{32}:[0-9a-f]+:[0-9a-f]{32}\b"), _REDACTED),
    (re.compile(r"\bp1\.[0-9a-f]{32}\.[A-Za-z0-9_-]+\.[0-9a-f]{32}\b"), _REDACTED),
    (re.compile(r"\bbt1\.[0-9]{1,12}\.[A-Za-z0-9_-]{12,48}\.[0-9a-f]{32}\b"), _REDACTED),
)


def redact_secrets(text):
    """Scrub tokens, JWTs, OAuth secrets, DSN/URI passwords and auth headers from arbitrary text."""
    if text is None:
        return ""
    out = str(text)
    if not out:
        return out
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def normalize_key_name(key):
    """Fold snake/camel/kebab/upper-case key spellings to one comparable form."""
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def is_sensitive_key(key, value=None):
    """Whether a structured field name carries credential material."""
    if not isinstance(key, str):
        return False
    norm = normalize_key_name(key)
    if norm in {"authorization", "proxyauthorization"}:
        return True
    if norm in _SENSITIVE_NORMALIZED or norm.endswith(("password", "passphrase", "secret", "refreshtoken", "accesstoken")):
        return True
    if norm == "code":
        return isinstance(value, str) and bool(_AUTH_CODE_VALUE_RE.fullmatch(value.strip()))
    return False


def redact_obj(value, _depth=0):
    """Recursively scrub secrets in nested JSON-like structures (e.g. `actions.evidence`).

    Structures nested deeper than 12 levels are replaced by a placeholder instead of being
    passed through unscrubbed.
    """
    if _depth > _MAX_REDACT_DEPTH:
        return _REDACTED_DEPTH
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        cleaned = {}
        for k, v in value.items():
            if is_sensitive_key(k, v) and v not in (None, ""):
                cleaned[k] = _REDACTED
            else:
                cleaned[k] = redact_obj(v, _depth + 1)
        return cleaned
    if isinstance(value, list):
        return [redact_obj(item, _depth + 1) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_obj(item, _depth + 1) for item in value)
    if isinstance(value, (bytes, bytearray)):
        return redact_secrets(bytes(value).decode("utf-8", errors="replace"))
    return value

# Ordered catalog exposed to both backend scheduler and console UI (filter / reference table / badges).
ERROR_CATALOG = {
    "workspace_deactivated": {
        "title": "工作区已停用 / 解散",
        "en": "workspace deactivated",
        "severity": "terminal",
        "tone": "err",
        "retryable": False,
        "codes": ("deactivated_workspace", "workspace_deactivated", "organization_disabled", "org_disabled", "team_deactivated"),
        "advice": "所属 Team / Enterprise 工作区已停用或解散，已自动停止重试；建议移入回收站或移除。",
    },
    "subscription_expired": {
        "title": "订阅到期 / 欠费停用",
        "en": "subscription expired or unpaid",
        "severity": "terminal",
        "tone": "err",
        "retryable": False,
        "codes": ("HTTP_402", "payment_required", "subscription_expired", "no_active_subscription", "delinquent", "past_due", "billing_hard_limit"),
        "advice": "账号订阅已到期、欠费或未生效（如 HTTP 402），已自动停止重试；续费后可手动检查恢复，否则建议移入回收站。",
    },
    "member_removed": {
        "title": "已被移出团队 / 席位收回",
        "en": "workspace membership revoked",
        "severity": "terminal",
        "tone": "err",
        "retryable": False,
        "codes": ("member_removed", "not_a_member", "removed_from_organization", "seat_revoked", "unauthorized_organization", "license_revoked"),
        "advice": "当前账号已被管理员移出工作区或收回订阅席位，已自动停止重试；建议移入回收站或重置绑定。",
    },
    "account_suspended": {
        "title": "账号封禁 / 违规停用",
        "en": "account suspended or disabled",
        "severity": "terminal",
        "tone": "err",
        "retryable": False,
        "codes": ("account_deactivated", "account_suspended", "account_banned", "user_banned", "terms_of_service", "organization_suspended"),
        "advice": "账号或组织已被官方封禁或停用，已自动停止全部任务与重试；建议移入回收站。",
    },
    "access_forbidden": {
        "title": "访问权限被拒（HTTP 403）",
        "en": "subscription access forbidden",
        "severity": "terminal",
        "tone": "err",
        "retryable": False,
        "codes": ("HTTP_403", "permission_denied", "access_denied", "project_not_permitted", "consumer_disabled_by_policy"),
        "advice": "服务端拒绝该账号访问订阅接口（组织策略限制或无权限），已停止自动重试；请核查权限或移入回收站。",
    },
    "unsupported_credential": {
        "title": "凭据类型无订阅额度",
        "en": "credential lacks subscription quota",
        "severity": "terminal",
        "tone": "err",
        "retryable": False,
        "codes": ("api_key_unsupported", "setup_token_scope_missing", "missing_profile_scope"),
        "advice": "API Key 或仅推理权限令牌（setup-token）没有订阅额度窗口，请改用标准网页 OAuth 重新登录。",
    },
    "circuit_open": {
        "title": "连续失败达上限 · 自动熔断",
        "en": "consecutive failures circuit breaker",
        "severity": "terminal",
        "tone": "err",
        "retryable": False,
        "codes": ("circuit_breaker",),
        "advice": "连续采集失败次数达到上限，已自动停止重试；排查后可点击「立即检查」重新核验或移入回收站。",
    },
    "auth_expired": {
        "title": "登录失效 / 令牌过期或撤销",
        "en": "subscription login required",
        "severity": "auth",
        "tone": "warn",
        "retryable": False,
        "codes": ("HTTP_401", "invalid_grant", "token_expired", "token_revoked", "refresh_token_reused", "unauthenticated"),
        "advice": "OAuth 刷新令牌已失效或被轮换，已暂停自动重试；重新网页授权或导入最新凭据即可恢复。",
    },
    "identity_mismatch": {
        "title": "账号或工作区身份变更",
        "en": "identity or workspace changed",
        "severity": "auth",
        "tone": "warn",
        "retryable": False,
        "codes": ("identity_mismatch", "missing_user_identity"),
        "advice": "当前登录态与原绑定用户/工作区不一致，已暂停自动重试；请在详情页确认重新绑定或换回原账号。",
    },
    "invalid_model": {
        "title": "唤醒模型不可用 / 已下线",
        "en": "invalid model selection",
        "severity": "action",
        "tone": "warn",
        "retryable": False,
        "codes": ("invalid_model", "model_not_found", "model_deprecated", "model_access_denied"),
        "advice": "指定的唤醒模型已下线、名称无效或当前套餐无权使用；请将额度池模型改回「自动（组内最低成本）」。",
    },
    "reset_not_usable": {
        "title": "重置卡 / 限额重置暂不可用",
        "en": "reset credit not usable",
        "severity": "action",
        "tone": "info",
        "retryable": False,
        "codes": ("not_limited", "cooldown", "noCredit", "nothingToReset", "already_used", "ineligible"),
        "advice": "尚未触及对应限额、处于冷却期或卡片已用完，无需人工干预。",
    },
    "rate_limited": {
        "title": "接口请求限流（HTTP 429）",
        "en": "provider rate limit",
        "severity": "transient",
        "tone": "amber",
        "retryable": True,
        "codes": ("HTTP_429", "rate_limit_exceeded", "too_many_requests"),
        "advice": "触发厂商接口频率限制，调度器会按 Retry-After / 指数退避自动重试。",
    },
    "upstream_transient": {
        "title": "网络波动 / 上游临时错误",
        "en": "transient upstream or network error",
        "severity": "transient",
        "tone": "amber",
        "retryable": True,
        "codes": ("HTTP_500", "HTTP_502", "HTTP_503", "HTTP_504", "timeout", "network_error", "rpc_closed"),
        "advice": "网络超时或厂商服务端临时波动，调度器将按退避间隔自动重试。",
    },
}


def _raw_text(raw):
    if isinstance(raw, dict):
        try:
            return json.dumps(raw, ensure_ascii=False)
        except (TypeError, ValueError):
            return str(raw)
    return str(raw or "")


def extract_http_status(text):
    for pat in _HTTP_PATTERNS:
        m = pat.search(text or "")
        if m:
            code = int(m.group(1))
            if 400 <= code <= 599:
                return code
    # Standalone 3-digit token only for well-known auth/rate codes when unambiguous.
    m = re.search(r"(?<![0-9.])(401|402|403|429|502|503|504)(?![0-9.])", text or "")
    return int(m.group(1)) if m else None


def extract_upstream_code(text):
    for pat in _JSON_CODE_PATTERNS:
        for match in pat.finditer(text or ""):
            cand = match.group(1).strip()
            if _SAFE_CODE_RE.fullmatch(cand) and cand.lower() not in _GENERIC_JSON_TYPES:
                return cand
    return None


def _strip_operation_noise(text, operation=""):
    cleaned = text or ""
    if operation:
        cleaned = cleaned.replace(operation, " ")
    # Codex wraps every /wham/usage failure with "failed to fetch codex rate limits:",
    # which must never be confused with an upstream HTTP 429 rate-limit response.
    cleaned = re.sub(r"failed to fetch [a-z0-9_-]+ rate limits\s*:", " ", cleaned, flags=re.I)
    cleaned = re.sub(r"account/rateLimits/[A-Za-z0-9_/-]+", " ", cleaned, flags=re.I)
    cleaned = re.sub(r"reset_rate_limits", " ", cleaned, flags=re.I)
    return cleaned


def _format_tag(http_status=None, code=None):
    parts = []
    if http_status:
        parts.append(f"HTTP {http_status}")
    if code and code.upper() != f"HTTP_{http_status}":
        parts.append(code)
    return " · ".join(parts)


def detect_error_category(raw_message, operation="", *, http_status=None, upstream_code=None):
    """Classify raw client/HTTP error text into (category, http_status, error_code)."""
    raw = _raw_text(raw_message)
    status = http_status or extract_http_status(raw)
    code = upstream_code or extract_upstream_code(raw)
    cleaned = _strip_operation_noise(raw, operation).lower()
    code_low = (code or "").lower()

    if "[circuit_breaker]" in cleaned or code_low == "circuit_breaker":
        return "circuit_open", status, code or "circuit_breaker"

    # 1. Explicit workspace deactivation / dissolution.
    if code_low in ("deactivated_workspace", "workspace_deactivated", "organization_disabled", "org_disabled", "team_deactivated", "workspace_deleted", "workspace_suspended") or any(
        x in cleaned for x in (
            "deactivated_workspace", "workspace_deactivated", "workspace is deactivated",
            "workspace has been deactivated", "organization is disabled", "organization has been disabled",
            "team workspace is inactive", "workspace was deleted", "workspace_suspended",
        )
    ):
        return "workspace_deactivated", status, code or "deactivated_workspace"

    # 2. Membership / seat removal.
    if code_low in ("member_removed", "not_a_member", "removed_from_organization", "seat_revoked", "seat_unassigned", "unauthorized_organization", "license_revoked") or any(
        x in cleaned for x in (
            "removed from workspace", "removed from the workspace", "removed from organization",
            "no longer a member", "not a member of", "seat has been revoked", "seat unassigned",
            "license revoked", "can_access_with_session\":false", "can_access_with_session: false",
        )
    ):
        return "member_removed", status, code or "member_removed"

    # 3. Account suspension / ban / ToS block.
    if code_low in ("account_deactivated", "account_suspended", "account_banned", "user_banned", "terms_of_service", "tos_violation", "organization_suspended", "disabled_account") or any(
        x in cleaned for x in (
            "account_deactivated", "account is deactivated", "account has been deactivated",
            "account_suspended", "account has been suspended", "account is suspended",
            "blocked due to a terms of service violation", "terms of service violation",
            "user_banned", "account is disabled", "organization_suspended",
        )
    ):
        return "account_suspended", status, code or "account_suspended"

    # 4. Subscription expired / billing / HTTP 402 Payment Required.
    if status == 402 or code_low in (
        "payment_required", "subscription_expired", "subscription_inactive", "subscription_canceled",
        "subscription_cancelled", "no_active_subscription", "delinquent", "past_due",
        "billing_hard_limit", "billing_not_active", "billing_disabled", "plan_expired",
    ) or any(
        x in cleaned for x in (
            "402 payment required", "payment required", "subscription expired", "subscription has expired",
            "subscription canceled", "subscription cancelled", "no active subscription",
            "subscription is inactive", "delinquent", "billing hard limit", "billing disabled",
            "plan has expired",
        )
    ):
        return "subscription_expired", status or (402 if "payment required" in cleaned else None), code or ("HTTP_402" if status == 402 else "subscription_expired")

    # 5. Unsupported credential types (API key / inference-only setup-token).
    if code_low in ("unsupported_credential", "api_key_unsupported", "setup_token_scope_missing", "missing_profile_scope") or "credential lacks subscription quota" in cleaned or (
        any(x in cleaned for x in ("setup-token", "user:profile", "api key"))
        and any(x in cleaned for x in ("cannot", "unsupported", "权限", "没有订阅", "lacks"))
    ):
        return "unsupported_credential", status, code or "unsupported_credential"

    # 6. Authentication / expired or revoked token.
    if status == 401 or code_low in ("auth_expired", "http_401", "invalid_grant", "token_expired", "token_revoked", "refresh_token_reused", "unauthenticated", "invalid_token") or any(
        x in cleaned for x in (
            "not logged in", "not signed in", "unauthenticated", "unauthorized", "token expired",
            "authentication required", "sign in to", "login required", "subscription login required",
            "invalid_grant", "refresh_token", "invalid oauth", "credentials missing",
            "credentials unreadable", "credentials incomplete",
        )
    ):
        return "auth_expired", status, code or (f"HTTP_{status}" if status else "auth_expired")

    # 7. Invalid / retired / unauthorized wake model (check before generic HTTP 403 so a
    # single-model access denial only fails over that model instead of disabling the account).
    if code_low in ("invalid_model", "model_not_found", "model_deprecated", "model_access_denied") or (
        "model" in cleaned and any(
            x in cleaned for x in ("invalid", "not recognized", "unknown", "does not exist", "not found", "unsupported", "deprecated", "retired", "access")
        )
    ):
        return "invalid_model", status, code or "invalid_model"

    # 8. Explicit forbidden / policy block (HTTP 403 after ruling out auth/deactivation/model errors).
    if status == 403 or code_low in ("access_forbidden", "http_403", "permission_denied", "access_denied", "project_not_permitted", "consumer_disabled_by_policy") or any(
        x in cleaned for x in (
            "not permitted by administrator policy", "consumer account sign-in is disabled by administrator policy",
            "permission_denied", "access_denied", "403 forbidden", "subscription access forbidden",
        )
    ):
        return "access_forbidden", status or 403, code or (f"HTTP_{status}" if status else "access_forbidden")

    # 9. Genuine HTTP 429 / rate limit (only after operation prefixes were stripped!).
    if status == 429 or code_low in ("rate_limit_exceeded", "too_many_requests", "rate_limited", "resource_exhausted") or any(
        x in cleaned for x in ("too many requests", "rate limit", "rate_limit", "provider rate limit", "quota exceeded", "resource_exhausted")
    ):
        return "rate_limited", status, code or ("HTTP_429" if status == 429 else "rate_limited")

    # 10. Default transient / network / upstream error.
    if not code:
        if "timed out" in cleaned or "timeout" in cleaned:
            code = "timeout"
        elif "network error" in cleaned or "connection" in cleaned:
            code = "network_error"
        elif "rpc" in cleaned:
            code = "rpc_closed"
        elif status:
            code = f"HTTP_{status}"
    return "upstream_transient", status, code


def build_classified_error(raw_message, operation="", *, http_status=None, upstream_code=None):
    """Build the right ProviderError subclass (`LoginRequired` / `AccountUnavailable` / `ProviderError`)."""
    from .quota import AccountUnavailable, LoginRequired, ProviderError

    cat, status, code = detect_error_category(raw_message, operation, http_status=http_status, upstream_code=upstream_code)
    meta = ERROR_CATALOG[cat]
    tag = _format_tag(status, code)
    prefix = f"{operation}: " if operation else ""
    base = meta["en"]
    if cat == "upstream_transient" and not status and not code:
        base = "native client error"
    text = redact_secrets(f"{prefix}{base}" + (f" [{tag}]" if tag else ""))

    if cat == "auth_expired":
        exc = LoginRequired(text)
    elif meta["severity"] == "terminal":
        exc = AccountUnavailable(text, category=cat, error_code=code, http_status=status)
    else:
        exc = ProviderError(text)
    exc.category = cat
    exc.error_code = code
    exc.http_status = status
    return exc


def describe_error(error_text, *, account_status=None, action_outcome=None):
    """Turn a persisted `accounts.error` or `actions.outcome` into structured UI display metadata."""
    if action_outcome in ("invalid_model",):
        cat, status, code = "invalid_model", None, "invalid_model"
    elif action_outcome in ("not_limited", "cooldown", "noCredit", "nothingToReset", "already_used", "ineligible", "unavailable"):
        cat, status, code = "reset_not_usable", None, action_outcome
    elif account_status == "identity_mismatch" and not error_text:
        cat, status, code = "identity_mismatch", None, "identity_mismatch"
    elif account_status == "needs_login" and not error_text:
        cat, status, code = "auth_expired", None, "auth_expired"
    elif not error_text:
        return None
    else:
        tag_match = _BRACKET_TAG_RE.search(error_text)
        explicit_code = None
        if tag_match:
            for part in (p.strip() for p in tag_match.group(1).split("·")):
                if not part.upper().startswith("HTTP ") and _SAFE_CODE_RE.fullmatch(part):
                    explicit_code = part
        if account_status == "identity_mismatch":
            cat, status, code = "identity_mismatch", extract_http_status(error_text), explicit_code or "identity_mismatch"
        else:
            cat, status, code = detect_error_category(error_text, upstream_code=explicit_code)
            if account_status == "needs_login" and cat == "upstream_transient":
                cat = "auth_expired"
    meta = ERROR_CATALOG[cat]
    return {
        "category": cat,
        "title": meta["title"],
        "severity": meta["severity"],
        "tone": meta["tone"],
        "retryable": meta["retryable"],
        "http_status": status,
        "code": code or (meta["codes"][0] if meta["codes"] else cat),
        "tag": _format_tag(status, code) or (meta["codes"][0] if meta["codes"] else cat),
        "advice": meta["advice"],
        "raw": redact_secrets(str(error_text or "")),
    }

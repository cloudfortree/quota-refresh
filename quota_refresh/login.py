import base64
import logging
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows test compatibility
    fcntl = None
    import msvcrt

from . import profiles
from .db import connect, notify_wakeup, one
from .errors import redact_secrets
from .profiles import RUNNER, Profile
from .providers import Antigravity, Codex, no_redirect_open
from .quota import IdentityChanged, LoginRequired, ProviderError, verified_identity
from . import claude as claude_api


import json
CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
CODEX_ISSUER = "https://auth.openai.com"
ALLOWED_CODEX_PROVENANCE = frozenset({(CODEX_ISSUER, CODEX_CLIENT_ID)})
CODEX_TOKEN_URL = "https://auth.openai.com/oauth/token"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_OAUTH_UA = "vscode/1.X.X (Antigravity/4.3.0)"
GOOGLE_OAUTH_SETUP_HINT = (
    "未配置 Google OAuth 客户端凭据：请在服务器环境中设置 QR_GOOGLE_CLIENT_ID 与 "
    "QR_GOOGLE_CLIENT_SECRET_FILE（0600 权限的密钥文件，或使用 QR_GOOGLE_CLIENT_SECRET），"
    "或改用客户端脚本 `antigravity-login`（在服务器终端执行 `quota-refresh login`，经官方 agy CLI 登录）。"
)


class GoogleOAuthNotConfigured(ValueError):
    """Raised when a Google OAuth exchange/refresh is needed but no client credentials are configured."""


def _read_client_secret_file(path_text):
    path = Path(os.path.expanduser(str(path_text).strip()))
    try:
        with path.open("r", encoding="utf-8") as handle:
            value = handle.read(4096)
    except OSError as error:
        raise GoogleOAuthNotConfigured(
            f"无法读取 QR_GOOGLE_CLIENT_SECRET_FILE（{type(error).__name__}）；" + GOOGLE_OAUTH_SETUP_HINT
        ) from None
    return value.strip()


def google_oauth_client_config(env=None):
    """Return `(client_id, client_secret)` from deployer configuration.

    Reads `QR_GOOGLE_CLIENT_ID` plus `QR_GOOGLE_CLIENT_SECRET_FILE` (preferred) or
    `QR_GOOGLE_CLIENT_SECRET`. Raises `GoogleOAuthNotConfigured` (a `ValueError`) with an
    actionable hint when the client is not configured.
    """
    source = os.environ if env is None else env
    client_id = str(source.get("QR_GOOGLE_CLIENT_ID") or "").strip()
    secret_file = str(source.get("QR_GOOGLE_CLIENT_SECRET_FILE") or "").strip()
    client_secret = _read_client_secret_file(secret_file) if secret_file else str(source.get("QR_GOOGLE_CLIENT_SECRET") or "").strip()
    if not client_id or not client_secret:
        raise GoogleOAuthNotConfigured(GOOGLE_OAUTH_SETUP_HINT)
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in client_id + client_secret):
        raise GoogleOAuthNotConfigured("Google OAuth 客户端凭据包含空白或控制字符；" + GOOGLE_OAUTH_SETUP_HINT)
    return client_id, client_secret


def google_oauth_configured(env=None):
    """Whether inline Google OAuth (web login / refresh_token import) is available."""
    try:
        google_oauth_client_config(env)
    except ValueError:
        return False
    return True


class Busy(Exception):
    pass


@contextmanager
def exclusive(profile):
    with (profile.home / ".lock").open("a+", encoding="utf-8") as fd:
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise Busy("Profile is in use, retry shortly") from error
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        else:  # pragma: no cover - Windows test compatibility
            try:
                fd.seek(0)
                msvcrt.locking(fd.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise Busy("Profile is in use, retry shortly") from error
            try:
                yield
            finally:
                try:
                    fd.seek(0)
                    msvcrt.locking(fd.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass


def _write_secret_file(path, content):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(temp, flags, 0o600)
    data = content if isinstance(content, bytes) else content.encode("utf-8")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
        temp.replace(path)
    finally:
        if temp.exists():
            temp.unlink(missing_ok=True)


def _pick_str(mapping, *keys):
    if not isinstance(mapping, dict):
        return ""
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _mask_email(value):
    text = (value or "").strip()
    if "@" not in text:
        return (text[:4] + "***") if len(text) > 4 else (text or "unknown")
    local, _, domain = text.partition("@")
    if len(local) <= 2:
        masked_local = (local[:1] or "*") + "***"
    else:
        masked_local = local[:2] + "***" + local[-1:]
    return f"{masked_local}@{domain}"


def _jwt_claims(token):
    parts = (token or "").split(".")
    if len(parts) != 3:
        return {}
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (ValueError, UnicodeDecodeError):
        return {}


def _jwt_account_id(token):
    claims = _jwt_claims(token)
    auth_claim = claims.get("https://api.openai.com/auth")
    if isinstance(auth_claim, dict):
        acct = auth_claim.get("chatgpt_account_id")
        if isinstance(acct, str) and acct.strip():
            return acct.strip()
    return None


def _candidate_fields(item):
    if not isinstance(item, dict):
        return "", "", ""
    tokens = item.get("tokens") if isinstance(item.get("tokens"), dict) else {}
    id_claims = _jwt_claims(_pick_str(tokens, "id_token", "idToken") or _pick_str(item, "id_token", "idToken"))
    auth_claim = id_claims.get("https://api.openai.com/auth") if isinstance(id_claims.get("https://api.openai.com/auth"), dict) else {}
    email = _pick_str(item, "email", "user_email", "account_email") or _pick_str(id_claims, "email")
    workspace = (
        _pick_str(item, "workspace_name", "workspaceName", "account_id", "accountId", "chatgpt_account_id")
        or _pick_str(tokens, "account_id", "accountId")
        or _pick_str(auth_claim, "chatgpt_account_id")
    )
    plan = _pick_str(item, "plan_type", "planType", "plan", "subscription_tier") or _pick_str(auth_claim, "chatgpt_plan_type")
    return email, workspace, plan


def _describe_candidate(item, index):
    email, workspace, plan = _candidate_fields(item)
    parts = [f"#{index}"]
    if email:
        parts.append(_mask_email(email))
    if plan:
        parts.append(plan)
    if workspace:
        ws_short = workspace if len(workspace) <= 12 else f"{workspace[:6]}…{workspace[-4:]}"
        parts.append(ws_short)
    return " ".join(parts)


def _select_from_list(items, select, *, allow_multi=True):
    if not items or not all(isinstance(x, dict) for x in items):
        raise ValueError("Credential JSON array must contain account objects")
    if not allow_multi and len(items) > 1:
        raise ValueError("网页面板仅接受单账号凭据；多账号导出请使用「批量导入」，或在本机运行 quota-refresh.ps1 / quota-refresh.sh import-auth 筛选裁剪后再上传")
    query = (select or "").strip()
    if not query:
        if len(items) == 1:
            return items[0]
        summary = ", ".join(_describe_candidate(x, i + 1) for i, x in enumerate(items[:15]))
        raise ValueError(f"多账号 JSON 含 {len(items)} 个账号，请指定筛选条件（如 #1 或邮箱子串）：{summary}")
    if query.startswith("#") or query.isdigit():
        idx_text = query.lstrip("#")
        if not idx_text.isdigit():
            raise ValueError(f"无效的账号序号 '{query}'")
        idx = int(idx_text)
        if 1 <= idx <= len(items):
            return items[idx - 1]
        summary = ", ".join(_describe_candidate(x, i + 1) for i, x in enumerate(items[:15]))
        raise ValueError(f"账号序号 {query} 超出范围（共 {len(items)} 个账号）：{summary}")
    needle = query.casefold()
    matches = []
    for item in items:
        email, workspace, plan = _candidate_fields(item)
        haystacks = [email, workspace, plan, _pick_str(item, "id", "name", "label")]
        if any(needle in h.casefold() for h in haystacks if h):
            matches.append(item)
    if len(matches) == 1:
        return matches[0]
    summary = ", ".join(_describe_candidate(x, i + 1) for i, x in enumerate(items[:15]))
    if not matches:
        raise ValueError(f"未匹配到筛选条件 '{query}'。可选账号：{summary}")
    raise ValueError(f"筛选条件 '{query}' 匹配到 {len(matches)} 个账号，请缩小范围（如 #序号）：{summary}")


def _unwrap_single_object(raw, select="", *, allow_multi=True):
    text = (raw or "").lstrip("\ufeff").strip()
    if not text:
        raise ValueError("Credential input is empty")
    if text.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except ValueError as error:
            raise ValueError("Credential JSON is malformed") from error
        if isinstance(parsed, dict):
            accts = parsed.get("accounts")
            if isinstance(accts, list):
                parsed = accts
            elif isinstance(accts, dict):
                parsed = [v for v in accts.values() if isinstance(v, dict)]
        if isinstance(parsed, list):
            return _select_from_list(parsed, select, allow_multi=allow_multi), text
        if not isinstance(parsed, dict):
            raise ValueError("Credential JSON must be an object")
        if select and select.strip():
            return _select_from_list([parsed], select, allow_multi=allow_multi), text
        return parsed, text
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in '{}[]":,' for ch in text):
        raise ValueError("Standalone refresh_token must be a single token string without whitespace or JSON delimiters")
    return None, text


def _post_token_request(url, payload, headers, *, form_encoded=False):
    if form_encoded:
        body = urllib.parse.urlencode(payload).encode("utf-8")
        req_headers = {"Content-Type": "application/x-www-form-urlencoded", **headers}
    else:
        body = json.dumps(payload).encode("utf-8")
        req_headers = {"Content-Type": "application/json", "Accept": "application/json", **headers}
    request = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    try:
        with no_redirect_open(request, timeout=25) as response:
            data = json.loads(response.read(524288).decode("utf-8"))
    except urllib.error.HTTPError as error:
        error.close()
        raise ProviderError(f"OAuth token refresh rejected (HTTP {error.code})") from None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as error:
        raise ProviderError(f"OAuth token refresh failed ({type(error).__name__})") from None
    if not isinstance(data, dict):
        raise ProviderError("OAuth token endpoint returned unexpected payload")
    return data


def _detect_credential_vendors(obj, refresh="", _depth=0):
    """Identify explicit vendor signatures present in a credential JSON object."""
    vendors = set()
    rt = str(refresh or "")
    if rt.startswith("1//"):
        vendors.add("antigravity")
    if rt.startswith("sk-ant-"):
        vendors.add("claude")
    mode = _pick_str(obj, "auth_mode", "authMode").lower()
    if mode in ("chatgpt", "codex"):
        vendors.add("codex")
    if isinstance(obj.get("tokens"), dict):
        vendors.add("codex")
    tokens = obj.get("tokens") if isinstance(obj.get("tokens"), dict) else {}
    for prov_container in (obj, tokens):
        prov = prov_container.get("oauth_provenance")
        if isinstance(prov, dict):
            iss = _pick_str(prov, "issuer").lower()
            cid = _pick_str(prov, "client_id")
            if "openai.com" in iss or "chatgpt.com" in iss or (iss or cid):
                vendors.add("codex")
    if any(_pick_str(obj, k) for k in ("chatgpt_account_id", "chatgptAccountId", "OPENAI_API_KEY", "openai_api_key")):
        vendors.add("codex")
    nested_tok = obj.get("token") if isinstance(obj.get("token"), dict) else {}
    claude_oauth = obj.get("claudeAiOauth") if isinstance(obj.get("claudeAiOauth"), dict) else {}
    for sub_rt in (
        _pick_str(tokens, "refresh_token", "refreshToken"),
        _pick_str(nested_tok, "refresh_token", "refreshToken"),
        _pick_str(claude_oauth, "refreshToken", "refresh_token"),
    ):
        if sub_rt.startswith("1//"):
            vendors.add("antigravity")
        elif sub_rt.startswith("sk-ant-"):
            vendors.add("claude")
    jwt_is_google = False
    for candidate_jwt in (
        _pick_str(obj, "id_token", "idToken"),
        _pick_str(tokens, "id_token", "idToken"),
        _pick_str(nested_tok, "id_token", "idToken"),
    ):
        if candidate_jwt and candidate_jwt.count(".") == 2:
            iss = _pick_str(_jwt_claims(candidate_jwt), "iss").lower()
            if "openai.com" in iss or "chatgpt.com" in iss:
                vendors.add("codex")
            elif "accounts.google.com" in iss:
                vendors.add("antigravity")
                jwt_is_google = True
    if _pick_str(obj, "account_id", "accountId") and _pick_str(obj, "id_token", "idToken") and not jwt_is_google and not rt.startswith("1//"):
        vendors.add("codex")
    if isinstance(obj.get("claudeAiOauth"), dict) or _pick_str(obj, "subscriptionType", "rateLimitTier"):
        vendors.add("claude")
    auth_method = _pick_str(obj, "auth_method", "authMethod").lower()
    if (auth_method in ("consumer", "google", "antigravity", "workspace")
            or _pick_str(obj, "id_token_email")
            or (nested_tok and (_pick_str(nested_tok, "expiry") or _is_positive_expiry_ts(nested_tok.get("expiry_timestamp"))))):
        vendors.add("antigravity")
    if _depth < 4:
        for sub in (tokens, nested_tok, claude_oauth):
            if sub:
                vendors |= _detect_credential_vendors(
                    sub, refresh=_pick_str(sub, "refresh_token", "refreshToken"), _depth=_depth + 1,
                )
    return vendors


def _is_positive_expiry_ts(val):
    if isinstance(val, bool) or val is None:
        return False
    if isinstance(val, (int, float)):
        return val > 0 and val == val and val != float("inf")
    if isinstance(val, str):
        s = val.strip()
        return s.isascii() and s.isdigit() and int(s) > 0
    return False


_VENDOR_LABELS = {"codex": "Codex", "antigravity": "Antigravity", "claude": "Claude"}


def validate_provider_credential_shape(provider, *, token="", obj=None, refresh="", prefix=""):
    """Reject cross-vendor tokens, API keys, and short-lived setup tokens before any vendor exchange."""
    if token:
        if token.startswith("1//") and provider != "antigravity":
            raise ValueError(f"{prefix}是 Google refresh_token，请切换到 Antigravity 导入")
        if token.startswith("sk-ant-") and provider != "claude":
            raise ValueError(f"{prefix}是 Anthropic 令牌，请切换到 Claude 导入")
        if provider == "claude" and token.startswith(("sk-ant-oat", "sk-ant-api")):
            raise ValueError(f"{prefix}是 setup-token / API Key，没有读取订阅额度所需的权限")
        if token.startswith(("sk-", "at-")) and not (provider == "claude" and token.startswith("sk-ant-ort")):
            raise ValueError(f"{prefix}是 API Key / 短期令牌，无法用于订阅额度调度")
    if isinstance(obj, dict):
        rt = str(refresh or "")
        if rt.startswith(("sk-", "at-")) and not (provider == "claude" and rt.startswith("sk-ant-ort")):
            if rt.startswith("sk-ant-") and provider != "claude":
                raise ValueError(f"{prefix}是 Claude 凭据，请切换到 Claude 导入")
            raise ValueError(f"{prefix}是 API Key / 短期令牌，无法用于订阅额度调度")
        vendors = _detect_credential_vendors(obj, refresh=rt)
        if len(vendors) > 1:
            names = " / ".join(_VENDOR_LABELS.get(v, v) for v in sorted(vendors))
            raise ValueError(f"{prefix}凭据包含相互冲突的多个厂商特征（{names}），已拒绝导入")
        if vendors and vendors != {provider}:
            actual = next(iter(vendors))
            label = _VENDOR_LABELS.get(actual, actual)
            raise ValueError(f"{prefix}是 {label} 凭据，请切换到 {label} 导入")


def _sanitize_codex_provenance(provenance):
    if provenance is None:
        return None
    if not isinstance(provenance, dict):
        raise ValueError("Codex oauth_provenance must be a JSON object")
    raw_issuer = _pick_str(provenance, "issuer")
    raw_cid = _pick_str(provenance, "client_id")
    if not raw_issuer and not raw_cid:
        if any(k in provenance for k in ("issuer", "client_id")):
            raise ValueError("Codex oauth_provenance must contain both issuer and client_id")
        return None
    if not raw_issuer or not raw_cid:
        raise ValueError("Codex oauth_provenance is incomplete; both issuer and client_id are required")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_issuer):
        raise ValueError("Codex oauth_provenance.issuer contains invalid characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in '{}[]":,' for ch in raw_cid):
        raise ValueError("Codex oauth_provenance.client_id contains invalid characters")
    parsed = urllib.parse.urlsplit(raw_issuer.rstrip("/"))
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.port not in (None, 443) or parsed.query or parsed.fragment or parsed.path not in ("", "/")):
        raise ValueError("Codex oauth_provenance.issuer is not a permitted official endpoint")
    norm_issuer = f"https://{parsed.hostname.lower()}"
    if (norm_issuer, raw_cid) not in ALLOWED_CODEX_PROVENANCE:
        raise ValueError("Codex oauth_provenance issuer/client_id combination is not allowlisted")
    return {"issuer": norm_issuer, "client_id": raw_cid}


def _resolve_codex_token_endpoint(provenance):
    if isinstance(provenance, dict):
        issuer = _pick_str(provenance, "issuer")
        if issuer:
            parsed = urllib.parse.urlsplit(issuer.rstrip("/"))
            if (parsed.scheme == "https" and parsed.hostname == "auth.openai.com"
                    and not parsed.username and not parsed.password and parsed.port in (None, 443)
                    and not parsed.query and not parsed.fragment and parsed.path in ("", "/")):
                return CODEX_TOKEN_URL
    return CODEX_TOKEN_URL


def _validate_outer_wrapper(provider, raw):
    text = (raw or "").lstrip("\ufeff").strip()
    if not text.startswith("{"):
        return
    try:
        outer = json.loads(text)
    except ValueError:
        return
    if isinstance(outer, dict) and isinstance(outer.get("accounts"), (list, dict)):
        validate_provider_credential_shape(
            provider,
            obj={k: v for k, v in outer.items() if k != "accounts"},
            refresh=_pick_str(outer, "refresh_token", "refreshToken"),
        )


def _build_codex_auth_json(raw, select="", *, allow_multi=True):
    _validate_outer_wrapper("codex", raw)
    obj, text = _unwrap_single_object(raw, select=select, allow_multi=allow_multi)
    provenance = None
    if obj is None:
        validate_provider_credential_shape("codex", token=text)
        refresh_token, access_token, id_token, account_id = text, "", "", None
    else:
        mode = _pick_str(obj, "auth_mode", "authMode").lower()
        if mode == "apikey" or (_pick_str(obj, "OPENAI_API_KEY", "openai_api_key") and not isinstance(obj.get("tokens"), dict)):
            raise ValueError("API key credentials do not have subscription rate-limit windows; use ChatGPT OAuth credentials")
        if _pick_str(obj, "personal_access_token", "personalAccessToken"):
            raise ValueError("Short-lived personal access tokens lack a refresh_token for unattended renewal")
        tokens = obj.get("tokens") if isinstance(obj.get("tokens"), dict) else {}
        raw_prov = tokens.get("oauth_provenance") if isinstance(tokens.get("oauth_provenance"), dict) else (
            obj.get("oauth_provenance") if isinstance(obj.get("oauth_provenance"), dict) else None
        )
        provenance = _sanitize_codex_provenance(raw_prov)
        refresh_token = _pick_str(tokens, "refresh_token", "refreshToken") or _pick_str(obj, "refresh_token", "refreshToken")
        access_token = _pick_str(tokens, "access_token", "accessToken") or _pick_str(obj, "access_token", "accessToken")
        id_token = _pick_str(tokens, "id_token", "idToken") or _pick_str(obj, "id_token", "idToken")
        account_id = (
            _pick_str(tokens, "account_id", "accountId")
            or _pick_str(obj, "account_id", "accountId", "chatgpt_account_id", "chatgptAccountId")
            or None
        )
    if not refresh_token:
        raise ValueError("Codex credential must include a non-empty refresh_token for unattended renewal")
    if obj is not None:
        validate_provider_credential_shape("codex", obj=obj, refresh=refresh_token)
    if not access_token or not id_token:
        client_id = _pick_str(provenance, "client_id") or CODEX_CLIENT_ID
        token_url = _resolve_codex_token_endpoint(provenance)
        refreshed = _post_token_request(
            token_url,
            {"client_id": client_id, "grant_type": "refresh_token", "refresh_token": refresh_token},
            {"User-Agent": "Codex Desktop/1.0", "originator": "Codex Desktop"},
        )
        access_token = _pick_str(refreshed, "access_token") or access_token
        id_token = _pick_str(refreshed, "id_token") or id_token
        refresh_token = _pick_str(refreshed, "refresh_token") or refresh_token
    if not access_token:
        raise ProviderError("Refreshed Codex token response did not include an access_token")
    if not id_token or id_token.count(".") != 2:
        raise ProviderError("Codex auth.json requires a valid OIDC id_token JWT; sign in via browser OAuth or import complete auth.json")
    resolved_account = account_id or _jwt_account_id(access_token) or _jwt_account_id(id_token)
    token_block = {
        "id_token": id_token,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "account_id": resolved_account,
    }
    if provenance:
        token_block["oauth_provenance"] = provenance
    doc = {
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": None,
        "tokens": token_block,
        "last_refresh": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return json.dumps(doc, indent=2) + "\n"


def _build_antigravity_token_json(raw, select="", *, allow_multi=True):
    _validate_outer_wrapper("antigravity", raw)
    obj, text = _unwrap_single_object(raw, select=select, allow_multi=allow_multi)
    id_token_email = ""
    if obj is None:
        validate_provider_credential_shape("antigravity", token=text)
        refresh_token, access_token, expiry, id_token, auth_method = text, "", "", None, "consumer"
    else:
        nested = obj.get("token") if isinstance(obj.get("token"), dict) else {}
        refresh_token = _pick_str(nested, "refresh_token", "refreshToken") or _pick_str(obj, "refresh_token", "refreshToken")
        access_token = _pick_str(nested, "access_token", "accessToken") or _pick_str(obj, "access_token", "accessToken")
        expiry = _pick_str(nested, "expiry")
        id_token = _pick_str(obj, "id_token", "idToken") or _pick_str(nested, "id_token", "idToken") or None
        id_token_email = _pick_str(obj, "id_token_email", "email")
        auth_method = _pick_str(obj, "auth_method", "authMethod") or "consumer"
        if not expiry and isinstance(nested.get("expiry_timestamp") or obj.get("expiry_timestamp"), (int, float)):
            ts = int(nested.get("expiry_timestamp") or obj.get("expiry_timestamp"))
            if ts > 0:
                expiry = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        if not expiry and isinstance(nested.get("expires_in") or obj.get("expires_in"), (int, float)):
            exp_in = int(nested.get("expires_in") or obj.get("expires_in"))
            if exp_in > 0:
                expiry = (datetime.now(timezone.utc) + timedelta(seconds=max(60, exp_in))).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if not refresh_token:
        raise ValueError("Antigravity credential must include a non-empty Google refresh_token")
    if obj is not None:
        validate_provider_credential_shape("antigravity", obj=obj, refresh=refresh_token)
    try:
        parsed_expiry = datetime.fromisoformat(expiry.replace("Z", "+00:00")) if expiry else None
        valid_expiry = parsed_expiry is not None and parsed_expiry.tzinfo is not None and parsed_expiry > datetime.now(timezone.utc)
    except ValueError:
        valid_expiry = False
    if not access_token or not valid_expiry:
        try:
            google_client_id, google_client_secret = google_oauth_client_config()
        except GoogleOAuthNotConfigured as error:
            raise ProviderError(
                "该 Antigravity 凭据缺少有效未过期的 access_token，需要用 refresh_token 刷新；" + str(error)
            ) from None
        refreshed = _post_token_request(
            GOOGLE_TOKEN_URL,
            {
                "client_id": google_client_id,
                "client_secret": google_client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
            {"User-Agent": GOOGLE_OAUTH_UA},
            form_encoded=True,
        )
        access_token = _pick_str(refreshed, "access_token")
        refresh_token = _pick_str(refreshed, "refresh_token") or refresh_token
        id_token = _pick_str(refreshed, "id_token") or id_token
        expires_in = int(refreshed.get("expires_in") or 3600)
        expiry = (datetime.now(timezone.utc) + timedelta(seconds=max(60, expires_in))).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if not access_token:
        raise ProviderError("Refreshed Antigravity token response did not include an access_token")
    payload = {
        "token": {
            "access_token": access_token,
            "token_type": "Bearer",
            "refresh_token": refresh_token,
            "expiry": expiry,
        },
        "auth_method": auth_method,
    }
    if id_token:
        payload["id_token"] = id_token
        if not id_token_email:
            id_token_email = _pick_str(_jwt_claims(id_token), "email")
    if id_token_email:
        payload["id_token_email"] = id_token_email
    return json.dumps(payload)


def _build_claude_oauth(raw, select="", *, allow_multi=True):
    """Accept `.credentials.json`, Cockpit exports or a bare refresh token; always refresh once to verify."""
    text = (raw or "").lstrip("\ufeff").strip()
    if text.startswith("sk-ant-oat"):
        raise ValueError("这是 claude setup-token 生成的仅推理令牌，没有读取额度所需的 user:profile 权限；请使用网页 OAuth 或导入 ~/.claude/.credentials.json")
    if text.startswith("sk-ant-api"):
        raise ValueError("Anthropic API Key 按用量计费，没有订阅额度窗口，无法用于额度调度")
    if text[:1] in ("{", "["):
        _validate_outer_wrapper("claude", raw)
        try:
            parsed = json.loads(text)
        except ValueError as error:
            raise ValueError("Credential JSON is malformed") from error
        outer_obj = parsed if isinstance(parsed, dict) else None
        if isinstance(parsed, dict) and isinstance(parsed.get("claudeAiOauth"), dict) and not isinstance(parsed.get("accounts"), (list, dict)):
            parsed = parsed["claudeAiOauth"]
        obj, _ = _unwrap_single_object(json.dumps(parsed), select=select, allow_multi=allow_multi)
        raw_entry = obj if isinstance(obj, dict) else None
        if isinstance(obj, dict) and isinstance(obj.get("claudeAiOauth"), dict):
            obj = obj["claudeAiOauth"]
        nested = obj.get("token") if isinstance(obj.get("token"), dict) else {}
        refresh = (_pick_str(obj, "refreshToken", "refresh_token") or _pick_str(nested, "refresh_token", "refreshToken"))
        if outer_obj is not None:
            outer_refresh = _pick_str(outer_obj, "refresh_token", "refreshToken")
            validate_provider_credential_shape("claude", obj=outer_obj, refresh=outer_refresh)
        if raw_entry is not None and raw_entry is not outer_obj:
            validate_provider_credential_shape("claude", obj=raw_entry, refresh=refresh)
        validate_provider_credential_shape("claude", obj=obj, refresh=refresh)
        previous = {k: obj[k] for k in ("subscriptionType", "rateLimitTier") if isinstance(obj.get(k), str)}
    else:
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in '{}[]":,' for ch in text):
            raise ValueError("Standalone refresh_token must be a single token string")
        validate_provider_credential_shape("claude", token=text)
        refresh, previous = text, {}
    if not refresh:
        raise ValueError("Claude 凭据必须包含 refresh_token（claudeAiOauth.refreshToken）才能无人值守续期")
    previous["refreshToken"] = refresh
    try:
        return claude_api.refresh_tokens(previous)
    except LoginRequired as error:
        raise ProviderError("Claude refresh_token 已失效或被撤销，请重新登录") from error


def activate_verified(profile, provider, generation, snapshot, *, db=None, guard=None):
    """Commit verified snapshot, ready status, scheduler wake, and active generation atomically."""
    from psycopg.types.json import Jsonb
    from .catalog import attach_prices
    from .db import now as db_now, snapshot_summary_fields, strip_superseded_models
    from .profiles import canonical_account_id, is_pending_account_id

    who = None
    email = (snapshot.get("email") or "") if isinstance(snapshot, dict) else ""
    with (connect() if db is None else nullcontext(db)) as conn, ExitStack() as activation:
        with conn.transaction():
            row = one(conn, """SELECT * FROM accounts
                      WHERE name=%s AND provider=%s AND runner=%s FOR UPDATE""", (profile.account, provider, RUNNER))
            if row is None:
                raise ProviderError("该账号已移除或已不属于当前运行器")
            if guard is not None:
                activation.enter_context(guard)
            pinned = row.get("identity") or {}
            try:
                who = verified_identity(provider, snapshot, pinned, strict_identity=True)
            except IdentityChanged as error:
                raise IdentityChanged(f"{error}。原凭据已保留，如需更换请先执行「重置身份绑定」（rebind）。") from None

            det_id = canonical_account_id(provider, who, email) if is_pending_account_id(profile.account, provider) else None
            duplicate_target = None
            if det_id and det_id != profile.account:
                existing = one(conn, "SELECT name FROM accounts WHERE name=%s", (det_id,))
                if existing:
                    duplicate_target = det_id
            if not duplicate_target and provider == "codex" and isinstance(who, dict) and who.get("user"):
                conflict = one(
                    conn,
                    """SELECT name FROM accounts WHERE provider='codex' AND name<>%s
                       AND identity->>'user'=%s AND COALESCE(identity->>'workspace','')=%s LIMIT 1""",
                    (profile.account, str(who["user"]), str(who.get("workspace") or "")),
                )
                if conflict:
                    if is_pending_account_id(profile.account, provider):
                        duplicate_target = conflict["name"]
                    else:
                        raise IdentityChanged(f"该 Codex 账号/工作区已绑定到另一槽位 {conflict['name']}，请直接在该槽位重新授权。")

            if not duplicate_target and row.get("trashed_at") is not None:
                raise ProviderError("回收站中的账号无法直接激活，请先从回收站恢复")
            if isinstance(snapshot, dict) and not duplicate_target:
                snap_copy = dict(snapshot)
                book = one(conn, "SELECT * FROM price_catalogs WHERE runner=%s", (RUNNER,))
                if book is not None:
                    attach_prices(provider, snap_copy, book)
                at = db_now()
                from .db import snapshot_probe_summary, transition_account_generation
                from .quota import analyze_snapshot_transition, snapshot_observed_at
                if not snap_copy.get("window_obs"):
                    _, init_obs, _ = analyze_snapshot_transition({}, snap_copy, at, at, provider=provider)
                    if init_obs:
                        snap_copy["window_obs"] = init_obs
                old_sid = row.get("last_snapshot")
                inserted = one(
                    conn,
                    """INSERT INTO snapshots(account,generation,at,reason,data)
                       VALUES(%s,%s,%s,'login',%s) RETURNING id""",
                    (profile.account, generation, at, Jsonb(snap_copy)),
                )
                sid = inserted["id"] if inserted else old_sid
                transition_account_generation(
                    conn, profile.account, provider, row.get("generation"), generation, pinned=pinned, who=who,
                )
                plan_tag, prio, min_reset, probe_reset = snapshot_probe_summary(
                    provider, snap_copy, at,
                    targets=row.get("targets"), wake=row.get("wake", True), redeem=row.get("redeem", False),
                    observed_at=snapshot_observed_at(snap_copy, at),
                )
                conn.execute(
                    """UPDATE accounts SET generation=%s,identity=%s,plan_tag=%s,probe_priority=%s,min_reset_at=%s,probe_reset_at=%s,
                       last_snapshot=COALESCE(%s, last_snapshot),last_seen=%s,
                       status='ready',error=NULL,failures=0,due_at=0 WHERE name=%s""",
                    (generation, Jsonb(who), plan_tag, prio, min_reset, probe_reset, sid, at, profile.account),
                )
                if old_sid is not None and old_sid != sid:
                    strip_superseded_models(conn, old_sid)
            else:
                conn.execute(
                    """UPDATE accounts SET generation=%s,status='ready',error=NULL,failures=0,due_at=0 WHERE name=%s""",
                    (generation, profile.account),
                )
            notify_wakeup(conn)
            # Roll the marker back on a failed commit before releasing the profile lock.
            activation.enter_context(profile.activating(generation))
    return who, email


def _reconcile_after_activation(name, provider, who, email, *, db=None, snapshot=None):
    from .db import reconcile_account_identity_key
    from .profiles import is_pending_account_id
    if not is_pending_account_id(name, provider) or not who:
        return name
    try:
        with (connect() if db is None else nullcontext(db)) as conn:
            return reconcile_account_identity_key(
                conn, name, explicit_identity=who, explicit_email=email, explicit_snapshot=snapshot,
            )
    except Exception as err:
        logging.warning("Identity reconciliation failed for %s: %s", name, redact_secrets(err))
        return name


def import_auth(name, provider, raw, *, select="", allow_multi=True, db=None, guard=None, external_import=True):
    if provider not in ("codex", "antigravity", "claude"):
        raise ValueError("Unknown provider")
    os.umask(0o077)
    profile = Profile(name)
    who, email, snapshot = None, "", None
    with exclusive(profile):
        session = uuid.uuid4()
        if provider == "codex":
            rendered = _build_codex_auth_json(raw, select=select, allow_multi=allow_multi)
            candidate = Profile(name, codex_session=session)
            generation = f"codex:{session}"
        elif provider == "claude":
            oauth = raw if isinstance(raw, dict) else _build_claude_oauth(raw, select=select, allow_multi=allow_multi)
            candidate = Profile(name, claude_session=session)
            generation = f"claude:{session}"
        else:
            rendered = _build_antigravity_token_json(raw, select=select, allow_multi=allow_multi)
            candidate = Profile(name, google_session=session)
            generation = f"google:{session}"
        try:
            if external_import:
                _write_secret_file(candidate.home / ".external-import", "1\n")
            if provider == "codex":
                _write_secret_file(candidate.codex / "auth.json", rendered)
                snapshot = Codex(candidate).read()
            elif provider == "claude":
                claude_api.save_credentials(candidate.home, oauth)
                snapshot = claude_api.Claude(candidate).read()
            else:
                gemini_dir = candidate.home / ".gemini"
                _write_secret_file(gemini_dir / "antigravity-cli" / "antigravity-oauth-token", rendered)
                _write_secret_file(gemini_dir / "jetski-standalone-oauth-token", rendered)
                snapshot = Antigravity(candidate).read_usage(verify_identity=True)
            who, email = activate_verified(profile, provider, generation, snapshot, db=db, guard=guard)
        finally:
            if profile.generation() != generation:
                shutil.rmtree(candidate.home, ignore_errors=True)
    return _reconcile_after_activation(name, provider, who, email, db=db, snapshot=snapshot)


def purge_account_credentials(name, provider=""):
    """Sign out and wipe local isolated profile credentials matching Cockpit and native CLI behavior."""
    root_dir = profiles.STATE / "accounts" / profiles.slug(name)
    if not root_dir.exists():
        return True
    prof = Profile(name)
    locked = False
    for attempt in range(8):
        try:
            with exclusive(prof):
                locked = True
                if provider == "codex":
                    with suppress(OSError, ValueError, subprocess.SubprocessError):
                        active = prof.active_codex_profile()
                        codex_bin = profiles.BIN / "codex"
                        # Run native `codex logout` only for locally originated grants; Cockpit-imported
                        # profiles follow Cockpit's local-only removal so shared tokens stay intact.
                        if (
                            not (active.home / ".external-import").exists()
                            and (active.codex / "auth.json").is_file()
                            and codex_bin.is_file()
                            and os.access(codex_bin, os.X_OK)
                        ):
                            subprocess.run(
                                [str(codex_bin), "-c", 'cli_auth_credentials_store="file"', "logout"],
                                cwd=active.work,
                                env=active.env,
                                stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=10,
                                check=False,
                            )
                for child in list(root_dir.iterdir()):
                    if child.name == ".lock":
                        continue
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
            break
        except Busy:
            if attempt == 7:
                break
            time.sleep(0.5)
    if not locked:
        logging.warning("Skipped purging busy profile directory for %s; retry later", name)
        return False
    shutil.rmtree(root_dir, ignore_errors=True)
    return True


def _run_login(profile, provider, *, device_auth=True):
    try:
        args = profile.login_args(provider, device_auth=device_auth) if provider == "codex" else profile.login_args(provider)
        return subprocess.call(args, cwd=profile.work, env=profile.env)
    except KeyboardInterrupt:
        return 130


def login(name, provider, *, device_auth=True, db=None):
    if provider not in ("codex", "antigravity", "claude"):
        raise ValueError("Unknown provider")
    os.umask(0o077)
    profile = Profile(name)
    who, email, snapshot = None, "", None
    with exclusive(profile):
        session = uuid.uuid4()
        if provider == "antigravity":
            candidate = Profile(name, google_session=session)
            generation = f"google:{session}"
        elif provider == "claude":
            candidate = Profile(name, claude_session=session)
            generation = f"claude:{session}"
        else:
            candidate = Profile(name, codex_session=session)
            generation = f"codex:{session}"
        try:
            rc = _run_login(candidate, provider, device_auth=device_auth)
            if rc != 0 and not (provider == "antigravity" and rc in (130, -2)):
                print("Login did not complete.", file=sys.stderr)
                return 1
            if provider == "codex":
                snapshot = Codex(candidate).read()
            elif provider == "claude":
                snapshot = claude_api.Claude(candidate).read()
            else:
                snapshot = Antigravity(candidate).read_usage(verify_identity=True)
            who, email = activate_verified(profile, provider, generation, snapshot, db=db)
        except IdentityChanged:
            raise
        except (ProviderError, OSError, ValueError) as error:
            print(f"Could not verify the new {provider} login ({type(error).__name__}).", file=sys.stderr)
            return 1
        finally:
            if profile.generation() != generation:
                shutil.rmtree(candidate.home, ignore_errors=True)
        print("Login complete. The worker will read the account's quotas.")
    _reconcile_after_activation(name, provider, who, email, db=db, snapshot=snapshot)
    return 0


if __name__ == "__main__":
    raise SystemExit(login(*sys.argv[1:]))

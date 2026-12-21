"""Claude (Anthropic) subscription provider: quota windows, limit-reset grants and wakes.

Everything mirrors the official Claude Code client (2.1.x):

- Credentials are the Claude Code OAuth grant (`~/.claude/.credentials.json`, `claudeAiOauth`).
  Access tokens are refreshed here with the official client id; the CLI receives only a fresh
  access token through `CLAUDE_CODE_OAUTH_TOKEN`, so a rotating refresh token has a single owner.
- Quota and reset grants come from one read-only request, exactly as `/usage` and `/limit-reset` do:
  `GET /api/oauth/usage?cedar_ember=1&skip_spend=1` (five_hour / seven_day / model-scoped weekly
  windows plus the `cedar_ember` limit-reset program block).
- Reset grants are claimed with the official idempotent call
  `POST /api/organizations/{org}/reset_rate_limits {"program":"cedar_ember","grant_id","request_id"}`.
- Wakes run the official `claude` CLI in print mode (Haiku, no tools, no session persistence,
  a one-line system prompt), which is Anthropic's supported way to use a subscription headlessly.
"""
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from .bindings import WAKE_PROMPT
from .errors import build_classified_error, detect_error_category
from .profiles import BIN
from .quota import AccountUnavailable, AmbiguousSend, LoginRequired, ProviderError, epoch, number

CLIENT_VERSION = "2.1.337"
BASE_API_URL = "https://api.anthropic.com"
AUTHORIZE_URL = "https://claude.com/cai/oauth/authorize"
TOKEN_URL = "https://platform.claude.com/v1/oauth/token"
MANUAL_REDIRECT_URL = "https://platform.claude.com/oauth/code/callback"
CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
OAUTH_BETA = "oauth-2025-04-20"
USAGE_PATH = "/api/oauth/usage?cedar_ember=1&skip_spend=1"
PROFILE_PATH = "/api/oauth/profile"
RESET_PROGRAM = "cedar_ember"
LOGIN_SCOPES = (
    "org:create_api_key", "user:profile", "user:inference", "user:sessions:claude_code",
    "user:mcp_servers", "user:file_upload", "user:plugins",
)
REFRESH_SCOPES = ("user:profile", "user:inference", "user:sessions:claude_code", "user:mcp_servers",
                  "user:file_upload", "user:plugins")
USER_AGENT = f"claude-cli/{CLIENT_VERSION} (external, cli)"
WAKE_SYSTEM_PROMPT = "Reply with the single token requested."
WAKE_MODELS = (
    {"id": "haiku", "name": "Claude Haiku（最低消耗）", "efforts": ["low"]},
    {"id": "sonnet", "name": "Claude Sonnet", "efforts": ["low", "medium", "high"]},
    {"id": "opus", "name": "Claude Opus", "efforts": ["low", "medium", "high"]},
)
MAIN_GROUP = "Claude"
SCOPED_WEEKLY = {
    "seven_day_opus": "Opus",
    "seven_day_sonnet": "Sonnet",
    "seven_day_oauth_apps": "OAuth 应用",
    "seven_day_cowork": "Cowork",
}
LIMIT_KEYS = ("five_hour", "seven_day", *SCOPED_WEEKLY)
GRANT_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
REFRESH_MARGIN_SECONDS = 300
META_TTL_SECONDS = 6 * 3600
CLAIM_RESULTS = ("reset", "already_used", "not_limited", "cooldown", "ineligible", "unavailable")


# ---------------------------------------------------------------------------
# HTTP helpers (no redirects; secrets never reach exceptions or logs)
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            fp.close()
        raise urllib.error.HTTPError(req.full_url, code, "Unexpected credentialed redirect", headers, None)


def _http(method, url, *, token=None, body=None, timeout=25, beta=True):
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if beta:
        headers["anthropic-beta"] = OAUTH_BETA
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(1048576)
    except urllib.error.HTTPError as error:
        status = error.code
        retry_after = error.headers.get("Retry-After") if error.headers else None
        err_text = ""
        try:
            raw_err = error.read(8192)
            if raw_err:
                err_text = raw_err.decode("utf-8", "replace")
        except OSError:
            pass
        finally:
            error.close()
        if status == 429:
            exc = build_classified_error(err_text or "HTTP 429", "Claude", http_status=429)
            exc.retry_after = int(retry_after) if (retry_after or "").isdigit() else 60
            raise exc from None
        if status == 401:
            raise build_classified_error(err_text or "HTTP 401", "Claude", http_status=401) from None
        if status == 403:
            cat, _, _ = detect_error_category(err_text, "Claude", http_status=403)
            if cat in ("workspace_deactivated", "member_removed", "account_suspended", "subscription_expired", "unsupported_credential"):
                raise build_classified_error(err_text, "Claude", http_status=403) from None
            exc = LoginRequired("Claude: subscription login required [HTTP 403]")
            exc.http_status = 403
            raise exc from None
        raise build_classified_error(err_text or f"HTTP {status}", "Claude", http_status=status) from None
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise ProviderError(f"Claude: network error ({type(error).__name__})") from None
    try:
        doc = json.loads(raw.decode("utf-8")) if raw else {}
    except (UnicodeDecodeError, ValueError):
        raise ProviderError("Claude: unreadable response") from None
    if not isinstance(doc, dict):
        raise ProviderError("Claude: unexpected response payload")
    return doc


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------


def credentials_path(home):
    return Path(home) / ".claude" / ".credentials.json"


def _atomic_write(path, text):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink(missing_ok=True)


def load_credentials(home):
    try:
        doc = json.loads(credentials_path(home).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise LoginRequired("Claude: credentials missing") from None
    except (OSError, ValueError):
        raise LoginRequired("Claude: credentials unreadable") from None
    oauth = doc.get("claudeAiOauth") if isinstance(doc, dict) else None
    if not isinstance(oauth, dict) or not oauth.get("refreshToken") and not oauth.get("accessToken"):
        raise LoginRequired("Claude: credentials incomplete")
    return oauth


def save_credentials(home, oauth):
    _atomic_write(credentials_path(home), json.dumps({"claudeAiOauth": oauth}, indent=2) + "\n")


def oauth_from_token_response(resp, previous=None):
    previous = previous or {}
    access = resp.get("access_token")
    if not isinstance(access, str) or not access:
        raise ProviderError("Claude: token response missing access_token")
    expires_in = resp.get("expires_in")
    expires_at = int((time.time() + (int(expires_in) if isinstance(expires_in, (int, float)) else 3600)) * 1000)
    scopes = resp.get("scope")
    oauth = dict(previous)
    oauth.update(
        accessToken=access,
        refreshToken=resp.get("refresh_token") or previous.get("refreshToken"),
        expiresAt=expires_at,
        scopes=scopes.split() if isinstance(scopes, str) else (previous.get("scopes") or list(REFRESH_SCOPES)),
    )
    account = resp.get("account") if isinstance(resp.get("account"), dict) else {}
    org = resp.get("organization") if isinstance(resp.get("organization"), dict) else {}
    if account.get("uuid"):
        oauth["accountUuid"] = account["uuid"]
    if account.get("email_address") or account.get("email"):
        oauth["emailAddress"] = account.get("email_address") or account.get("email")
    if org.get("uuid"):
        oauth["organizationUuid"] = org["uuid"]
    return oauth


def refresh_tokens(oauth):
    refresh = oauth.get("refreshToken")
    if not refresh:
        raise LoginRequired("Claude: refresh token missing (setup-token credentials cannot read quota)")
    resp = _http("POST", TOKEN_URL, beta=False, body={
        "grant_type": "refresh_token", "refresh_token": refresh, "client_id": CLIENT_ID,
        "scope": " ".join(REFRESH_SCOPES),
    })
    return oauth_from_token_response(resp, oauth)


def exchange_code(code, verifier, state):
    resp = _http("POST", TOKEN_URL, beta=False, body={
        "grant_type": "authorization_code", "code": code, "redirect_uri": MANUAL_REDIRECT_URL,
        "client_id": CLIENT_ID, "code_verifier": verifier, "state": state,
    })
    return oauth_from_token_response(resp)


def ensure_fresh(home, *, force=False):
    oauth = load_credentials(home)
    expires = oauth.get("expiresAt")
    valid = isinstance(expires, (int, float)) and expires / 1000 > time.time() + REFRESH_MARGIN_SECONDS
    if oauth.get("accessToken") and valid and not force:
        return oauth
    fresh = refresh_tokens(oauth)
    save_credentials(home, fresh)
    return fresh


# ---------------------------------------------------------------------------
# Snapshot normalization
# ---------------------------------------------------------------------------


def _window(raw, minutes, label):
    if not isinstance(raw, dict):
        return None
    used = number(raw.get("utilization"))
    if used is None:
        used = number(raw.get("used_percentage"))
    remaining = max(0.0, 100.0 - min(used, 100.0)) / 100.0 if used is not None else None
    return {"label": label, "minutes": minutes, "remaining": remaining, "unit": "fraction",
            "reset": epoch(raw.get("resets_at")), "disabled": False}


def plan_from_profile(profile):
    org = (profile or {}).get("organization") or {}
    account = (profile or {}).get("account") or {}
    tier = str(org.get("rate_limit_tier") or "").casefold()
    org_type = str(org.get("organization_type") or "").casefold()
    if "20x" in tier:
        return "claude_max_20x"
    if "5x" in tier or (account.get("has_claude_max") and "max" in org_type):
        return "claude_max_5x"
    for key in ("enterprise", "team", "max", "pro"):
        if key in org_type:
            return f"claude_{key}"
    if account.get("has_claude_max"):
        return "claude_max"
    if account.get("has_claude_pro"):
        return "claude_pro"
    return org_type or tier or None


def _grant_card(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not GRANT_ID_RE.match(raw["id"]):
        return None
    raw_left = raw.get("resets_left")
    raw_total = raw.get("resets_total")
    left = int(raw_left) if isinstance(raw_left, int) and not isinstance(raw_left, bool) and raw_left >= 0 else None
    total = int(raw_total) if isinstance(raw_total, int) and not isinstance(raw_total, bool) and raw_total >= 0 else left
    expires = epoch(raw.get("ends_at"))
    paused = bool(raw.get("paused"))
    status = "paused" if paused else ("available" if (left is not None and left > 0) else ("used" if left == 0 else "unknown"))
    clears = [c for c in (raw.get("clears") or []) if isinstance(c, str)]
    blocking = [c for c in (raw.get("blocking") or []) if isinstance(c, str)]
    percent = raw.get("percent_used") if isinstance(raw.get("percent_used"), dict) else {}
    return {
        "id": raw["id"], "label": str(raw.get("label") or "")[:80], "status": status, "type": "claudeLimitReset",
        "granted": epoch(raw.get("starts_at")), "expires": expires, "uses_left": left, "uses_total": total,
        "clears": clears, "blocking": blocking, "usable_now": bool(raw.get("usable_now")),
        "use_requires_limit": raw.get("use_requires_limit") is not False,
        "kind": "fable" if raw.get("gives_back_weekly") else "standard",
        "reset_type": raw.get("type") if raw.get("type") in ("session", "weekly", "full") else None,
        "unavailable_reason": raw.get("unavailable_reason") if isinstance(raw.get("unavailable_reason"), str) else None,
        "percent_used": {k: v for k, v in percent.items() if isinstance(k, str) and isinstance(v, int) and 0 <= v <= 100},
    }


def claude_snapshot(usage, profile=None):
    """Normalize the official usage document (plus cached profile) into the scheduler snapshot shape."""
    if not isinstance(usage, dict):
        raise ProviderError("Claude: usage response is not an object")
    five = _window(usage.get("five_hour"), 300, "300 min")
    week = _window(usage.get("seven_day"), 10080, "10080 min")
    if five is None and week is None:
        raise ProviderError("Claude: usage response has no subscription windows")
    main = {k: w for k, w in (("five_hour", five), ("seven_day", week)) if w is not None}
    groups = {MAIN_GROUP: {"windows": main, "blocked": False, "blocked_until": None, "model": None, "members": []}}
    for key, title in SCOPED_WEEKLY.items():
        win = _window(usage.get(key), 10080, "10080 min")
        if win is not None:
            groups[title] = {"windows": {key: win}, "blocked": False, "blocked_until": None, "model": None,
                             "members": [title.lower()], "scope_key": key}
    extra = usage.get("extra_usage") if isinstance(usage.get("extra_usage"), dict) else {}
    program = usage.get(RESET_PROGRAM) if isinstance(usage.get(RESET_PROGRAM), dict) else None
    cards, program_state = [], None
    if program is not None:
        raw_grants = program.get("grants")
        grants_present = isinstance(raw_grants, list)
        cards = []
        malformed_grants = False
        if grants_present:
            for g in raw_grants:
                parsed_g = _grant_card(g)
                if parsed_g is None:
                    malformed_grants = True
                else:
                    cards.append(parsed_g)
        exhausted = [x for x in (program.get("exhausted") or []) if isinstance(x, str)]
        next_id = program.get("next_grant_id")
        program_state = {
            "eligible": bool(program.get("eligible")),
            "ineligible_reason": program.get("ineligible_reason") if isinstance(program.get("ineligible_reason"), str) else None,
            "at_limit": bool(program.get("at_limit")),
            "exhausted": exhausted,
            "next_grant_id": next_id if isinstance(next_id, str) and any(c["id"] == next_id for c in cards) else None,
            "weekly_resets_at": epoch(program.get("weekly_resets_at")),
            "cooldown_until": epoch(program.get("cooldown_until")),
            "grants_present": grants_present,
            "grants_complete": grants_present and not malformed_grants,
        }
    account = (profile or {}).get("account") or {}
    org = (profile or {}).get("organization") or {}
    org_type = str(org.get("organization_type") or "").casefold()
    shared_org = any(k in org_type for k in ("team", "enterprise"))
    return {
        "groups": groups,
        "allowed": True,
        "identity": {"user": account.get("uuid") or account.get("email"), "workspace": org.get("uuid")},
        "email": account.get("email") or account.get("email_address"),
        "workspace_name": org.get("name") if shared_org else None,
        "plan": plan_from_profile(profile),
        "cards": cards,
        "card_count": sum(c["uses_left"] for c in cards if c["status"] == "available") if program is not None else None,
        "card_details": False,
        "reset_program": program_state,
        "extra_usage": {"enabled": bool(extra.get("is_enabled")), "monthly_limit": extra.get("monthly_limit"),
                        "used_credits": extra.get("used_credits"), "utilization": number(extra.get("utilization"))},
        "models": [dict(m) for m in WAKE_MODELS],
    }


# ---------------------------------------------------------------------------
# Reset-grant planner (pure, deterministic)
# ---------------------------------------------------------------------------


def _limit_resets(snap):
    out = {}
    for group in (snap.get("groups") or {}).values():
        for key, win in (group.get("windows") or {}).items():
            if key in LIMIT_KEYS:
                out[key] = win
    return out


def _exhausted_limits(snap, program):
    windows = _limit_resets(snap)
    exhausted = set(program.get("exhausted") or ())
    exhausted |= {k for k, w in windows.items() if not w.get("disabled") and w.get("remaining") == 0}
    if "seven_day" in exhausted:
        exhausted.add("seven_day_overage_included")
    return exhausted, windows


def plan_claude_grants(snap, at, *, lead_seconds=300, smart=False):
    """Decide when each limit-reset grant should be claimed.

    Returns {grant_id: {"due_at", "expires", "reason", "now"}}. Claims are only ever dispatched for the
    server's `next_grant_id` while `usable_now` is true; everything else is a scheduled re-check.

    Rules (strongest first):
    1. limit_outlasts_grant: a limit the grant clears is exhausted and its natural reset is at/after the
       grant's expiry. Waiting can only lose the grant while staying blocked -> claim now (dominant).
    2. expiry_fallback: within `lead_seconds` of expiry the grant is claimed whenever the server says it is
       usable (anytime grants refill partial usage; limit-gated grants need a reached limit).
    3. smart (opt-in): blocked on a limit it clears with at least half of that window still to wait, and not in
       the last 30 minutes before the natural reset -> claim now.
    Grants that are not usable yet are re-checked at their expiry lead time; reaching a limit triggers a
    fresh read through the normal scheduler.
    """
    program = (snap or {}).get("reset_program")
    plan = {}
    if not program or not program.get("eligible"):
        return plan
    exhausted, windows = _exhausted_limits(snap, program)
    cooldown = program.get("cooldown_until")
    next_id = program.get("next_grant_id")
    for card in snap.get("cards") or ():
        if card.get("type") != "claudeLimitReset" or card.get("status") != "available":
            continue
        expires = card.get("expires")
        if expires is not None and expires <= at:
            continue
        lead_at = (expires - lead_seconds) if expires else None
        blocked = [k for k in card.get("clears") or () if k in exhausted]
        reason = None
        if blocked:
            resets = [windows.get(k, {}).get("reset") for k in blocked if k in windows]
            far = [r for r in resets if r and r > at]
            if expires is not None and any(r >= expires - 60 for r in far):
                reason = "limit_outlasts_grant"
            elif smart and far:
                for key in blocked:
                    win = windows.get(key)
                    if not win or not win.get("reset"):
                        continue
                    wait = win["reset"] - at
                    span = int(win.get("minutes") or (300 if key == "five_hour" else 10080)) * 60
                    if wait >= span / 2 and wait > 1800:
                        reason = "weekly_block_long" if key != "five_hour" else "session_block_long"
                        break
        if reason is None and lead_at is not None and at >= lead_at:
            reason = "expiry_fallback"
        usable = claude_grant_usable_now(card, next_id)
        if reason and usable and not (cooldown and cooldown > at):
            plan[card["id"]] = {"due_at": at, "expires": expires, "reason": reason, "now": True}
        elif reason and cooldown and cooldown > at:
            plan[card["id"]] = {"due_at": min(cooldown, expires or cooldown), "expires": expires, "reason": reason, "now": False}
        elif lead_at is not None:
            # Not claimable yet: re-check at the expiry lead time, or every 5 minutes while a reason holds.
            recheck = max(at + 1, lead_at) if reason is None else min(expires - 1, at + 300)
            plan[card["id"]] = {"due_at": recheck, "expires": expires, "reason": reason, "now": False}
    return plan


# ---------------------------------------------------------------------------
# Provider client
# ---------------------------------------------------------------------------


def claude_grant_usable_now(card, next_grant_id):
    """True only when a Claude limit-reset grant is available, usable_now, and matches server next_grant_id."""
    return bool(
        isinstance(card, dict)
        and card.get("status") == "available"
        and card.get("usable_now")
        and next_grant_id is not None
        and card.get("id") == next_grant_id
    )


def _cli_failure(text):
    raw = str(text or "")
    cat, _, _ = detect_error_category(raw, "Claude")
    if cat in ("workspace_deactivated", "member_removed", "account_suspended", "subscription_expired", "unsupported_credential"):
        return "unavailable"
    lowered = raw.casefold()
    if cat == "auth_expired" or any(x in lowered for x in ("/login", "oauth token", "invalid api key", "unauthorized", "401", "authentication")):
        return "login"
    if cat == "invalid_model" or ("model" in lowered and any(x in lowered for x in ("not found", "invalid", "unknown", "not available"))):
        return "model"
    return "failed"


class Claude:
    """Claude Code subscription adapter. Network reads are direct; inference goes through the official CLI."""

    def __init__(self, profile):
        self.profile = profile.active_claude_profile() if hasattr(profile, "active_claude_profile") else profile
        self.last_wake_result = None

    @property
    def home(self):
        return self.profile.home

    def _token(self, *, force=False):
        return ensure_fresh(self.home, force=force)["accessToken"]

    def _api(self, method, path, *, body=None):
        token = self._token()
        try:
            return _http(method, BASE_API_URL + path, token=token, body=body)
        except LoginRequired:
            # One forced refresh covers revoked/early-expired access tokens; a second 401/403 halts retries.
            token = self._token(force=True)
            try:
                return _http(method, BASE_API_URL + path, token=token, body=body)
            except LoginRequired as second_err:
                if getattr(second_err, "http_status", None) == 403:
                    raise build_classified_error("HTTP 403", "Claude", http_status=403) from None
                raise

    def profile_meta(self, *, force=False):
        meta_path = self.home / ".claude" / ".qr-profile.json"
        try:
            cached = json.loads(meta_path.read_text(encoding="utf-8"))
            if not force and isinstance(cached, dict) and time.time() - cached.get("fetched_at", 0) < META_TTL_SECONDS:
                return cached.get("profile") or {}
        except (OSError, ValueError):
            cached = None
        profile = self._api("GET", PROFILE_PATH)
        slim = {
            "account": {k: (profile.get("account") or {}).get(k) for k in
                        ("uuid", "email", "email_address", "full_name", "display_name", "has_claude_max", "has_claude_pro")},
            "organization": {k: (profile.get("organization") or {}).get(k) for k in
                             ("uuid", "name", "organization_type", "rate_limit_tier", "has_extra_usage_enabled")},
        }
        try:
            _atomic_write(meta_path, json.dumps({"fetched_at": int(time.time()), "profile": slim}))
        except OSError:
            pass
        return slim

    def read(self):
        usage = self._api("GET", USAGE_PATH)
        try:
            profile = self.profile_meta()
        except ProviderError:
            profile = {}
        snap = claude_snapshot(usage, profile)
        if not (snap.get("identity") or {}).get("user"):
            oauth = load_credentials(self.home)
            snap["identity"] = {"user": oauth.get("accountUuid") or oauth.get("emailAddress"),
                                "workspace": oauth.get("organizationUuid")}
            snap["email"] = snap.get("email") or oauth.get("emailAddress")
        return snap

    def claim(self, grant_id, request_id):
        if not GRANT_ID_RE.match(str(grant_id or "")) or not REQUEST_ID_RE.match(str(request_id or "")):
            raise ProviderError("Claude: malformed grant or request id")
        profile = self.profile_meta()
        org = (profile.get("organization") or {}).get("uuid") or load_credentials(self.home).get("organizationUuid")
        if not org or not re.fullmatch(r"[0-9a-fA-F-]{8,64}", str(org)):
            raise ProviderError("Claude: organization unknown; cannot claim a limit reset")
        doc = self._api("POST", f"/api/organizations/{org}/reset_rate_limits",
                        body={"program": RESET_PROGRAM, "grant_id": grant_id, "request_id": str(request_id)})
        result = doc.get("result") if doc.get("result") in CLAIM_RESULTS else "unavailable"
        return {"result": result, "reason": doc.get("reason") if isinstance(doc.get("reason"), str) else None,
                "resets_left": doc.get("resets_left") if isinstance(doc.get("resets_left"), int) and not isinstance(doc.get("resets_left"), bool) else None,
                "cleared": [c for c in (doc.get("cleared") or []) if isinstance(c, str)]}

    def consume(self, card_id, request_id):
        return self.claim(card_id, request_id)["result"]

    def models(self):
        return [dict(m) for m in WAKE_MODELS]

    def wake(self, model, effort="low", service_tier="default", prompt=None, *, minimal=True):
        binary = BIN / "claude"
        if not binary.is_file():
            raise ProviderError("Claude Code CLI is not installed on this runner (deploy/install-clients.sh)")
        self.last_wake_result = None
        started = time.monotonic()
        token = self._token()
        text = prompt or WAKE_PROMPT
        env = dict(self.profile.env)
        env.update(
            CLAUDE_CONFIG_DIR=str(self.home / ".claude"),
            CLAUDE_CODE_OAUTH_TOKEN=token,
            CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
            DISABLE_AUTOUPDATER="1",
            DISABLE_TELEMETRY="1",
            DISABLE_ERROR_REPORTING="1",
        )
        args = [
            str(binary), "-p", text, "--model", model or "haiku", "--effort", effort or "low",
            "--output-format", "json", "--max-turns", "1", "--tools", "",
            "--no-session-persistence", "--strict-mcp-config",
        ]
        if minimal:
            env.update(
                CLAUDE_CODE_DISABLE_THINKING="1",
                MAX_THINKING_TOKENS="0",
                CLAUDE_CODE_MAX_OUTPUT_TOKENS="16",
            )
            args.extend(["--disable-slash-commands", "--setting-sources", "", "--system-prompt", WAKE_SYSTEM_PROMPT])
        else:
            for k in ("CLAUDE_CODE_DISABLE_THINKING", "MAX_THINKING_TOKENS", "CLAUDE_CODE_MAX_OUTPUT_TOKENS"):
                env.pop(k, None)
        try:
            proc = subprocess.run(args, cwd=self.profile.work, env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=90 if minimal else 180, start_new_session=True)
        except subprocess.TimeoutExpired as error:
            raise AmbiguousSend("Claude wake timed out") from error
        except OSError as error:
            raise ProviderError("Claude Code CLI could not start") from error
        try:
            doc = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else {}
        except (ValueError, IndexError):
            doc = {}
        if isinstance(doc, dict) and doc.get("type") == "result":
            if not doc.get("is_error") and doc.get("subtype") == "success":
                self.last_wake_result = {
                    "reply": str(doc.get("result") or ""),
                    "elapsed_ms": int(doc.get("duration_ms") or (time.monotonic() - started) * 1000),
                    "usage": doc.get("usage") if isinstance(doc.get("usage"), dict) else None,
                }
                return "sent"
            raw_err = doc.get("result") or ""
            kind = _cli_failure(raw_err)
        else:
            if proc.returncode == 0:
                raise AmbiguousSend("Claude wake returned no result")
            raw_err = proc.stderr + proc.stdout
            kind = _cli_failure(raw_err)
        if kind == "unavailable":
            raise build_classified_error(raw_err, "Claude")
        if kind == "login":
            raise LoginRequired("Claude: subscription login required")
        return "invalid_model" if kind == "model" else "failed"

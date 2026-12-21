import hashlib
import os
import re
import secrets
import shutil
import tempfile
from contextlib import contextmanager, suppress
from pathlib import Path
from uuid import UUID


STATE = Path(os.environ.get("QR_STATE", "/var/lib/quota-refresh"))
BIN = Path(os.environ.get("QR_BIN", "/opt/quota-refresh/bin"))
JOBS = Path(os.environ.get("QR_JOBS", "/etc/quota-refresh/jobs"))
RUNNER = os.environ.get("QR_RUNNER", "local")

PROVIDER_TITLES = {
    "codex": "Codex",
    "antigravity": "Antigravity",
    "claude": "Claude",
}


def slug(value):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", value):
        raise ValueError("Use a lowercase key containing letters, digits, hyphens or underscores")
    return value


def canonical_account_id(provider, identity=None, email=""):
    """Compute deterministic key '<provider>_<sha256[:16]>' from canonical immutable account identity."""
    slug(provider)
    ident = identity if isinstance(identity, dict) else {}
    user = str(ident.get("user") or email or "").strip().casefold()
    if not user:
        return None
    if provider in ("codex", "claude"):
        workspace = str(ident.get("workspace") or "").strip().casefold()
        canonical = f"{provider}:{user}:{workspace}"
    else:
        canonical = f"{provider}:{user}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"{provider}_{digest}"


def generate_account_id(provider):
    """Generate a temporary staging key for an unauthenticated slot prior to identity hash promotion."""
    slug(provider)
    return f"{provider}_pending_{secrets.token_hex(4)}"


def is_pending_account_id(account_id, provider=None):
    text = str(account_id or "")
    if provider:
        return text.startswith(f"{provider}_pending_")
    return any(text.startswith(f"{p}_pending_") for p in PROVIDER_TITLES)


def provider_title(provider):
    return PROVIDER_TITLES.get(provider, str(provider or "").capitalize() or "Account")


def short_account_id(account_id):
    text = str(account_id or "")
    for prefix in ("codex_pending_", "antigravity_pending_", "claude_pending_"):
        if text.startswith(prefix):
            return "pending:" + text[len(prefix):]
    for prefix in ("codex_", "antigravity_", "claude_"):
        if text.startswith(prefix) and len(text) > len(prefix):
            rest = text[len(prefix):]
            return rest if len(rest) <= 16 else rest[:12] + "…"
    return text if len(text) <= 16 else text[:12] + "…"


def normalize_plan_badge(provider, raw_plan):
    raw = str(raw_plan or "").strip()
    if not raw:
        return ""
    low = raw.casefold()
    if provider == "claude":
        for key, badge in (("20x", "MAX 20x"), ("5x", "MAX 5x"), ("enterprise", "ENTERPRISE"), ("team", "TEAM"),
                           ("max", "MAX"), ("pro", "PRO"), ("free", "FREE")):
            if key in low:
                return badge
        return raw.upper() if len(raw) <= 16 else raw
    if provider == "codex":
        if "seat" in low or "business" in low:
            return "CODEX SEAT"
        for key, badge in (
            ("enterprise", "ENTERPRISE"),
            ("team", "TEAM"),
            ("pro", "PRO"),
            ("plus", "PLUS"),
            ("edu", "EDU"),
            ("free", "FREE"),
        ):
            if low == key or f"_{key}" in low or f"-{key}" in low:
                return badge
        return raw.upper()
    if "ultra" in low:
        return "ULTRA"
    if "pro" in low:
        return "PRO"
    if "plus" in low:
        return "PLUS"
    if "free" in low or low == "standard-tier":
        return "FREE"
    return raw.upper() if len(raw) <= 16 else raw


def workspace_display_name(account, snap=None):
    """Return the workspace name (or short workspace ID for Codex team/enterprise), never hiding names like 'team'."""
    snap = snap if isinstance(snap, dict) else {}
    provider = account.get("provider") or ""
    identity = account.get("identity") if isinstance(account.get("identity"), dict) else {}
    email = str(snap.get("email") or "").strip()
    user_id = str(identity.get("user") or "").strip()
    who = email or (user_id if "@" in user_id else "")
    ws_name = str(snap.get("workspace_name") or "").strip()
    if ws_name and ws_name.casefold() != who.casefold():
        return ws_name
    badge = normalize_plan_badge(provider, snap.get("plan"))
    ws_raw = str(identity.get("workspace") or "").strip()
    if badge in ("TEAM", "ENTERPRISE", "CODEX SEAT") and ws_raw and ws_raw.casefold() != who.casefold() and provider == "codex":
        return ws_raw if len(ws_raw) <= 14 else f"{ws_raw[:8]}…"
    return ""


def account_primary_name(account, snap=None):
    """Primary account title (email / custom label) without duplicating plan or workspace badges."""
    snap = snap if isinstance(snap, dict) else {}
    custom_label = str(account.get("label") or "").strip()
    identity = account.get("identity") if isinstance(account.get("identity"), dict) else {}
    email = str(snap.get("email") or "").strip()
    user_id = str(identity.get("user") or "").strip()
    who = email or (user_id if "@" in user_id else "")
    if who:
        return f"{custom_label} ({who})" if custom_label else who
    return format_account_display(account, snap)


def format_account_display(account, snap=None):
    """Build a Cockpit-style intuitive display name (e.g. 'user@example.com · TEAM (team)') separate from UUID key."""
    snap = snap if isinstance(snap, dict) else {}
    provider = account.get("provider") or ""
    ptitle = provider_title(provider)
    custom_label = str(account.get("label") or "").strip()
    identity = account.get("identity") if isinstance(account.get("identity"), dict) else {}
    email = str(snap.get("email") or "").strip()
    user_id = str(identity.get("user") or "").strip()
    who = email or (user_id if "@" in user_id else "")
    badge = normalize_plan_badge(provider, snap.get("plan"))
    ws = workspace_display_name(account, snap)

    if who:
        core = f"{who} · {badge}" if badge else who
        if ws:
            core = f"{core} ({ws})"
        return f"{custom_label} ({core})" if custom_label else core

    if user_id:
        uid_short = user_id if len(user_id) <= 14 else f"{user_id[:10]}…"
        core = f"{ptitle} · {badge} ({uid_short})" if badge else f"{ptitle} ({uid_short})"
        return f"{custom_label} ({core})" if custom_label else core

    short_id = short_account_id(account.get("name") or "")
    pending = f"{ptitle} · 待授权 ({short_id})" if short_id else f"{ptitle} · 待授权"
    return f"{custom_label} ({pending})" if custom_label else pending


def clean_cli_env(home, *, codex_home=None, tmp_dir=None, run_dir=None):
    """Build an isolated native CLI environment free of daemon/database secrets."""
    home = Path(home)
    codex = Path(codex_home) if codex_home is not None else (home / ".codex")
    tmp = Path(tmp_dir) if tmp_dir is not None else (home / "tmp")
    run = Path(run_dir) if run_dir is not None else (home / "run")
    env = {
        "HOME": str(home), "CODEX_HOME": str(codex), "TMPDIR": str(tmp),
        "XDG_CONFIG_HOME": str(home / ".config"), "XDG_DATA_HOME": str(home / ".local/share"),
        "XDG_CACHE_HOME": str(home / ".cache"), "XDG_RUNTIME_DIR": str(run),
        "XDG_STATE_HOME": str(home / ".local/state"), "PATH": f"{BIN}:/usr/local/bin:/usr/bin:/bin",
        "CLAUDE_CONFIG_DIR": str(home / ".claude"),
        "LANG": "C.UTF-8", "TZ": "UTC", "TERM": os.environ.get("TERM", "xterm-256color"),
    }
    for key in ("SSH_CONNECTION", "SSH_TTY", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
                "https_proxy", "http_proxy", "no_proxy", "SSL_CERT_FILE"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


class Profile:
    def __init__(self, account, *, google_session=None, codex_session=None, claude_session=None):
        if sum(x is not None for x in (google_session, codex_session, claude_session)) > 1:
            raise ValueError("Specify at most one isolated provider session")
        self.account = slug(account)
        self.root = STATE / "accounts" / self.account
        self.home = self.root
        if google_session is not None:
            self.home = self.root / "google-sessions" / str(UUID(str(google_session)))
        elif codex_session is not None:
            self.home = self.root / "codex-sessions" / str(UUID(str(codex_session)))
        elif claude_session is not None:
            self.home = self.root / "claude-sessions" / str(UUID(str(claude_session)))
        self.work = self.home / "work"
        self.codex = self.home / ".codex"
        for folder in (self.home, self.work, self.codex, self.home / "run", self.home / "tmp"):
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        # A fresh environment prevents ambient API keys, DBus keyrings and cloud
        # identities from changing the subscription or workspace used by a CLI.
        self.env = clean_cli_env(self.home, codex_home=self.codex, tmp_dir=self.home / "tmp", run_dir=self.home / "run")

    def generation(self):
        try:
            return (self.root / ".login-id").read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return ""

    def activate(self, generation):
        with self.activating(generation):
            pass

    @contextmanager
    def activating(self, generation):
        """Keep the previous credentials until the caller commits the activation."""
        previous = self.generation()
        self._write_generation(generation)
        try:
            yield
        except BaseException:
            if previous:
                self._write_generation(previous)
            else:
                (self.root / ".login-id").unlink(missing_ok=True)
            raise
        with suppress(OSError):
            self._prune_superseded_sessions(generation)

    def _write_generation(self, generation):
        # Login callers hold the alias lock; readers see the complete old or new ID.
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.root, delete=False) as handle:
            temp = Path(handle.name)
            handle.write(generation)
            handle.flush()
        try:
            os.chmod(temp, 0o600)
            temp.replace(self.root / ".login-id")
        finally:
            if temp.exists():
                temp.unlink(missing_ok=True)

    def _prune_superseded_sessions(self, generation):
        for prefix, folder_name in (("google:", "google-sessions"), ("codex:", "codex-sessions"),
                                    ("claude:", "claude-sessions")):
            if not generation.startswith(prefix):
                continue
            keep = generation.removeprefix(prefix)
            container = self.root / folder_name
            if container.is_dir():
                for child in container.iterdir():
                    if child.name != keep:
                        shutil.rmtree(child, ignore_errors=True)
            if prefix == "codex:":
                (self.root / ".codex" / "auth.json").unlink(missing_ok=True)
            elif prefix == "google:":
                shutil.rmtree(self.root / ".gemini", ignore_errors=True)

    def active_claude_profile(self):
        if self.home != self.root:
            return self
        generation = self.generation()
        if not generation.startswith("claude:"):
            return self
        session = UUID(generation.removeprefix("claude:"))
        if not (self.root / "claude-sessions" / str(session)).is_dir():
            raise FileNotFoundError("Authorized Claude profile is missing")
        return Profile(self.account, claude_session=session)

    def active_codex_profile(self):
        if self.home != self.root:
            return self
        generation = self.generation()
        if not generation.startswith("codex:"):
            return self
        session = UUID(generation.removeprefix("codex:"))
        if not (self.root / "codex-sessions" / str(session)).is_dir():
            raise FileNotFoundError("Authorized Codex profile is missing")
        return Profile(self.account, codex_session=session)

    def active_google_profile(self):
        if self.home != self.root:
            return self  # A candidate is being verified in its own native HOME.
        generation = self.generation()
        if not generation.startswith("google:"):
            return self  # Profiles created before isolated reauthorization live here.
        session = UUID(generation.removeprefix("google:"))
        if not (self.root / "google-sessions" / str(session)).is_dir():
            raise FileNotFoundError("Authorized Google profile is missing")
        return Profile(self.account, google_session=session)

    def login_args(self, provider, *, device_auth=True):
        if provider == "codex":
            args = [str(BIN / "codex"), "-c", 'cli_auth_credentials_store="file"', "login"]
            return [*args, "--device-auth"] if device_auth else args
        if provider == "claude":
            return [str(BIN / "claude"), "auth", "login"]
        return [str(BIN / "agy"), "--settings", '{"useG1Credits":false}']

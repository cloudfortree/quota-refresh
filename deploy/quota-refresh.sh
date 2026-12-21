#!/bin/sh
# Cross-platform POSIX SSH tunnel, login-ticket, credential-sync, and remote operator helper.
# Automatically installs a standalone copy to "$HOME/.local/bin/quota-refresh.sh" on first run.
set -eu

REMOTE_CLI="/usr/local/bin/quota-refresh"
SCRIPT_PATH=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/$(basename -- "$0")
SCRIPT_DIR=$(dirname -- "$SCRIPT_PATH")
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/quota-refresh"
INSTALLED_SCRIPT="$HOME/.local/bin/quota-refresh.sh"
INSTALLED_CMD="$HOME/.local/bin/quota-refresh"
META_FILE="$CONFIG_DIR/client.json"

ACTION="${1:-status}"
if [ $# -gt 0 ]; then shift; fi

CLI_SERVER=""
CLI_IDENTITY_FILE=""
CLI_LOCAL_PORT=""
CLI_REMOTE_PORT=""
CLI_OAUTH_PORT=""
CLI_SSH_PORT=""
CLI_CONFIG_PATH=""
CLI_OAUTH_FORWARD=""
ENV_SERVER="${QR_REMOTE_SERVER:-}"
ENV_IDENTITY_FILE="${QR_REMOTE_IDENTITY_FILE:-}"
ENV_LOCAL_PORT="${QR_REMOTE_LOCAL_PORT:-}"
ENV_REMOTE_PORT="${QR_REMOTE_CONSOLE_PORT:-}"
ENV_OAUTH_PORT="${QR_REMOTE_OAUTH_PORT:-}"
ENV_SSH_PORT="${QR_REMOTE_SSH_PORT:-}"
ENV_CONFIG_PATH="${QR_REMOTE_CONFIG:-}"
ENV_OAUTH_FORWARD="${QR_REMOTE_OAUTH_FORWARD:-}"
PROJECT_DIR=""
ACCOUNT=""
PROVIDER=""
LABEL=""
REASON=""
CREDENTIAL_FILE=""
SELECT_QUERY=""
NEXT_PATH="/"
COUNT="3"
PROBE_SECONDS=""
MIN_PROBE_SECONDS=""
ACCEL_RATIOS=""
ENABLED_OPT=""
GROUP_FILTER=""
CARD_ID=""
BACKUP_OUT=""
BACKUP_IN=""
NO_BROWSER=0
ONCE=0
VERIFY=0
ENABLE_ON_RESTORE=0
DEVICE_AUTH=0
ROTATE_KEY=0
FIREWALL_HINT=0
DOCTOR_JSON=0
DOCTOR_NOTIFY=0
CHECK_NETWORK=0
BACKUP_ENCRYPT=0
BACKUP_DRY_RUN=0
BACKUP_FORCE=0
PASSPHRASE_FILE=""
NO_CLIENT_HINT=${QR_DISABLE_CLIENT_HINT:-0}

bad_option() {
    echo "Invalid argument for $ACTION: $1" >&2
    exit 2
}

case "$ACTION" in
    firewall-hint) ACTION=access; FIREWALL_HINT=1 ;;
    -*) bad_option "$ACTION" ;;
esac

need_val() {
    case "${2:-}" in ""|-*) bad_option "$1 requires a value" ;; esac
}

allow_option() {
    opt=$1
    shift
    for allowed_action do
        if [ "$ACTION" = "$allowed_action" ]; then return 0; fi
    done
    bad_option "$opt"
}

allow_account() {
    allow_option "$1" add-account codex-login claude-login antigravity-login models wake-test redeem-card trash restore sync-local import-auth
    [ -z "$ACCOUNT" ] || bad_option "$1"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --server|-s) need_val "$@"; CLI_SERVER="$2"; shift 2 ;;
        --identity-file|-i) need_val "$@"; CLI_IDENTITY_FILE="$2"; shift 2 ;;
        --local-port|-p) allow_option "$1" console login-url ssh-check; need_val "$@"; CLI_LOCAL_PORT="$2"; shift 2 ;;
        --remote-port) allow_option "$1" console ssh-check; need_val "$@"; CLI_REMOTE_PORT="$2"; shift 2 ;;
        --oauth-port) allow_option "$1" console batch-login ssh-check; need_val "$@"; CLI_OAUTH_PORT="$2"; shift 2 ;;
        --ssh-port) need_val "$@"; CLI_SSH_PORT="$2"; shift 2 ;;
        --config) need_val "$@"; CLI_CONFIG_PATH="$2"; shift 2 ;;
        --project-dir) allow_option "$1" install install-local; need_val "$@"; PROJECT_DIR="$2"; shift 2 ;;
        --account|-a) allow_account "$1"; need_val "$@"; ACCOUNT="$2"; shift 2 ;;
        --provider) allow_option "$1" add-account batch-login probe-policy sync-local import-auth; need_val "$@"; PROVIDER="$2"; shift 2 ;;
        --label) allow_option "$1" add-account; need_val "$@"; LABEL="$2"; shift 2 ;;
        --reason) allow_option "$1" trash; need_val "$@"; REASON="$2"; shift 2 ;;
        --credential-file) allow_option "$1" import-auth; need_val "$@"; CREDENTIAL_FILE="$2"; shift 2 ;;
        --select) allow_option "$1" import-auth; need_val "$@"; SELECT_QUERY="$2"; shift 2 ;;
        --next) allow_option "$1" console login-url; need_val "$@"; NEXT_PATH="$2"; shift 2 ;;
        --count) allow_option "$1" batch-login; need_val "$@"; COUNT="$2"; shift 2 ;;
        --every|--probe-seconds) allow_option "$1" probe-policy; need_val "$@"; PROBE_SECONDS="$2"; shift 2 ;;
        --min-every|--min-probe-seconds) allow_option "$1" probe-policy; need_val "$@"; MIN_PROBE_SECONDS="$2"; shift 2 ;;
        --ratios|--accel-ratios) allow_option "$1" probe-policy; need_val "$@"; ACCEL_RATIOS="$2"; shift 2 ;;
        --enabled) allow_option "$1" probe-policy; need_val "$@"; ENABLED_OPT="$2"; shift 2 ;;
        --group) allow_option "$1" wake-test; need_val "$@"; GROUP_FILTER="$2"; shift 2 ;;
        --card|--card-id) allow_option "$1" redeem-card; need_val "$@"; CARD_ID="$2"; shift 2 ;;
        --no-client-hint) allow_option "$1" console login-url; NO_CLIENT_HINT=1; shift ;;
        --passphrase-file) allow_option "$1" backup restore; need_val "$@"; PASSPHRASE_FILE="$2"; shift 2 ;;
        --out) allow_option "$1" backup; need_val "$@"; BACKUP_OUT="$2"; shift 2 ;;
        --in) allow_option "$1" restore; need_val "$@"; BACKUP_IN="$2"; shift 2 ;;
        --no-browser) allow_option "$1" console; NO_BROWSER=1; shift ;;
        --oauth-forward) allow_option "$1" console batch-login ssh-check; CLI_OAUTH_FORWARD=1; shift ;;
        --once) allow_option "$1" console; ONCE=1; shift ;;
        --verify) allow_option "$1" install; VERIFY=1; shift ;;
        --enable) allow_option "$1" restore; ENABLE_ON_RESTORE=1; shift ;;
        --device-auth) allow_option "$1" codex-login; DEVICE_AUTH=1; shift ;;
        --rotate) allow_option "$1" console-key; ROTATE_KEY=1; shift ;;
        --firewall-hint) allow_option "$1" access; FIREWALL_HINT=1; shift ;;
        --json) allow_option "$1" doctor; DOCTOR_JSON=1; shift ;;
        --notify) allow_option "$1" doctor; DOCTOR_NOTIFY=1; shift ;;
        --check-network) allow_option "$1" doctor; CHECK_NETWORK=1; shift ;;
        --encrypt) allow_option "$1" backup; BACKUP_ENCRYPT=1; shift ;;
        --dry-run) allow_option "$1" restore; BACKUP_DRY_RUN=1; shift ;;
        --force) allow_option "$1" restore; BACKUP_FORCE=1; shift ;;
        -*) bad_option "$1" ;;
        *) allow_account "$1"; ACCOUNT="$1"; shift ;;
    esac
done

if [ "$BACKUP_DRY_RUN" = 1 ] && [ "$BACKUP_FORCE" = 1 ]; then bad_option "--dry-run + --force"; fi
if [ "$ACTION" = restore ]; then
    if [ -n "$BACKUP_IN" ]; then
        [ -z "$ACCOUNT" ] && [ "$ENABLE_ON_RESTORE" = 0 ] || bad_option "--in + account/--enable"
        [ "$BACKUP_DRY_RUN$BACKUP_FORCE" != 00 ] || bad_option "--in requires --dry-run or --force"
    elif [ "$BACKUP_DRY_RUN$BACKUP_FORCE" != 00 ] || [ -n "$PASSPHRASE_FILE" ]; then
        bad_option "archive options require --in"
    fi
elif [ -n "$PASSPHRASE_FILE" ] && [ "$BACKUP_ENCRYPT" != 1 ]; then
    bad_option "--passphrase-file requires --encrypt"
fi

PYTHON_BIN=""
for _py in python3 python; do
    if command -v "$_py" >/dev/null 2>&1 && "$_py" -c "import sys" >/dev/null 2>&1; then
        PYTHON_BIN=$(command -v "$_py")
        break
    fi
done
if [ -z "$PYTHON_BIN" ]; then
    echo "Python 3 not found" >&2
    exit 1
fi
SSH_BIN=$(command -v ssh)

CANDIDATE_PROJECT=$(CDPATH= cd -- "$SCRIPT_DIR/.." 2>/dev/null && pwd || printf '')
REPO_SCRIPT=""
if [ -n "$CANDIDATE_PROJECT" ] && [ -f "$CANDIDATE_PROJECT/quota_refresh/__main__.py" ]; then
    REPO_SCRIPT="$SCRIPT_PATH"
    [ -n "$PROJECT_DIR" ] || PROJECT_DIR="$CANDIDATE_PROJECT"
fi

if [ "${QR_SKIP_AUTO_INSTALL:-0}" != "1" ] && [ "${CLI_SERVER:-$ENV_SERVER}" != "test.invalid" ]; then
    mkdir -p "$HOME/.local/bin" "$CONFIG_DIR"
    chmod 0700 "$CONFIG_DIR" 2>/dev/null || true
    if [ "$SCRIPT_PATH" != "$INSTALLED_SCRIPT" ]; then
        cp "$SCRIPT_PATH" "$INSTALLED_SCRIPT"
        chmod 0700 "$INSTALLED_SCRIPT"
    fi
    if [ "$SCRIPT_PATH" != "$INSTALLED_CMD" ]; then
        cp "$INSTALLED_SCRIPT" "$INSTALLED_CMD"
        chmod 0700 "$INSTALLED_CMD"
    fi
    "$PYTHON_BIN" - "$META_FILE" "$INSTALLED_SCRIPT" "$REPO_SCRIPT" "$PROJECT_DIR" <<'PY'
import json, os, sys
meta_path, installed, repo_script, project_dir = sys.argv[1:5]
data = {}
if os.path.isfile(meta_path):
    try:
        with open(meta_path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        data = {}
if repo_script:
    data["repoScript"] = repo_script
if project_dir:
    data["projectDir"] = project_dir
data["installedScript"] = installed
with open(meta_path, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
PY
fi

if [ "$ACTION" = "install-local" ]; then
    "$PYTHON_BIN" - "$INSTALLED_SCRIPT" "$REPO_SCRIPT" "$CONFIG_DIR/remote.json" <<'PY'
import json, sys
print(json.dumps({"installed_script": sys.argv[1], "repo_script": sys.argv[2], "config_path": sys.argv[3]}, indent=2))
PY
    exit 0
fi

cfg_env=$(
    "$PYTHON_BIN" - "$CLI_CONFIG_PATH" "$ENV_CONFIG_PATH" "$SCRIPT_DIR/remote.local.json" "$CONFIG_DIR/remote.json" "$META_FILE" \
        "$CLI_SERVER" "$CLI_IDENTITY_FILE" "$CLI_LOCAL_PORT" "$CLI_REMOTE_PORT" "$CLI_OAUTH_PORT" "$CLI_SSH_PORT" "$CLI_OAUTH_FORWARD" \
        "$ENV_SERVER" "$ENV_IDENTITY_FILE" "$ENV_LOCAL_PORT" "$ENV_REMOTE_PORT" "$ENV_OAUTH_PORT" "$ENV_SSH_PORT" "$ENV_OAUTH_FORWARD" \
        "$PROJECT_DIR" <<'PY'
import json, os, re, shlex, sys
(cli_cfg, env_cfg, local_cfg, user_cfg, meta_file,
 server, ident, local_p, remote_p, oauth_p, ssh_p, oauth_fwd,
 e_server, e_ident, e_local_p, e_remote_p, e_oauth_p, e_ssh_p, e_oauth_fwd,
 proj) = sys.argv[1:21]

def apply_doc(doc):
    global server, ident, local_p, remote_p, oauth_p, ssh_p, oauth_fwd
    if not isinstance(doc, dict):
        raise SystemExit("Config file must contain a JSON object")
    if not server and doc.get("server"):
        server = str(doc["server"])
    if not ident and doc.get("identityFile"):
        ident = str(doc["identityFile"])
    if not local_p and doc.get("localPort"):
        local_p = str(doc["localPort"])
    if not remote_p and doc.get("remotePort"):
        remote_p = str(doc["remotePort"])
    if not oauth_p and doc.get("oauthPort"):
        oauth_p = str(doc["oauthPort"])
    if not ssh_p and doc.get("sshPort"):
        ssh_p = str(doc["sshPort"])
    if not oauth_fwd and doc.get("oauthForward") is not None:
        oauth_fwd = "1" if doc["oauthForward"] else "0"

# Precedence (matches README & PowerShell):
# 1. Explicit CLI flags
# 2. Explicit --config (fail immediately if missing)
# 3. QR_REMOTE_* environment variables
# 4. QR_REMOTE_CONFIG (fail immediately if missing)
# 5. Default remote.local.json / ~/.config/quota-refresh/remote.json
if cli_cfg:
    cp = os.path.expanduser(cli_cfg)
    if not os.path.isfile(cp):
        raise SystemExit(f"Specified --config does not exist: {cp}")
    with open(cp, encoding="utf-8") as fh:
        apply_doc(json.load(fh))

if not server and e_server: server = e_server
if not ident and e_ident: ident = e_ident
if not local_p and e_local_p: local_p = e_local_p
if not remote_p and e_remote_p: remote_p = e_remote_p
if not oauth_p and e_oauth_p: oauth_p = e_oauth_p
if not ssh_p and e_ssh_p: ssh_p = e_ssh_p
if not oauth_fwd and e_oauth_fwd: oauth_fwd = e_oauth_fwd

if env_cfg:
    ep = os.path.expanduser(env_cfg)
    if not os.path.isfile(ep):
        raise SystemExit(f"QR_REMOTE_CONFIG does not exist: {ep}")
    with open(ep, encoding="utf-8") as fh:
        apply_doc(json.load(fh))

for p in (local_cfg, user_cfg):
    if p and os.path.isfile(p):
        with open(p, encoding="utf-8") as fh:
            apply_doc(json.load(fh))
        break
if not proj and os.path.isfile(meta_file):
    try:
        with open(meta_file, encoding="utf-8") as fh:
            proj = str(json.load(fh).get("projectDir") or "")
    except Exception:
        pass
repo_script = ""
if os.path.isfile(meta_file):
    try:
        with open(meta_file, encoding="utf-8") as fh:
            repo_script = str(json.load(fh).get("repoScript") or "")
    except Exception:
        pass
if ident:
    ident = os.path.abspath(os.path.expanduser(ident))

def parse_port(val, default, lo, hi, name):
    raw = str(val).strip() if val is not None else ""
    if not raw:
        return default
    if not raw.isdigit():
        raise SystemExit(f"{name} must be between {lo} and {hi}")
    n = int(raw)
    if not (lo <= n <= hi):
        raise SystemExit(f"{name} must be between {lo} and {hi}")
    return n

lp = parse_port(local_p, 8765, 1024, 65535, "LocalPort")
rp = parse_port(remote_p, 8765, 1024, 65535, "RemotePort")
op = parse_port(oauth_p, 1455, 1024, 65535, "OAuthPort")
sp = parse_port(ssh_p, 0, 1, 65535, "SshPort") if str(ssh_p or "").strip() else 0
of = "1" if str(oauth_fwd or "").strip().lower() in ("1", "true", "yes", "on") else "0"

if server and (server.startswith("-") or not re.fullmatch(r"(?:[a-zA-Z0-9._-]+@)?(?:[a-zA-Z0-9][a-zA-Z0-9._-]*|\[[a-fA-F0-9:]+\])", server)):
    raise SystemExit(f"Invalid server specification: {server}")

print(f"SERVER={shlex.quote(server)}")
print(f"IDENTITY_FILE={shlex.quote(ident)}")
print(f"LOCAL_PORT={shlex.quote(str(lp))}")
print(f"REMOTE_PORT={shlex.quote(str(rp))}")
print(f"OAUTH_PORT={shlex.quote(str(op))}")
print(f"SSH_PORT={shlex.quote(str(sp))}")
print(f"OAUTH_FORWARD={shlex.quote(of)}")
print(f"PROJECT_DIR={shlex.quote(proj)}")
print(f"REPO_SCRIPT={shlex.quote(repo_script)}")
PY
)
eval "$cfg_env"

if [ "$ACTION" = "list-local" ]; then
    "$PYTHON_BIN" - <<'PY'
import hashlib, os, sys
if sys.platform == "darwin":
    print("Claude Code may store credentials in macOS Keychain; only files are listed.", file=sys.stderr)
home = os.path.expanduser("~")
for prov, rel in (
    ("codex", os.path.join(os.environ.get("CODEX_HOME") or os.path.join(home, ".codex"), "auth.json")),
    ("antigravity", os.path.join(home, ".gemini/antigravity-cli/antigravity-oauth-token")),
    ("claude", os.path.join(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude"), ".credentials.json")),
):
    full = os.path.abspath(rel)
    if os.path.isfile(full):
        raw = open(full, encoding="utf-8", errors="replace").read()
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        print(f"{prov}\t{full}\tsha256#{digest}")
PY
    exit 0
fi

if [ "$ACTION" = "console" ] && [ "$OAUTH_FORWARD" = "1" ] && [ "$LOCAL_PORT" = "$OAUTH_PORT" ]; then
    echo "LocalPort and OAuthPort cannot be the same ($LOCAL_PORT)." >&2
    exit 1
fi

if [ -z "$SERVER" ]; then
    echo "Specify --server <user@host|ssh-alias>, set QR_REMOTE_SERVER, or configure $CONFIG_DIR/remote.json" >&2
    exit 1
fi

if [ -n "$IDENTITY_FILE" ] && [ "$ACTION" != "ssh-check" ] && [ "$SERVER" != "test.invalid" ] && [ ! -f "$IDENTITY_FILE" ]; then
    echo "SSH IdentityFile does not exist: $IDENTITY_FILE" >&2
    exit 1
fi

quote_posix() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\"'\"'/g")"
}

infer_provider_from_account() {
    _acc=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    case "$_acc" in
        ""|*@*) return 0 ;;
        antigravity|claude|codex) printf '%s\n' "$_acc"; return 0 ;;
        antigravity_pending_*|claude_pending_*|codex_pending_*)
            _p="${_acc%%_*}"
            _rest="${_acc#${_p}_pending_}"
            case "$_rest" in
                ""|*[!0-9a-f]*) return 0 ;;
                *) if [ "${#_rest}" -le 16 ]; then printf '%s\n' "$_p"; fi ;;
            esac
            ;;
        antigravity_*|claude_*|codex_*)
            _p="${_acc%%_*}"
            _rest="${_acc#${_p}_}"
            case "$_rest" in
                ""|*[!0-9a-f]*) return 0 ;;
                *) if [ "${#_rest}" -ge 6 ] && [ "${#_rest}" -le 16 ]; then printf '%s\n' "$_p"; fi ;;
            esac
            ;;
    esac
    return 0
}

# Build base hardened OpenSSH options in "$@" (safe for both ssh and scp).
set -- \
    -o StrictHostKeyChecking=yes \
    -o ConnectTimeout=12 \
    -o ServerAliveInterval=15 \
    -o ServerAliveCountMax=4 \
    -o TCPKeepAlive=yes \
    -o ForwardAgent=no \
    -o ForwardX11=no \
    -o PermitLocalCommand=no
if [ "$SSH_PORT" != "0" ] && [ -n "$SSH_PORT" ]; then
    set -- "$@" -o "Port=$SSH_PORT"
fi
if [ -n "$IDENTITY_FILE" ]; then
    set -- "$@" -o IdentitiesOnly=yes -i "$IDENTITY_FILE"
fi

request_entry_url() {
    origin_q=$(quote_posix "http://127.0.0.1:$LOCAL_PORT")
    next_q=$(quote_posix "$NEXT_PATH")
    cmd="sudo -u qrefresh -H $REMOTE_CLI console-url --origin $origin_q --ttl 300 --next $next_q"
    if [ "$NO_CLIENT_HINT" != 1 ]; then
        cmd="$cmd --installed-script $(quote_posix "$INSTALLED_SCRIPT")"
        if [ -n "${REPO_SCRIPT:-}" ]; then
            cmd="$cmd --client-script $(quote_posix "$REPO_SCRIPT")"
        fi
    fi
    raw_url=$("$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd")
    "$PYTHON_BIN" - "$LOCAL_PORT" "$raw_url" <<'PY'
import re, sys
port, url = sys.argv[1], sys.argv[2].strip()
pattern = r"^" + re.escape(f"http://127.0.0.1:{port}/auth/ssh?ticket=") + r"[0-9A-Za-z._%+&=-]+$"
if not re.fullmatch(pattern, url):
    raise SystemExit("Unexpected console bootstrap URL from remote server")
print(url)
PY
}

request_instance_id() {
    raw_id=$("$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "sudo -u qrefresh -H $REMOTE_CLI console-id" 2>/dev/null || true)
    "$PYTHON_BIN" - "$raw_id" <<'PY'
import re, sys
val = sys.argv[1].strip()
if not re.fullmatch(r"[0-9a-f]{16}", val):
    raise SystemExit("Unable to verify remote console instance ID")
print(val)
PY
}

check_health() {
    expected_id="${1:-}"
    "$PYTHON_BIN" - "$LOCAL_PORT" "$expected_id" <<'PY'
import sys, urllib.request
port = int(sys.argv[1])
expected_id = sys.argv[2].strip()
csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
try:
    with opener.open(f"http://127.0.0.1:{port}/health", timeout=4) as r:
        inst = (r.headers.get("X-QR-Instance") or "").strip()
        ok = (
            r.status == 200
            and (r.headers.get("X-Content-Type-Options") or "").lower() == "nosniff"
            and r.headers.get("Content-Security-Policy") == csp
            and r.read(64) == b"ok"
            and (not expected_id or inst == expected_id)
        )
        raise SystemExit(0 if ok else 1)
except Exception:
    raise SystemExit(1)
PY
}

port_free() {
    "$PYTHON_BIN" - "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    raise SystemExit(1)
finally:
    s.close()
PY
}

open_browser() {
    url="$1"
    if [ "$NO_BROWSER" = "1" ]; then
        echo "Single-use console login (300s): $url"
        return 0
    fi
    if command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$url" >/dev/null 2>&1 &
    elif command -v open >/dev/null 2>&1; then
        open "$url" >/dev/null 2>&1 &
    else
        echo "Single-use console login (300s): $url"
    fi
}

case "$ACTION" in
    ssh-check)
        local_state="occupied_other"
        if port_free "$LOCAL_PORT"; then local_state="free"
        elif check_health; then local_state="active_console_tunnel"
        fi
        oauth_state="occupied"
        if [ "$OAUTH_FORWARD" != "1" ]; then oauth_state="opt_in_off"
        elif port_free "$OAUTH_PORT"; then oauth_state="free"
        fi
        g_out=$("$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -G -- "$SERVER" 2>/dev/null || true)
        probe_rc=1
        probe_out=""
        if [ -n "$IDENTITY_FILE" ] && [ ! -f "$IDENTITY_FILE" ]; then
            probe_out="IdentityFile not found: $IDENTITY_FILE"
        else
            probe_out=$("$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -o BatchMode=yes -n -- "$SERVER" "if ! test -x $REMOTE_CLI; then echo cli_missing; elif ! sudo -n -l -u qrefresh $REMOTE_CLI console-id >/dev/null 2>&1; then echo sudo_denied; elif sudo -n -u qrefresh -H $REMOTE_CLI console-id >/dev/null 2>&1; then echo ok; else echo cli_failed; fi" 2>&1) && probe_rc=0 || probe_rc=$?
        fi
        "$PYTHON_BIN" - "$SSH_BIN" "$SERVER" "$IDENTITY_FILE" "$LOCAL_PORT" "$local_state" \
            "$REMOTE_PORT" "$OAUTH_PORT" "$oauth_state" "$SSH_PORT" "$probe_rc" "$probe_out" "$g_out" <<'PY'
import json, os, sys
(ssh_bin, server, ident, lp, lstate, rp, op, ostate, sp, rc, pout, gout) = sys.argv[1:13]
eff = {}
for line in gout.splitlines():
    parts = line.split(None, 1)
    if len(parts) == 2 and parts[0].lower() in (
        "hostname", "user", "port", "identitiesonly", "forwardagent",
        "forwardx11", "clearallforwardings", "stricthostkeychecking",
    ):
        eff[parts[0].lower()] = parts[1].strip()
ok = (rc == "0" and pout.strip() == "ok")
print(json.dumps({
    "ssh_bin": ssh_bin,
    "server": server,
    "identity_file": ident or "(from ssh_config / agent)",
    "identity_exists": (os.path.isfile(ident) if ident else None),
    "local_port": int(lp),
    "local_port_state": lstate,
    "remote_port": int(rp),
    "oauth_port": int(op),
    "oauth_port_state": ostate,
    "ssh_port": (int(sp) if sp != "0" else eff.get("port")),
    "effective_ssh": eff,
    "connected": rc == "0",
    "remote_cli_ok": ok,
    "probe_status": pout.strip() if rc == "0" else "ssh_failed",
    "probe_output": pout.strip(),
}, indent=2))
raise SystemExit(0 if ok else 1)
PY
        ;;
    login-url)
        request_entry_url "$@"
        ;;
    console-key)
        cmd="sudo -u qrefresh -H $REMOTE_CLI console-key"
        if [ "$ROTATE_KEY" = "1" ]; then
            cmd="$cmd --rotate"
        fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    console)
        expected_id=$(request_instance_id "$@")
        if ! port_free "$LOCAL_PORT"; then
            if check_health "$expected_id"; then
                url=$(request_entry_url "$@")
                echo "Reusing verified active SSH console tunnel on http://127.0.0.1:$LOCAL_PORT/"
                open_browser "$url"
                exit 0
            fi
            echo "Local port $LOCAL_PORT is occupied by another process or a tunnel to a different server. Choose another --local-port." >&2
            exit 1
        fi
        url=$(request_entry_url "$@")
        echo "Console address: http://127.0.0.1:$LOCAL_PORT/ -> remote 127.0.0.1:$REMOTE_PORT   (Ctrl+C closes the SSH tunnel)"
        first=1
        backoff=2
        while :; do
            if [ "$first" != "1" ] && check_health "$expected_id"; then
                echo "Another healthy SSH console tunnel is active on http://127.0.0.1:$LOCAL_PORT/; stopping reconnect loop."
                exit 0
            fi
            add_oauth=0
            if [ "$OAUTH_FORWARD" = "1" ]; then
                if port_free "$OAUTH_PORT"; then
                    add_oauth=1
                    if [ "$first" = "1" ]; then
                        echo "OAuth callback tunnel enabled on 127.0.0.1:$OAUTH_PORT (opt-in via --oauth-forward)."
                    fi
                elif [ "$first" = "1" ]; then
                    echo "Local OAuth callback port $OAUTH_PORT is in use; paste the callback URL in the web console after sign-in."
                fi
            elif [ "$first" = "1" ]; then
                echo "OAuth callback forwarding is off by default (127.0.0.1:$OAUTH_PORT left free for local Codex client; pass --oauth-forward to enable)."
            fi
            if [ "$first" = "1" ]; then
                if [ "$add_oauth" = "1" ]; then
                    "$SSH_BIN" "$@" -o ExitOnForwardFailure=yes -N \
                        -L "127.0.0.1:$LOCAL_PORT:127.0.0.1:$REMOTE_PORT" \
                        -L "127.0.0.1:$OAUTH_PORT:127.0.0.1:$OAUTH_PORT" -- "$SERVER" &
                else
                    "$SSH_BIN" "$@" -o ExitOnForwardFailure=yes -N \
                        -L "127.0.0.1:$LOCAL_PORT:127.0.0.1:$REMOTE_PORT" -- "$SERVER" &
                fi
            else
                if [ "$add_oauth" = "1" ]; then
                    "$SSH_BIN" "$@" -o ExitOnForwardFailure=yes -o BatchMode=yes -N \
                        -L "127.0.0.1:$LOCAL_PORT:127.0.0.1:$REMOTE_PORT" \
                        -L "127.0.0.1:$OAUTH_PORT:127.0.0.1:$OAUTH_PORT" -- "$SERVER" &
                else
                    "$SSH_BIN" "$@" -o ExitOnForwardFailure=yes -o BatchMode=yes -N \
                        -L "127.0.0.1:$LOCAL_PORT:127.0.0.1:$REMOTE_PORT" -- "$SERVER" &
                fi
            fi
            ssh_pid=$!
            trap 'kill "$ssh_pid" 2>/dev/null || true; exit 0' INT TERM
            i=0
            while [ $i -lt 40 ]; do
                if check_health "$expected_id"; then break; fi
                if ! kill -0 "$ssh_pid" 2>/dev/null; then break; fi
                sleep 0.25
                i=$((i + 1))
            done
            if check_health "$expected_id"; then
                if [ "$first" = "1" ]; then
                    open_browser "$url"
                    first=0
                else
                    echo "SSH console tunnel reconnected on http://127.0.0.1:$LOCAL_PORT/"
                fi
                backoff=2
                wait "$ssh_pid" || true
            else
                kill "$ssh_pid" 2>/dev/null || true
                if [ "$first" = "1" ] || [ "$ONCE" = "1" ]; then
                    echo "SSH tunnel or console health validation failed." >&2
                    exit 1
                fi
            fi
            [ "$ONCE" != "1" ] || exit 0
            echo "SSH tunnel disconnected; reconnecting in ${backoff}s..."
            sleep "$backoff"
            backoff=$((backoff * 2))
            [ "$backoff" -le 15 ] || backoff=15
        done
        ;;
    install)
        if [ -z "$PROJECT_DIR" ] || [ ! -f "$PROJECT_DIR/quota_refresh/__main__.py" ]; then
            echo "Repository source directory not found. Pass --project-dir <repo_root>." >&2
            exit 1
        fi
        SCP_BIN=$(command -v scp)
        tmp_tgz=$(mktemp "${TMPDIR:-/tmp}/quota-release.XXXXXXXX")
        trap 'rm -f "$tmp_tgz"' EXIT
        trap 'rm -f "$tmp_tgz"; exit 130' INT
        trap 'rm -f "$tmp_tgz"; exit 143' TERM
        hashes=$("$PYTHON_BIN" - "$PROJECT_DIR" "$VERIFY" "$tmp_tgz" <<'PY'
import hashlib, pathlib, re, subprocess, sys, tarfile
root, verify, archive = pathlib.Path(sys.argv[1]), sys.argv[2] == "1", sys.argv[3]
manifest = root / "deploy/package.files"
names = []
for line in manifest.read_text(encoding="utf-8").splitlines():
    kind, name = line.split(" ")
    if kind not in ("release", "verify") or not re.fullmatch(r"[.A-Za-z0-9_-]+(?:/[.A-Za-z0-9_-]+)*", name):
        raise SystemExit("Invalid package manifest")
    if ".." in name or name.startswith("-"):
        raise SystemExit("Invalid package member")
    if kind == "release" or verify:
        names.append(name)
if (root / ".git").exists():
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "quota_refresh", "deploy",
        "tests", "LICENSE", "THIRD_PARTY_NOTICES", "README.md", "README.zh-CN.md", "SECURITY.md", "compose.yaml",
        ".dockerignore", ".gitignore", ".gitattributes", "Dockerfile"], cwd=root).decode().split("\0")
    if set(names) - set(tracked) - {"deploy/package.files"}:
        raise SystemExit("Package contains untracked files")
with tarfile.open(archive, "w:gz", dereference=True) as tf:
    for name in names:
        path = root / name
        if not path.is_file() or path.resolve() != root.resolve() / name or path.is_symlink():
            raise SystemExit("Missing or linked package member: " + name)
        tf.add(path, arcname=name, recursive=False)
h = hashlib.sha256()
with open(archive, "rb") as fh:
    for chunk in iter(lambda: fh.read(65536), b""):
        h.update(chunk)
print(h.hexdigest(), hashlib.sha256(("\n".join(names) + "\n").encode()).hexdigest())
PY
)
        digest=${hashes% *}
        listing=${hashes#* }
        stage=$("$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -o BatchMode=yes -- "$SERVER" 'mktemp -d /tmp/quota-release.XXXXXXXX')
        case "$stage" in
            /tmp/quota-release.[a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9][a-zA-Z0-9]) ;;
            *) echo "Unexpected staging path: $stage" >&2; exit 1 ;;
        esac
        "$SCP_BIN" "$@" -o BatchMode=yes -- "$tmp_tgz" "$SERVER:$stage/release.tgz"
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "cd $stage && echo '$digest  release.tgz' | sha256sum -c - && tar -tzf release.tgz > members && echo '$listing  members' | sha256sum -c - && tar -xzf release.tgz && sudo -n sh deploy/install.sh"
        if [ "$VERIFY" = "1" ]; then
            "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "sudo -n chgrp -R qrefresh $stage && chmod -R g+rX,o-rwx $stage && sudo -n sh $stage/deploy/verify.sh"
        fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "rm -rf -- $stage"
        ;;
    status|empty-trash|clear-client-hint)
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "sudo -u qrefresh -H $REMOTE_CLI $ACTION"
        ;;
    doctor)
        cmd="sudo -u qrefresh -H $REMOTE_CLI doctor"
        if [ "$DOCTOR_JSON" = "1" ]; then cmd="$cmd --json"; fi
        if [ "$DOCTOR_NOTIFY" = "1" ]; then cmd="$cmd --notify"; fi
        if [ "$CHECK_NETWORK" = "1" ]; then cmd="$cmd --check-network"; fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    access)
        cmd="sudo -u qrefresh -H $REMOTE_CLI access"
        if [ "$FIREWALL_HINT" = "1" ]; then cmd="$cmd --firewall-hint"; fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    add-account)
        if [ -z "$PROVIDER" ]; then
            echo "Specify --provider <codex|antigravity|claude> for add-account (--account is optional)" >&2
            exit 1
        fi
        case "$PROVIDER" in
            codex|antigravity|claude) ;;
            *) echo "Unsupported provider: $PROVIDER" >&2; exit 2 ;;
        esac
        cmd="sudo -u qrefresh -H $REMOTE_CLI add"
        if [ -n "$ACCOUNT" ]; then cmd="$cmd $(quote_posix "$ACCOUNT")"; fi
        cmd="$cmd $PROVIDER"
        if [ -n "$LABEL" ]; then cmd="$cmd --label $(quote_posix "$LABEL")"; fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    batch-login)
        prov="${PROVIDER:-codex}"
        case "$prov" in
            codex|antigravity|claude) ;;
            *) echo "Unsupported provider: $prov" >&2; exit 2 ;;
        esac
        case "$COUNT" in
            ""|*[!0-9]*) echo "Count must be an integer between 1 and 20" >&2; exit 2 ;;
        esac
        if [ "$COUNT" -lt 1 ] || [ "$COUNT" -gt 20 ]; then
            echo "Count must be between 1 and 20" >&2
            exit 2
        fi
        json_raw=$("$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "sudo -u qrefresh -H $REMOTE_CLI batch-login $prov --count $COUNT")
        printf '%s\n' "$json_raw"
        if [ "$prov" = "codex" ] && [ "$OAUTH_FORWARD" = "1" ]; then
            cb_port=$("$PYTHON_BIN" - "$OAUTH_PORT" "$json_raw" <<'PY'
import json, sys
default_port = int(sys.argv[1])
try:
    items = json.loads(sys.argv[2])
    if isinstance(items, list) and items and isinstance(items[0], dict) and items[0].get("callback_port"):
        print(int(items[0]["callback_port"]))
    else:
        print(default_port)
except Exception:
    print(default_port)
PY
)
            if port_free "$cb_port"; then
                echo "Forwarding local OAuth callback 127.0.0.1:$cb_port -> remote 127.0.0.1:$cb_port (Ctrl+C when done)..."
                "$SSH_BIN" "$@" -o ExitOnForwardFailure=yes -N -L "127.0.0.1:$cb_port:127.0.0.1:$cb_port" -- "$SERVER"
            fi
        fi
        ;;
    probe-policy)
        if [ -z "$PROVIDER" ]; then
            echo "Specify --provider <codex|antigravity|claude> for probe-policy" >&2
            exit 1
        fi
        case "$PROVIDER" in
            codex|antigravity|claude) ;;
            *) echo "Unsupported provider: $PROVIDER" >&2; exit 2 ;;
        esac
        cmd="sudo -u qrefresh -H $REMOTE_CLI probe-policy $PROVIDER"
        if [ -n "$ENABLED_OPT" ]; then
            case "$ENABLED_OPT" in
                on|off) cmd="$cmd --enabled $ENABLED_OPT" ;;
                *) echo "--enabled must be 'on' or 'off'" >&2; exit 2 ;;
            esac
        fi
        if [ -n "$PROBE_SECONDS" ]; then
            case "$PROBE_SECONDS" in
                *[!0-9]*) echo "--every must be a positive integer" >&2; exit 2 ;;
            esac
            cmd="$cmd --every $PROBE_SECONDS"
        fi
        if [ -n "$MIN_PROBE_SECONDS" ]; then
            case "$MIN_PROBE_SECONDS" in
                *[!0-9]*) echo "--min-every must be a positive integer" >&2; exit 2 ;;
            esac
            cmd="$cmd --min-every $MIN_PROBE_SECONDS"
        fi
        if [ -n "$ACCEL_RATIOS" ]; then
            cmd="$cmd --ratios $(quote_posix "$ACCEL_RATIOS")"
        fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    codex-login)
        target="${ACCOUNT:-codex}"
        target_q=$(quote_posix "$target")
        if [ "$DEVICE_AUTH" = "1" ]; then
            "$SSH_BIN" "$@" -o ClearAllForwardings=yes -t -- "$SERVER" "sudo -u qrefresh -H $REMOTE_CLI login $target_q"
        else
            if port_free 1455; then
                "$SSH_BIN" "$@" -o ExitOnForwardFailure=yes -t -L "127.0.0.1:1455:127.0.0.1:1455" -- "$SERVER" "sudo -u qrefresh -H $REMOTE_CLI login --browser $target_q"
            else
                echo "Local port 1455 (used by official Codex CLI) is busy. Use 'quota-refresh console' and paste the callback URL in the web UI, or pass --device-auth." >&2
                exit 1
            fi
        fi
        ;;
    antigravity-login)
        target="${ACCOUNT:-antigravity}"
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -t -- "$SERVER" "sudo --preserve-env=SSH_CONNECTION,SSH_TTY -u qrefresh -H $REMOTE_CLI login $(quote_posix "$target")"
        ;;
    claude-login)
        target="${ACCOUNT:-claude}"
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -t -- "$SERVER" "sudo -u qrefresh -H $REMOTE_CLI login $(quote_posix "$target")"
        ;;
    models)
        target="${ACCOUNT:-antigravity}"
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "sudo -u qrefresh -H $REMOTE_CLI models $(quote_posix "$target")"
        ;;
    wake-test)
        target="${ACCOUNT:-antigravity}"
        cmd="sudo -u qrefresh -H $REMOTE_CLI wake-now $(quote_posix "$target")"
        if [ -n "$GROUP_FILTER" ]; then
            cmd="$cmd --group $(quote_posix "$GROUP_FILTER")"
        fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    redeem-card)
        target="${ACCOUNT:-codex}"
        cmd="sudo -u qrefresh -H $REMOTE_CLI redeem-now $(quote_posix "$target")"
        if [ -n "$CARD_ID" ]; then
            cmd="$cmd --card $(quote_posix "$CARD_ID")"
        fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    backup)
        if [ -z "$BACKUP_OUT" ]; then
            echo "Specify --out <remote_archive_path> for backup" >&2
            exit 1
        fi
        cmd="sudo -u qrefresh -H $REMOTE_CLI backup --out $(quote_posix "$BACKUP_OUT")"
        if [ "$BACKUP_ENCRYPT" = "1" ]; then
            cmd="$cmd --encrypt"
        fi
        if [ -n "$PASSPHRASE_FILE" ]; then cmd="$cmd --passphrase-file $(quote_posix "$PASSPHRASE_FILE")"; fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    trash)
        if [ -z "$ACCOUNT" ]; then
            echo "Specify --account <id, prefix, email, or label> for trash" >&2
            exit 1
        fi
        cmd="sudo -u qrefresh -H $REMOTE_CLI trash $(quote_posix "$ACCOUNT")"
        if [ -n "$REASON" ]; then
            cmd="$cmd --reason $(quote_posix "$REASON")"
        fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    restore)
        if [ -n "$BACKUP_IN" ]; then
            cmd="sudo -u qrefresh -H $REMOTE_CLI restore --in $(quote_posix "$BACKUP_IN")"
            if [ "$BACKUP_DRY_RUN" = "1" ]; then cmd="$cmd --dry-run"; fi
            if [ "$BACKUP_FORCE" = "1" ]; then cmd="$cmd --force"; fi
            if [ -n "$PASSPHRASE_FILE" ]; then cmd="$cmd --passphrase-file $(quote_posix "$PASSPHRASE_FILE")"; fi
        else
            if [ -z "$ACCOUNT" ]; then
                echo "Specify --account <id, prefix, email, or label> for Recycle Bin restore, or --in <archive> for backup restore" >&2
                exit 1
            fi
            cmd="sudo -u qrefresh -H $REMOTE_CLI restore $(quote_posix "$ACCOUNT")"
            if [ "$ENABLE_ON_RESTORE" = "1" ]; then
                cmd="$cmd --enable"
            fi
        fi
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -n -- "$SERVER" "$cmd"
        ;;
    sync-local|import-auth)
        if [ "$ACTION" = "sync-local" ]; then
            prov="${PROVIDER:-}"
            if [ -z "$prov" ]; then
                if [ -z "${ACCOUNT:-}" ]; then
                    prov="codex"
                else
                    prov=$(infer_provider_from_account "$ACCOUNT")
                fi
                if [ -z "$prov" ]; then
                    echo "Specify --provider (codex, antigravity, or claude) for account '$ACCOUNT'" >&2
                    exit 1
                fi
            fi
            target="${ACCOUNT:-$prov}"
            mode="sync"
        else
            prov="${PROVIDER:-}"
            if [ -z "$prov" ] && [ -n "${ACCOUNT:-}" ]; then
                prov=$(infer_provider_from_account "$ACCOUNT")
            fi
            target="${ACCOUNT:-$PROVIDER}"
            mode="import"
        fi
        if [ -z "$target" ]; then
            echo "Specify --account <id, prefix, email, or provider> for $ACTION" >&2
            exit 1
        fi
        payload_tmp=$(mktemp "${TMPDIR:-/tmp}/quota-cred.XXXXXX")
        raw_tmp=""
        chmod 0600 "$payload_tmp"
        trap 'rm -f "$payload_tmp" ${raw_tmp:+"$raw_tmp"}' EXIT
        trap 'rm -f "$payload_tmp" ${raw_tmp:+"$raw_tmp"}; exit 130' INT
        trap 'rm -f "$payload_tmp" ${raw_tmp:+"$raw_tmp"}; exit 143' TERM
        input_path=""
        if [ "$mode" = "import" ]; then
            if [ -n "$CREDENTIAL_FILE" ]; then
                input_path="$CREDENTIAL_FILE"
            else
                raw_tmp=$(mktemp "${TMPDIR:-/tmp}/quota-raw.XXXXXX")
                chmod 0600 "$raw_tmp"
                cat > "$raw_tmp"
                input_path="$raw_tmp"
            fi
        fi
        "$PYTHON_BIN" - "$mode" "$prov" "$SELECT_QUERY" "$input_path" > "$payload_tmp" <<'PY'
import json, os, sys
mode, prov, sel, cfile = sys.argv[1], sys.argv[2].strip().lower(), sys.argv[3].strip(), sys.argv[4]
if mode == "sync":
    home = os.path.expanduser("~")
    mapping = {
        "codex": os.path.join(os.environ.get("CODEX_HOME") or os.path.join(home, ".codex"), "auth.json"),
        "antigravity": os.path.join(home, ".gemini/antigravity-cli/antigravity-oauth-token"),
        "claude": os.path.join(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude"), ".credentials.json"),
    }
    if prov not in mapping:
        raise SystemExit(f"Unsupported provider: {prov}")
    path = os.path.abspath(mapping[prov])
else:
    path = os.path.abspath(os.path.expanduser(cfile))
try:
    with open(path, "rb") as fh:
        raw_bytes = fh.read(262145)
except OSError as err:
    if mode == "sync" and prov == "claude" and sys.platform == "darwin":
        raise SystemExit("Claude Code may use macOS Keychain. Use claude-login or import-auth with an exported file.")
    raise SystemExit(f"Could not read credential file: {err}")
if len(raw_bytes) > 262144:
    raise SystemExit("Credential input exceeds 256 KiB")
try:
    raw = raw_bytes.decode("utf-8-sig").strip()
except UnicodeDecodeError as err:
    raise SystemExit(f"Credential input must be valid UTF-8: {err}")
if not raw:
    raise SystemExit("Credential input is empty")
if raw[:1] not in ("{", "["):
    if mode == "sync" or sel:
        raise SystemExit("Expected valid JSON credential payload")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in '{}[]":,' for ch in raw):
        raise SystemExit("Credential input must be valid JSON or a single refresh_token string")
    sys.stdout.write(raw)
    raise SystemExit(0)
try:
    doc = json.loads(raw)
except ValueError as err:
    raise SystemExit(f"Credential JSON is malformed: {err}")
def _trim_prov(src):
    if not isinstance(src, dict):
        return None
    out_p = {k: str(src[k]).strip() for k in ("issuer", "client_id") if isinstance(src.get(k), str) and src[k].strip()}
    return out_p or None

def _pstr(obj, *keys):
    if not isinstance(obj, dict):
        return ""
    for k in keys:
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""

def _jwt_iss(tok):
    if not tok or tok.count(".") != 2:
        return ""
    import base64
    try:
        seg = tok.split(".")[1]
        seg += "=" * (-len(seg) % 4)
        claims = json.loads(base64.urlsafe_b64decode(seg.encode("ascii")).decode("utf-8"))
        return _pstr(claims, "iss").lower()
    except Exception:
        return ""

def _is_pos_ts(val):
    if isinstance(val, bool) or val is None:
        return False
    if isinstance(val, (int, float)):
        return val > 0 and val == val and val != float("inf")
    if isinstance(val, str):
        s = val.strip()
        return s.isascii() and s.isdigit() and int(s) > 0
    return False

def _detect_vendors(obj, _depth=0):
    if not isinstance(obj, dict):
        return set()
    v = set()
    rt = _pstr(obj, "refresh_token", "refreshToken")
    if rt.startswith("1//"):
        v.add("antigravity")
    if rt.startswith("sk-ant-"):
        v.add("claude")
    if _pstr(obj, "auth_mode", "authMode").lower() in ("chatgpt", "codex"):
        v.add("codex")
    toks = obj.get("tokens") if isinstance(obj.get("tokens"), dict) else {}
    if isinstance(obj.get("tokens"), dict):
        v.add("codex")
    for pc in (obj, toks):
        pr = pc.get("oauth_provenance")
        if isinstance(pr, dict) and (_pstr(pr, "issuer") or _pstr(pr, "client_id")):
            v.add("codex")
    if any(_pstr(obj, k) for k in ("chatgpt_account_id", "chatgptAccountId", "OPENAI_API_KEY", "openai_api_key")):
        v.add("codex")
    nt = obj.get("token") if isinstance(obj.get("token"), dict) else {}
    co = obj.get("claudeAiOauth") if isinstance(obj.get("claudeAiOauth"), dict) else {}
    for srt in (_pstr(toks, "refresh_token", "refreshToken"), _pstr(nt, "refresh_token", "refreshToken"), _pstr(co, "refreshToken", "refresh_token")):
        if srt.startswith("1//"):
            v.add("antigravity")
        elif srt.startswith("sk-ant-"):
            v.add("claude")
    jwt_google = False
    for cj in (_pstr(obj, "id_token", "idToken"), _pstr(toks, "id_token", "idToken"), _pstr(nt, "id_token", "idToken")):
        iss = _jwt_iss(cj)
        if "openai.com" in iss or "chatgpt.com" in iss:
            v.add("codex")
        elif "accounts.google.com" in iss:
            v.add("antigravity")
            jwt_google = True
    if _pstr(obj, "account_id", "accountId") and _pstr(obj, "id_token", "idToken") and not jwt_google and not rt.startswith("1//"):
        v.add("codex")
    if isinstance(obj.get("claudeAiOauth"), dict) or _pstr(obj, "subscriptionType", "rateLimitTier"):
        v.add("claude")
    if (_pstr(obj, "auth_method", "authMethod").lower() in ("consumer", "google", "antigravity", "workspace")
            or _pstr(obj, "id_token_email")
            or (nt and (_pstr(nt, "expiry") or _is_pos_ts(nt.get("expiry_timestamp"))))):
        v.add("antigravity")
    if _depth < 4:
        for sub in (toks, nt, co):
            if sub:
                v |= _detect_vendors(sub, _depth + 1)
    return v

outer_meta = {}
if isinstance(doc, dict) and isinstance(doc.get("accounts"), (list, dict)):
    outer_meta = {k: v for k, v in doc.items() if k != "accounts"}
    doc = list(doc["accounts"].values()) if isinstance(doc["accounts"], dict) else doc["accounts"]
outer_vendors = _detect_vendors(outer_meta) if outer_meta else set()
if len(outer_vendors) > 1:
    raise SystemExit(f"Outer credential wrapper contains conflicting vendors: {', '.join(sorted(outer_vendors))}")
if outer_vendors and prov in ("codex", "antigravity", "claude") and outer_vendors != {prov}:
    raise SystemExit(f"Outer credential wrapper is for {', '.join(sorted(outer_vendors))}, not {prov}")
if isinstance(doc, list):
    if sel.startswith("#") or sel.isdigit():
        raw_idx = sel[1:] if sel.startswith("#") else sel
        if not (raw_idx.isascii() and raw_idx.isdigit()):
            raise SystemExit(f"Invalid account index: {sel}")
        idx = int(raw_idx)
        if not 1 <= idx <= len(doc):
            raise SystemExit(f"Account index {sel} out of range (total {len(doc)})")
        doc = doc[idx - 1]
    elif sel:
        _ID_KEYS = ("email", "id_token_email", "account_id", "accountId", "chatgpt_account_id", "chatgptAccountId",
                    "workspace", "workspace_name", "workspaceName", "label", "name", "id")
        def _ident_haystack(item):
            parts = []
            for src in (item, item.get("tokens"), item.get("token"), item.get("claudeAiOauth")):
                if isinstance(src, dict):
                    for k in _ID_KEYS:
                        v = src.get(k)
                        if isinstance(v, str) and v.strip():
                            parts.append(v.strip().casefold())
            return "\n".join(parts)
        q = sel.casefold()
        matches = [x for x in doc if isinstance(x, dict) and q in _ident_haystack(x)]
        if len(matches) != 1:
            raise SystemExit(f"Selection '{sel}' matched {len(matches)} entries; specify an unambiguous query or #index")
        doc = matches[0]
    elif len(doc) == 1:
        doc = doc[0]
    else:
        raise SystemExit(f"Multi-account JSON contains {len(doc)} entries; pass --select (<email>, <workspace>, or #index)")
elif not isinstance(doc, dict):
    raise SystemExit("Credential JSON must be an object or array")
if not isinstance(doc, dict):
    raise SystemExit("Credential entry must be a JSON object")
item_vendors = _detect_vendors(doc)
combined_vendors = outer_vendors | item_vendors
if len(combined_vendors) > 1:
    raise SystemExit(f"Credential contains conflicting vendors: {', '.join(sorted(combined_vendors))}")
expected_vendor = next(iter(combined_vendors)) if len(combined_vendors) == 1 else ""
if expected_vendor and prov in ("codex", "antigravity", "claude") and expected_vendor != prov:
    raise SystemExit(f"Credential is for {expected_vendor}, not {prov}")
if outer_meta:
    for _ok in ("auth_mode", "authMode", "auth_method", "authMethod", "subscriptionType", "rateLimitTier",
                "id_token_email", "chatgpt_account_id", "chatgptAccountId"):
        if outer_meta.get(_ok) is not None and doc.get(_ok) is None:
            doc[_ok] = outer_meta[_ok]
    if isinstance(outer_meta.get("oauth_provenance"), dict) and doc.get("oauth_provenance") is None:
        doc["oauth_provenance"] = outer_meta["oauth_provenance"]

if isinstance(doc.get("claudeAiOauth"), dict):
    co = doc["claudeAiOauth"]
    mc = {k: co[k] for k in ("refreshToken", "subscriptionType", "rateLimitTier")
          if co.get(k) is not None and str(co[k]).strip()}
    if "refreshToken" not in mc:
        raise SystemExit("Claude credential has no refreshToken")
    doc = {"claudeAiOauth": mc}
elif (str(doc.get("auth_mode") or doc.get("authMode") or "").strip().lower() == "apikey"
      or ((doc.get("OPENAI_API_KEY") or doc.get("openai_api_key")) and not isinstance(doc.get("tokens"), dict))
      or doc.get("personal_access_token") or doc.get("personalAccessToken")):
    raise SystemExit("API keys and short-lived personal access tokens are not supported; provide an OAuth refresh_token")
elif isinstance(doc.get("tokens"), dict):
    t = doc["tokens"]
    toks = {k: t[k] for k in ("id_token", "idToken", "access_token", "accessToken",
                              "refresh_token", "refreshToken", "account_id", "accountId")
            if t.get(k) is not None and str(t[k]).strip()}
    if "account_id" not in toks and "accountId" not in toks:
        for top_k in ("account_id", "accountId", "chatgpt_account_id", "chatgptAccountId"):
            if doc.get(top_k) is not None and str(doc[top_k]).strip():
                toks["account_id"] = str(doc[top_k]).strip()
                break
    mp = _trim_prov(t.get("oauth_provenance") or doc.get("oauth_provenance"))
    if mp:
        toks["oauth_provenance"] = mp
    doc = {"auth_mode": "chatgpt", "tokens": toks}
elif isinstance(doc.get("token"), dict):
    tk = doc["token"]
    mt = {k: tk[k] for k in ("access_token", "accessToken", "refresh_token", "refreshToken",
                             "token_type", "expiry", "expiry_timestamp", "id_token", "idToken")
          if tk.get(k) is not None}
    am_val = _pstr(doc, "auth_method", "authMethod")
    out = {"token": mt}
    if am_val:
        out["auth_method"] = am_val
    elif expected_vendor == "antigravity" or (not expected_vendor and prov == "antigravity"):
        out["auth_method"] = "consumer"
    for k in ("id_token", "idToken", "id_token_email"):
        if doc.get(k) is not None and str(doc[k]).strip():
            out[k] = doc[k]
    doc = out
else:
    flat = {k: doc[k] for k in ("auth_mode", "authMode", "id_token", "idToken", "access_token", "accessToken",
                                "refresh_token", "refreshToken", "account_id", "accountId",
                                "chatgpt_account_id", "chatgptAccountId", "expiry_timestamp",
                                "auth_method", "authMethod", "id_token_email",
                                "subscriptionType", "rateLimitTier")
            if doc.get(k) is not None}
    mp = _trim_prov(doc.get("oauth_provenance"))
    if mp:
        flat["oauth_provenance"] = mp
    doc = flat
out_vendors = _detect_vendors(doc)
if expected_vendor:
    if out_vendors and not out_vendors.issubset({expected_vendor}):
        raise SystemExit(f"Trimmed credential vendor conflict: expected {expected_vendor}, got {', '.join(sorted(out_vendors))}")
    if expected_vendor not in out_vendors:
        if expected_vendor == "claude":
            doc = {"claudeAiOauth": {}, "accounts": [doc]}
        elif expected_vendor == "codex":
            doc = {"auth_mode": "chatgpt", "accounts": [doc]}
        elif expected_vendor == "antigravity":
            doc = {"auth_method": "consumer", "accounts": [doc]}
elif len(out_vendors) > 1 or (out_vendors and prov in ("codex", "antigravity", "claude") and out_vendors != {prov}):
    raise SystemExit(f"Trimmed credential contains conflicting vendors: {', '.join(sorted(out_vendors))}")
sys.stdout.write(json.dumps(doc, ensure_ascii=False, separators=(",", ":")))
PY
        [ -z "$raw_tmp" ] || rm -f "$raw_tmp"
        "$SSH_BIN" "$@" -o ClearAllForwardings=yes -o RequestTTY=no -T -- "$SERVER" "sudo -u qrefresh -H $REMOTE_CLI import-auth $(quote_posix "$target")" < "$payload_tmp"
        rm -f "$payload_tmp"
        ;;
    *)
        echo "Unsupported action: $ACTION" >&2
        printf 'Run directly over SSH: ssh -o ClearAllForwardings=yes -o ForwardAgent=no -o ForwardX11=no -- %s "sudo -u qrefresh -H %s %s"\n' \
            "$SERVER" "$REMOTE_CLI" "$ACTION" >&2
        exit 2
        ;;
esac

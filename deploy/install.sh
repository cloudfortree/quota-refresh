#!/bin/sh
# Debian/Ubuntu native deployment. Executed from the checked-out release as root.
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo 'Run install.sh as root' >&2; exit 1; }
exec 9>/run/lock/quota-refresh-install.lock
flock 9
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l LC_ALL=C
base=/opt/quota-refresh
mode=${1:-full}
unit_dir=/etc/systemd/system
job_dir=/etc/quota-refresh/jobs
launcher=/usr/local/bin/quota-refresh
python_bin=/usr/bin/python3

# The deployment ID covers the assets as well as the application. The catalog has its own code-only ID.
release_id() (
    cd "$1" || exit 1
    sha256sum quota_refresh/*.py quota_refresh/schema.sql deploy/*.service deploy/jobs/* deploy/quota-refresh |
        sha256sum | cut -c1-16
)

release_manifest() {
    "$python_bin" -IB - "$@" <<'PY'
from pathlib import Path
import ast, hashlib, json, sys

def describe(root):
    package = root / "quota_refresh"
    schema = (package / "schema.sql").read_bytes()
    assets = [root / "deploy/quota-refresh", root / "deploy/quota-refresh-worker.service"]
    jobs = {"daily-doctor": ["doctor", "--json", "--notify"], "prune-history": ["prune"]}
    cli = {node.value for node in ast.walk(ast.parse((package / "__main__.py").read_text("utf-8")))
           if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    needed = {"wait-ready", "worker", "doctor", "prune", "--json", "--notify"}
    if not needed <= cli:
        raise SystemExit("Release CLI lacks required capabilities")
    for name, command in jobs.items():
        job = root / "deploy/jobs" / name
        if "exec /usr/local/bin/quota-refresh " + " ".join(command) not in job.read_text("utf-8").splitlines():
            raise SystemExit("Incompatible built-in job: " + name)
        assets.append(job)
    return {"schema": hashlib.sha256(schema).hexdigest(), "cli": sorted(needed), "jobs": jobs,
            "assets": {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in assets}}

def checked(root):
    path = root / "release-manifest.json"
    if not path.is_file() or path.is_symlink():
        raise SystemExit("Unversioned release: cannot verify schema or built-in jobs")
    data = json.loads(path.read_text("utf-8"))
    if data != describe(root):
        raise SystemExit("Release manifest or deployment assets do not match")
    return data

mode, folder, *rest = sys.argv[1:]
root = Path(folder)
if mode == "write":
    (root / "release-manifest.json").write_text(json.dumps(describe(root), indent=2) + "\n", encoding="utf-8")
else:
    target = checked(root)
    source = checked(Path(rest[0]))
    if source["schema"] != target["schema"] or source["jobs"] != target["jobs"]:
        raise SystemExit("Incompatible schema or built-in jobs; restore a matching backup offline")
PY
}

activate_release() {
    incoming=$base/releases/$1
    install -m 0755 "$incoming/deploy/quota-refresh" "$launcher" || return 1
    install -m 0755 "$incoming/deploy/jobs/daily-doctor" "$incoming/deploy/jobs/prune-history" "$job_dir/" || return 1
    install -m 0644 "$incoming/deploy/quota-refresh-worker.service" "$unit_dir/" || return 1
    ln -sfn "$incoming" "$base/.current-new" || return 1
    mv -Tf "$base/.current-new" "$base/current" || return 1
    systemctl daemon-reload || return 1
}

restart_checked() {
    started=$(date +%s)
    systemctl restart quota-refresh-worker &&
        systemctl is-active --quiet quota-refresh-worker &&
        timeout 75 runuser -u qrefresh -- "$launcher" wait-ready --since "$started" &&
        timeout 120 runuser -u qrefresh -- "$launcher" doctor
}

remember_previous() {
    printf '%s\n' "$1" > "$base/.previous-release.tmp"
    chmod 0644 "$base/.previous-release.tmp"
    mv -Tf "$base/.previous-release.tmp" "$base/.previous-release"
}

"$python_bin" -IB - <<'PY'
from pathlib import Path
import ast, sys
if sys.version_info < (3, 10):
    raise SystemExit("Python >= 3.10 required before installation")
for path in Path("quota_refresh").glob("*.py"):
    src = path.read_text(encoding="utf-8")
    ast.parse(src, filename=str(path), feature_version=(3, 10))
    compile(src, str(path), "exec")
PY

case "$mode" in
  full) postgres_package=postgresql ;;
  --worker-only)
    postgres_package=
    test -r /etc/quota-refresh/env || { echo 'Configure QR_DSN and QR_RUNNER in /etc/quota-refresh/env' >&2; exit 1; } ;;
  --rollback)
    target_release=${2:-}
    if [ -z "$target_release" ]; then
        if [ -r "$base/.previous-release" ]; then
            IFS= read -r target_release < "$base/.previous-release" || true
        fi
        if [ -z "$target_release" ]; then
            echo "No previous release recorded in $base/.previous-release; pass an explicit release ID" >&2
            exit 1
        fi
    fi
    case "$target_release" in
        ""|*/*|.*|-*|*[![:alnum:]_-]*)
            echo "Invalid release ID: $target_release" >&2
            exit 2
            ;;
    esac
    if [ ! -d "$base/releases/$target_release/quota_refresh" ]; then
        echo "Release $target_release not found under $base/releases" >&2
        exit 1
    fi
    current=$(readlink -f "$base/current")
    cur_release=$(basename "$current")
    target="$base/releases/$target_release"
    [ "$current" = "$base/releases/$cur_release" ] && [ "$cur_release" != "$target_release" ] &&
        [ "$(readlink -f "$target")" = "$target" ] || { echo 'Invalid rollback source or target' >&2; exit 1; }
    release_manifest check "$target" "$current"
    [ "$(release_id "$current")" = "$cur_release" ] && [ "$(release_id "$target")" = "$target_release" ] ||
        { echo 'Release integrity check failed' >&2; exit 1; }
    # Check the installed DB before touching the launcher, symlink or systemd assets.
    runuser -u qrefresh -- sh -ec '
        if [ -r /etc/quota-refresh/env ]; then set -a; . /etc/quota-refresh/env; set +a; fi
        cd "$1"
        exec /usr/bin/python3 -B -
    ' sh "$current" <<'PY'
from quota_refresh.db import connect
with connect() as db:
    db.execute("SELECT auth_listener, mfa_verified, auth_version FROM admin_sessions LIMIT 0")
    db.execute("SELECT claim_token, claim_expires_at FROM alert_deliveries LIMIT 0")
    for row in db.execute("SELECT name,entry FROM jobs WHERE name IN ('prune-history','daily-doctor')"):
        if row["name"] != row["entry"]:
            raise SystemExit("Conflicting built-in job entry")
PY
    if activate_release "$target_release" && restart_checked; then
        remember_previous "$cur_release"
        echo "Rolled back application and deployment assets to $target_release"
    else
        echo "Rollback failed; recovering $cur_release" >&2
        activate_release "$cur_release" && restart_checked ||
            { echo "Recovery failed; inspect quota-refresh-worker immediately" >&2; exit 1; }
        exit 1
    fi
    exit 0
    ;;
  *) echo 'Usage: install.sh [--worker-only | --rollback [release_id]]' >&2; exit 2 ;;
esac
apt-get -qq update
apt-get -y -qq --no-install-recommends install $postgres_package postgresql-client openssl python3-psycopg python3-psycopg-c ca-certificates curl bubblewrap tzdata zstd
if [ "$mode" = full ]; then systemctl start postgresql; fi
sh deploy/prepare.sh "$mode"
install -d -o qrefresh -g qrefresh -m 0700 /var/backups/quota-refresh
# Move an older installation's implicit runner and time zone to its own configuration.
if [ "$mode" = full ] && [ -d "$base/current/quota_refresh" ] && [ ! -e /etc/quota-refresh/env ]; then
    old_config=$(cd "$base/current" && runuser -u qrefresh -- /usr/bin/python3 -B -c '
import shlex
from quota_refresh.profiles import RUNNER
from quota_refresh.console import ZONE
print("QR_RUNNER=" + shlex.quote(RUNNER))
print("QR_TZ=" + shlex.quote(ZONE.key))')
    install -o root -g qrefresh -m 0640 /dev/null /etc/quota-refresh/env
    printf '%s\n' "$old_config" > /etc/quota-refresh/env
fi
if [ "$mode" = "--worker-only" ] && [ -w /etc/quota-refresh/env ] && ! grep -q '^QR_CONSOLE_PORT=' /etc/quota-refresh/env; then
    printf 'QR_CONSOLE_PORT=0\n' >> /etc/quota-refresh/env
fi
if [ ! -x "$base/bin/codex" ] || [ ! -x "$base/bin/agy" ] || [ ! -x "$base/bin/claude" ] ||
   [ "$("$base/bin/codex" --version)" != 'codex-cli 0.172.0' ] || [ "$("$base/bin/agy" --version)" != '1.5.20' ] ||
   [ "$("$base/bin/claude" --version 2>/dev/null)" != '2.1.337 (Claude Code)' ]; then
    sh deploy/install-clients.sh "$base/bin"
fi
release=$(release_id .)
install -d "$base/releases"
if [ ! -d "$base/releases/$release" ]; then
    staging=$(mktemp -d "$base/releases/.install-XXXXXXXX")
    chmod 0755 "$staging"
    install -d "$staging/quota_refresh"
    if [ -f LICENSE ]; then install -m 0644 LICENSE "$staging/LICENSE"; fi
    if [ -f THIRD_PARTY_NOTICES ]; then install -m 0644 THIRD_PARTY_NOTICES "$staging/THIRD_PARTY_NOTICES"; fi
    install -m 0644 quota_refresh/*.py quota_refresh/schema.sql "$staging/quota_refresh/"
    install -d "$staging/deploy/jobs"
    install -m 0755 deploy/quota-refresh "$staging/deploy/"
    install -m 0644 deploy/*.service "$staging/deploy/"
    install -m 0755 deploy/jobs/daily-doctor deploy/jobs/prune-history "$staging/deploy/jobs/"
    release_manifest write "$staging"
    mv -T "$staging" "$base/releases/$release"
fi
release_manifest check "$base/releases/$release" "$base/releases/$release"
test "$(release_id "$base/releases/$release")" = "$release"
# Retire legacy standalone console unit before running schema/account key migration.
if systemctl list-unit-files quota-refresh-console.service >/dev/null 2>&1; then
    systemctl disable --now quota-refresh-console.service 2>/dev/null || true
fi
rm -f /etc/systemd/system/quota-refresh-console.service
# Prepare the schema with the incoming code before directing new invocations to it.
runuser -u qrefresh -- sh -ec '
    if [ -r /etc/quota-refresh/env ]; then set -a; . /etc/quota-refresh/env; set +a; fi
    cd "$1"
    if [ "$2" = full ]; then
        exec /usr/bin/python3 -B -m quota_refresh init
    fi
    : "${QR_RUNNER:?Set QR_RUNNER in /etc/quota-refresh/env}" "${QR_DSN:?Set QR_DSN in /etc/quota-refresh/env}"
    exec /usr/bin/python3 -B -m quota_refresh status >/dev/null
' sh "$base/releases/$release" "$mode"
prev_release=""
if [ -L "$base/current" ] || [ -d "$base/current" ]; then
    prev_path=$(readlink -f "$base/current" 2>/dev/null || true)
    case "$prev_path" in
        "$base/releases/"*)
            prev_cand=$(basename -- "$prev_path")
            if [ "$prev_cand" != "$release" ] && [ -d "$base/releases/$prev_cand/quota_refresh" ]; then
                prev_release="$prev_cand"
            fi
            ;;
    esac
fi
activate_release "$release"
if [ -n "$prev_release" ]; then
    remember_previous "$prev_release"
fi
if [ "$mode" = full ]; then
    runuser -u qrefresh -- /usr/local/bin/quota-refresh seed
fi
systemctl enable quota-refresh-worker
systemctl restart quota-refresh-worker
echo "Installed release $release"

#!/bin/sh
# Run against the active native installation and the uploaded release.
# When executed as root, PostgreSQL acceptance tests run inside a brand-new isolated
# temporary database (never touching the production qrefresh database, sequences, or locks).
set -eu
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1
cd "$(dirname "$0")/.."
src=$(pwd -P)
expected=$(sha256sum quota_refresh/*.py quota_refresh/schema.sql deploy/*.service deploy/jobs/* deploy/quota-refresh | sha256sum | cut -c1-16)
active=$(readlink -f /opt/quota-refresh/current)
test "$active" = "/opt/quota-refresh/releases/$expected"
test -s "$active/release-manifest.json"
for file in quota_refresh/*.py quota_refresh/schema.sql deploy/*.service deploy/jobs/* deploy/quota-refresh; do cmp "$file" "$active/$file"; done
for file in deploy/*.service; do cmp "$file" "/etc/systemd/system/$(basename "$file")"; done
cmp deploy/quota-refresh /usr/local/bin/quota-refresh
for file in deploy/jobs/*; do cmp "$file" "/etc/quota-refresh/jobs/$(basename "$file")"; done
systemctl is-enabled --quiet quota-refresh-worker
systemctl is-active --quiet quota-refresh-worker
echo "Verified active release $expected, installed files and unified systemd daemon"
for file in deploy/*.sh deploy/quota-refresh deploy/jobs/*; do sh -n "$file"; done

run_as_qrefresh() {
    if [ "$(id -u)" = 0 ]; then
        runuser -u qrefresh -- "$@"
    else
        "$@"
    fi
}

# The sentinel may still be handing off to the first worker. Bound both retries and wall time.
run_as_qrefresh timeout 75 /usr/local/bin/quota-refresh wait-ready
run_as_qrefresh timeout 120 /usr/local/bin/quota-refresh doctor

if [ -r /etc/quota-refresh/env ]; then set -a; . /etc/quota-refresh/env; set +a; fi
prod_name=$(run_as_qrefresh /usr/bin/python3 -IB - "$active" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from quota_refresh.db import connect
with connect() as db:
    print(db.info.dbname)
PY
)
test -n "$prod_name" || { echo "Cannot determine production database" >&2; exit 1; }
unset QR_DSN QR_DB_PASSWORD_FILE QR_ALLOW_UNISOLATED_DB QR_BACKUP_PASSPHRASE QR_BACKUP_AGE_IDENTITY
unset QR_GOOGLE_CLIENT_SECRET QR_GOOGLE_CLIENT_SECRET_FILE QR_TURNSTILE_SECRET_KEY
unset PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGPASSFILE
verify_db=""
cleanup() {
    if [ -n "$verify_db" ]; then
        runuser -u postgres -- dropdb --if-exists --force "$verify_db"
    fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM
if [ -n "${QR_VERIFY_DSN:-}" ]; then
    QR_DSN=$QR_VERIFY_DSN
    if [ -n "${QR_VERIFY_DB_PASSWORD_FILE:-}" ]; then
        export QR_DB_PASSWORD_FILE=$QR_VERIFY_DB_PASSWORD_FILE
    fi
elif [ "$(id -u)" = 0 ] && command -v createdb >/dev/null 2>&1; then
    rand=$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
    candidate="qr_verify_$$_${rand}"
    if runuser -u postgres -- createdb -O qrefresh "$candidate"; then
        verify_db=$candidate
        QR_DSN="dbname=$verify_db"
    fi
fi
if [ -z "${QR_DSN:-}" ]; then
    echo 'PostgreSQL acceptance stopped: cannot create a local isolated database. Set QR_VERIFY_DSN to a disposable DB. QR_DSN is never a test target.' >&2
    exit 1
fi
unset QR_VERIFY_DSN QR_VERIFY_DB_PASSWORD_FILE
export QR_DSN QR_TEST_POSTGRES=1
export QR_PRODUCTION_DB_NAME="$prod_name"

run_as_qrefresh /usr/bin/python3 -B - "$active" "$src/tests" <<'PY'
import os
from pathlib import Path
import sys
import unittest
import tempfile

for name in list(os.environ):
    if name.startswith("QR_") and name not in ("QR_DSN", "QR_DB_PASSWORD_FILE", "QR_TEST_POSTGRES", "QR_PRODUCTION_DB_NAME"):
        del os.environ[name]
scratch = tempfile.TemporaryDirectory(prefix="qr-verify-")
os.environ.update(QR_STATE=scratch.name, QR_BIN=str(Path(scratch.name) / "bin"))

os.chdir(sys.argv[1])
sys.path.insert(0, sys.argv[1])

import psycopg
import quota_refresh
from quota_refresh.db import connect, one, init

if Path(quota_refresh.__file__).resolve().parent.parent != Path.cwd():
    raise SystemExit("The acceptance suite must import the installed release")
with connect() as db:
    server = one(db, "SELECT current_database() AS name, current_setting('server_version') AS version")
    if server["name"] in {"postgres", "template0", "template1", "qrefresh", os.environ["QR_PRODUCTION_DB_NAME"]}:
        raise SystemExit("Refusing to execute acceptance suite against a production or reserved database")
    if not server["name"].startswith("qr_verify_"):
        raise SystemExit("Acceptance requires a disposable qr_verify_* database")
    init(db)
print(f"Testing with psycopg {psycopg.__version__} on PostgreSQL {server['version']} ({server['name']})", flush=True)
suite = unittest.defaultTestLoader.discover(sys.argv[2])
result = unittest.TextTestRunner(verbosity=2).run(suite)
if not result.testsRun or result.skipped or not result.wasSuccessful():
    raise SystemExit("Remote acceptance requires every discovered test to run and pass")
PY

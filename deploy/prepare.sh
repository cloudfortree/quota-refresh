#!/bin/sh
set -eu
if ! getent passwd qrefresh >/dev/null; then
    useradd --system --user-group --home-dir /var/lib/quota-refresh --shell /usr/sbin/nologin qrefresh
fi
install -d -m 0700 -o qrefresh -g qrefresh /var/lib/quota-refresh /var/lib/quota-refresh/accounts
install -d -m 0755 /opt/quota-refresh /etc/quota-refresh /etc/quota-refresh/jobs
if [ "${1:-}" = "--worker-only" ]; then exit 0; fi
if ! runuser -u postgres -- psql -XAtqc "SELECT 1 FROM pg_roles WHERE rolname='qrefresh'" | grep -qx 1; then
    runuser -u postgres -- createuser qrefresh
fi
if ! runuser -u postgres -- psql -XAtqc "SELECT 1 FROM pg_database WHERE datname='qrefresh'" | grep -qx 1; then
    runuser -u postgres -- createdb --owner=qrefresh qrefresh
fi

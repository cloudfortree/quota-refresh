#!/bin/sh
set -eu
# Read the secret inside Postgres' session; it never appears on a process command line.
psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres <<'SQL'
CREATE ROLE qrefresh LOGIN;
SELECT format('ALTER ROLE qrefresh PASSWORD %L', btrim(pg_read_file('/run/secrets/db_password'), E'\r\n')) \gexec
CREATE DATABASE qrefresh OWNER qrefresh;
ALTER ROLE postgres PASSWORD NULL;
SQL

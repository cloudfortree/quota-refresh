# Production builds may pin an exact verified base-image digest, e.g.:
# FROM debian:trixie-slim@sha256:<verified-digest>
FROM debian:trixie-slim
# Use the same PostgreSQL major as Compose for both dump and restore.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl openssl python3 python3-psycopg python3-psycopg-c bubblewrap tzdata zstd postgresql-common \
    && /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y \
    && apt-get update && apt-get install -y --no-install-recommends postgresql-client-18 \
    && pg_dump --version && psql --version && rm -rf /var/lib/apt/lists/*
COPY deploy/install-clients.sh /tmp/install-clients.sh
RUN sh /tmp/install-clients.sh && rm /tmp/install-clients.sh
RUN useradd -r -u 10001 -U -d /var/lib/quota-refresh qrefresh && install -d -m 0700 -o qrefresh -g qrefresh /var/lib/quota-refresh && install -d -m 0755 -o root -g root /etc/quota-refresh /etc/quota-refresh/jobs
COPY LICENSE /opt/quota-refresh/current/LICENSE
COPY THIRD_PARTY_NOTICES /opt/quota-refresh/current/THIRD_PARTY_NOTICES
COPY quota_refresh /opt/quota-refresh/current/quota_refresh
RUN /usr/bin/python3 -m compileall -q /opt/quota-refresh/current/quota_refresh
COPY --chmod=0755 deploy/quota-refresh /usr/local/bin/quota-refresh
COPY --chmod=0755 deploy/jobs/prune-history /etc/quota-refresh/jobs/prune-history
COPY --chmod=0755 deploy/jobs/daily-doctor /etc/quota-refresh/jobs/daily-doctor
USER qrefresh
ENTRYPOINT ["/usr/local/bin/quota-refresh"]
CMD ["worker"]

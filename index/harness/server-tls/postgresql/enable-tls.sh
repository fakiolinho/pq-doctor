#!/bin/sh
# Minimal PostgreSQL with SSL enabled using the test certificate only.
set -eu
mkdir -p /tmp/pq-tls /tmp/pgdata
cp /harness/tls/tls.crt /tmp/pq-tls/tls.crt
cp /harness/tls/tls.key /tmp/pq-tls/tls.key
chown -R postgres:postgres /tmp/pq-tls /tmp/pgdata
chmod 600 /tmp/pq-tls/tls.key
export PGDATA=/tmp/pgdata
export POSTGRES_HOST_AUTH_METHOD=trust
EXTRA=""
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  EXTRA="$(tr '\n' ' ' < "$PQ_INDEX_CONFIG")"
fi
# shellcheck disable=SC2086
exec /usr/local/bin/docker-entrypoint.sh postgres \
  -c ssl=on \
  -c ssl_cert_file=/tmp/pq-tls/tls.crt \
  -c ssl_key_file=/tmp/pq-tls/tls.key \
  -c listen_addresses=0.0.0.0 $EXTRA

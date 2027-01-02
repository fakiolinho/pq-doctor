#!/bin/sh
set -eu
mkdir -p /tmp/pq-tls /tmp/pgdata
cp /harness/tls/tls.crt /tmp/pq-tls/tls.crt
cp /harness/tls/tls.key /tmp/pq-tls/tls.key
if [ -f /harness/tls/ca.crt ]; then
  cp /harness/tls/ca.crt /tmp/pq-tls/ca.crt
fi
if [ -n "${PQ_INDEX_MTLS:-}" ]; then
  cat > /tmp/pq-tls/pg_hba.conf <<'HBA'
local all all trust
host all all 127.0.0.1/32 trust
hostssl all all 0.0.0.0/0 trust clientcert=verify-ca
hostssl all all ::0/0 trust clientcert=verify-ca
hostnossl all all 0.0.0.0/0 trust
hostnossl all all ::0/0 trust
HBA
fi
chown -R postgres:postgres /tmp/pq-tls /tmp/pgdata
chmod 600 /tmp/pq-tls/tls.key /tmp/pq-tls/ca.crt 2>/dev/null || true
export PGDATA=/tmp/pgdata
export POSTGRES_HOST_AUTH_METHOD=trust
EXTRA=""
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  EXTRA="$(tr '\n' ' ' < "$PQ_INDEX_CONFIG")"
fi
if [ -n "${PQ_INDEX_MTLS:-}" ]; then
  EXTRA="$EXTRA -c ssl_ca_file=/tmp/pq-tls/ca.crt -c hba_file=/tmp/pq-tls/pg_hba.conf"
fi
# shellcheck disable=SC2086
exec /usr/local/bin/docker-entrypoint.sh postgres \
  -c ssl=on \
  -c ssl_cert_file=/tmp/pq-tls/tls.crt \
  -c ssl_key_file=/tmp/pq-tls/tls.key \
  -c listen_addresses=0.0.0.0 $EXTRA

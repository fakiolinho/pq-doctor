#!/bin/sh
# Minimal MariaDB server with TLS enabled using the test certificate only.
set -eu
mkdir -p /tmp/pq-tls
cp /harness/tls/tls.crt /tmp/pq-tls/tls.crt
cp /harness/tls/tls.key /tmp/pq-tls/tls.key
cp /harness/tls/ca.crt /tmp/pq-tls/ca.crt
chown -R mysql:mysql /tmp/pq-tls
chmod 640 /tmp/pq-tls/tls.key
CONF=/harness/product/default.cnf
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
export MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1
exec docker-entrypoint.sh mariadbd --defaults-extra-file="$CONF"

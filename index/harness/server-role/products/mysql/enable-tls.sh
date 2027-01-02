#!/bin/sh
# Minimal MySQL server with TLS enabled using the test certificate only.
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
export MYSQL_ALLOW_EMPTY_PASSWORD=yes
export MYSQL_ROOT_HOST=%
exec docker-entrypoint.sh mysqld --defaults-extra-file="$CONF"

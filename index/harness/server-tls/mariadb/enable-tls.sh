#!/bin/sh
# Minimal MariaDB server with TLS enabled using the test certificate only.
set -eu
mkdir -p /tmp/pq-tls
cp /harness/tls/tls.crt /tmp/pq-tls/tls.crt
cp /harness/tls/tls.key /tmp/pq-tls/tls.key
chown -R mysql:mysql /tmp/pq-tls
chmod 640 /tmp/pq-tls/tls.key
export MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1
exec docker-entrypoint.sh mariadbd \
  --bind-address=0.0.0.0 \
  --ssl-cert=/tmp/pq-tls/tls.crt \
  --ssl-key=/tmp/pq-tls/tls.key

#!/bin/sh
# Minimal MySQL server with TLS enabled using the test certificate only.
set -eu
mkdir -p /tmp/pq-tls
cp /harness/tls/tls.crt /tmp/pq-tls/tls.crt
cp /harness/tls/tls.key /tmp/pq-tls/tls.key
chown -R mysql:mysql /tmp/pq-tls
chmod 640 /tmp/pq-tls/tls.key
export MYSQL_ALLOW_EMPTY_PASSWORD=yes
export MYSQL_ROOT_HOST=%
exec docker-entrypoint.sh mysqld \
  --bind-address=0.0.0.0 \
  --ssl-ca=/tmp/pq-tls/tls.crt \
  --ssl-cert=/tmp/pq-tls/tls.crt \
  --ssl-key=/tmp/pq-tls/tls.key

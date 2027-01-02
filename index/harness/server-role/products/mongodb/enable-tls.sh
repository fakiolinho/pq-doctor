#!/bin/sh
# Minimal MongoDB server with TLS required on 27017 using the test certificate only.
set -eu
mkdir -p /tmp/pq-tls
cp /harness/tls/tls.crt /tmp/pq-tls/tls.crt
cp /harness/tls/tls.key /tmp/pq-tls/tls.key
cp /harness/tls/ca.crt /tmp/pq-tls/ca.crt
cat /harness/tls/tls.crt /harness/tls/tls.key > /tmp/pq-tls/server.pem
chown -R mongodb:mongodb /tmp/pq-tls
chmod 600 /tmp/pq-tls/server.pem
CONF=/harness/product/default.yaml
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
exec docker-entrypoint.sh mongod --config "$CONF"

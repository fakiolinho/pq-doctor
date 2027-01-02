#!/bin/sh
set -eu
CONF=/harness/product/default.cfg
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
cat /harness/tls/tls.crt /harness/tls/tls.key > /tmp/pq.pem
exec haproxy -db -f "$CONF"

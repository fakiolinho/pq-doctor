#!/bin/sh
set -eu
CONF=/harness/product/default.conf
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
rm -f /etc/nginx/conf.d/default.conf
cp "$CONF" /etc/nginx/conf.d/pq-index.conf
exec nginx -g 'daemon off;'

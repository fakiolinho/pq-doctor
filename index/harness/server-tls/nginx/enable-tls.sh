#!/bin/sh
# Turn TLS on with the smallest change: cert paths and 443 only. Groups, curves,
# ciphers and protocol versions stay at nginx's defaults unless a named config
# supplies its own server block.
set -eu
CONF=/pq-index/product/default.conf
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
rm -f /etc/nginx/conf.d/default.conf
cp "$CONF" /etc/nginx/conf.d/pq-index.conf
exec nginx -g 'daemon off;'

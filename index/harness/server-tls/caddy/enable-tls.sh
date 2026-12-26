#!/bin/sh
# Minimal Caddy HTTPS listener with cert paths only; no group or protocol pins.
set -eu
CONF=/harness/product/Caddyfile
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
exec caddy run --config "$CONF" --adapter caddyfile

#!/bin/sh
# Minimal TLS-only Valkey with cert paths and no group or protocol pins.
set -eu
CONF=/harness/product/default.conf
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
exec valkey-server "$CONF"

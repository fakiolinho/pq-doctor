#!/bin/sh
# Minimal Envoy HTTPS listener with cert paths only; no curve or protocol pins.
set -eu
CONF=/harness/product/envoy.yaml
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
exec envoy -c "$CONF" --log-level warning

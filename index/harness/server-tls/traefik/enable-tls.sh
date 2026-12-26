#!/bin/sh
# Minimal Traefik HTTPS listener with cert paths only; no group or protocol pins.
set -eu
CONF=/harness/product/traefik.yml
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
exec traefik --configFile="$CONF"

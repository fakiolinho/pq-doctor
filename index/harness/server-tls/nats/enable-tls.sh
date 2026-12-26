#!/bin/sh
# Minimal NATS server with TLS required on the client port and no curve pins.
set -eu
CONF=/harness/product/nats.conf
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
exec nats-server -c "$CONF"

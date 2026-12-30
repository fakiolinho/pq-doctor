#!/bin/sh
# Minimal single-node Consul agent with HTTPS enabled on 8501 using the test certificate.
set -eu
CONF=/harness/product/consul.hcl
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
exec consul agent -config-file="$CONF"

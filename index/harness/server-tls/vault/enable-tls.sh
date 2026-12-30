#!/bin/sh
# Minimal Vault server with TLS enabled using the harness test certificate.
# Vault stays sealed; the TLS listener is enough for the key-exchange probe.
set -eu
CONF=/harness/product/vault.hcl
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  CONF="$PQ_INDEX_CONFIG"
fi
exec vault server -config="$CONF"

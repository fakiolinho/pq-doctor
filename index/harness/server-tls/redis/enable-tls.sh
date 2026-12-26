#!/bin/sh
# Minimal TLS-only Redis with cert paths and no group or protocol pins.
set -eu
exec redis-server \
  --port 0 \
  --tls-port 6379 \
  --tls-cert-file /harness/tls/tls.crt \
  --tls-key-file /harness/tls/tls.key \
  --tls-ca-cert-file /harness/tls/tls.crt \
  --tls-auth-clients no \
  --save "" \
  --appendonly no

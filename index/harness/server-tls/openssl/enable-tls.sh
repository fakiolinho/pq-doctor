#!/bin/sh
# Enable TLS with cert paths and accept port only. A named config may supply
# extra s_server arguments (for example -groups), but the default sets none.
set -eu
EXTRA=""
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  EXTRA="$(cat "$PQ_INDEX_CONFIG")"
fi
# shellcheck disable=SC2086
exec openssl s_server -accept 4433 \
  -cert /pq-index/tls/tls.crt \
  -key /pq-index/tls/tls.key \
  -www $EXTRA

#!/bin/sh
# One HTTPS GET using Swift FoundationNetworking; trust the harness CA.
set -eu
CA="${PQ_INDEX_CA:-/harness/tls/tls.crt}"
if [ -w /etc/pki/tls/certs/ca-bundle.crt ]; then
  cat "$CA" >> /etc/pki/tls/certs/ca-bundle.crt
elif command -v update-ca-trust >/dev/null 2>&1; then
  cp "$CA" /etc/pki/ca-trust/source/anchors/pq-index-ca.crt
  update-ca-trust extract
fi
exec /usr/local/bin/pq-swift-client https://subject:8443/cdn-cgi/trace

#!/bin/sh
# Minimal Docker Registry HTTPS listener with cert paths only; no TLS group pins.
set -eu
mkdir -p /tmp/registry
exec /bin/registry serve /harness/product/config.yml

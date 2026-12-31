#!/bin/sh
# Minimal Prometheus HTTPS listener with cert paths only; no TLS group pins.
set -eu
mkdir -p /tmp/prometheus-data
exec /bin/prometheus \
  --config.file=/harness/product/prometheus.yml \
  --web.config.file=/harness/product/web.yml \
  --web.listen-address=0.0.0.0:8443 \
  --storage.tsdb.path=/tmp/prometheus-data

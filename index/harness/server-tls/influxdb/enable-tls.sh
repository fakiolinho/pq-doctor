#!/bin/sh
# Minimal InfluxDB 3 Core HTTPS listener with cert paths only; no TLS group pins.
set -eu
mkdir -p /tmp/influxdb3
exec influxdb3 serve --node-id pq-index --object-store file --data-dir /tmp/influxdb3 \
  --http-bind 0.0.0.0:8443 --tls-cert /harness/tls/tls.crt --tls-key /harness/tls/tls.key \
  --without-auth

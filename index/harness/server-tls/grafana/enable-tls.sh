#!/bin/sh
# Minimal Grafana HTTPS listener with cert paths only; no TLS group pins.
set -eu
mkdir -p /tmp/grafana-data /tmp/grafana-logs /tmp/grafana-plugins
export GF_PATHS_DATA=/tmp/grafana-data
export GF_PATHS_LOGS=/tmp/grafana-logs
export GF_PATHS_PLUGINS=/tmp/grafana-plugins
export GF_SERVER_HTTP_ADDR=0.0.0.0
export GF_SERVER_HTTP_PORT=8443
export GF_SERVER_PROTOCOL=https
export GF_SERVER_CERT_FILE=/harness/tls/tls.crt
export GF_SERVER_CERT_KEY=/harness/tls/tls.key
export GF_SERVER_DOMAIN=subject
export GF_SECURITY_ADMIN_USER=admin
export GF_SECURITY_ADMIN_PASSWORD=admin
export GF_ANALYTICS_REPORTING_ENABLED=false
export GF_ANALYTICS_CHECK_FOR_UPDATES=false
exec grafana server --homepath /usr/share/grafana

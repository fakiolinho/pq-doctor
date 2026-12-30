#!/bin/sh
# Minimal ClickHouse server with HTTPS on 8443 using the harness test certificate.
set -eu
sed -i \
  's|<!-- <https_port>8443</https_port> -->|<https_port>8443</https_port>|; s|.*<certificateFile>.*|<certificateFile>/harness/tls/tls.crt</certificateFile>|; s|.*<privateKeyFile>.*|<privateKeyFile>/harness/tls/tls.key</privateKeyFile>|; s|<listen_host>::1</listen_host>||; s|<listen_host>127.0.0.1</listen_host>|<listen_host>0.0.0.0</listen_host>|' \
  /etc/clickhouse-server/config.xml
export CLICKHOUSE_CONFIG=/etc/clickhouse-server/config.xml
export CLICKHOUSE_SKIP_USER_SETUP=1
exec /entrypoint.sh

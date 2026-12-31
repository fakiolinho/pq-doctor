#!/bin/sh
# Minimal SQL Server on Linux with TLS certificate paths and TDS 8.0/TLS 1.3 enabled.
set -eu
mkdir -p /var/opt/mssql
cat > /var/opt/mssql/mssql.conf <<'CONF'
[EULA]
accepteula = Y
[network]
tlscert = /harness/tls/tls.crt
tlskey = /harness/tls/tls.key
tlsprotocols = 1.2,1.3
forceencryption = 1
CONF
export ACCEPT_EULA=Y
export MSSQL_PID=Developer
export MSSQL_SA_PASSWORD='PqIndex-Test-2026!'
exec /opt/mssql/bin/sqlservr

#!/bin/sh
# Minimal MongoDB server with TLS required on 27017 using the test certificate only.
set -eu
mkdir -p /tmp/pq-tls
cp /harness/tls/tls.crt /tmp/pq-tls/tls.crt
cp /harness/tls/tls.key /tmp/pq-tls/tls.key
cat /harness/tls/tls.crt /harness/tls/tls.key > /tmp/pq-tls/server.pem
chown -R mongodb:mongodb /tmp/pq-tls
chmod 600 /tmp/pq-tls/server.pem
exec docker-entrypoint.sh mongod \
  --bind_ip 0.0.0.0 \
  --tlsMode requireTLS \
  --tlsCertificateKeyFile /tmp/pq-tls/server.pem \
  --tlsCAFile /tmp/pq-tls/tls.crt

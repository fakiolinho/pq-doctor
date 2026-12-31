#!/bin/sh
# Minimal MinIO HTTPS listener with cert paths only; no TLS group pins.
set -eu
mkdir -p /tmp/minio-data /tmp/minio-certs
cp /harness/tls/tls.crt /tmp/minio-certs/public.crt
cp /harness/tls/tls.key /tmp/minio-certs/private.key
chmod 600 /tmp/minio-certs/private.key
export MINIO_ROOT_USER=minioadmin
export MINIO_ROOT_PASSWORD=minioadmin
exec /opt/bitnami/minio/bin/minio server /tmp/minio-data \
  --address 0.0.0.0:8443 --certs-dir /tmp/minio-certs

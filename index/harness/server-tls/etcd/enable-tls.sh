#!/bin/sh
# Minimal single-node etcd server with TLS enabled on 2379 using the test certificate.
set -eu
mkdir -p /tmp/etcd-data
exec etcd \
  --name subject \
  --data-dir /tmp/etcd-data \
  --listen-client-urls https://0.0.0.0:2379 \
  --advertise-client-urls https://subject:2379 \
  --listen-peer-urls http://0.0.0.0:2380 \
  --initial-advertise-peer-urls http://subject:2380 \
  --initial-cluster subject=http://subject:2380 \
  --initial-cluster-state new \
  --cert-file /harness/tls/tls.crt \
  --key-file /harness/tls/tls.key \
  --trusted-ca-file /harness/tls/tls.crt \
  --client-cert-auth=false

#!/bin/sh
# Minimal kube-apiserver HTTPS listener with etcd and harness certificate paths.
set -eu
mkdir -p /tmp/etcd-data /tmp/kubernetes
openssl genrsa -out /tmp/kubernetes/sa.key 2048 >/dev/null 2>&1
openssl rsa -in /tmp/kubernetes/sa.key -pubout -out /tmp/kubernetes/sa.pub >/dev/null 2>&1
etcd --data-dir /tmp/etcd-data \
  --listen-client-urls http://127.0.0.1:2379 \
  --advertise-client-urls http://127.0.0.1:2379 \
  --listen-peer-urls http://127.0.0.1:2380 \
  --initial-advertise-peer-urls http://127.0.0.1:2380 \
  --initial-cluster default=http://127.0.0.1:2380 \
  --log-level error >/tmp/etcd.log 2>&1 &
sleep 2
exec kube-apiserver \
  --etcd-servers=http://127.0.0.1:2379 \
  --secure-port=8443 \
  --bind-address=0.0.0.0 \
  --tls-cert-file=/harness/tls/tls.crt \
  --tls-private-key-file=/harness/tls/tls.key \
  --service-cluster-ip-range=10.0.0.0/24 \
  --authorization-mode=AlwaysAllow \
  --anonymous-auth=true \
  --service-account-issuer=https://kubernetes.default.svc \
  --service-account-signing-key-file=/tmp/kubernetes/sa.key \
  --service-account-key-file=/tmp/kubernetes/sa.pub \
  --enable-admission-plugins=NamespaceLifecycle \
  --allow-privileged=true \
  --v=0

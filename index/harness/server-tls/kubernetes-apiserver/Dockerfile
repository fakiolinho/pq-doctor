FROM registry.k8s.io/etcd:3.6.4-0 AS etcd
FROM registry.k8s.io/kube-apiserver:v1.38.0 AS apiserver
FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssl binutils \
    && rm -rf /var/lib/apt/lists/*
COPY --from=etcd /usr/local/bin/etcd /usr/local/bin/etcd
COPY --from=apiserver /usr/local/bin/kube-apiserver /usr/local/bin/kube-apiserver

# Changelog

All notable changes to pq-doctor are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

## 0.2.0 - 2026-12-05

### Added

- `pq-doctor k8s`: discovers Services and Ingresses through the Kubernetes API and probes every port that looks like TLS, SSH or a database. Includes read-only RBAC, a weekly CronJob (`deploy/k8s/pq-doctor.yaml`), a container image and a minikube end-to-end test.
- Probes for SIP over TLS (5061, `sips://`), MongoDB, Elasticsearch, Kibana, Meilisearch, OTLP, Grafana, Kafka, etcd, kubelet, Docker Swarm managers and MQTTS. Services that may run without TLS are reported as plaintext when the handshake fails.
- Ruby outbound check in the host audit.
- Documentation: how each verdict is decided, a coverage guide across languages, protocols, databases, observability, messaging, telephony and containers, and a Kubernetes guide.

### Fixed

- `ssl_ecdh_curve` was missed when it shared a line with other directives, so a pinned nginx server could show as post-quantum.
- TLS probes no longer give up on certificates webpki can't parse (X.509 v1, unusual internal CAs).

## 0.1.0 - 2026-12-05

- First version: host audit (HTTPS, nginx, SSH server and client, curl/PHP/Node/Python outbound, Java, cloudflared, Tailscale, PostgreSQL, Redis, SMTP), `probe` for remote endpoints, `logs` for the PQ share in nginx `$ssl_curve` logs, `--json` and `--strict`.

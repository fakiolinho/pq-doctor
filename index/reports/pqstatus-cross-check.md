---
title: "pqstatus cross-check: independent measurements compared"
description: "Where the Post-Quantum Index and pqstatus agree on overlapping artifacts, and where build variants differ."
published_at: "2026-12-29"
status: verified
products: [alpine, amazon-linux, apache-httpd, bun, caddy, cassandra, consul, curl, dart, debian, deno, envoy, erlang, fedora, go, haproxy, kafka, mongodb, nginx, node, openssh, opensuse-leap, php, python, rabbitmq, redis, rocky-linux, ruby, rust, traefik, ubuntu, valkey, vault]
cases: []
verification: "Automated comparison against the public pqstatus API and each project's tested artifact list"
---

**Claim:** The Post-Quantum Index and the independent [pqstatus](https://getpqstatus.github.io/pqstatus/) project agree on 160 of 161 overlapping default-configuration cases (1 disagreement(s), 134 cases skipped).

## Method

The comparison matches each measured case to the pqstatus artifact with the same image tag or release line. It compares default TLS/SSH hybrid key-exchange behavior only; configured cases are skipped. pqstatus data was generated `2026-12-29T13:04:25+00:00` by `pqstatus/0.0.0.dev0`. The full machine-readable comparison is at [data/crosscheck/pqstatus.json](https://postquantumindex.org/data/crosscheck/pqstatus.json).

## Compared products

`alpine`, `amazon-linux`, `apache-httpd`, `bun`, `caddy`, `cassandra`, `consul`, `curl`, `dart`, `debian`, `deno`, `envoy`, `erlang`, `fedora`, `go`, `haproxy`, `kafka`, `mongodb`, `nginx`, `node`, `openssh`, `opensuse-leap`, `php`, `python`, `rabbitmq`, `redis`, `rocky-linux`, `ruby`, `rust`, `traefik`, `ubuntu`, `valkey`, `vault`

## Disagreements

| Case | Index | pqstatus | pqstatus version | Match |
|---|---|---|---|---|
| `mongodb/8.3/server/default/ubuntu2604` | ready | not_ready (unsupported) | `8.3.18` | version line |

## Agreement details

| Case | Index | pqstatus | pqstatus version | Key exchange |
|---|---|---|---|---|
| `alpine/3.21/server/default/test-image` | not_ready | not_ready (unsupported) | `3.21.10` | n/a / n/a |
| `alpine/3.22/server/default/test-image` | ready | ready (supported_by_default) | `3.22.8` | X25519MLKEM768 / X25519MLKEM768 |
| `alpine/3.23/server/default/test-image` | ready | ready (supported_by_default) | `3.23.8` | X25519MLKEM768 / X25519MLKEM768 |
| `alpine/3.24/server/default/test-image` | ready | ready (supported_by_default) | `3.24.4` | X25519MLKEM768 / X25519MLKEM768 |
| `alpine/3.25/server/default/test-image` | ready | ready (supported_by_default) | `3.25.1` | X25519MLKEM768 / X25519MLKEM768 |
| `amazon-linux/2023/server/default/test-image` | not_ready | not_ready (unsupported) | `2023.9.20251208.0` | n/a / n/a |
| `apache-httpd/2.4/server/default/alpine` | ready | ready (supported_by_default) | `2.4.72-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `apache-httpd/2.4/server/default/debian` | ready | ready (supported_by_default) | `2.4.72` | X25519MLKEM768 / X25519MLKEM768 |
| `bun/1.3/client/default/debian` | not_ready | not_ready (unsupported) | `1.3.14` | secp384r1 / n/a |
| `bun/1.4/client/default/debian` | ready | ready (supported_by_default) | `1.4.5` | X25519MLKEM768 / X25519MLKEM768 |
| `bun/1.5/client/default/debian` | ready | ready (supported_by_default) | `1.5.0` | X25519MLKEM768 / X25519MLKEM768 |
| `caddy/2.10/server/default/alpine` | ready | ready (supported_by_default) | `2.10.2` | X25519MLKEM768 / X25519MLKEM768 |
| `caddy/2.11/server/default/alpine` | ready | ready (supported_by_default) | `2.11.9` | X25519MLKEM768 / X25519MLKEM768 |
| `caddy/2.9/server/default/alpine` | not_ready | not_ready (unsupported) | `2.9.1` | X25519 / n/a |
| `cassandra/4.0/server/default/debian` | not_ready | not_ready (unsupported) | `4.0.21` | X25519 / n/a |
| `cassandra/4.1/server/default/debian` | not_ready | not_ready (unsupported) | `4.1.12` | X25519 / n/a |
| `cassandra/5.0/server/default/debian` | not_ready | not_ready (supported_not_default) | `5.0.9` | X25519 / X25519MLKEM768 |
| `consul/1.21/server/default/alpine` | ready | ready (supported_by_default) | `1.21.5` | X25519MLKEM768 / X25519MLKEM768 |
| `consul/2.0/server/default/alpine` | ready | ready (supported_by_default) | `2.0.4` | X25519MLKEM768 / X25519MLKEM768 |
| `consul/2.1/server/default/alpine` | ready | ready (supported_by_default) | `2.1.1` | X25519MLKEM768 / X25519MLKEM768 |
| `curl/8.13/client/default/alpine` | not_ready | not_ready (unsupported) | `8.13.0` | secp384r1 / n/a |
| `curl/8.14/client/default/alpine` | ready | ready (supported_by_default) | `8.14.1` | X25519MLKEM768 / n/a |
| `curl/8.15/client/default/alpine` | ready | ready (supported_by_default) | `8.15.0` | X25519MLKEM768 / n/a |
| `curl/8.16/client/default/alpine` | ready | ready (supported_by_default) | `8.16.0` | X25519MLKEM768 / n/a |
| `curl/8.17/client/default/alpine` | ready | ready (supported_by_default) | `8.17.0` | X25519MLKEM768 / n/a |
| `curl/8.18/client/default/alpine` | ready | ready (supported_by_default) | `8.18.0` | X25519MLKEM768 / n/a |
| `curl/8.19/client/default/alpine` | ready | ready (supported_by_default) | `8.19.0` | X25519MLKEM768 / n/a |
| `curl/8.20/client/default/alpine` | ready | ready (supported_by_default) | `8.20.0` | X25519MLKEM768 / n/a |
| `curl/8.21/client/default/alpine` | ready | ready (supported_by_default) | `8.21.0` | X25519MLKEM768 / n/a |
| `curl/8.22/client/default/alpine` | ready | ready (supported_by_default) | `8.22.0` | X25519MLKEM768 / n/a |
| `curl/8.23/client/default/alpine` | ready | ready (supported_by_default) | `8.23.0` | X25519MLKEM768 / n/a |
| `curl/8.24/client/default/alpine` | ready | ready (supported_by_default) | `8.24.0` | X25519MLKEM768 / n/a |
| `dart/3.12/client/default/debian` | not_ready | not_ready (unsupported) | `3.12.2` | secp384r1 / n/a |
| `dart/3.13/client/default/debian` | ready | ready (supported_by_default) | `3.13.7` | X25519MLKEM768 / X25519MLKEM768 |
| `dart/3.14/client/default/debian` | ready | ready (supported_by_default) | `3.14.4` | X25519MLKEM768 / X25519MLKEM768 |
| `debian/12/server/default/test-image` | not_ready | not_ready (unsupported) | `12.15` | n/a / n/a |
| `debian/13/server/default/test-image` | ready | ready (supported_by_default) | `13.8` | X25519MLKEM768 / X25519MLKEM768 |
| `deno/2.3/client/default/debian` | not_ready | not_ready (unsupported) | `2.3.7` | secp384r1 / n/a |
| `deno/2.4/client/default/debian` | ready | ready (supported_by_default) | `2.4.5` | X25519MLKEM768 / X25519MLKEM768 |
| `deno/2.5/client/default/debian` | ready | ready (supported_by_default) | `2.5.7` | X25519MLKEM768 / X25519MLKEM768 |
| `deno/2.6/client/default/debian` | ready | ready (supported_by_default) | `2.6.10` | X25519MLKEM768 / X25519MLKEM768 |
| `deno/2.7/client/default/debian` | ready | ready (supported_by_default) | `2.7.14` | X25519MLKEM768 / X25519MLKEM768 |
| `deno/2.8/client/default/debian` | ready | ready (supported_by_default) | `2.8.3` | X25519MLKEM768 / X25519MLKEM768 |
| `deno/2.9/client/default/debian` | ready | ready (supported_by_default) | `2.9.9` | X25519MLKEM768 / X25519MLKEM768 |
| `envoy/1.37/server/default/ubuntu2204` | not_ready | not_ready (supported_not_default) | `v1.37.11` | X25519 / X25519MLKEM768 |
| `envoy/1.38/server/default/ubuntu2204` | not_ready | not_ready (supported_not_default) | `v1.38.9` | X25519 / X25519MLKEM768 |
| `envoy/1.39/server/default/ubuntu2204` | not_ready | not_ready (supported_not_default) | `v1.39.6` | X25519 / X25519MLKEM768 |
| `envoy/1.40/server/default/ubuntu2204` | ready | ready (supported_by_default) | `v1.40.2` | X25519MLKEM768 / X25519MLKEM768 |
| `erlang/27/client/default/alpine325` | not_ready | not_ready (unsupported) | `27.3.4.21-slim` | secp384r1 / n/a |
| `erlang/27/client/default/debian` | not_ready | not_ready (unsupported) | `27.3.4.21-slim` | secp384r1 / n/a |
| `erlang/28/client/default/debian` | ready | ready (supported_by_default) | `28.5.0.9-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `erlang/29/client/default/debian` | ready | ready (supported_by_default) | `29.2.0.0-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `fedora/42/server/default/test-image` | not_ready | not_ready (unsupported) | `42` | n/a / n/a |
| `fedora/43/server/default/test-image` | ready | ready (supported_by_default) | `43` | X25519MLKEM768 / X25519MLKEM768 |
| `fedora/44/server/default/test-image` | ready | ready (supported_by_default) | `44` | X25519MLKEM768 / X25519MLKEM768 |
| `fedora/45/server/default/test-image` | ready | ready (supported_by_default) | `45` | X25519MLKEM768 / X25519MLKEM768 |
| `go/1.23/client/default/alpine` | not_ready | not_ready (unsupported) | `1.23.12-alpine` | secp384r1 / n/a |
| `go/1.23/client/default/debian` | not_ready | not_ready (unsupported) | `1.23.12-alpine` | secp384r1 / n/a |
| `go/1.24/client/default/alpine` | ready | ready (supported_by_default) | `1.24.13-alpine` | X25519MLKEM768 / n/a |
| `go/1.24/client/default/debian` | ready | ready (supported_by_default) | `1.24.13-alpine` | X25519MLKEM768 / n/a |
| `go/1.25/client/default/alpine` | ready | ready (supported_by_default) | `1.25.14-alpine` | X25519MLKEM768 / n/a |
| `go/1.25/client/default/debian` | ready | ready (supported_by_default) | `1.25.14-alpine` | X25519MLKEM768 / n/a |
| `go/1.26/client/default/alpine` | ready | ready (supported_by_default) | `1.26.12-alpine` | X25519MLKEM768 / n/a |
| `go/1.26/client/default/debian` | ready | ready (supported_by_default) | `1.26.12-alpine` | X25519MLKEM768 / n/a |
| `go/1.27/client/default/alpine` | ready | ready (supported_by_default) | `1.27.5-alpine` | X25519MLKEM768 / n/a |
| `go/1.27/client/default/debian` | ready | ready (supported_by_default) | `1.27.5-alpine` | X25519MLKEM768 / n/a |
| `haproxy/2.8/server/default/alpine` | ready | ready (supported_by_default) | `2.8.34-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/2.8/server/default/debian` | ready | ready (supported_by_default) | `2.8.34` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.0/server/default/alpine` | ready | ready (supported_by_default) | `3.0.33-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.0/server/default/debian` | ready | ready (supported_by_default) | `3.0.33` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.1/server/default/alpine` | ready | ready (supported_by_default) | `3.1.17-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.1/server/default/debian` | ready | ready (supported_by_default) | `3.1.17` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.2/server/default/alpine` | ready | ready (supported_by_default) | `3.2.29-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.2/server/default/debian` | ready | ready (supported_by_default) | `3.2.29` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.3/server/default/alpine` | ready | ready (supported_by_default) | `3.3.20-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.3/server/default/debian` | ready | ready (supported_by_default) | `3.3.20` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.4/server/default/alpine` | ready | ready (supported_by_default) | `3.4.10-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.4/server/default/debian` | ready | ready (supported_by_default) | `3.4.10` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.5/server/default/alpine` | ready | ready (supported_by_default) | `3.5.1-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `haproxy/3.5/server/default/debian` | ready | ready (supported_by_default) | `3.5.1` | X25519MLKEM768 / X25519MLKEM768 |
| `kafka/4.2/server/default/alpine` | not_ready | not_ready (unsupported) | `4.2.2` | X25519 / n/a |
| `kafka/4.3/server/default/alpine` | not_ready | not_ready (unsupported) | `4.3.2` | X25519 / n/a |
| `kafka/4.4/server/default/alpine` | not_ready | not_ready (unsupported) | `4.4.0` | X25519 / n/a |
| `mongodb/7.0/server/default/ubuntu2204` | not_ready | not_ready (unsupported) | `7.0.50` | X25519 / n/a |
| `mongodb/8.0/server/default/ubuntu2404` | not_ready | not_ready (unsupported) | `8.0.40` | X25519 / n/a |
| `mongodb/8.3/server/default/ubuntu2404` | not_ready | not_ready (unsupported) | `8.3.18` | X25519 / n/a |
| `mongodb/8.3/server/default/ubuntu2604` | ready | not_ready (unsupported) | `8.3.18` | X25519MLKEM768 / n/a |
| `mongodb/9.0/server/default/ubuntu2604` | ready | ready (supported_by_default) | `9.0.9` | X25519MLKEM768 / X25519MLKEM768 |
| `nginx/1.27/server/default/alpine` | not_ready | not_ready (unsupported) | `1.27.5-alpine` | X25519 / n/a |
| `nginx/1.27/server/default/debian` | not_ready | not_ready (unsupported) | `1.27.5` | X25519 / n/a |
| `nginx/1.28/server/default/alpine` | ready | ready (supported_by_default) | `1.28.1-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `nginx/1.28/server/default/debian` | ready | ready (supported_by_default) | `1.28.1` | X25519MLKEM768 / X25519MLKEM768 |
| `nginx/1.29/server/default/alpine` | ready | ready (supported_by_default) | `1.29.8-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `nginx/1.29/server/default/debian` | ready | ready (supported_by_default) | `1.29.8` | X25519MLKEM768 / X25519MLKEM768 |
| `nginx/1.30/server/default/alpine` | ready | ready (supported_by_default) | `1.30.9-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `nginx/1.30/server/default/debian` | ready | ready (supported_by_default) | `1.30.9` | X25519MLKEM768 / X25519MLKEM768 |
| `nginx/1.31/server/default/alpine` | ready | ready (supported_by_default) | `1.31.11-alpine` | X25519MLKEM768 / X25519MLKEM768 |
| `nginx/1.31/server/default/debian` | ready | ready (supported_by_default) | `1.31.11` | X25519MLKEM768 / X25519MLKEM768 |
| `node/22/client/default/alpine` | ready | ready (supported_by_default) | `22.24.0-alpine` | X25519MLKEM768 / n/a |
| `node/22/client/default/debian` | ready | ready (supported_by_default) | `22.24.0-alpine` | X25519MLKEM768 / n/a |
| `node/23/client/default/alpine` | not_ready | not_ready (unsupported) | `23.11.1-alpine` | secp384r1 / n/a |
| `node/23/client/default/debian` | not_ready | not_ready (unsupported) | `23.11.1-alpine` | secp384r1 / n/a |
| `node/24/client/default/alpine` | ready | ready (supported_by_default) | `24.24.0-alpine` | X25519MLKEM768 / n/a |
| `node/24/client/default/debian` | ready | ready (supported_by_default) | `24.24.0-alpine` | X25519MLKEM768 / n/a |
| `node/25/client/default/alpine` | ready | ready (supported_by_default) | `25.9.0-alpine` | X25519MLKEM768 / n/a |
| `node/25/client/default/debian` | ready | ready (supported_by_default) | `25.9.0-alpine` | X25519MLKEM768 / n/a |
| `node/26/client/default/alpine` | ready | ready (supported_by_default) | `26.15.1-alpine` | X25519MLKEM768 / n/a |
| `node/26/client/default/debian` | ready | ready (supported_by_default) | `26.15.1-alpine` | X25519MLKEM768 / n/a |
| `openssh/10/server/default/alpine-test` | ready | ready (supported_by_default) | `10.6p2` | mlkem768x25519-sha256 / mlkem768x25519-sha256 |
| `opensuse-leap/15.6/server/default/test-image` | not_ready | not_ready (unsupported) | `15.6` | n/a / n/a |
| `opensuse-leap/16.0/server/default/test-image` | ready | ready (supported_by_default) | `16.0` | X25519MLKEM768 / X25519MLKEM768 |
| `opensuse-leap/16.1/server/default/test-image` | ready | ready (supported_by_default) | `16.1` | X25519MLKEM768 / X25519MLKEM768 |
| `php/8.1/client/default/debian-cli` | ready | ready (supported_by_default) | `8.1.34-cli` | X25519MLKEM768 / X25519MLKEM768 |
| `php/8.2/client/default/debian-cli` | ready | ready (supported_by_default) | `8.2.37-cli` | X25519MLKEM768 / X25519MLKEM768 |
| `php/8.3/client/default/debian-cli` | ready | ready (supported_by_default) | `8.3.38-cli` | X25519MLKEM768 / X25519MLKEM768 |
| `php/8.4/client/default/debian-cli` | ready | ready (supported_by_default) | `8.4.29-cli` | X25519MLKEM768 / X25519MLKEM768 |
| `php/8.5/client/default/debian-cli` | ready | ready (supported_by_default) | `8.5.14-cli` | X25519MLKEM768 / X25519MLKEM768 |
| `php/8.6/client/default/debian-cli` | ready | ready (supported_by_default) | `8.6.1-cli` | X25519MLKEM768 / X25519MLKEM768 |
| `python/3.10/client/default/debian-slim` | ready | ready (supported_by_default) | `3.10.22-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `python/3.11/client/default/debian-slim` | ready | ready (supported_by_default) | `3.11.18-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `python/3.12/client/default/debian-slim` | ready | ready (supported_by_default) | `3.12.16-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `python/3.13/client/default/debian-slim` | ready | ready (supported_by_default) | `3.13.18-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `python/3.14/client/default/debian-slim` | ready | ready (supported_by_default) | `3.14.11-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `python/3.15/client/default/debian-slim` | ready | ready (supported_by_default) | `3.15.3-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `rabbitmq/4.3/server/default/ubuntu2404` | not_ready | not_ready (unsupported) | `4.3.9` | X25519 / n/a |
| `rabbitmq/4.4/server/default/ubuntu2604` | ready | ready (supported_by_default) | `4.4.2` | X25519MLKEM768 / X25519MLKEM768 |
| `redis/7.2/server/default/debian` | not_ready | not_ready (unsupported) | `7.2.17` | X25519 / n/a |
| `redis/7.4/server/default/debian` | not_ready | not_ready (unsupported) | `7.4.12` | X25519 / n/a |
| `redis/8.10/server/default/debian` | ready | ready (supported_by_default) | `8.10.5` | X25519MLKEM768 / X25519MLKEM768 |
| `redis/8.12/server/default/debian` | ready | ready (supported_by_default) | `8.12.2` | X25519MLKEM768 / X25519MLKEM768 |
| `redis/8.2/server/default/debian` | not_ready | not_ready (unsupported) | `8.2.13` | X25519 / n/a |
| `redis/8.4/server/default/debian` | ready | ready (supported_by_default) | `8.4.10` | X25519MLKEM768 / X25519MLKEM768 |
| `redis/8.6/server/default/debian` | ready | ready (supported_by_default) | `8.6.10` | X25519MLKEM768 / X25519MLKEM768 |
| `redis/8.8/server/default/debian` | ready | ready (supported_by_default) | `8.8.6` | X25519MLKEM768 / X25519MLKEM768 |
| `rocky-linux/10/server/default/test-image` | ready | ready (supported_by_default) | `10.3` | X25519MLKEM768 / X25519MLKEM768 |
| `rocky-linux/8/server/default/test-image` | not_ready | not_ready (unsupported) | `8.10` | n/a / n/a |
| `rocky-linux/9/server/default/test-image` | not_ready | not_ready (supported_not_default) | `9.9` | n/a / X25519MLKEM768 |
| `ruby/3.1/client/default/debian` | not_ready | not_ready (unsupported) | `3.1.7-slim` | secp384r1 / n/a |
| `ruby/3.2/client/default/debian` | ready | ready (supported_by_default) | `3.2.11-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `ruby/3.3/client/default/debian` | ready | ready (supported_by_default) | `3.3.14-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `ruby/3.4/client/default/debian` | ready | ready (supported_by_default) | `3.4.13-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `ruby/4.0/client/default/debian` | ready | ready (supported_by_default) | `4.0.10-slim` | X25519MLKEM768 / X25519MLKEM768 |
| `rust/0.23/client/default/rustls-test` | ready | ready (supported_by_default) | `0.23.49` | X25519MLKEM768 / X25519MLKEM768 |
| `traefik/3.3/server/default/alpine` | not_ready | not_ready (unsupported) | `v3.3.7` | X25519 / n/a |
| `traefik/3.4/server/default/alpine` | ready | ready (supported_by_default) | `v3.4.5` | X25519MLKEM768 / X25519MLKEM768 |
| `traefik/3.5/server/default/alpine` | ready | ready (supported_by_default) | `v3.5.6` | X25519MLKEM768 / X25519MLKEM768 |
| `traefik/3.6/server/default/alpine` | ready | ready (supported_by_default) | `v3.6.25` | X25519MLKEM768 / X25519MLKEM768 |
| `traefik/3.7/server/default/alpine` | ready | ready (supported_by_default) | `v3.7.23` | X25519MLKEM768 / X25519MLKEM768 |
| `traefik/3.8/server/default/alpine` | ready | ready (supported_by_default) | `v3.8.3` | X25519MLKEM768 / X25519MLKEM768 |
| `ubuntu/22.04/server/default/test-image` | not_ready | not_ready (unsupported) | `22.04` | n/a / n/a |
| `ubuntu/24.04/server/default/test-image` | not_ready | not_ready (unsupported) | `24.04` | n/a / n/a |
| `ubuntu/26.04/server/default/test-image` | ready | ready (supported_by_default) | `26.04` | X25519MLKEM768 / X25519MLKEM768 |
| `valkey/7.2/server/default/debian` | ready | ready (supported_by_default) | `7.2.17` | X25519MLKEM768 / X25519MLKEM768 |
| `valkey/8.0/server/default/debian` | ready | ready (supported_by_default) | `8.0.14` | X25519MLKEM768 / X25519MLKEM768 |
| `valkey/8.1/server/default/debian` | ready | ready (supported_by_default) | `8.1.13` | X25519MLKEM768 / X25519MLKEM768 |
| `valkey/9.0/server/default/debian` | ready | ready (supported_by_default) | `9.0.9` | X25519MLKEM768 / X25519MLKEM768 |
| `valkey/9.1/server/default/debian` | ready | ready (supported_by_default) | `9.1.5` | X25519MLKEM768 / X25519MLKEM768 |
| `valkey/9.2/server/default/debian` | ready | ready (supported_by_default) | `9.2.2` | X25519MLKEM768 / X25519MLKEM768 |
| `vault/1.21/server/default/alpine` | ready | ready (supported_by_default) | `1.21.4` | X25519MLKEM768 / X25519MLKEM768 |
| `vault/2.0/server/default/alpine` | ready | ready (supported_by_default) | `2.0.4` | X25519MLKEM768 / X25519MLKEM768 |
| `vault/2.1/server/default/alpine` | ready | ready (supported_by_default) | `2.1.2` | X25519MLKEM768 / X25519MLKEM768 |

**Scope:** overlapping artifacts only. Differences in image digests, configuration harnesses or tested patch levels can explain disagreements; each row names the matched pqstatus version.


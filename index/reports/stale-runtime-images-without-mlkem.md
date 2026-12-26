---
title: "EOL runtime images ship stale OpenSSL bases without ML-KEM"
description: "Python 3.8, Node 23, PHP 8.0 and Ruby 3.1 official images fail hybrid-only handshakes because their bases predate ML-KEM."
published_at: "2026-12-26"
status: verified
products: [python, node, php, ruby]
cases:
  - python/3.8/client/default/debian-slim
  - node/23/client/default/alpine
  - php/8.0/client/default/debian-cli
  - ruby/3.1/client/default/debian
verification: "Original container metadata plus each runtime's own HTTPS client against OpenSSL 3.6.1 servers restricted to one group"
---

**Claim:** The measured old runtime images are not PQ ready because the pinned images carry old
OpenSSL stacks on old bases, not because the language runtime lacks an HTTPS client. Each
runtime works against a classical-only server and fails against a hybrid-only server.

## What the index measured

| Runtime image | Base OS | Runtime / OpenSSL | Result |
|---|---|---|---|
| `python:3.8-slim` | Debian 12 (bookworm) | Python 3.8.20 / OpenSSL 3.0.14 | Not PQ ready |
| `node:23-alpine` | Alpine 3.22 | Node 23.11.1 / OpenSSL 3.0.16 | Not PQ ready |
| `php:8.0-cli` | Debian 11 (bullseye) | PHP 8.0.30 / OpenSSL 1.1.1w | Not PQ ready |
| `ruby:3.1` | Debian 12 (bookworm) | Ruby 3.1.7 / OpenSSL 3.0.15 | Not PQ ready |

The pinned images are old builds:

| Image | Image created |
|---|---|
| `python:3.8-slim` | 2024-09-09 |
| `node:23-alpine` | 2025-05-30 |
| `php:8.0-cli` | 2023-11-21 |
| `ruby:3.1` | 2025-03-26 |

## Independent verification

Each runtime's own HTTPS client was run directly against OpenSSL 3.6.1 `s_server` instances
restricted to a single key-exchange group:

| Image | Server only `X25519MLKEM768` | Server only `X25519` |
|---|---|---|
| Python 3.8.20 | `SSLV3_ALERT_HANDSHAKE_FAILURE` | `kex=proof-offer` |
| Node 23.11.1 | `alert handshake failure (40)` | `kex=proof-offer` |
| PHP 8.0.30 | `alert handshake failure` | `kex=proof-offer` |
| Ruby 3.1.7 | `sslv3 alert handshake failure` | `kex=proof-offer` |

## Why this matters

The failure is specifically lack of ML-KEM capability in these stale images. The same client code
completes a normal TLS 1.3 handshake against a classical-only server. Users on these EOL runtime
lines need a newer rebuilt image or a newer runtime line, not a client-code change.

**Scope:** measured the specific pinned image digests above; other tags or rebuilds of the same
runtime version were not tested in this report.

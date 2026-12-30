---
title: "EOL runtime images ship old OpenSSL builds without ML-KEM; Node 23 bundles its own"
description: "Python 3.8, PHP 8.0 and Ruby 3.1 use stale bases; Node 23 runs on a ready Alpine 3.22 base but bundles OpenSSL 3.0.16."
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

**Claim:** The measured old runtime images are not PQ ready because the measured runtime or its base carries an old OpenSSL build without ML-KEM, not because the language lacks an HTTPS client. Python 3.8, PHP 8.0 and Ruby 3.1 use stale OpenSSL bases. Node 23 is different: its Alpine 3.22 base is ready in the index, but Node 23 bundles OpenSSL 3.0.16 inside the runtime, and that bundled copy decides the handshake. Each runtime works against a classical-only server and fails against a hybrid-only server.

## What the index measured

| Runtime image | Base OS | Runtime / OpenSSL | Where the old OpenSSL is | Result |
|---|---|---|---|---|
| `python:3.8-slim` | Debian 12 (bookworm) | Python 3.8.20 / OpenSSL 3.0.14 | base image | Not PQ ready |
| `node:23-alpine` | Alpine 3.22 | Node 23.11.1 / OpenSSL 3.0.16 | bundled inside Node | Not PQ ready |
| `php:8.0-cli` | Debian 11 (bullseye) | PHP 8.0.30 / OpenSSL 1.1.1w | base image | Not PQ ready |
| `ruby:3.1` | Debian 12 (bookworm) | Ruby 3.1.7 / OpenSSL 3.0.15 | base image | Not PQ ready |

The index separately measures Alpine 3.22 as PQ ready by default (OpenSSL 3.5), which is why Node 23 is caused by its bundled OpenSSL rather than by the base. The pinned images are old builds:

| Image | Image created |
|---|---|
| `python:3.8-slim` | 2024-09-09 |
| `node:23-alpine` | 2025-05-30 |
| `php:8.0-cli` | 2023-11-21 |
| `ruby:3.1` | 2025-03-26 |

## Independent verification

Each runtime's own HTTPS client was run directly against OpenSSL 3.6.1 `s_server` instances restricted to a single key-exchange group:

| Image | Server only `X25519MLKEM768` | Server only `X25519` |
|---|---|---|
| Python 3.8.20 | `SSLV3_ALERT_HANDSHAKE_FAILURE` | `kex=proof-offer` |
| Node 23.11.1 | `alert handshake failure (40)` | `kex=proof-offer` |
| PHP 8.0.30 | `alert handshake failure` | `kex=proof-offer` |
| Ruby 3.1.7 | `sslv3 alert handshake failure` | `kex=proof-offer` |

## Why this matters

The failure is lack of ML-KEM capability in the measured OpenSSL build, not in the HTTPS client code: the same client code completes a normal TLS 1.3 handshake against a classical-only server. Python, PHP and Ruby need a newer image on a newer OpenSSL base. Node 23 needs a newer Node image that bundles OpenSSL 3.5, even if the base distribution is already ready.

**Scope:** measured the specific pinned image digests above; other tags or rebuilds of the same runtime version were not tested in this report.

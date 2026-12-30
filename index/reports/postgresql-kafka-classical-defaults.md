---
title: "PostgreSQL 19 and Kafka 4.4 negotiate classical TLS groups by default"
description: "PostgreSQL 19 defaults ssl_groups to X25519:prime256v1; Kafka 4.4.0 on the official image rejects a hybrid-only client."
published_at: "2026-12-26"
status: verified
products: [postgresql, kafka]
cases:
  - postgresql/19/server/default/alpine
  - kafka/4.4/server/default/alpine
verification: "OpenSSL 3.6.1 s_client against each service started with the harness test certificate"
---

**Claim:** PostgreSQL 19 and Apache Kafka 4.4 negotiate classical-only TLS key exchange with
their default configuration in the measured official images.

## What the index measured

| Product | Tested artifact | Result | Key exchange | Stack |
|---|---|---|---|---|
| PostgreSQL 19 | `postgres:19-alpine` | Not PQ ready | X25519 | OpenSSL 3.5.10 on Alpine 3.25 |
| Kafka 4.4 | `apache/kafka:4.4.0` | Not PQ ready | X25519 | SunJSSE / OpenJDK 25.0.4.1 on Alpine 3.24 |

Both services were started with the same pinned test certificate used by the index harness. Raw
reports and case pages are linked under **Evidence**.

## Independent verification

### PostgreSQL 19

PostgreSQL 19 exposes an explicit `ssl_groups` setting, and its built-in default is classical.
The [pgsql-hackers thread on ssl_groups](https://postgr.es/m/23C40DD6-1C47-46FC-A746-8A1D8530AD3E@amazon.com) notes that the setting applies to post-quantum and hybrid key exchange groups.

```text
$ postgres --describe-config | grep '^ssl_groups'
ssl_groups  sighup  ...  STRING  X25519:prime256v1

# OpenSSL 3.6.1 client, default handshake
Peer Temp Key: X25519, 253 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

# client offering only X25519MLKEM768
ssl/tls alert handshake failure (SSL alert number 40)
Cipher is (NONE)
```

### Kafka 4.4.0

```text
# OpenSSL 3.6.1 client, default handshake
Peer Temp Key: X25519, 253 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

# client offering only X25519MLKEM768
ssl/tls alert unexpected message (SSL alert number 10)
Cipher is (NONE)
```

## Why this matters

Both products sit on TLS stacks that can support ML-KEM elsewhere, but their default server
configuration does not offer it. PostgreSQL's `ssl_groups` default explains its result directly;
Kafka's official 4.4.0 image is also classical out of the box with its bundled JDK.

**Scope:** measured with the pinned official images and test certificates above; named
configuration fixes are separate measurements, not part of this report.

---
title: "Base image decides for .NET 10 and MongoDB 8.3; MariaDB 12.3 on UBI 10 offers hybrid but prefers classical"
description: "Same product versions tested on Ubuntu 24.04 with OpenSSL 3.0 and on Ubuntu 26.04 or UBI 10 with OpenSSL 3.5 show whether the product or the base decides."
published_at: "2026-12-27"
status: verified
products: [dotnet, mariadb, mongodb]
cases:
  - dotnet/10/client/default/ubuntu2404
  - dotnet/10/client/default/ubuntu24042604
  - mariadb/12.3/server/default/noble
  - mariadb/12.3/server/default/ubi10
  - mongodb/8.3/server/default/ubuntu2404
  - mongodb/8.3/server/default/ubuntu24042604
verification: "Controlled second-base runs of the same product version with OpenSSL 3.0 and OpenSSL 3.5 bases; raw pq-doctor reports and artifact metadata"
---

**Claim:** .NET 10 and MongoDB 8.3 negotiate `X25519MLKEM768` when run on an OpenSSL 3.5 base, while the same versions on their official Ubuntu 24.04 (OpenSSL 3.0) images do not. For MariaDB 12.3 the UBI 10 base does provide ML-KEM (`secp256r1MLKEM768` is accepted), but MariaDB's default preference selects classical `secp256r1` when both are offered, so the base decides availability and the product decides selection.

## Measurements

| Product | Second base | OpenSSL | Result | Key exchange |
|---|---|---|---|---|
| .NET 10 SDK | Ubuntu 24.04 (`sdk:10.0`) | 3.0.13 | Not PQ ready | secp384r1 |
| .NET 10 SDK | Ubuntu 26.04 (`sdk:10.0-resolute`) | 3.5.5 | PQ ready by default | X25519MLKEM768 |
| MongoDB 8.3.18 | Ubuntu 24.04 (`mongo:8.3`) | 3.0.13 | Not PQ ready | X25519 |
| MongoDB 8.3.18 | Ubuntu 26.04 (`Dockerfile.ubuntu2604`) | 3.5.5 | PQ ready by default | X25519MLKEM768 |
| MariaDB 12.3.4 | Ubuntu 24.04 (`mariadb:12.3`) | 3.0.13 | Not PQ ready | X25519 |
| MariaDB 12.3.4 | UBI 10 (`mariadb:12.3-ubi10`) | 3.5.10 | Partly PQ ready | secp256r1 preferred; accepts secp256r1MLKEM768 |

All six cases are real harness runs with CI links, raw reports and signed receipts in the index. The OpenSSL version is read from each image; the MongoDB second base copies the same 8.3.18 binary from the official image onto Ubuntu 26.04 with OpenSSL 3.5.5.

## What decides the result

- **.NET 10:** follows the base image's OpenSSL. The runtime negotiates mutual hybrid ML-KEM on Ubuntu 26.04 and does not on Ubuntu 24.04. Upgrade the base image to OpenSSL 3.5 or later.
- **MongoDB 8.3:** inherits TLS groups from the base image's OpenSSL. The same server binary moves from X25519 to X25519MLKEM768 on the OpenSSL 3.5 base.
- **MariaDB 12.3:** the UBI 10 base makes ML-KEM available, but the server's default preference chooses classical `secp256r1` when a client offers both groups. A named configuration that prefers the hybrid group is the next measurement to add; the default verdict stays partly ready because it accepted the hybrid-only handshake while negotiating classical for a normal client.

**Scope:** measured the pinned images and the second-base image above with the harness test certificate. Other bases, builds and named configurations were not tested in this report.

---
title: "Java 26 is the current Temurin JDK without X25519MLKEM768"
description: "Temurin 25 LTS and 27 negotiate X25519MLKEM768 by default; Temurin 26 does not list it as a supported named group."
published_at: "2026-12-26"
status: verified
products: [java]
cases:
  - java/25/client/default/temurin-jdk
  - java/26/client/default/temurin-jdk
  - java/27/client/default/temurin-jdk
verification: "Java's own SSLContext supported-groups API and direct OpenSSL 3.6.1 s_server handshakes"
---

**Claim:** Among the measured Eclipse Temurin JDK images, Java 25 LTS and Java 27 negotiate
`X25519MLKEM768` by default, while Java 26 does not. Java 26 does not merely deprioritise the
group: it does not report `X25519MLKEM768` as a supported named group.

## What the index measured

| Version | Tested build | Result | Key exchange |
|---|---|---|---|
| Java 25 LTS | 25.0.5.1 | PQ ready by default | X25519MLKEM768 |
| Java 26 | 26.0.2.1 | Not PQ ready | secp384r1 |
| Java 27 | 27.0.1.1 | PQ ready by default | X25519MLKEM768 |

The client harness runs the same `java Request.java` HTTPS client in each official Temurin image
against the reference server. Raw reports and exact commands are linked under **Evidence**.

## Independent verification

We asked the JDK itself for its supported named groups:

```text
Java 25: X25519MLKEM768,x25519,secp256r1,secp384r1,secp521r1,x448,ffdhe2048,...
Java 26: x25519,secp256r1,secp384r1,secp521r1,x448,ffdhe2048,...
Java 27: X25519MLKEM768,x25519,secp256r1,secp384r1,secp521r1,x448,...
```

We then ran each JDK's `HttpClient` directly against an OpenSSL 3.6.1 `s_server` restricted to one
group, bypassing the index harness:

```text
Server offering only X25519MLKEM768:
  Java 25: kex=proof-offer exit=0
  Java 26: SSLHandshakeException: handshake_failure exit=1
  Java 27: kex=proof-offer exit=0

Server offering only X25519:
  Java 25: kex=proof-offer exit=0
  Java 26: kex=proof-offer exit=0
  Java 27: kex=proof-offer exit=0
```

Finally, forcing the group on Java 26 fails at SSLContext initialisation:

```text
IllegalArgumentException: System property jdk.tls.namedGroups(X25519MLKEM768)
contains no supported named groups
```

## Why this matters

This is not a pq-doctor harness bug and not only a default-ordering difference. The measured
Temurin 26 build lacks `X25519MLKEM768` in its supported named groups, while the adjacent LTS
(25) and 27 builds include it. Applications pinned to Java 26 need a different JDK line to get
hybrid ML-KEM by default unless a later 26 patch restores it.

**Scope:** measured specific Temurin images above; other vendors or later patch builds were not
tested in this report.

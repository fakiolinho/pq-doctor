---
title: "Java 25 LTS and 27 negotiate X25519MLKEM768; Java 26 never did"
description: "The LTS line received the hybrid TLS group; the short-lived Java 26 release does not list it as a supported named group."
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
`X25519MLKEM768` by default, while the short-lived Java 26 release never got the group. Java 26
does not merely deprioritise it: it does not report `X25519MLKEM768` as a supported named group.

## Why

JEP 527, **Post-Quantum Hybrid Key Exchange for TLS 1.3**, was targeted at JDK 27
([openjdk.org/jeps/527](https://openjdk.org/jeps/527)). The change was backported to the JDK 25
update line in [JDK-8387671](https://bugs.openjdk.org/browse/JDK-8387671) (fixed in 25.0.5; also
[jdk25u commit 83e90e7d](https://github.com/openjdk/jdk25u/commit/83e90e7d76e9ca804384d47a4d529e91f79d8981)),
so the LTS has it in the measured 25.0.5.1 image. Java 26 was a short-term non-LTS feature release
that was skipped by design; its supported-groups list omits the group entirely.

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

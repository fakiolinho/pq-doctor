---
title: "Kafka 4.4, GnuTLS on Alpine and Java 21 cannot enable ML-KEM by configuration"
description: "The measured builds lack the hybrid group itself: Kafka bundles OpenJDK 25.0.4.1, the Alpine GnuTLS package has no ML-KEM groups, and Java 21 LTS rejects the group property."
published_at: "2026-12-26"
status: verified
products: [kafka, gnutls, java]
cases:
  - java/21/client/default/temurin-jdk
  - kafka/4.4/server/default/alpine
  - gnutls/3.8/server/default/alpine
verification: "JDK supported named groups API, GnuTLS supported group list and priority-string check"
---

**Claim:** The measured Kafka 4.4.0 image, the Alpine GnuTLS 3.8.14 package and Eclipse
Temurin Java 21 LTS cannot negotiate `X25519MLKEM768` by changing configuration, because the
hybrid group is not present in the build or its TLS provider.

## What the index measured

| Product | Measured artifact | Result | What is missing |
|---|---|---|---|
| Kafka 4.4 | `apache/kafka:4.4.0` | Not PQ ready | Bundled OpenJDK 25.0.4.1 does not list `X25519MLKEM768` as a supported named group |
| GnuTLS 3.8 | Alpine `gnutls` 3.8.14 test image | Not PQ ready | The package is built without ML-KEM groups |
| Java 21 LTS | `eclipse-temurin:21-jdk` | Not PQ ready | SunJSSE has no `X25519MLKEM768` group; the property is rejected |

Raw reports and exact commands are linked under **Evidence**.

## Independent verification

We asked each TLS stack for its supported groups and tried its documented group setting.

```text
# Java 21 LTS
supportedGroups=x25519,secp256r1,secp384r1,secp521r1,x448,ffdhe2048,ffdhe3072,ffdhe4096,ffdhe6144,ffdhe8192
forcing X25519MLKEM768: Caused by: java.lang.IllegalArgumentException: System property
  jdk.tls.namedGroups(X25519MLKEM768) contains no supported named groups

# Kafka 4.4.0 bundled JDK
openjdk version "25.0.4.1" 2026-08-18 LTS
supportedGroups=x25519,secp256r1,secp384r1,secp521r1,x448,ffdhe2048,ffdhe3072,ffdhe4096,ffdhe6144,ffdhe8192

# GnuTLS 3.8.14 on Alpine
Groups: GROUP-SECP192R1, GROUP-SECP224R1, GROUP-SECP256R1, GROUP-SECP384R1, GROUP-SECP521R1,
  GROUP-X25519, GROUP-GC256B, GROUP-GC512A, GROUP-X448, GROUP-FFDHE2048, GROUP-FFDHE3072,
  GROUP-FFDHE4096, GROUP-FFDHE6144, GROUP-FFDHE8192
Syntax error at: +X25519MLKEM768
```

## Why this matters

There is no configuration card to add for these measured builds: setting a named-group or
priority string cannot invent a group the TLS provider does not implement. Kafka needs an image
with a Java 25 update that contains the hybrid group (the measured Temurin 25 LTS image does),
GnuTLS needs a build with its ML-KEM provider (leancrypto) or a newer upstream release, and
Java 21 LTS callers need a newer JDK line or a different TLS provider.

## Upstream

Apache Kafka tracks the wider PQC TLS work in [KAFKA-20728](https://issues.apache.org/jira/browse/KAFKA-20728):
adding `SSLParameters.setNamedGroups()` support and an `ssl.named.groups` setting. The ticket
comments record a drafted KIP-1376 and proposed PR #22865; it remains open. That matches the
measured default: the bundled JDK supplies the available named groups, and this Kafka image does
not add ML-KEM groups itself.

**Scope:** measured the pinned images above; newer Kafka images, distributions that build GnuTLS
with leancrypto, and other Java 21 vendors were not part of this check.

---
title: "Kafka 4.4 and RabbitMQ 4.3 fatal alerts come from hybrid-only probes, not failed defaults"
description: "Independent OpenSSL 3.6.1 s_client handshakes against the pinned images confirm the default handshakes complete with classical X25519 and the restricted hybrid-only probes produce the recorded alerts."
published_at: "2026-12-27"
status: verified
products: [kafka, rabbitmq]
cases:
  - kafka/4.4/server/default/alpine
  - rabbitmq/4.3/server/default/ubuntu2404
verification: "OpenSSL 3.6.1 s_client default, X25519-only and X25519MLKEM768-only handshakes against the pinned image digests"
---

**Claim:** Kafka 4.4.0 and RabbitMQ 4.3 complete their default TLS 1.3 handshakes with classical
`X25519`. The fatal alerts recorded in the index raw reports (`UnexpectedMessage` for Kafka and
`InsufficientSecurity` for RabbitMQ) happen only when a client offers no classical group and asks
for `X25519MLKEM768` alone.

## What the index measured

| Product | Tested artifact | Result | Default key exchange | Restricted probe alert |
|---|---|---|---|---|
| Kafka 4.4 | `apache/kafka:4.4.0` | Not PQ ready | X25519 | `UnexpectedMessage` |
| RabbitMQ 4.3 | `rabbitmq:4.3` | Not PQ ready | X25519 | `InsufficientSecurity` |

The raw reports and exact image digests are linked under **Evidence**.

## Independent verification

`index/reports/verify-kafka-rabbitmq-fatal-alerts.sh` pulls the exact image digests recorded by
the index, starts each service with the harness test certificate and runs OpenSSL 3.6.1
`s_client`. The captured transcript is in `index/reports/kafka-rabbitmq-fatal-alerts.txt`.

```text
# Kafka 4.4.0, apache/kafka@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f
JDK: openjdk version "25.0.4.1" 2026-08-18 LTS
default client: Peer Temp Key: X25519, 253 bits; New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384 (exit 0)
client offering only X25519: same TLS 1.3 handshake with X25519 (exit 0)
client offering only X25519MLKEM768:
  ssl/tls alert unexpected message (SSL alert number 10); New, (NONE), Cipher is (NONE) (exit 1)
```

```text
# RabbitMQ 4.3, rabbitmq@sha256:c753a7f0ff877ef3239894284932331d120dc09845b02c452408dd3ce49c2a17
OpenSSL 3.5.10 1 Dec 2026
default client: Peer Temp Key: X25519, 253 bits; New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384 (exit 0)
client offering only X25519: same TLS 1.3 handshake with X25519 (exit 0)
client offering only X25519MLKEM768:
  tlsv1 alert insufficient security (SSL alert number 71); New, (NONE), Cipher is (NONE) (exit 1)
```

## Why the verdict holds

Both servers have a working TLS 1.3 listener. A default client and a client restricted to the
classical `X25519` group complete normally. Neither server can negotiate a hybrid ML-KEM group, so
a client offering only `X25519MLKEM768` is rejected with a fatal alert. The original Not PQ ready
verdict is confirmed.

## Upstream

[RabbitMQ issue 16748](https://github.com/rabbitmq/rabbitmq-server/issues/16748) is closed. RabbitMQ
maintainer `michaelklishin` wrote:

> RabbitMQ does not implement TLS and we explicitly state that Erlang 28 is not fully supported at the moment.

In a later comment on the same issue he added:

> `ssl` app's default list of supported groups already lists `x25519mlkem768`, `secp256r1mlkem768`, `secp384r1mlkem1024`, so unless a good enough reason to exclude some specific groups, a RabbitMQ user would not need to do anything beyond running on Erlang 28.5.x with TLS support enabled at compilation time.

This confirms the index's deciding component: RabbitMQ's TLS comes from Erlang/OTP, so the
measured RabbitMQ 4.3 result follows its OTP 27 runtime and RabbitMQ 4.4 follows OTP 29.

The rerunnable script is at
[index/reports/verify-kafka-rabbitmq-fatal-alerts.sh](https://github.com/fakiolinho/pq-doctor/blob/main/index/reports/verify-kafka-rabbitmq-fatal-alerts.sh).

**Scope:** measured the pinned image digests above with the index test certificate. Other Kafka or
RabbitMQ images and configured TLS group settings were not part of this check.

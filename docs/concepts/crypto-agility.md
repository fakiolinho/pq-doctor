# Hybrid cryptography and crypto-agility

Two terms come up in every modern post-quantum plan:

- **Hybrid cryptography** runs a classical key exchange alongside ML-KEM and feeds both into the session key. An attacker has to break both, so a hybrid session is no weaker than today's classical one and survives a future weakness in either algorithm. pq-doctor's default profile treats a negotiated ML-KEM hybrid (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, or the SSH hybrids) as PQ ready. [`--profile cnsa2`](../guides/cnsa2.md) is the stricter pure-ML-KEM-1024 route.
- **Crypto-agility** is the ability to change algorithms without rewriting applications: keep protocol versions and group choices in configuration or library defaults, avoid hard-coded algorithm lists, and keep TLS libraries and runtimes current. As AI-accelerated cryptographic risk shortens migration windows, agility is what lets an organisation move again in months rather than years.

## Why now

Microsoft moved its target for critical products and services to hybrid PQC from 2029 to the **end of 2027** in December 2026, citing AI-accelerated discoveries of weaknesses in classical cryptography as well as quantum risk, and joined the Linux Foundation's [PQCA](https://pqca.org/) to work on an industry crypto-agility standard ([Microsoft Security blog](https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/)). The joint statement from Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle points the same way. The practical asks are unchanged: know where classical cryptography still runs, prefer hybrid defaults, and remove brittle configuration pins.

## What crypto-agility looks like in practice

| Good | Brittle |
|---|---|
| TLS 1.3 allowed, modern library defaults (OpenSSL 3.5+, Go 1.24+, JDK 25.0.5+ or 27+, OpenSSH 10+) | `ssl_ecdh_curve` / `SSLOpenSSLConfCmd Curves` / `curves` / `jdk.tls.namedGroups` pinned to a classical-only list |
| No TLS protocol pin below 1.3 for PQ, no `KexAlgorithms` removing ML-KEM | `KexAlgorithms curve25519-sha256` or a crypto policy that drops ML-KEM |
| Upgrade by updating the library/package and reloading the service | Custom patches or hand-maintained cipher strings per service |
| Track changes over time and keep an inventory | One-off spreadsheet with no evidence of what was negotiated |

## Where pq-doctor fits

pq-doctor is a **read-only evidence tool**, not an automatic algorithm switcher:

- `scan`, `probe`, `k8s`, `logs`, `pcap`, `app`, `image`, `docker`, `ecs`, `mesh` and `cloud` find where classical key exchange is still in use or negotiated.
- Config parsing for nginx, Apache, OpenSSL crypto policies, Java, SSH, Asterisk/FreeSWITCH/Kamailio and others catches the **pins and overrides** that break agility (a PQ-ready library with a classical pinned curve is still not PQ ready).
- `heal` gives the exact upgrade and configuration change, including removing pinned group lists and putting hybrid ML-KEM first where a server needs explicit ordering.
- `diff` and `merge` compare runs across time and machines, so a migration can be tracked and regressions caught.
- `--cbom`, `--json`, signed reports, SARIF, Prometheus and OTLP turn a run into an inventory or evidence for a security register or CI gate.

It does not scan source code for cryptographic API use, provision keys, or replace an enterprise exposure-management platform; those systems can ingest pq-doctor's CBOM, signed JSON or OTLP output. Microsoft's MDASH and Security Exposure Management/Perception initiatives cover the top-down/source-code side; pq-doctor supplies the bottom-up runtime evidence and fix plan.

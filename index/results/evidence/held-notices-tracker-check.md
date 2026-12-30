# Held notice tracker check (2026-12-29)

This check looked for existing public tracker items for the five notices held in
`index/notices.yaml`. Reads were public and read-only. No notice was posted.

| Product | Tracker and search | Finding | Action |
|---|---|---|---|
| GnuTLS | GitLab `gnutls/gnutls` issues API for `X25519MLKEM768`, `ML-KEM`, `post-quantum`, `leancrypto`, `Alpine`; Alpine `aports` issues API for `gnutls ML-KEM` and `X25519MLKEM768` | Closest GnuTLS items are #1828, #1713, #1956 and #1649; none reports the Alpine package built without ML-KEM groups or the rejected `+X25519MLKEM768` priority string. No existing Alpine aports issue matched the searches. The gap is in the Alpine package build, so GnuTLS is the wrong recipient. | Re-addressed to the Alpine aports package tracker. Remains the only prepared notice, not sent. Alpine aports search, fresh-VM `gnutls-cli` reproduction and sentence map are recorded in `alpine-gnutls-notice-verification.md`. |
| Java | OpenJDK Jira, searches for `X25519MLKEM768`, `ML-KEM`, `JEP 527` and Java 26 | JDK-8358541 and JDK-8369848 delivered JEP 527 for JDK 27; JDK-8387671 backported it to 25.0.5. Java 26 was a short-term release skipped by design, and no bug reports the measured absence as a defect. | Deleted notice. Linked JDK-8387671 on the Java product page and report. |
| Kafka | Apache Jira `KAFKA`, searches for `PQC`, `X25519MLKEM768`, `ML-KEM`, Java 25 and Docker | KAFKA-20728 is open for PQC TLS readiness, `SSLParameters.setNamedGroups()` and `ssl.named.groups`; comments record drafted KIP-1376 and PR #22865. KAFKA-20857 is resolved and updated the Docker runtime base to Java 25 via PR #23063. | Deleted notice. Linked KAFKA-20728 on the Kafka product page and report. |
| PostgreSQL | PostgreSQL site search, git commit search and pgsql-hackers thread linked from `postgr.es` | The thread `[PATCH] Clarify that ssl_groups is for any key exchange groups` (Evan Si, 2026-06-01; Jacob Champion commits on 2026-12-04) notes that `ssl_groups` applies to post-quantum and hybrid key exchange. PostgreSQL 18 release notes say the default now includes X25519. No existing item proposes `X25519MLKEM768` as the default, and proposing a default would be a feature request for pgsql-hackers, not a notice to pgsql-general. | Dropped notice. |
| RabbitMQ | GitHub `rabbitmq/rabbitmq-server` issue search for `PQC`, `ML-KEM`, `X25519MLKEM768` and `quantum` | Issue #16748 is closed. Maintainer `michaelklishin` wrote that RabbitMQ does not implement TLS and that Erlang decides; in a later comment he noted Erlang `ssl` already lists `x25519mlkem768` when running Erlang 28.5.x with TLS compiled in. | Deleted notice. Quoted the maintainer answer and linked it on the RabbitMQ product page and Kafka/RabbitMQ report. |

The three maintainer answers that validate measured pages are linked from the product pages and
reports:

- Alexander Sosedkin (`@t184256`) on the EL9 default policy: `https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/work_items/66`
- `szarkos` on Amazon Linux 2023: `https://github.com/amazonlinux/amazon-linux-2023/issues/1169`
- `michaelklishin` on RabbitMQ and Erlang: `https://github.com/rabbitmq/rabbitmq-server/issues/16748`

Tracker URLs checked:

- `https://gitlab.com/gnutls/gnutls/-/issues`
- `https://gitlab.alpinelinux.org/alpine/aports/-/issues`
- `https://bugs.openjdk.org/`
- `https://issues.apache.org/jira/projects/KAFKA`
- `https://www.postgresql.org/search/?q=ssl_groups&l=en`
- `https://github.com/rabbitmq/rabbitmq-server/issues/16748`

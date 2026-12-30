# Probe endpoints

```bash
pq-doctor probe <target>...
```

`probe` checks anything you can reach: your own servers from outside, the APIs your app calls, databases, mail relays, SIP trunks. Targets run in parallel.

## Targets

| You write | It probes |
|---|---|
| `example.com` | TLS on 443 |
| `example.com:8443` | TLS on 8443 |
| `https://example.com/path` | TLS on 443 (the path is ignored) |
| `ssh://git.example.com` or `git.example.com:22` | SSH key exchanges |
| `ike://vpn.example.com` or `vpn.example.com:500` | IKEv2 IKE_SA_INIT over UDP: the key exchange an IPsec gateway picks, and whether it adds ML-KEM ([VPNs](vpn.md)) |
| `quic://cdn.example.com` or `quic://cdn.example.com:8443` | QUIC/HTTP/3 over UDP (443 by default): sends QUIC Initial packets with a TLS 1.3 ClientHello, decrypts the ServerHello and reports the selected key-exchange group |
| `postgres://db.internal` or `db.internal:5432` | PostgreSQL SSLRequest, then TLS |
| `mysql://db.internal` or `db.internal:3306` | MySQL/MariaDB SSLRequest, then TLS |
| `ldap://dir.internal` or `dir.internal:389` | LDAP StartTLS ExtendedRequest, then TLS (no bind, no credentials) |
| `ldaps://dir.internal` or `dir.internal:636` | LDAP over TLS, straight away |
| `mssql://db.internal` or `db.internal:1433` (also `sqlserver://`) | SQL Server: TDS 8.0 strict (TLS first), else TLS inside TDS 7.x `PRELOGIN` |
| `oracle://db.internal` or `db.internal:2484` (also `tcps://`) | Oracle TCPS. Native network encryption on 1521 isn't TLS and isn't checked |
| `cockroach://db` or `db:26257` | CockroachDB: PostgreSQL SSLRequest, then TLS |
| `yugabyte://db` (5433) | YugabyteDB YSQL: PostgreSQL SSLRequest, then TLS. A bare `db:5433` is probed as `postgres` |
| `nats://mq` or `mq:4222` | NATS: `INFO`, then TLS (or TLS first with `handshake_first`) |
| `kafka://`, `amqps://`, `mqtts://`, `etcd://`, `consul://`, `vault://` | Kafka 9093, RabbitMQ 5671, MQTT 8883, etcd 2379, Consul 8501, Vault 8200: TLS, or reported as plaintext |
| `cassandra://`, `clickhouse://`, `neo4j://`, `couchdb://`, `elasticsearch://`, `memcached://` | 9142, 9440, 7687, 6984, 9200, 11211: TLS, or reported as plaintext |
| `qdrant://`, `weaviate://`, `milvus://`, `chroma://`, `meilisearch://`, `typesense://` | Vector and search databases: 6333, 8080, 19530, 8000, 7700, 8108 |
| `smtp://mx.example.com` or `mx.example.com:587` | SMTP STARTTLS (port 25 by default) |
| `sips://pbx.example.com` or `pbx:5061` | SIP over TLS |
| `wss://pbx.example.com:8089` | WebRTC / SIP over secure WebSockets |
| `turns://turn.example.com` | TURN over TLS (5349) |
| `rdp://win.example.com` or `win:3389` | Remote Desktop: RDP negotiation, then TLS |
| `redis://cache:6380`, `mongodb://mongo` | TLS, or reported as plaintext |
| `[2001:db8::1]:443` | IPv6 |

A bare `host:port` picks the protocol from the port: 22 is SSH, 5432/5433 PostgreSQL, 3306 MySQL, 1433 SQL Server, 389 LDAP StartTLS, 636 LDAPS, 26257 CockroachDB, 4222 NATS, 25/587 SMTP, 5061 SIP-TLS, 6379/6380 Redis, 27017 MongoDB, 9200 Elasticsearch, and the service ports in the table above. Anything else is treated as TLS. Ports that several products use (8000, 8080, 8200, 8443, 50051) are plain TLS unless you give a scheme, so the row isn't labelled and healed as the wrong product.

`quic://` is the one UDP target besides `ike://`: a bare `host:443` is still TCP TLS, so use the scheme for HTTP/3. For a QUIC endpoint the certificate is hidden in the encrypted handshake, so the row reports the TLS 1.3 group and protocol rather than the certificate.

Long lists go in a file, one target per line with `#` comments: `pq-doctor probe --file endpoints.txt`. See [`examples/endpoints/voice-ai.txt`](https://github.com/fakiolinho/pq-doctor/blob/main/examples/endpoints/voice-ai.txt).

## Options

| Flag | Effect |
|---|---|
| `-f, --file <file>` | Read more targets from a file: one per line, `#` comments (repeatable) |
| `--sni <name>` | Send this server name instead of the target host. Useful for probing an IP, or one backend behind a load balancer. |
| `--parallel <n>` | Targets probed at once (default 16, 1 to 1024) |
| `--rate <n>` | At most n new connections per second, spaced evenly across all probes (e.g. `10`, `10/s`, `0.5` for one every two seconds). Default: no limit. See [Probing etiquette](#probing-etiquette) |
| `--timeout <s>` | Per-connection timeout (default 5) |
| `--fix` | Fix plan after the table |
| `--enumerate-groups` | Slow independent enumeration: one TLS 1.3 handshake per group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`) plus a separate TLS 1.2 handshake, without gating. Records `group_probes` evidence. |
| `--json`, `--cbom`, `--strict`, `--brief` | As everywhere |

## Recipes

**Everything your app calls.** Payment, email, SMS, maps, storage: list the hosts from your config and probe them all:

```bash
pq-doctor probe api.stripe.com api.twilio.com graph.facebook.com api.telegram.org --brief
```

**One backend behind a load balancer:**

```bash
pq-doctor probe 10.0.3.17:443 --sni shop.example.com
```

**Your SIP trunk and PBX:**

```bash
pq-doctor probe sips://pbx.example.com sips://sip.trunk-provider.example
```

**A managed database:**

```bash
pq-doctor probe postgres://mydb.abc123.eu-west-1.rds.amazonaws.com
```

## What the verdict covers

`probe` grades **transport key exchange**. To grade the other half of the
handshake: certificate public keys, certificate signatures, the TLS handshake
signature and SSH host-key algorithms, use
[`pq-doctor signatures`](signatures.md). For certificate and SSH key files on
disk, use [`pq-doctor keys`](keys.md).

A probe shows what *pq-doctor's* client negotiated, offering a PQ hybrid first like a modern browser. Clients that don't support PQ, or that take a different network path (through a proxy or a different load balancer), can get something else. To see what your real visitors get, use [`pq-doctor logs`](delivered-pq.md).

## Probing etiquette

Probes are ordinary, complete handshakes with no data after them: up to four per TLS target (PQ-only, mixed, pure ML-KEM-768, and TLS 1.2-only; the TLS 1.2 probe is skipped when the mixed handshake already negotiated TLS 1.2, and no further probes run after no answer; SQL Server can take up to four more while falling back from TDS 8.0 to TDS 7.x; `--profile cnsa2` adds up to two more). To keep them gentle on shared or production services, and easy for a security team to recognise:

- **Limit the pace.** `--rate <n>` allows at most n new TCP connections per second, across all probes, evenly spaced (no bursts after an idle moment). `--parallel <n>` caps how many targets are in flight at once (default 16). `k8s` takes both too.

    ```bash
    pq-doctor probe --file endpoints.txt --rate 5 --parallel 4
    ```

- **Count the connections.** A TLS target takes up to four handshakes: one offering only post-quantum hybrids, one offering the usual mix with ML-KEM first, one offering only pure ML-KEM-768, and one offering TLS 1.2 only (skipped when the mixed handshake already used TLS 1.2; only one if the first gets no answer at all). An SSH target takes one connection, and STARTTLS protocols one or more. `--plan` lists every target, port and protocol before anything is sent.

### Recognising pq-doctor's probes

pq-doctor doesn't hide what it is, and it doesn't add anything to the handshakes to say so either: what you see is what a TLS client built on rustls (with the aws-lc-rs provider) sends.

| | PQ-only handshake | Mixed handshake |
|---|---|---|
| TLS versions | 1.3 | 1.3, 1.2 |
| Groups offered, in order | `X25519MLKEM768`, `SecP256r1MLKEM768` | `X25519MLKEM768`, `x25519`, `secp256r1`, `secp384r1` |
| Key shares | `X25519MLKEM768` | `X25519MLKEM768`, `x25519` |
| Cipher suites, in order | `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`, then 6 ECDHE suites (AES-GCM, ChaCha20) | The same, plus `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` |
| Extensions | server_name, ec_point_formats, psk_key_exchange_modes, supported_groups, status_request, signature_algorithms, extended_master_secret, supported_versions, key_share | The same, plus session_ticket |
| SNI | The target's host name, or `--sni`; none for an IP address | As PQ-only |
| ALPN | None (SQL Server TDS 8.0: `tds/8.0`) | As PQ-only |
| GREASE | None | None |

rustls sends the extensions in a random order on every connection, so a JA3 fingerprint changes from one probe to the next. **JA4** sorts them and is stable. pq-doctor's JA4 fingerprints (computed by `pcap`'s JA4 code from pq-doctor's own ClientHello, and checked by a test, so this table changes when they do):

| Handshake | JA4 |
|---|---|
| PQ-only, to a name | `t13d090900_f91f431d341e_76ad8fd2bde2` |
| Mixed, to a name | `t13d101000_61a7ad8aa9b6_0d308c48d2a3` |
| PQ-only, to an IP address (no SNI) | `t13i090800_f91f431d341e_76ad8fd2bde2` |
| Mixed, to an IP address (no SNI) | `t13i100900_61a7ad8aa9b6_0d308c48d2a3` |
| SQL Server TDS 8.0, PQ-only | `t13d0910t0_f91f431d341e_76ad8fd2bde2` |
| SQL Server TDS 8.0, mixed | `t13d1011t0_61a7ad8aa9b6_0d308c48d2a3` |

The pure ML-KEM-768 probe offers only `MLKEM768` on TLS 1.3; the TLS 1.2 probe offers `x25519`, `secp256r1` and `secp384r1` on TLS 1.2 only. Their results are recorded in `mlkem768_key_exchange`/`mlkem768_refused` and `tls12_key_exchange`/`tls12_refused`.

With `--enumerate-groups`, pq-doctor runs one independent TLS 1.3 handshake per group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`) plus an independent TLS 1.2 handshake, with no gating between them. Each group probe is recorded in `evidence.group_probes` as `accepted`, `refused` (a TLS alert) or `unknown` (timeout, reset or closed connection). This mode makes about seven TLS handshakes per target and is off by default.

Other rustls-based clients with the same settings share these fingerprints: a JA4 match says "rustls with pq-doctor's groups", not "certainly pq-doctor". Two more things are pq-doctor's own: SSH probes send the identification string `SSH-2.0-pq-doctor_<version>`, and SMTP probes say `EHLO pq-doctor.invalid`.

### Allow-listing scans

What a security team usually needs, to tell an approved pq-doctor run from an attack:

1. **The source address.** Run probes from a fixed host (a CI runner with a static egress IP, a bastion, the `k8s` CronJob's node pool) and allow-list that address on the IDS/WAF.
2. **The timing.** A scheduled run (`cron`, the CronJob's `0 6 * * 1`) with a `--rate` you agreed on: for example "Mondays 06:00 UTC, at most 5 connections per second".
3. **The fingerprint.** The JA4 values above, for an IDS rule that tags (rather than trusts) the traffic.
4. **The target list.** `pq-doctor probe --file endpoints.txt --plan --json` is the exact list of hosts, ports and protocols, for the change ticket.

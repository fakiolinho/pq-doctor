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
| `postgres://db.internal` or `db.internal:5432` | PostgreSQL SSLRequest, then TLS |
| `mysql://db.internal` or `db.internal:3306` | MySQL/MariaDB SSLRequest, then TLS |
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

A bare `host:port` picks the protocol from the port: 22 is SSH, 5432/5433 PostgreSQL, 3306 MySQL, 1433 SQL Server, 26257 CockroachDB, 4222 NATS, 25/587 SMTP, 5061 SIP-TLS, 6379/6380 Redis, 27017 MongoDB, 9200 Elasticsearch, and the service ports in the table above. Anything else is treated as TLS. Ports that several products use (8000, 8080, 8200, 8443, 50051) are plain TLS unless you give a scheme, so the row isn't labelled and healed as the wrong product.

Long lists go in a file, one target per line with `#` comments: `pq-doctor probe --file endpoints.txt`. See [`examples/endpoints/voice-ai.txt`](https://github.com/fakiolinho/pq-doctor/blob/main/examples/endpoints/voice-ai.txt).

## Options

| Flag | Effect |
|---|---|
| `-f, --file <file>` | Read more targets from a file: one per line, `#` comments (repeatable) |
| `--sni <name>` | Send this server name instead of the target host. Useful for probing an IP, or one backend behind a load balancer. |
| `--timeout <s>` | Per-connection timeout (default 5) |
| `--fix` | Fix plan after the table |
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

A probe shows what *pq-doctor's* client negotiated, offering a PQ hybrid first like a modern browser. Clients that don't support PQ, or that take a different network path (through a proxy or a different load balancer), can get something else. To see what your real visitors get, use [`pq-doctor logs`](delivered-pq.md).

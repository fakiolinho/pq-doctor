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
| `smtp://mx.example.com` or `mx.example.com:587` | SMTP STARTTLS (port 25 by default) |
| `sips://pbx.example.com` or `pbx:5061` | SIP over TLS |
| `wss://pbx.example.com:8089` | WebRTC / SIP over secure WebSockets |
| `turns://turn.example.com` | TURN over TLS (5349) |
| `rdp://win.example.com` or `win:3389` | Remote Desktop: RDP negotiation, then TLS |
| `redis://cache:6380`, `mongodb://mongo` | TLS, or reported as plaintext |
| `[2001:db8::1]:443` | IPv6 |

A bare `host:port` picks the protocol from the port: 22 is SSH, 5432 PostgreSQL, 25/587 SMTP, 5061 SIP-TLS, 6379/6380 Redis, 27017 MongoDB, 9200 Elasticsearch. Anything else is treated as TLS.

Long lists go in a file, one target per line with `#` comments: `pq-doctor probe --file endpoints.txt`. See [`examples/endpoints/voice-ai.txt`](https://github.com/fakiolinho/pq-doctor/blob/main/examples/endpoints/voice-ai.txt).

## Options

| Flag | Effect |
|---|---|
| `--sni <name>` | Send this server name instead of the target host. Useful for probing an IP, or one backend behind a load balancer. |
| `--timeout <s>` | Per-connection timeout (default 5) |
| `--fix` | Fix plan after the table |
| `--json`, `--strict`, `--brief` | As everywhere |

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

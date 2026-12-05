# Audit a server

```bash
sudo pq-doctor
```

The host audit checks every layer it can find on the machine it runs on. Rows only appear for things that exist: no PostgreSQL row on a box without PostgreSQL.

## The rows

| Row | Appears when | What it tests |
|---|---|---|
| **System OpenSSL** | `openssl` is installed | Its version: 3.5+ offers `X25519MLKEM768` by default *(inferred)* |
| **HTTPS on this box (:443)** | Something listens on 443 | Two real handshakes to `127.0.0.1:443` |
| **nginx config** | `nginx` is installed | The OpenSSL nginx runs with, and any `ssl_ecdh_curve` that pins classical groups (needs root) |
| **SSH server (:22)** | Something listens on 22 | The key exchanges the server offers (from its KEXINIT) |
| **SSH client (outbound)** | `ssh` is installed | `ssh -V`: 9.0+ offers sntrup761, 9.9+ offers ML-KEM |
| **curl / PHP / Ruby / Node.js / Python outbound** | The runtime is installed | A real HTTPS request, reading back the group the server saw |
| **Java (JSSE)** | `java` is installed | Version: JDK 27+ *(inferred)* |
| **cloudflared tunnel** | `cloudflared` is installed | Version |
| **Tailscale** | `tailscale` is installed | Always partial: the WireGuard data plane isn't PQ yet |
| **PostgreSQL (:5432)** | Port 5432 is open | SSLRequest, then handshakes |
| **MySQL/MariaDB (:3306)** | Port 3306 is open | Detected only, for now |
| **Redis (:6379 / :6380)** | Port open | TLS handshake, or reported as plaintext |
| **SMTP STARTTLS (:25 / :587)** | Port open | EHLO, STARTTLS, handshakes |

## Options

| Flag | Default | Effect |
|---|---|---|
| `--offline` | off | No outbound requests. Outbound rows are inferred from library versions instead. |
| `--ssh-port <port>` | 22 | Probe sshd on another port |
| `--https-port <port>` | 443 | Probe HTTPS on another port |
| `--fix` | off | Print the [fix plan](heal.md) after the table |
| `--json` | off | [JSON output](../reference/json.md), with a `fix` for every row that needs one |
| `--strict` | off | Exit 2 if any row is not PQ |
| `--brief` | off | Hide the detail column |

## Why root?

Only one row needs it: **nginx config** reads the full configuration with `nginx -T`, which usually needs root to read included files and keys. Without root that row says "config not readable", and everything else works the same.

## Outbound requests

The outbound rows are the strongest evidence pq-doctor has: they show what your app's runtime *actually* negotiates, including any crypto policy and the exact library it loads. Each runtime makes one HTTPS GET to `https://pq.cloudflareresearch.com/cdn-cgi/trace`, which echoes `kex=<group>`. Nothing else is sent. If your servers mustn't contact third parties, use `--offline`.

## Run it inside your images

Your containers carry their own OpenSSL, PHP or Node. The release binary is static, so you can drop it into any image:

```bash
docker run --rm -v "$PWD/pq-doctor:/pq-doctor:ro" your-app:latest /pq-doctor --brief --fix
```

## Checking many servers

The binary is a single static file, so any fleet tool can run it. With `--json` you can collect the results:

```bash
for h in web1 web2 db1; do ssh "$h" 'sudo pq-doctor --json' > "pq-$h.json"; done
```

Then `pq-doctor heal --from pq-web1.json` prints the plan for any of them.

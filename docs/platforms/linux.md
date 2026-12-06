# Linux servers

```bash
pq-doctor scan
```

On a Linux server, almost everything comes down to one thing: the **system OpenSSL**. nginx, Apache, curl, PHP, Ruby, Python, Postfix and most databases link it, so its version (and, on the RHEL family, the system crypto policy) decides most rows at once. ML-KEM arrived in OpenSSL 3.5.

[Audit this machine](../guides/host-audit.md) lists every row and option. This page covers what's specific to Linux servers.

## Your distro decides most of it

| Distro | System OpenSSL | What `heal` suggests |
|---|---|---|
| Ubuntu 22.04, 24.04 | 3.0: no ML-KEM | `do-release-upgrade` to 26.04 LTS. Ubuntu doesn't backport OpenSSL 3.5. |
| Ubuntu 26.04 | 3.5+ | Nothing, unless a config pins classical groups |
| Debian 12 (bookworm) | 3.0 | Upgrade to Debian 13 (trixie) |
| Debian 13 (trixie) | 3.5+ | Nothing, unless a config pins classical groups |
| RHEL, Rocky, Alma 9 | 3.5, but the `DEFAULT` crypto policy leaves ML-KEM out | `sudo update-crypto-policies --set DEFAULT:PQ`, then restart services; or move to EL10 |
| RHEL, Rocky, Alma 10 | 3.5+, and `DEFAULT` includes ML-KEM | Nothing, unless a config pins classical groups |
| Fedora 42+, Alpine 3.22+ | 3.5+ | Nothing, unless a config pins classical groups |

The **System OpenSSL** row doesn't trust the version: it asks the library to use `X25519MLKEM768` and reports whether it refuses, so patched and backported builds get a definite answer.

### RHEL family: the crypto policy

On RHEL, Rocky, Alma, CentOS Stream, Oracle Linux and Fedora, a **System crypto policy** row appears first. The policy decides which groups OpenSSL, GnuTLS and NSS may offer, whatever their version. EL9's `DEFAULT` drops ML-KEM, so a box with OpenSSL 3.5 can still be classical everywhere. The System OpenSSL and nginx rows take the policy into account.

```bash
sudo update-crypto-policies --set DEFAULT:PQ
```

Then restart the services so they pick it up, and run `pq-doctor scan` again.

## What you'll usually see on a server

- **HTTPS on this box (:443)** and **SSH server (:22)**: real handshakes on `127.0.0.1`. Use `--https-port` and `--ssh-port` for other ports.
- **nginx config**, **Apache config**: the library they run with, and any line that pins classical groups (`ssl_ecdh_curve`, `SSLOpenSSLConfCmd Curves`) or leaves out TLS 1.3.
- **Databases and brokers** on their usual local ports: PostgreSQL, MySQL/MariaDB, SQL Server, Oracle TCPS, CockroachDB, Redis, Kafka, RabbitMQ, NATS, etcd, Vault, SMTP.
- **Outbound rows**: what curl, PHP, Ruby, Node.js and Python negotiate when your app calls an API. They're inferred from library versions by default; `--online` tests them with one request each.
- **Listening services**: every other process on a TCP port, judged by the TLS stack in its binary (Go, JVM, OpenSSL, rustls).
- **Telephony**: Asterisk, FreeSWITCH and Kamailio configs. See [Telephony and voice AI](../guides/telephony.md).

## Why root?

You don't need it. Without root, pq-doctor still runs every check it can, the rows that couldn't see everything say so, and the scan ends with one line naming what root would add:

- **nginx config** reads the full configuration with `nginx -T`, which usually needs root to read included files and keys (`CAP_DAC_READ_SEARCH` is enough).
- **Apache config** and the telephony configs may include files only root can read (`CAP_DAC_READ_SEARCH`).
- **Listening services** reads `/proc/<pid>/fd` and `/proc/<pid>/exe` to tie each port to its binary. Other users' processes need root or `CAP_SYS_PTRACE`; without it the row counts the ports it couldn't attribute.

To include them, opt in: run `pq-doctor scan --privileged` as root, or with only those two capabilities ([how](../reference/security.md#granting-only-the-capabilities-linux)). pq-doctor never changes anything, with or without root. `heal` only prints commands.

## Inside and outside

A scan on the server shows what the server negotiates. Visitors may reach a CDN, a load balancer or a TLS proxy instead. Add `--domain` to check the public name in the same run and compare:

```bash
pq-doctor scan --domain shop.example.com
```

See [Inside and outside](../guides/host-audit.md#inside-and-outside).

## Checking many servers

The binary is a single static file, so any fleet tool (SSH, Ansible, Salt) can run it. With `--json` you can collect the results:

```bash
for h in web1 web2 db1; do ssh "$h" 'pq-doctor scan --json' > "pq-$h.json"; done
```

Then `pq-doctor heal --from pq-web1.json` prints the plan for any of them. For a weekly check on each server, see the cron example in [CI and monitoring](../guides/ci.md#on-the-server-a-weekly-cron).

## Containers on the same box

Containers bring their own OpenSSL, so the host's verdict doesn't cover them. When containers are running, the scan adds a **Docker containers** row pointing to `pq-doctor docker`, which audits each one from the inside. See [Containers and Kubernetes](containers/index.md).

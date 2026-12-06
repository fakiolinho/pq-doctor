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
| RHEL, Rocky, Alma, Oracle Linux 8 | 1.1.1: no ML-KEM, ever | Move to EL10: reinstall, or Leapp (RHEL, Oracle) / ELevate (Alma, Rocky) one major release at a time |
| RHEL, Rocky, Alma, Oracle Linux 9 | 3.5 from 9.7, but the `DEFAULT` crypto policy leaves ML-KEM out | `sudo dnf upgrade --refresh` (if older than 9.7), then `sudo update-crypto-policies --set DEFAULT:PQ` and restart services; or move to EL10 |
| RHEL, Rocky, Alma, Oracle Linux 10 | 3.5+, and `DEFAULT` includes ML-KEM | Nothing, unless a config pins classical groups |
| Amazon Linux 2 | 1.0.2 (and `openssl11`, 1.1.1); OpenSSH 7.4. End of support 2026-06-30 | No in-place path: move the workload to Amazon Linux 2023 |
| Amazon Linux 2023 | 3.5 since release 2023.10.20260330; OpenSSH 9.9. `DEFAULT` crypto policy leaves ML-KEM out | `sudo dnf upgrade --releasever=latest`, then `sudo update-crypto-policies --set DEFAULT:PQ` and restart services |
| SLES 15, openSUSE Leap 15.6 | 3.1 (`openssl-3`): no ML-KEM | Leap: `sudo zypper in opensuse-migration-tool && sudo opensuse-migration-tool` to 16.0. SLES: migrate to SLES 16 with SUSE's migration tooling |
| SLES 16, openSUSE Leap 16.0 | 3.5; OpenSSH 10; `DEFAULT` includes ML-KEM | Nothing, unless a config pins classical groups (`sudo zypper update` keeps it current) |
| openSUSE Tumbleweed | 3.5+ (rolling); OpenSSH 10.x | `sudo zypper dup` if it's behind |
| Arch Linux (and Manjaro, EndeavourOS) | Current upstream (4.x in December 2026); OpenSSH 10.x | `sudo pacman -Syu` if it's behind |
| Wolfi, Chainguard images | Current upstream (4.x in December 2026); OpenSSH 10.x | Pull the latest image and rebuild; `apk upgrade` on a long-lived box |
| Fedora 42+, Alpine 3.22+ | 3.5+ | Nothing, unless a config pins classical groups |
| Bottlerocket, Flatcar, Talos | Not where TLS terminates | No package commands: scan the workloads with `pq-doctor docker` or `pq-doctor k8s`, and keep the OS current with its own updater |

Versions are what each distro's current images ship as of December 2026. Where your release is older or newer, `openssl version` and `ssh -V` say what you have; the rows below test it instead of trusting a table.

Sources: [Amazon Linux 2 FAQ](https://aws.amazon.com/amazon-linux-2/faqs/) (end of support), [AL2023 release 2023.10.20260330](https://docs.aws.amazon.com/linux/al2023/release-notes/relnotes-2023.10.20260330.html) (OpenSSL 3.5), [RHEL 9.7 release notes](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.7_release_notes/new-features) (OpenSSL 3.5), [SUSE-RU-2026:21183-1](https://lists.suse.com/pipermail/sle-updates/2026-April/045816.html) (ML-KEM in SLES 16's crypto policies), [openSUSE system upgrade](https://en.opensuse.org/SDB:System_upgrade) (Leap 15.6 to 16.0). The rest were read from the distros' official container images.

The **System OpenSSL** row doesn't trust the version: it asks the library to use `X25519MLKEM768` and reports whether it refuses, so patched and backported builds get a definite answer.

### RHEL family: the crypto policy

On RHEL, Rocky, Alma, CentOS Stream, Oracle Linux, Fedora, Amazon Linux 2023 and SUSE 16, a **System crypto policy** row appears first. The policy decides which groups OpenSSL, GnuTLS and NSS may offer, whatever their version. EL9's and Amazon Linux 2023's `DEFAULT` drop ML-KEM, so a box with OpenSSL 3.5 can still be classical everywhere. SLES 16 and Leap 16.0 include it. The System OpenSSL and nginx rows take the policy into account.

```bash
sudo update-crypto-policies --set DEFAULT:PQ
```

Then restart the services so they pick it up, and run `pq-doctor scan` again.

### Container OSes: Bottlerocket, Flatcar, Talos

These hosts exist to run containers. They have no package manager, and nothing on the host terminates your TLS: the containers do. pq-doctor recognizes them from `/etc/os-release` and its plan says so instead of suggesting package commands. Audit what runs on them:

```bash
pq-doctor docker --fix   # the containers on this node
pq-doctor k8s --fix      # the whole cluster, from where kubectl works
```

Keep the OS itself current with its own updater (Bottlerocket's update operator, Flatcar's update engine, `talosctl upgrade`).

### FreeBSD and OpenBSD

See [FreeBSD and OpenBSD](bsd.md).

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

To include them, run `sudo pq-doctor scan`, or run it with only those two capabilities ([how](../reference/security.md#granting-only-the-capabilities-linux)). pq-doctor never changes anything, with or without root. `heal` only prints commands.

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

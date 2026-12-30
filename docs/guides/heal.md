# Fix what's red: `heal`

```bash
pq-doctor heal
```

`heal` runs the host audit and turns every row that isn't PQ ready into a to-do list: distinct actions, most important first, each with the rows it fixes, the exact commands and config lines, and how to confirm the fix.

!!! note "heal changes nothing"
    pq-doctor is read-only by design. `heal` prints instructions; you decide what to run. Upgrading an OS or reloading a database is not something a tool should do to your production server behind your back.

## Three ways to get a plan

| Command | Plan for |
|---|---|
| `pq-doctor heal` | This host (runs the audit first) |
| `pq-doctor <any command> --fix` | Whatever that command checked: `scan`, `probe`, `docker`, `k8s`, `pcap` or `app`. The plan comes after the table. |
| `pq-doctor heal --from report.json` | A report saved earlier with `--json`, from any machine or command. Handy for the Kubernetes CronJob's output, or a fleet run. |

With `--json`, every row that needs one carries a `fix` object, and `heal --json` adds the plan itself as `actions`: ranked, grouped, each with the rows it fixes (see [JSON output](../reference/json.md)). Route them into tickets or dashboards.

## How the plan is ordered and grouped

The plan starts with a short summary: how many actions, how they split between the three groups, which action fixes the most rows, and which ones need root.

```
4 actions fix 8 rows. pq-doctor changes nothing: run these yourself, then run pq-doctor again.
  Do first: 1-4
  Fixes the most: 1. Upgrade Ubuntu 24.04 to 26.04 LTS (5 rows)
  Needs root: 1, 4
```

**Grouped by action, not by row.** Rows that share a fix are one action, printed once, with the rows it fixes:

- The same first step: one OS upgrade fixes the system OpenSSL, nginx, HTTPS, curl and PHP rows; on a Mac, Homebrew's OpenSSL, curl and git fix the System OpenSSL, curl, git over HTTPS and nvm downloads rows. Steps only one of the rows needs follow, marked `For <row>:`.
- The same runtime: a runtime's outbound row and its installed-versions row (Node.js, Python, Ruby, PHP) are one action.
- Rows that need more than a shared step (PostgreSQL also needs version 18 and `ssl_groups`) keep their own action, and point back to the shared step ("Same as step 1a above") instead of repeating it.

Each action has one **Check**: the rows' check commands, with the re-runs of pq-doctor folded into one. No row is dropped: every row that isn't PQ ready is in exactly one action.

**Ranked by impact**, in three groups:

| Group | What goes there |
|---|---|
| **Do first** | Network-facing services (HTTPS, nginx, Apache, SSH server, SMTP, SIP, ingresses, remote endpoints), the system TLS library they link, and services that accept plaintext from the network. A local database counts as network-facing unless the Listening services row shows it on loopback only. |
| **Then** | Outbound clients and runtimes (curl, PHP, Node.js, Python, Ruby, Java, git, nvm), tunnels, databases bound to loopback, macOS's LibreSSL, and endpoints pq-doctor couldn't reach. |
| **Optional** | Developer tools (Go CLIs), installed runtime versions on their own, browsers, local-only listening services, and notes with nothing to switch on yet (Tailscale, SSH keys). |

An action takes the highest group of the rows it fixes. Within a group, the action that fixes the most rows comes first.

**`--brief`** prints the summary and one line per action, without the commands:

```
$ pq-doctor heal --brief
...
Do first
  1. Upgrade Ubuntu 24.04 to 26.04 LTS  → fixes System OpenSSL, HTTPS on this box (:443), nginx config, curl outbound, PHP outbound (curl ext)
  2. Let TLS reach 1.3: in each TLS transport, set the method to TLS 1.3  → fixes Asterisk SIP signalling
  3. Encrypt media on every endpoint  → fixes Asterisk media (SRTP)
  4. PostgreSQL 17 or older: upgrade to 18  → fixes PostgreSQL (:5432)
```

It works with `--fix` too: `pq-doctor probe ... --fix --brief`.

## How the plan is chosen

Each row comes from a known check (`nginx`, `postgres`, `outbound-php`, ...). The remedy depends on that check, on what the detail says, and (for the host audit) on the operating system:

| Situation | The plan says |
|---|---|
| OpenSSL older than 3.5 on **Ubuntu 22.04/24.04** | `do-release-upgrade` to 26.04: Ubuntu doesn't backport OpenSSL 3.5 |
| ... on **Debian 12** | Upgrade to Debian 13 (trixie) |
| ... on **RHEL/Alma/Rocky/Oracle 9** | `dnf upgrade` to 9.7+ (OpenSSL 3.5), add the crypto policy's PQ module, or move to EL10 |
| ... on **EL8** | Move to EL10 (Leapp or ELevate, or reinstall) |
| ... on **Amazon Linux 2** | No in-place path: move to Amazon Linux 2023 |
| ... on **Amazon Linux 2023** | `dnf upgrade --releasever=latest`, then the crypto policy's PQ module |
| ... on **SLES 15 / openSUSE Leap 15** | Migrate to 16 (`opensuse-migration-tool` on Leap) |
| ... on **Tumbleweed, Arch, Wolfi** (rolling) | `zypper dup`, `pacman -Syu`, or pull the latest image and rebuild |
| ... on **FreeBSD 14** | `freebsd-update` to FreeBSD 15 (base OpenSSL 3.5) |
| ... on **OpenBSD** with LibreSSL older than 4.3 | `sysupgrade` |
| ... on **Bottlerocket, Flatcar, Talos** | No package commands: scan the workloads with `pq-doctor docker` / `pq-doctor k8s` |
| ... on **macOS** | Homebrew's OpenSSL, curl and git first on PATH, and a rebuilt Ruby/Python |
| nginx **pins classical groups** | The exact `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;` line, then `nginx -t` and reload |
| A runtime has OpenSSL 3.5 **but negotiated classical** | Look for what removed it: the RHEL crypto policy, an `openssl.cnf` `Groups` line, or per-app pins (`CURLOPT_SSL_EC_CURVES`, Node `ecdhCurve`, Python `set_ecdh_curve`, Ruby `ecdh_curves=`) |
| **PostgreSQL 17 or older** | Check the version first, upgrade to 18, then `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` (18's default doesn't include it) |
| **PostgreSQL with TLS off** | Check the version first, `ssl = on`, `ssl_groups` on 18+, `hostssl` in pg_hba.conf |
| **Reloading a service** | The OS's way: `systemctl` on Linux, `service` on FreeBSD, `rcctl` (with `doas`) on OpenBSD, `brew services restart` and `$(brew --prefix)/etc/...` paths on macOS, `Restart-Service` on Windows |
| **OpenSSH older than 9.9** | Upgrade. **9.9 or newer** but no PQ: a `KexAlgorithms` line is excluding it; here's the line |
| **Redis, MongoDB, Elasticsearch, Kibana, Grafana, OTLP, Kafka, Meilisearch in plaintext** | That product's TLS config block |
| A **remote TLS endpoint** that's classical | The library and config to change, and to ask the provider if it isn't yours |
| A server that **supports PQ but prefers classical** (partly ready) | Put the hybrid first: nginx, Apache, HAProxy and Envoy syntax |
| An **ingress** that's classical | ingress-nginx's `ssl-ecdh-curve` ConfigMap key, plus other controllers and cloud load balancers |
| **Tailscale** | That there's no switch yet, and what to do meanwhile |
| A **RHEL-family crypto policy** without ML-KEM | `update-crypto-policies --set DEFAULT:PQ` on EL9, then restart services |
| **Old runtime versions** installed | Install a current one, make it the default, remove the classical ones (`nvm`, `uv`, `rbenv`, `brew`) |
| A **Go CLI** built before Go 1.24 | Update that tool |
| **Inside a container** | Rebuild on a newer base image instead of upgrading the OS |
| **Couldn't connect** (unknown) | Check reachability, firewalls and NetworkPolicies |

Each action ends with a **More** link to its entry in the [findings glossary](../reference/findings.md): what the check looks at, what each verdict means, and the usual fix.

## Example: a stock Ubuntu 24.04 server

```
4 actions fix 8 rows. pq-doctor changes nothing: run these yourself, then run pq-doctor again.
  Do first: 1-4
  Fixes the most: 1. Upgrade Ubuntu 24.04 to 26.04 LTS (5 rows)
  Needs root: 1, 4

Do first  network-facing services, the TLS library they link, plaintext

1. Upgrade Ubuntu 24.04 to 26.04 LTS  (sudo)
   Fixes  System OpenSSL, HTTPS on this box (:443), nginx config, curl outbound, PHP outbound (curl
          ext)
   Found  System OpenSSL: OpenSSL 3.0.13: doesn't support X25519MLKEM768 (tested)
          HTTPS on this box (:443): TLS 1.3, classical only: X25519; cert RSA-2048 (classical)
          nginx config: OpenSSL 3.0.13 has no ML-KEM; no ssl_ecdh_curve override
          curl outbound: negotiated X25519, classical (OpenSSL 3.0.13)
          PHP outbound (curl ext): negotiated X25519, classical (OpenSSL 3.0.13)
   Why    The system TLS library has no ML-KEM, so everything that links it (nginx, curl, PHP,
          Postfix, ...) is classical.
   a. Upgrade Ubuntu 24.04 to 26.04 LTS. Ubuntu doesn't backport OpenSSL 3.5 to older releases, so
      the upgrade is the supported route.
        sudo do-release-upgrade
   b. Restart services after the upgrade so they load the new library.
   c. For HTTPS on this box (:443): Find what serves port 443 and whether it pins groups:
        sudo ss -ltnp 'sport = :443'
        sudo nginx -T 2>/dev/null | grep -n ssl_ecdh_curve
   ...
   h. For PHP outbound (curl ext): Restart PHP-FPM (adjust the version):
        sudo systemctl restart php8.4-fpm
   Check
        openssl version   # 3.5.0 or newer
        openssl list -kem-algorithms | grep -i mlkem
        nginx -V 2>&1 | grep -i openssl
        pq-doctor scan
   More   https://fakiolinho.github.io/pq-doctor/reference/findings/#system-openssl
          ...

...

4. PostgreSQL 17 or older: upgrade to 18  (sudo)
   Fixes  PostgreSQL (:5432)
   Found  TLS 1.3, classical only: secp256r1; cert RSA-2048 (classical)
   Why    PostgreSQL negotiates only classical groups. Before version 18 it can't use PQ groups at
          all, even on OpenSSL 3.5.
   a. Check the version first (`ssl_groups`, which can offer the hybrid, needs PostgreSQL 18+) and
      where the config file is:
        psql -c 'SHOW server_version;'
        psql -c 'SHOW config_file;'
   b. PostgreSQL 17 or older: upgrade to 18 (pg_upgrade or a dump/restore). Before 18,
      `ssl_ecdh_curve` takes a single classical curve. Some distros backport multi-group support
      (e.g. AlmaLinux's PostgreSQL 16).
   c. PostgreSQL 18+: list the hybrid first in postgresql.conf (the default doesn't include it):
        ssl_groups = 'X25519MLKEM768:X25519:prime256v1'
   d. Reload:
        sudo systemctl reload postgresql
   e. Same as step 1a above.
   f. Clients need OpenSSL 3.5+ too: libpq, PHP's pdo_pgsql, psycopg, node-postgres, and the JDBC
      driver on JDK 25.0.5+ or 27+.
   Check
        pq-doctor scan
   More   https://fakiolinho.github.io/pq-doctor/reference/findings/#postgres
```

*(A real run: [`e2e/Dockerfile.ubuntu2404`](https://github.com/fakiolinho/pq-doctor/blob/main/e2e/Dockerfile.ubuntu2404).)*

## Working through it

Go down the list: the numbers are the order. Most plans start with the system TLS library, usually an OS upgrade, because it fixes most rows at once. Then pinned configuration (nginx, sshd, PostgreSQL `ssl_groups`), plaintext services, and the outbound side. For services you don't run, ask the provider and re-probe now and then.

Every action ends with its own check. When you're done, run `pq-doctor scan` again.

## Wrong or missing advice?

A remedy that's wrong for your setup is a bug. Please [open an issue](https://github.com/fakiolinho/pq-doctor/issues/new/choose) with the `--json` output and what actually worked.

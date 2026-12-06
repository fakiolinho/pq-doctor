# Fix what's red: `heal`

```bash
sudo pq-doctor heal
```

`heal` runs the host audit and turns every row that isn't post-quantum into a fix plan: what's wrong, why it matters, the exact commands and config lines, and how to confirm the fix.

!!! note "heal changes nothing"
    pq-doctor is read-only by design. `heal` prints instructions; you decide what to run. Upgrading an OS or reloading a database is not something a tool should do to your production server behind your back.

## Three ways to get a plan

| Command | Plan for |
|---|---|
| `pq-doctor heal` | This host (runs the audit first) |
| `pq-doctor <any command> --fix` | Whatever that command checked: `scan`, `probe`, `docker`, `k8s`, `pcap` or `app`. The plan comes after the table. |
| `pq-doctor heal --from report.json` | A report saved earlier with `--json`, from any machine or command. Handy for the Kubernetes CronJob's output, or a fleet run. |

With `--json`, every row that needs one carries a `fix` object (see [JSON output](../reference/json.md)), so you can route fixes into tickets or dashboards.

## How the plan is chosen

Each row comes from a known check (`nginx`, `postgres`, `outbound-php`, ...). The remedy depends on that check, on what the detail says, and (for the host audit) on the operating system:

| Situation | The plan says |
|---|---|
| OpenSSL older than 3.5 on **Ubuntu 22.04/24.04** | `do-release-upgrade` to 26.04: Ubuntu doesn't backport OpenSSL 3.5 |
| ... on **Debian 12** | Upgrade to Debian 13 (trixie) |
| ... on **RHEL/Alma/Rocky 9** | Move to EL10 |
| ... on **macOS** | Homebrew OpenSSL, curl and a rebuilt Ruby/Python |
| nginx **pins classical groups** | The exact `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;` line, then `nginx -t` and reload |
| A runtime has OpenSSL 3.5 **but negotiated classical** | Look for what removed it: the RHEL crypto policy, an `openssl.cnf` `Groups` line, or per-app pins (`CURLOPT_SSL_EC_CURVES`, Node `ecdhCurve`, Python `set_ecdh_curve`, Ruby `ecdh_curves=`) |
| **PostgreSQL 17 or older** | Upgrade to 18, then `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` (18's default doesn't include it) |
| **PostgreSQL with TLS off** | `ssl = on`, `hostssl` in pg_hba.conf |
| **OpenSSH older than 9.9** | Upgrade. **9.9 or newer** but no PQ: a `KexAlgorithms` line is excluding it; here's the line |
| **Redis, MongoDB, Elasticsearch, Kibana, Grafana, OTLP, Kafka, Meilisearch in plaintext** | That product's TLS config block |
| A **remote TLS endpoint** that's classical | The library and config to change, and to ask the provider if it isn't yours |
| A server that **supports PQ but prefers classical** (partial) | Put the hybrid first: nginx, Apache, HAProxy and Envoy syntax |
| An **ingress** that's classical | ingress-nginx's `ssl-ecdh-curve` ConfigMap key, plus other controllers and cloud load balancers |
| **Tailscale** | That there's no switch yet, and what to do meanwhile |
| A **RHEL-family crypto policy** without ML-KEM | `update-crypto-policies --set DEFAULT:PQ` on EL9, then restart services |
| **Old runtime versions** installed | Install a current one, make it the default, remove the classical ones (`nvm`, `uv`, `rbenv`, `brew`) |
| A **Go CLI** built before Go 1.24 | Update that tool |
| **Inside a container** | Rebuild on a newer base image instead of upgrading the OS |
| **Couldn't connect** (unknown) | Check reachability, firewalls and NetworkPolicies |

When one step fixes several rows (one OS upgrade fixes nginx, curl and PHP), the plan prints it once and the other rows say "Same as step 1a above".

Each item ends with a **More** link to its entry in the [findings glossary](../reference/findings.md): what the check looks at, what each verdict means, and the usual fix.

## Example: a stock Ubuntu 24.04 server

```
6 things to fix. pq-doctor changes nothing: run these yourself, then run pq-doctor again.

1. System OpenSSL  not PQ
   Found  OpenSSL 3.0.13: doesn't support X25519MLKEM768 (tested)
   Why    The system TLS library has no ML-KEM, so everything that links it (nginx, curl, PHP,
          Postfix, ...) is classical.
   a. Upgrade Ubuntu 24.04 to 26.04 LTS. Ubuntu doesn't backport OpenSSL 3.5 to older releases, so
      the upgrade is the supported route.
        sudo do-release-upgrade
   b. Restart services after the upgrade so they load the new library.
   Check
        openssl version   # 3.5.0 or newer
        openssl list -kem-algorithms | grep -i mlkem
   More   https://fakiolinho.github.io/pq-doctor/reference/findings/#system-openssl

...

5. PHP outbound (curl ext)  not PQ
   Found  negotiated X25519, classical (OpenSSL 3.0.13)
   Why    Outbound PHP calls use a TLS library without ML-KEM.
   a. Same as step 1a above.
   b. PHP's curl and openssl extensions use the system OpenSSL. After upgrading, reinstall or
      restart PHP-FPM so it loads the new library. PPAs that ship newer PHP on an old OS (e.g.
      ondrej/php on 24.04) still link the old OpenSSL, so the OS upgrade is what fixes it.
   c. Restart PHP-FPM (adjust the version):
        sudo systemctl restart php8.4-fpm
   Check
        pq-doctor   # the outbound rows should say negotiated X25519MLKEM768
   More   https://fakiolinho.github.io/pq-doctor/reference/findings/#outbound

6. PostgreSQL (:5432)  not PQ
   Found  TLS 1.3, classical only: secp256r1; auth RSA_PSS_SHA256 (classical)
   Why    PostgreSQL negotiates only classical groups. Before version 18 it can't use PQ groups at
          all, even on OpenSSL 3.5.
   a. Check the server version:
        psql -c 'SHOW server_version;'
   b. PostgreSQL 17 or older: upgrade to 18 (pg_upgrade or a dump/restore). Before 18,
      `ssl_ecdh_curve` takes a single classical curve. Some distros backport multi-group support
      (e.g. AlmaLinux's PostgreSQL 16).
   c. PostgreSQL 18+: list the hybrid first in postgresql.conf (the default doesn't include it),
      then reload:
        ssl_groups = 'X25519MLKEM768:X25519:prime256v1'
        sudo systemctl reload postgresql
   d. Same as step 1a above.
   e. Clients need OpenSSL 3.5+ too: libpq, PHP's pdo_pgsql, psycopg, node-postgres, and the JDBC
      driver on JDK 27.
   Check
        sudo pq-doctor scan
   More   https://fakiolinho.github.io/pq-doctor/reference/findings/#postgres
```

*(A real run: [`e2e/Dockerfile.ubuntu2404`](https://github.com/fakiolinho/pq-doctor/blob/main/e2e/Dockerfile.ubuntu2404).)*

## Order of work

1. **The system TLS library**, usually an OS upgrade. It fixes most rows at once.
2. **Pinned configuration**: nginx, sshd, PostgreSQL `ssl_groups`.
3. **Plaintext services** on the network.
4. **Things you don't run**: ask providers, and re-probe them now and then.

Then run `sudo pq-doctor scan` again. Every plan item ends with its own check command.

## Wrong or missing advice?

A remedy that's wrong for your setup is a bug. Please [open an issue](https://github.com/fakiolinho/pq-doctor/issues/new/choose) with the `--json` output and what actually worked.

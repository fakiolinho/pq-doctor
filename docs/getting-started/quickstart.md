# Quickstart

Five minutes from install to your first fix.

## 1. Audit a server

Run it on the server you want to check, as root so it can read the nginx config:

```bash
sudo pq-doctor scan
```

You get one row per layer it found. On a terminal the status words are colored:

```
pq-doctor · host · 8 layers checked

  x System OpenSSL            not PQ
  x HTTPS on this box (:443)  not PQ
  x nginx config              not PQ
  + SSH server (:22)          post-quantum
  + SSH client (outbound)     post-quantum
  x curl outbound             not PQ
  x PHP outbound (curl ext)   not PQ
  x PostgreSQL (:5432)        not PQ

  2 post-quantum · 6 not PQ
  Post-quantum = key exchange (protects recorded traffic). Certificates and SSH host keys are still
  classical almost everywhere.
  Outbound rows made one request each to https://pq.cloudflareresearch.com/cdn-cgi/trace.

  Fix plan: sudo pq-doctor heal
```

*That's a stock Ubuntu 24.04 with nginx, PHP and PostgreSQL 16. Its OpenSSL is 3.0, and ML-KEM arrived in 3.5.*

## 2. Get the fix plan

```bash
sudo pq-doctor heal
```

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

The plan is specific to what was found and to your OS. One upgrade usually fixes several rows, and the plan points back to it instead of repeating it. Every item ends with a check command.

## 3. Fix, then re-run

Work through the plan, then run `sudo pq-doctor scan` again. Rows turn post-quantum as you go.

## 4. Check what you depend on

Your app talks to payment gateways, APIs, databases and mail relays. Probe them:

```bash
pq-doctor probe api.stripe.com db.internal:5432 smtp://smtp.example.com:587 --fix
```

`--fix` works on any command: it prints the plan after the table. For services you don't run, the plan tells you what to ask the provider.

## 5. Keep it green

Add a check to CI or cron so nothing slips back:

```bash
pq-doctor probe --strict https://staging.example.com   # exits 2 if anything is classical
```

See [CI and monitoring](../guides/ci.md).

## Next

- [Audit a server](../guides/host-audit.md): what every row means
- [Kubernetes](../guides/kubernetes.md): the whole cluster in one run
- [Coverage guide](../concepts/coverage.md): your exact stack

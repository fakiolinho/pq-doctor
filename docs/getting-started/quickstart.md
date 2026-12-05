# Quickstart

Five minutes from install to your first fix.

## 1. Audit a server

Run it on the server you want to check, as root so it can read the nginx config:

```bash
sudo pq-doctor
```

You get one row per layer it found:

```
┌──────────────────────────┬─────────────────┐
│ Layer                    │ Status          │
├──────────────────────────┼─────────────────┤
│ System OpenSSL           │ ❌ Not PQ       │
│ HTTPS on this box (:443) │ ❌ Not PQ       │
│ nginx config             │ ❌ Not PQ       │
│ SSH server (:22)         │ ✅ Post-quantum │
│ SSH client (outbound)    │ ✅ Post-quantum │
│ curl outbound            │ ❌ Not PQ       │
│ PHP outbound (curl ext)  │ ❌ Not PQ       │
│ PostgreSQL (:5432)       │ ❌ Not PQ       │
└──────────────────────────┴─────────────────┘
```

*That's a stock Ubuntu 24.04 with nginx, PHP and PostgreSQL 16. Its OpenSSL is 3.0, and ML-KEM arrived in 3.5.*

## 2. Get the fix plan

```bash
sudo pq-doctor heal
```

```
6 things to fix. pq-doctor changes nothing; run these yourself, then re-run pq-doctor.

1. ❌ Not PQ System OpenSSL
   Found: OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+
   Why:   The system TLS library has no ML-KEM, so everything that links it (nginx, curl, PHP, Postfix, ...) is classical.
   a. Upgrade Ubuntu 24.04 to 26.04 LTS. Ubuntu doesn't backport OpenSSL 3.5 to older releases, so the upgrade is the supported route.
        sudo do-release-upgrade
   ...
3. ❌ Not PQ nginx config
   a. Same as step 1a above.
   ...
6. ❌ Not PQ PostgreSQL (:5432)
   Why:   PostgreSQL negotiates only classical groups. Before version 18 it can't use PQ groups at all, even on OpenSSL 3.5.
   ...
        ssl_groups = 'X25519MLKEM768:X25519:prime256v1'
```

The plan is specific to what was found and to your OS. One upgrade usually fixes several rows, and the plan points back to it instead of repeating it. Every item ends with a check command.

## 3. Fix, then re-run

Work through the plan, then run `sudo pq-doctor` again. Rows turn ✅ as you go.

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

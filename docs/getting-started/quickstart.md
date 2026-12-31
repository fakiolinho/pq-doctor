# Quickstart

Five minutes from install to your first fix. This is the server path. For containers, endpoints, devices, laptops or reports for a security lead, see [Who it's for](who-is-it-for.md).

## 1. Audit a server

Run it on the server you want to check. It needs no root and sends nothing off the machine (see [Security, network and privileges](../reference/security.md)):

```bash
pq-doctor scan
```

If root-only files such as the nginx config were unreadable, the last line says so and how to include them (run as root). Outbound rows are inferred from library versions unless you add `--online`.

You get a verdict, then one row per layer it found, grouped by area with the red rows first. On a terminal the status words are colored:

<!-- screenshot:scan -->
![pq-doctor scan on Ubuntu 24.04 with nginx, PHP, PostgreSQL and Asterisk: 2 PQ ready, 8 not PQ ready, 1 info](../assets/scan.svg)

??? note "Text version"

    ```
      █▀▀▄ ▄▀▀█   pq-doctor  0.65.4
      █▄▄▀ ▀▄▄█   post-QUANTUM readiness, layer by layer
      █       █   host · 11 rows checked

      Verdict: 2 of 10 judged rows PQ ready (20%); 8 need action (8 not PQ ready).
      Fix first: System OpenSSL, HTTPS on this box (:443), nginx config, Asterisk SIP signalling (+4
      more)

      This machine
      ● System OpenSSL            not PQ ready  OpenSSL 3.0.13: doesn't support X25519MLKEM768 (tested)
      ● HTTPS on this box (:443)  not PQ ready  TLS 1.3, classical only: X25519; cert RSA-2048
                                                (classical)
      ● nginx config              not PQ ready  OpenSSL 3.0.13 has no ML-KEM; no ssl_ecdh_curve override
      ● Asterisk SIP signalling   not PQ ready  TLS pinned below 1.3, so no PQ is possible:
                                                transport-tls (method=tlsv1_2)
      ● Asterisk media (SRTP)     not PQ ready  1 of 2 endpoints send RTP unencrypted
                                                (media_encryption=no)
      ● SSH server (:22)          PQ ready      OpenSSH_9.6p1: offers
                                                sntrup761x25519-sha512@openssh.com; host key
                                                rsa-sha2-512 (classical)

      Outbound
      ● curl outbound             not PQ ready  OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+
      ● PHP outbound (curl ext)   not PQ ready  OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+
      ● SSH client (outbound)     PQ ready      OpenSSH_9.6p1: offers sntrup761x25519 by default (ML-KEM
                                                needs 9.9+)

      Databases and services
      ● PostgreSQL (:5432)        not PQ ready  TLS 1.3, classical only: secp256r1; cert RSA-2048
                                                (classical); listens on loopback only, so nothing off
                                                this machine reaches it today (verdict kept: a main
                                                service)
      ● Listening services        info          2 listening processes: 2 covered above; 1 listening port
                                                with no visible owning process

      2 PQ ready · 8 not PQ ready · 1 info
      Add -v to list the 2 items behind Listening services.

      Classical public-key exposure
        An inventory of the classical public-key algorithms these rows show in use. It makes no claim
          about which algorithms are weakened. Context:
          https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/
        Key exchange, classical only (no ML-KEM):
          secp256r1 (ECDH): 1 row: postgres:postgresql
          X25519 (X25519): 1 row: https-local:https-on-this-box
        Signatures and keys:
          RSA-2048 (RSA, certificate key): 2 rows: https-local:https-on-this-box, postgres:postgresql
          RSA_PSS_SHA256 (RSA, handshake signature): 2 rows: https-local:https-on-this-box,
            postgres:postgresql
          sha256WithRSAEncryption (RSA, certificate signature): 2 rows: https-local:https-on-this-box,
            postgres:postgresql
          ecdsa-sha2-nistp256 (ECDSA, SSH host key): 1 row: ssh-server:ssh-server
          ssh-ed25519 (EdDSA, SSH host key): 1 row: ssh-server:ssh-server
          rsa-sha2-256 (RSA, SSH host key): 1 row: ssh-server:ssh-server
          rsa-sha2-512 (RSA, SSH host key): 1 row: ssh-server:ssh-server
        Certificates:
          localhost · RSA-2048 · expires 2036-12-15 (3647 days): https-local:https-on-this-box,
            postgres:postgresql
      Post-quantum = key exchange (protects recorded traffic). Certificates and SSH host keys are reported
      on a separate classical-tier axis with --profile nist.
      Outbound rows are inferred from library versions; --online tests them (one HTTPS request each to
      pq.cloudflareresearch.com).

      Fix plan: pq-doctor heal
    ```
<!-- /screenshot:scan -->

*That's a stock Ubuntu 24.04 with nginx, PHP, PostgreSQL 16 and an Asterisk PBX. Its OpenSSL is 3.0, and ML-KEM arrived in 3.5.*

## 2. Get the fix plan

```bash
pq-doctor heal
```

<!-- screenshot:heal -->
![pq-doctor heal on the same server: 4 actions fix 8 rows](../assets/heal.svg)

??? note "Text version"

    ```
      █▀▀▄ ▄▀▀█   pq-doctor  0.65.4
      █▄▄▀ ▀▄▄█   post-QUANTUM readiness, layer by layer
      █       █   heal · 11 rows checked

    Now: 2 of 10 judged rows PQ ready (20%).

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
              curl outbound: OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+
              PHP outbound (curl ext): OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+
       Why    The system TLS library has no ML-KEM, so everything that links it (nginx, curl, PHP,
              Postfix, ...) is classical.
       a. Upgrade Ubuntu 24.04 to 26.04 LTS. Ubuntu doesn't backport OpenSSL 3.5 to older releases, so
          the upgrade is the supported route.
            sudo do-release-upgrade
       b. Restart services after the upgrade so they load the new library.
       c. For HTTPS on this box (:443): Find what serves port 443 and whether it pins groups:
            sudo ss -ltnp 'sport = :443'
            sudo nginx -T 2>/dev/null | grep -n ssl_ecdh_curve
       d. For HTTPS on this box (:443): If it's nginx, make sure the groups include a PQ hybrid:
            ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
       e. For nginx config: nginx links the system OpenSSL dynamically. After the OS upgrade, `nginx -V`
          should say OpenSSL 3.5+. If you use a vendor or custom build (OpenResty, nginx Plus, a static

      ...
    ```
<!-- /screenshot:heal -->

The plan is specific to what was found and to your OS. It's a to-do list: one action per distinct fix, each listing the rows it fixes (one upgrade usually fixes several), ranked under "Do first", "Then" and "Optional". Every action ends with a check command. `pq-doctor heal --brief` prints one line per action.

## 3. Fix, then re-run

Work through the plan, then run `pq-doctor scan` again. Rows turn PQ ready as you go.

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

- [Audit this machine](../guides/host-audit.md): what every row means
- [Platforms](../platforms/index.md): Linux, macOS, Windows, containers, mobile apps and devices
- [Kubernetes](../guides/kubernetes.md): the whole cluster in one run
- [Coverage guide](../concepts/coverage.md): your exact stack

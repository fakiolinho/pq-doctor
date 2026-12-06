# Quickstart

Five minutes from install to your first fix.

## 1. Audit a server

Run it on the server you want to check. It needs no root and sends nothing off the machine (see [Security, network and privileges](../reference/security.md)):

```bash
pq-doctor scan
```

If root-only files such as the nginx config were unreadable, the last line says so and how to opt in (`--privileged`, as root). Outbound rows are inferred from library versions unless you add `--online`.

You get a verdict, then one row per layer it found, grouped by area with the red rows first. On a terminal the status words are colored:

<!-- screenshot:scan -->
![pq-doctor scan on Ubuntu 24.04 with nginx, PHP, PostgreSQL and Asterisk: 2 post-quantum, 8 not PQ, 1 info](../assets/scan.svg)

??? note "Text version"

    ```
      █▀▀▄ ▄▀▀█   pq-doctor  0.10.0
      █▄▄▀ ▀▄▄█   post-QUANTUM readiness, layer by layer
      █       █   host · 11 layers checked

      ● System OpenSSL            not PQ        OpenSSL 3.0.13: doesn't support X25519MLKEM768 (tested)
      ● HTTPS on this box (:443)  not PQ        TLS 1.3, classical only: X25519; cert RSA-2048
                                                (classical)
      ● nginx config              not PQ        OpenSSL 3.0.13 has no ML-KEM; no ssl_ecdh_curve override
      ● SSH server (:22)          post-quantum  OpenSSH_9.6p1: offers
                                                sntrup761x25519-sha512@openssh.com; host key
                                                rsa-sha2-512 (classical)
      ● SSH client (outbound)     post-quantum  OpenSSH_9.6p1: offers sntrup761x25519 by default (ML-KEM
                                                needs 9.9+)
      ● curl outbound             not PQ        OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+
      ● PHP outbound (curl ext)   not PQ        OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+
      ● Asterisk SIP signalling   not PQ        TLS pinned below 1.3, so no PQ is possible:
                                                transport-tls (method=tlsv1_2)
      ● Asterisk media (SRTP)     not PQ        1 of 2 endpoints send RTP unencrypted
                                                (media_encryption=no)
      ● PostgreSQL (:5432)        not PQ        TLS 1.3, classical only: secp256r1; cert RSA-2048
                                                (classical)
      ● Listening services        info          2 listening processes: 0 PQ, 0 not PQ, 0 partial, 0
                                                unknown; 2 without a verdict of their own (covered
                                                above, interpreted, or no TLS library); 1 listening port
                                                with no visible owning process

      2 post-quantum · 8 not PQ · 1 info
      Add -v to list the 2 items behind Listening services.
      Post-quantum = key exchange (protects recorded traffic). Certificates and SSH host keys are still
      classical almost everywhere.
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
![pq-doctor heal on the same server: 8 things to fix](../assets/heal.svg)

??? note "Text version"

    ```
      █▀▀▄ ▄▀▀█   pq-doctor  0.10.0
      █▄▄▀ ▀▄▄█   post-QUANTUM readiness, layer by layer
      █       █   heal · 11 layers checked

    8 things to fix. pq-doctor changes nothing: run these yourself, then run pq-doctor again.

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

    2. HTTPS on this box (:443)  not PQ
       Found  TLS 1.3, classical only: X25519; cert RSA-2048 (classical)
       Why    This TLS endpoint only negotiates classical key exchange.
       a. Find what serves port 443 and whether it pins groups:
            sudo ss -ltnp 'sport = :443'
            sudo nginx -T 2>/dev/null | grep -n ssl_ecdh_curve
       b. Same as step 1a above.
       c. If it's nginx, make sure the groups include a PQ hybrid:
            ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
       Check
            pq-doctor scan
       More   https://fakiolinho.github.io/pq-doctor/reference/findings/#https-local

    3. nginx config  not PQ
       Found  OpenSSL 3.0.13 has no ML-KEM; no ssl_ecdh_curve override

      ...
    ```
<!-- /screenshot:heal -->

The plan is specific to what was found and to your OS. It's a to-do list: one action per distinct fix, each listing the rows it fixes (one upgrade usually fixes several), ranked under "Do first", "Then" and "Optional". Every action ends with a check command. `sudo pq-doctor heal --brief` prints one line per action.

## 3. Fix, then re-run

Work through the plan, then run `pq-doctor scan` again. Rows turn post-quantum as you go.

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

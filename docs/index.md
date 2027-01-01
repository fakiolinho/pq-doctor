---
hide:
  - navigation
---

# pq-doctor { .visually-hidden }

![pq-doctor: post-quantum readiness, layer by layer](assets/logo-light.svg#only-light){ width="520" }
![pq-doctor: post-quantum readiness, layer by layer](assets/logo-dark.svg#only-dark){ width="520" }

**Is your stack post-quantum? Every layer, measured, in one table, with a fix plan for every red row.**

Measure a product's out-of-the-box readiness in the **[Post-Quantum Index](pq-index/index.md)**: tested versions, evidence and the setting that makes it ready.

<!-- screenshot:scan -->
![pq-doctor scan on Ubuntu 24.04 with nginx, PHP, PostgreSQL and Asterisk: 2 PQ ready, 8 not PQ ready, 1 info](assets/scan.svg)

??? note "Text version"

    ```
      █▀▀▄ ▄▀▀█   pq-doctor  0.66.0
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

Traffic recorded today can be decrypted once a large quantum computer exists ("harvest now, decrypt later"), and AI-accelerated cryptographic risk is moving industry timelines earlier. Microsoft now targets end of 2027 for critical systems. The fix is hybrid **ML-KEM** key exchange, which browsers, OpenSSL 3.5, OpenSSH 10, Go and Cloudflare now turn on by default. But not every layer gets it. An old distro, a config line pinned years ago, a database that can't use it yet, or a runtime with its own TLS library quietly stays classical.

pq-doctor finds those layers and tells you how to fix each one.

<div class="grid cards" markdown>

-   :material-server-network:{ .lg .middle } **Inside-out**

    ---

    Runs on the host and sees what outside scanners can't: outbound calls from PHP, Ruby, Python and Node, the SSH client, tunnels, the database on `localhost`, pinned nginx config.

-   :material-handshake:{ .lg .middle } **Negotiated, not assumed**

    ---

    Every TLS row is a real handshake, and outbound rows make a real request and read back the group used. Guesses are labelled "inferred".

-   :material-medical-bag:{ .lg .middle } **Heal**

    ---

    `pq-doctor heal` turns every red row into exact steps for your OS: the upgrade, the config line, the reload, and how to check it worked. It changes nothing itself.

-   :material-kubernetes:{ .lg .middle } **Kubernetes-native**

    ---

    `pq-doctor k8s` discovers every Service and Ingress and probes them from inside the cluster, with read-only RBAC and a ready-made CronJob.

-   :material-file-certificate-outline:{ .lg .middle } **Verifiable handoffs**

    ---

    `pq-doctor attest` produces a PQ-signed readiness attestation with scoped claims, independent assessor countersignatures, transparency/revocation statements, a trust-policy gate and live re-verification.

-   :material-format-list-numbered:{ .lg .middle } **Version matrix**

    ---

    The exact first PQ-ready versions for Python, Node.js, Java, Ruby, Go, Rust, TLS libraries and common platforms, with the conditions that can still disable ML-KEM.

</div>

## Get started

Not sure where to begin? [Who it's for](getting-started/who-is-it-for.md) has a path, and the commands to run, for server admins, platform teams, assessors, security leads, developers, device and app owners, telephony teams and locked-down environments, plus what to expect from the results.

=== "Script"

    ```bash
    curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh
    pq-doctor scan
    ```

=== "Windows"

    ```powershell
    irm https://fakiolinho.github.io/pq-doctor/install.ps1 | iex
    ```

    Or `winget install fakiolinho.pq-doctor` (pending Microsoft review), or with Scoop: `scoop bucket add fakiolinho https://github.com/fakiolinho/scoop-bucket`, then `scoop install fakiolinho/pq-doctor`.

=== "Homebrew"

    ```bash
    brew install fakiolinho/tap/pq-doctor
    ```

=== "apt / dnf"

    ```bash
    sudo apt install ./pq-doctor_amd64.deb     # or: sudo dnf install ./pq-doctor.x86_64.rpm
    ```

    Packages are on every [release](https://github.com/fakiolinho/pq-doctor/releases).

=== "cargo"

    ```bash
    cargo binstall pq-doctor
    ```

=== "Docker"

    ```bash
    docker run --rm ghcr.io/fakiolinho/pq-doctor probe example.com
    ```

=== "Kubernetes"

    ```bash
    kubectl apply -f https://raw.githubusercontent.com/fakiolinho/pq-doctor/main/deploy/k8s/pq-doctor.yaml
    ```

Then follow the [quickstart](getting-started/quickstart.md): about five minutes from install to your first fix.

## Where next

- **[Audit this machine](guides/host-audit.md):** every row explained
- **[Platforms](platforms/index.md):** Linux servers, Macs and laptops, Windows, containers and Kubernetes, mobile apps and devices
- **[Fix what's red](guides/heal.md):** how `heal` builds its plan
- **[Coverage guide](concepts/coverage.md):** PHP, Ruby, Java, Rust, databases, ELK, Kafka, SIP, WhatsApp, Kubernetes, Docker... what decides each one
- **[Version matrix](reference/version-matrix.md):** first PQ-ready defaults for languages, runtimes, TLS libraries and platforms
- **[Post-quantum readiness attestations](guides/attestation.md):** scoped, PQ-signed attestations, assessor endorsements, transparency/revocation statements and verification policies
- **[Verify an evidence pack offline](guides/verify.md):** evidence bundles, signed reports and offline verification
- **[How pq-doctor decides](concepts/how-it-works.md):** the exact test behind every verdict

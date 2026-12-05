---
hide:
  - navigation
---

# pq-doctor

**Is your stack post-quantum? Every layer, measured, in one table, with a fix plan for every red row.**

```
$ sudo pq-doctor
┌──────────────────────────┬─────────────────┬──────────────────────────────────────────────────────────────┐
│ Layer                    │ Status          │ Detail                                                       │
├──────────────────────────┼─────────────────┼──────────────────────────────────────────────────────────────┤
│ System OpenSSL           │ ✅ Post-quantum │ OpenSSL 3.5.10 offers X25519MLKEM768 by default              │
│ HTTPS on this box (:443) │ ✅ Post-quantum │ TLS 1.3, negotiates X25519MLKEM768; auth RSA_PSS (classical) │
│ nginx config             │ ❌ Not PQ       │ ssl_ecdh_curve pins classical groups (prime256v1)            │
│ SSH server (:22)         │ ✅ Post-quantum │ OpenSSH_10.0p2: offers mlkem768x25519-sha256                 │
│ curl outbound            │ ✅ Post-quantum │ negotiated X25519MLKEM768 (OpenSSL 3.5.10)                   │
│ PHP outbound (curl ext)  │ ✅ Post-quantum │ negotiated X25519MLKEM768 (OpenSSL 3.5.10)                   │
│ PostgreSQL (:5432)       │ ❌ Not PQ       │ only classical (secp256r1): server refused every PQ group    │
└──────────────────────────┴─────────────────┴──────────────────────────────────────────────────────────────┘
Add --fix for a step-by-step fix plan.
```

Traffic recorded today can be decrypted once a large quantum computer exists ("harvest now, decrypt later"). The fix is hybrid **ML-KEM** key exchange, which browsers, OpenSSL 3.5, OpenSSH 10, Go and Cloudflare now turn on by default. But not every layer gets it. An old distro, a config line pinned years ago, a database that can't use it yet, or a runtime with its own TLS library quietly stays classical.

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

</div>

## Get started

=== "cargo"

    ```bash
    cargo install pq-doctor
    ```

=== "Linux binary"

    ```bash
    curl -sSfL https://github.com/fakiolinho/pq-doctor/releases/latest/download/pq-doctor-x86_64-unknown-linux-musl.tar.gz | tar -xz
    sudo ./pq-doctor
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

- **[Audit a server](guides/host-audit.md):** every row explained
- **[Fix what's red](guides/heal.md):** how `heal` builds its plan
- **[Coverage guide](concepts/coverage.md):** PHP, Ruby, Java, Rust, databases, ELK, Kafka, SIP, WhatsApp, Kubernetes, Docker... what decides each one
- **[How pq-doctor decides](concepts/how-it-works.md):** the exact test behind every verdict

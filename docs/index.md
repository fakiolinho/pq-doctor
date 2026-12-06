---
hide:
  - navigation
---

# pq-doctor { .visually-hidden }

![pq-doctor: post-quantum readiness, layer by layer](assets/logo-light.svg#only-light){ width="520" }
![pq-doctor: post-quantum readiness, layer by layer](assets/logo-dark.svg#only-dark){ width="520" }

**Is your stack post-quantum? Every layer, measured, in one table, with a fix plan for every red row.**

```
$ sudo pq-doctor scan
pq-doctor · host · 8 layers checked

  + System OpenSSL            post-quantum  OpenSSL 3.5.10: supports and offers X25519MLKEM768 by
                                            default (tested)
  + HTTPS on this box (:443)  post-quantum  TLS 1.3, negotiates X25519MLKEM768; auth RSA_PSS_SHA512
                                            (classical)
  x nginx config              not PQ        ssl_ecdh_curve pins classical groups (prime256v1); add
                                            X25519MLKEM768
  + SSH server (:22)          post-quantum  OpenSSH_10.0p2: offers mlkem768x25519-sha256 (+2 more
                                            PQ); host key rsa-sha2-512 (classical)
  + SSH client (outbound)     post-quantum  OpenSSH_10.0p2: offers mlkem768x25519-sha256 by default
  + curl outbound             post-quantum  negotiated X25519MLKEM768 (OpenSSL 3.5.10)
  + PHP outbound (curl ext)   post-quantum  negotiated X25519MLKEM768 (OpenSSL 3.5.10)
  x PostgreSQL (:5432)        not PQ        TLS 1.3, classical only: secp256r1; auth RSA_PSS_SHA256
                                            (classical)

  6 post-quantum · 2 not PQ
  Post-quantum = key exchange (protects recorded traffic). Certificates and SSH host keys are still
  classical almost everywhere.
  Outbound rows made one request each to https://pq.cloudflareresearch.com/cdn-cgi/trace.

  Fix plan: sudo pq-doctor heal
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

=== "Script"

    ```bash
    curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh
    sudo pq-doctor scan
    ```

=== "Windows"

    ```powershell
    irm https://fakiolinho.github.io/pq-doctor/install.ps1 | iex
    ```

    Or `winget install fakiolinho.pq-doctor`, or with Scoop: `scoop bucket add fakiolinho https://github.com/fakiolinho/scoop-bucket`, then `scoop install fakiolinho/pq-doctor`.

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

- **[Audit a server](guides/host-audit.md):** every row explained
- **[Fix what's red](guides/heal.md):** how `heal` builds its plan
- **[Coverage guide](concepts/coverage.md):** PHP, Ruby, Java, Rust, databases, ELK, Kafka, SIP, WhatsApp, Kubernetes, Docker... what decides each one
- **[How pq-doctor decides](concepts/how-it-works.md):** the exact test behind every verdict

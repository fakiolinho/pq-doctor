<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo-light.svg" alt="pq-doctor: post-quantum readiness, layer by layer" width="520">
  </picture>
</p>

<p align="center">
  <strong>Is your stack post-quantum? Every layer, measured, in one table, with a fix plan for every red row.</strong>
</p>

<p align="center">
  <a href="https://fakiolinho.github.io/pq-doctor/"><strong>Documentation</strong></a> ·
  <a href="https://postquantumindex.org/">Post-Quantum Index</a> ·
  <a href="https://fakiolinho.github.io/pq-doctor/getting-started/quickstart/">Quickstart</a> ·
  <a href="https://fakiolinho.github.io/pq-doctor/concepts/coverage/">Coverage guide</a> ·
  <a href="https://fakiolinho.github.io/pq-doctor/reference/version-matrix/">Version matrix</a> ·
  <a href="https://fakiolinho.github.io/pq-doctor/blog/2026-12-19-pqc-deadline-moved-to-2027/">Blog</a> ·
  <a href="https://github.com/fakiolinho/pq-doctor/releases">Releases</a>
</p>

<p align="center">
  <a href="https://github.com/fakiolinho/pq-doctor/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/fakiolinho/pq-doctor/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/fakiolinho/pq-doctor"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/fakiolinho/pq-doctor/badge"></a>
  <a href="https://crates.io/crates/pq-doctor"><img alt="crates.io" src="https://img.shields.io/crates/v/pq-doctor.svg"></a>
  <a href="https://fakiolinho.github.io/pq-doctor/"><img alt="Docs" src="https://img.shields.io/badge/docs-fakiolinho.github.io%2Fpq--doctor-7e57c2.svg"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <a href="https://artifacthub.io/packages/helm/pq-doctor/pq-doctor"><img alt="Artifact Hub" src="https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/pq-doctor"></a>
  <a href="https://github.com/marketplace/actions/pq-doctor"><img alt="GitHub Marketplace" src="https://img.shields.io/badge/GitHub%20Marketplace-pq--doctor-blue?logo=github"></a>
  <a href="https://doi.org/10.5281/zenodo.25815052"><img alt="DOI" src="https://zenodo.org/badge/github/1484860669.svg"></a>
</p>

<!-- screenshot:scan -->
<p align="center"><img src="docs/assets/scan.svg" alt="pq-doctor scan on Ubuntu 24.04 with nginx, PHP, PostgreSQL and Asterisk: 2 PQ ready, 8 not PQ ready, 1 info" width="860"></p>

<details><summary>Text version</summary>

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

</details>
<!-- /screenshot:scan -->

*A real run on Debian 13. The two red rows are typical: PostgreSQL 17 can't use PQ groups even on OpenSSL 3.5, and one nginx server block pinned an old curve years ago.*

---

## Why

"Harvest now, decrypt later" means traffic recorded today can be read once a large quantum computer exists. The fix is hybrid ML-KEM key exchange (`X25519MLKEM768` in TLS, `mlkem768x25519-sha256` in SSH). Browsers, OpenSSL 3.5, OpenSSH 10, Go and Cloudflare now turn it on by default.

Not every layer gets it, though: an old distro, a pinned config line, a database that can't use it yet, a runtime with its own TLS library, or a tunnel. Regulators now have dates: NIST deprecates RSA/ECC after 2030 and disallows it after 2035, the EU wants high-risk systems migrated by 2030, and the UK NCSC wants an inventory by 2028. Industry timelines are tightening too: Microsoft moved its target for critical products and services to hybrid PQC from 2029 to the end of 2027, citing AI-accelerated discoveries of weaknesses in classical cryptography and a cross-industry crypto-agility effort at the Linux Foundation's PQCA ([Microsoft Security blog](https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/)). The practical direction is the same either way: a living inventory of where classical crypto still runs, hybrid key exchange where possible, and crypto-agile configuration instead of hard-coded algorithm choices.

pq-doctor answers the practical question **layer by layer, from the inside**. It doesn't just scan what a server *offers* from outside: it tests what each component actually *negotiates*.

## What makes it different

- **Inside-out.** It runs on the host and sees what an outside scanner can't: outbound calls from PHP, Ruby, Python and Node, the SSH client, the tunnel, the database on `localhost`, and pinned groups in nginx and Apache config.
- **Negotiated, not assumed.** Every TLS row is a real handshake. Outbound rows make a real request and read back the group the server saw. Version-based guesses are clearly labelled "inferred".
- **Delivered, not just offered.** `pq-doctor logs` counts the key exchange your *real visitors* used, from nginx's `$ssl_curve`. A client without PQ support silently falls back to classical, and only your logs show it.
- **Any device, from a capture.** `pq-doctor pcap` reads the cleartext handshakes in a tcpdump or Wireshark capture taken next to a phone, TV, IoT device or payment terminal, and says per connection whether it was PQ and, if not, whether the device or the server held it back.
- **Mobile apps, from the package.** `pq-doctor app` reads an APK, AAB, IPA or `.app` and reports the TLS stacks the app ships (Flutter, Cronet, OkHttp and the platform TLS, Conscrypt, bundled OpenSSL, Go, Apple's system TLS against the minimum OS) and whether each can offer ML-KEM.
- **Telephony-aware.** It reads Asterisk, FreeSWITCH and Kamailio configs (plaintext SIP, TLS pinned to 1.2, unencrypted or SDES media), and probes `sips://`, `wss://` and `turns://`.
- **VPNs too.** `probe ike://vpn.example.com` asks an IPsec gateway (any vendor) which IKEv2 key exchange it picks and whether it adds ML-KEM (RFC 9370), without authenticating or setting up a tunnel. `scan` reads strongSwan and Libreswan proposals and reports WireGuard tunnels, and a FortiGate or NetScaler on a probed port is named, so the fix says "vendor firmware".
- **Audit-ready.** Every TLS row records the certificate (key, size, expiry), and `--cbom` turns any run into a CycloneDX 1.6 cryptography bill of materials.
- **Verifiable handoffs.** `pq-doctor attest` produces a scoped, time-bounded post-quantum readiness attestation signed with Ed25519 and ML-DSA-65; assessors can countersign it, transparency/revocation statements can be checked offline, and `verify --policy` enforces pinned trust anchors, freshness and optional live target re-verification.
- **Container-aware.** `pq-doctor docker` audits every running container from the host (with `--no-exec`, without exec'ing into them), and `pq-doctor image` reads an image's layers without running it, e.g. `docker save myimg | pq-doctor image - --strict` in CI. The pq-doctor image is about 3 MB to download: a static binary you can `COPY --from` into any image as a CI gate.
- **Kubernetes-native.** `pq-doctor k8s` discovers every Service, Ingress, Gateway API listener and OpenShift Route in a cluster and probes them, with read-only RBAC and a ready-made CronJob (an SCC-compatible one for OpenShift), installed by a signed Helm chart or plain manifests.
- **Beyond Docker and Kubernetes.** `docker --engine` covers Podman (rootless too), containerd (nerdctl) and Incus; `swarm` probes Swarm services' published ports; `nomad` probes Nomad's service catalog; `ecs` judges ECS/Fargate load balancers' TLS policies (PQ or not) and probes them; `mesh` judges Istio, Linkerd and Consul mesh mTLS between services, which no probe sees.
- **Whole cloud accounts.** `pq-doctor cloud aws|gcp|azure` judges every load balancer, CloudFront distribution, API Gateway domain, Google Cloud SSL policy, Front Door domain, Application Gateway and App Service by its TLS settings, through the cloud's own CLI (read-only, `--online`) or its saved JSON, puts ACM, Certificate Manager and Key Vault certificates in the CBOM, and also inventories data-at-rest/key-custody metadata: AWS KMS key specs and S3/RDS/EFS/volume/default EBS encryption, GCP bucket/disk/Cloud SQL encryption and Cloud KMS keys (live or saved output), and Azure Key Vault key types plus Storage account and managed disk encryption.
- **Heals.** `pq-doctor heal` turns every red row into exact steps for your OS: the upgrade, the config line, the reload, and the check. It changes nothing itself.
- **Honest about authentication.** "Post-quantum" on `scan`/`probe` means key exchange. Every row also shows the signature scheme, and `pq-doctor keys` and `pq-doctor signatures` grade certificate/SSH key files and live endpoint signatures separately. `--profile nist` adds the classical-tier status and change dates from the vendored NIST catalog without changing verdicts.

## Install

```bash
curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh   # Linux, macOS, FreeBSD: verified binary
brew install fakiolinho/tap/pq-doctor                               # Homebrew (macOS, Linux)
cargo binstall pq-doctor                                            # or: cargo install pq-doctor
```

```powershell
irm https://fakiolinho.github.io/pq-doctor/install.ps1 | iex          # Windows (x64, ARM64)
winget install fakiolinho.pq-doctor                                    # or winget
scoop bucket add fakiolinho https://github.com/fakiolinho/scoop-bucket  # or Scoop
scoop install fakiolinho/pq-doctor
```

winget's first package is still in Microsoft's review ([#498206](https://github.com/microsoft/winget-pkgs/pull/498206)); Scoop and `install.ps1` work today.

For Docker Desktop, the preview extension `fakiolinho/pq-doctor-extension:0.65.4` adds a pq-doctor tab: scan this host, audit a source repository or probe an endpoint. See the [Docker guide](https://fakiolinho.github.io/pq-doctor/guides/docker/#docker-desktop-extension) (not yet in the Docker Marketplace while submissions are paused).

There are also signed apt and dnf repositories (`apt-get install pq-doctor`, `dnf install pq-doctor`), a Fedora COPR repository (`sudo dnf copr enable fakiolinho/pq-doctor`), an openSUSE OBS repository for Tumbleweed and Leap 16.0 (`zypper addrepo`), `.deb` and `.rpm` packages, static binaries (Linux, macOS, Windows, FreeBSD) and a container image (`ghcr.io/fakiolinho/pq-doctor`) on every [release](https://github.com/fakiolinho/pq-doctor/releases). For the repository setup commands, see [Installation](https://fakiolinho.github.io/pq-doctor/getting-started/installation/). Homebrew, the packages and `install.sh` also install shell completions (bash, zsh, fish) and `man pq-doctor`; elsewhere, `pq-doctor completions <shell>` and `pq-doctor man` print them ([setup](https://fakiolinho.github.io/pq-doctor/getting-started/installation/#shell-completions-and-man-page)).

## Quick start

Pick your path, with the commands for your role and what to expect: [Who it's for](https://fakiolinho.github.io/pq-doctor/getting-started/who-is-it-for/).

```bash
# 1. Audit this server: no root needed, and nothing leaves the machine
pq-doctor scan

# 2. Get the fix plan for everything that's red
pq-doctor heal

# ... or as a self-contained HTML report to open in a browser or share
pq-doctor scan --format html -o report.html

# 3. Probe anything you can reach (--fix works on every command)
pq-doctor probe example.com ssh://git.example.com postgres://db.internal smtp://mx.example.com:587 sips://pbx.example.com

# 4. Measure what real visitors negotiated
pq-doctor logs /var/log/nginx/pq.log

# 5. Audit a whole Kubernetes cluster (or kubectl apply -f deploy/k8s/pq-doctor.yaml)
helm install pq-doctor oci://ghcr.io/fakiolinho/charts/pq-doctor --version 0.65.4 -n pq-doctor --create-namespace

# 6. Vendor/bank handoff: one signed evidence zip with report, HTML, CBOM and labels
pq-doctor bundle . --no-host --supplier "Acme Payments" --owner "Platform Security" \
  --environment production -o acme-evidence.zip --sign-key pq-signing.pem

# 7. Higher-assurance handoff: a PQ-signed readiness attestation (ML-DSA-65 required)
pq-doctor attest . --no-host --supplier "Acme Payments" --owner "Platform Security" \
  --environment production --valid-days 90 \
  -o acme-attestation.zip --sign-key pq-signing.pem --sign-pq-key pq-signing-mldsa65.pem
```

## Commands

| Command | What it does |
|---|---|
| `pq-doctor scan` | Audits this host (also what plain `pq-doctor` does). On RHEL-family systems it includes the crypto policy; on developer machines, every installed Node/Python/Ruby/PHP/Bun/Deno version and Java runtime (including bundled JREs, `jdk.tls.namedGroups` and providers), Go CLIs, browsers, macOS TLS, VPN apps and SSH keys. Covers: inbound HTTPS, nginx, Apache, SSH server and client, outbound curl/HTTPie/wget/PHP/Ruby/Node/npm/Yarn/pnpm/Bun/Deno/Python, Java, cloudflared, Tailscale, PostgreSQL, MySQL, SQL Server, Oracle TCPS, CockroachDB, Redis, Kafka, RabbitMQ, NATS, etcd, Vault, SMTP, and every other listening service by the TLS stack in its binary (Go, JVM, OpenSSL, rustls). On Windows: Schannel, PowerShell outbound, IIS and RDP. |
| `pq-doctor heal` | Prints a fix plan for every row that isn't PQ ready. `--from report.json` heals a saved report. Changes nothing. |
| `pq-doctor probe <targets>` | Probes endpoints. Targets can be `host[:port]`, `https://`, `ssh://`, `ike://` (IKEv2 over UDP), `quic://` (HTTP/3 over UDP), `postgres://`, `mysql://`, `ldap://`, `ldaps://`, `mssql://`, `oracle://`, `cockroach://`, `yugabyte://`, `nats://`, `kafka://`, `amqps://`, `mqtts://`, `etcd://`, `consul://`, `vault://`, `smtp://`, `sips://`, `wss://`, `turns://`, `rdp://`, `redis://`, `mongodb://`, `qdrant://` and more (see the probing guide). A bare `host:port` picks the protocol from the port. |
| `pq-doctor probe --file list.txt` | Probes every endpoint in a list. [`examples/endpoints/voice-ai.txt`](examples/endpoints/voice-ai.txt) covers common LLM, speech, CPaaS, messaging and payment APIs. |
| `pq-doctor http <URL>` | Sends an HTTPS request that requires post-quantum key exchange: nothing is sent until TLS 1.3 completes with an allowed PQ group and the certificate is verified. See the [HTTP reference](https://fakiolinho.github.io/pq-doctor/reference/http/). |
| `pq-doctor docker` | Audits running containers from the host: each one's own OpenSSL, runtimes and services. Copies itself in, runs, and removes itself; `--no-exec` reads each container's filesystem from the host instead (`docker export`), running nothing inside. |
| `pq-doctor image <ref\|file.tar\|->` | Audits a container image without running it: reads its layers (a `docker save` or OCI archive, an OCI layout directory, stdin, or an image the local Docker daemon has) in memory and judges its OS, system OpenSSL, runtimes and Go binaries by version. Never pulls without `--online`. |
| `pq-doctor k8s` | Discovers Services, Ingresses, Gateway API listeners and OpenShift Routes through the Kubernetes API and probes each port that looks like TLS, SSH or a database. |
| `kubectl pq-doctor` (`pq-doctor cluster`) | The same audit, from your laptop: runs `k8s` in the current context's cluster as a short-lived Job, prints the report, removes what it created. Krew packaging is in review ([#179](https://github.com/fakiolinho/pq-doctor/issues/179)); until then, any pq-doctor binary works as `pq-doctor cluster`. |
| `pq-doctor swarm` | Probes the published ports of Docker Swarm services. |
| `pq-doctor nomad` | Probes the services in Nomad's service catalog, through its API. |
| `pq-doctor ecs` | Amazon ECS/Fargate: each load balancer listener's TLS policy (PQ or not), then the listener. Runs the aws CLI with `--online`, or reads its saved JSON. |
| `pq-doctor mesh` | Istio, Linkerd and Consul: the mesh's own mTLS between services, judged from its version and configuration. |
| `pq-doctor cloud aws\|gcp\|azure` | An AWS account, Google Cloud project or Azure subscription: every load balancer, CDN, API and app front end's TLS policy (PQ or not), the managed certificates, and data-at-rest/key-custody inventory (AWS KMS/S3/RDS/EFS/EBS volumes/default, GCP bucket/disk/Cloud SQL encryption and Cloud KMS keys, Azure Key Vault keys/storage/disk encryption). Runs the cloud's CLI with `--online`, or reads its saved JSON. |
| `pq-doctor pcap <files>` | Reads a packet capture (tcpdump, Wireshark) and gives a verdict per TLS and SSH connection: for phones, TVs, IoT devices and payment terminals that can't run pq-doctor. Says whether the client or the server wasn't ready. |
| `pq-doctor app <packages>` | Reads a mobile app package (APK, AAB, IPA or `.app`) locally: the TLS stacks it ships or relies on, whether each can offer ML-KEM, and what holds it back (minimum OS, old bundled libraries, plain-HTTP exceptions). |
| `pq-doctor code <path>` | Audits source and deployment configs (PHP/Laravel, Node.js/JavaScript/TypeScript, Go, Java, Python, Ruby, Rust, Bash, C, Swift, Kotlin, Objective-C, Terraform, CloudFormation, Dockerfile/Compose/Kubernetes/Helm/nginx/Apache/HAProxy) for post-quantum gaps: TLS pins, `sslmode` defaults, outbound call sites, application public-key crypto API/JWT algorithm inventory, data-at-rest symmetric cipher/storage config inventory, key-custody/KMS/HSM/keystore, code-signing/notarization and mTLS/client-certificate configuration references, and PQ crypto use. Auto-finds the repo root; `--diff`/`--write` offer safe fixes; `--online` consults the Post-Quantum Index for Dockerfile/Compose images; SARIF locations point at real lines. |
| `pq-doctor audit <path>` | Runs source-code, host and `--target` probe checks together in one report and fix plan (`--no-host` for code + targets only). |
| `pq-doctor bundle <path>` | Builds a signed vendor evidence bundle zip for bank/supplier handoffs: signed JSON report, HTML, Markdown, CBOM, methodology and labels (`--supplier`, `--owner`, `--environment`). Needs `-o evidence.zip --sign-key key.pem`; verify with `pq-doctor verify`. |
| `pq-doctor attest <path>` | Builds a signed post-quantum readiness attestation zip (`pq-doctor-attestation/4`): the bundle plus `attestation.json` with scoped claims, subject binding, evidence hashes, ruleset digest, validity, optional nonce and limitations; `auth-evidence.json` grading live target signatures and certificate/SSH public-key files; `data-evidence.json` grading source/config data-at-rest and key-custody inventory; and optional `cloud-evidence.json` from `--cloud`/`--cloud-json` cloud CLI JSON (legacy v3/v2/v1 packs still verify). Needs `-o attestation.zip --sign-key key.pem --sign-pq-key mldsa65.pem`; verify with `pq-doctor verify`. |
| `pq-doctor countersign <pack.zip>` | Adds an independent assessor's Ed25519 + ML-DSA-65 endorsement (`ASSESSOR.json`) to a verified attestation pack without changing the operator's manifest. Needs `-o FILE.zip --sign-key key.pem --sign-pq-key mldsa65.pem`; verify with `--assessor-key`. |
| `pq-doctor transparency <pack.zip>` | Issues a signed transparency (`--status logged`) or revocation (`--status revoked`) statement for an attestation pack. Needs `-o FILE.json --sign-key key.pem --sign-pq-key mldsa65.pem`; check with `verify --transparency FILE --transparency-key`. |
| `pq-doctor logs <files>` | Reads access logs that record the key-exchange group and reports the share of connections that were PQ. |
| `pq-doctor verify <pack.zip>` | Checks a signed evidence pack offline (the `jackline-control-evidence-pack/1` format, as exported by Hammer Control or built by `bundle`/`attest`): the Ed25519 signature (and an ML-DSA-65 co-signature when present), the signer with `--key`, and every file's size and SHA-256. For an attestation pack it also checks the subject, claims, evidence coverage, ruleset digest, expiry and required ML-DSA-65 signature; optional assessor endorsements with `--assessor-key`, transparency/revocation statements with `--transparency`, a trust-policy gate with `--policy FILE`, and live target re-verification with `--live --online`. Names every changed, missing or added file; exits 2 if the pack doesn't verify. |
| `pq-doctor verify-report <report.json>` | Checks a signed `--json` report offline: Ed25519 signature, optional ML-DSA-65 co-signature, and the signer with `--key`. Sign reports with `--sign-key`; `merge` reports each asset's signature status. |
| `pq-doctor push <URL>` | Sends this host's scan (or a saved report with `--file`) to a fleet server that accepts pq-doctor JSON (for example Hammer Control). Contacts only the URL you give; `--online` additionally enables the scan's outbound checks. HTTPS with X25519MLKEM768 first and the certificate checked; the token comes from `PQ_DOCTOR_TOKEN` only and is never printed. |
| `pq-doctor push-attestation <URL> --file <pack.zip>` | Uploads a signed attestation pack (and optional `--transparency statement`) as multipart/form-data to a fleet/evidence server such as Hammer Control. Same token, CA and network rules as `push`. |
| `pq-doctor mcp` | Speaks the Model Context Protocol over stdin/stdout for AI agents: `scan`, `probe`, `code`, `keys`, `signatures`, `verify` and `verify-report` tools. Read-only; no signing keys or write tools. |
| `pq-doctor keys <PATH>` | Inventories PEM/DER certificates, SSH public keys and keystore/truststore metadata (JKS trusted certs and private-key chains without decryption; PKCS#12/JCEKS/BCFKS recognized metadata-only), grades key/signature algorithms as PQ/partial/not PQ/unknown, and exports certificate evidence as a CycloneDX CBOM with `--cbom`. Read-only and offline. |
| `pq-doctor blockchain <PATH>` | Grades blockchain public keys and signatures in JSON signing reports and text files, or runs a local signing probe with `--probe bitcoin|ethereum|solana` using the product CLI and a throwaway key: secp256k1 ECDSA, Ed25519, DER ECDSA and explicit post-quantum scheme names (ML-DSA, SLH-DSA, XMSS, Falcon, SPHINCS+). Read-only and offline; never parses or prints private keys. |
| `pq-doctor signatures <TARGETS>...` | Grades live TLS certificate keys, certificate signatures, presented certificate-chain algorithms and handshake signatures, plus SSH host-key algorithms offered by servers, as PQ/partial/not PQ/unknown. Checks presented chain links, signatures, validity and hostname without trust-anchor validation. Read-only handshakes; `--cbom` supported. |
| `pq-doctor merge <REPORTS\|DIR>` | Combines saved `--json` reports from many machines into one fleet view: each asset's coverage, what to fix first across the fleet, every row (table, JSON, HTML, Markdown, SARIF, CBOM). Reads only local files. |
| `pq-doctor diff <BEFORE> <AFTER>` | Compares two saved `--json` reports: new, regressed, fixed, improved, changed and removed rows (with fix hints), as a table, JSON or Markdown. `--fail-on-new` exits 2 on a new non-PQ-ready row or a regression. Reads only local files. |

| Flag | Effect |
|---|---|
| `--format html -o report.html` | A single self-contained HTML report (summary, grouped tables, filters, fix plan) to open in a browser or attach to a ticket. Makes no network requests when opened. |
| `--json` | Machine-readable output, the same envelope for every command (`schema_version`, `scope`, `asset`, `hostname`, `machine_id`, `os`, `labels`, `counts`, `coverage`, `findings[]` with a stable `id` each, optional `gate` when a gate flag is used, `profile`, and `exposure`: the classical public-key algorithms in use, per algorithm, with the rows using each); same as `--format json`. [JSON Schema](docs/reference/report.schema.json). |
| `--format markdown` | A short summary and a table of every row, for an issue, a PR or a wiki. |
| `--format sarif` | SARIF 2.1.0 for GitHub code scanning (`github/codeql-action/upload-sarif`): an alert per row that isn't PQ ready. |
| `--format prometheus` | Prometheus/OpenMetrics text exposition for a textfile collector: coverage percent, row counts by status, and one sample per row (also `merge` and `diff`). |
| `--asset <name>` | The `asset` the report is filed under (default: the hostname). |
| `--asset-label k=v` | Add a label to the report's `labels`, e.g. `env=prod`. Repeatable. |
| `--supplier <name>`, `--owner <name>`, `--environment <name>` | Shortcuts for the `supplier`, `owner` and `environment` labels, for ownership and supplier handoffs. |
| `--sign-key <file>` | Sign the JSON report with an Ed25519 PKCS#8 key (PEM or DER), adding a `signature` field; `--sign-pq-key <file>` adds an ML-DSA-65 co-signature (optional for `--json`/`push`/`bundle`, required for `attest`). |
| `--otel-endpoint <url>` | Push OTLP/HTTP JSON metrics for the report to a collector (same metric model as Prometheus; headers/token from environment variables only). Off by default. |
| `-o <file>` | Write the output to a file instead of stdout. |
| `--fix` | After the table, print a step-by-step fix plan for every red row (not `heal`, which is the fix plan). |
| `--cbom` | Every command but `heal`: print a CycloneDX 1.6 CBOM (cryptography bill of materials, with a certificate inventory) instead of a table, e.g. for PCI DSS 12.3.3 or NIST IR 8547 evidence. |
| `--strict` | Exit status 2 if any judged row is not PQ ready, 3 if nothing was judged or a declared target could not be tested: drop it into CI, cron or a deploy gate. Usage errors exit 1; `--allow-unreachable` lets an unreachable target pass again but never waives zero judged rows. |
| `--strict-partial` | Like `--strict` (implies it), but partly ready rows also fail with exit 2. |
| `--min-coverage <PERCENT>` | Exit status 2 if fewer than PERCENT of the judged rows are PQ ready (the verdict's "17 of 31 judged rows PQ ready (54%)"), 3 if nothing was judged or a declared target could not be tested: gate on progress before you reach zero red rows. A count, not a score. |
| `--profile cnsa2` | Judge strictly against CNSA 2.0 key establishment, as NSA's TLS and SSH profiles state it: TLS servers must select pure ML-KEM-1024, SSH servers must list `mlkem1024-sha384` first. Everything else is not PQ ready, with the fix, so `--strict` is the CI gate. Not a certification. [Guide](https://fakiolinho.github.io/pq-doctor/guides/cnsa2/). |
| `--brief` | Row and status only: hide the detail column. |
| `--style boxed` | A bordered table instead of plain rows. |
| `-v`, `--verbose` | Expand summary rows: each installed Node/Python/Ruby/PHP/Java version, each running container and each listening service. |
| `--color <when>` | `auto` (default: color on a terminal, none when piped or with `NO_COLOR`), `always`, `never`. |
| `--online` | Opt in to outbound checks: one HTTPS request per runtime to `pq.cloudflareresearch.com` to see what it negotiates, and a Post-Quantum Index lookup for `code`/`audit` deployment images. Off by default: outbound rows are inferred from library versions. |
| `--plan` | Dry run: print what the command would read, run and connect to, and the privileges it needs, then exit. |
| `--timeout <s>` | Commands that connect (`scan`, `heal`, `probe`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `cloud`, `docker`, `pcap`): per-connection timeout (default 5). |
| `--domain <name>` | `scan`: also check this host's public name from the outside (HTTPS, SSH) and compare it with the inside view. Repeatable. |
| `--ssh-port <port>` | `scan`, `heal`: the local SSH port to probe (default 22). |
| `--https-port <port>` | `scan`, `heal`: the local HTTPS port to probe (default 443). |
| `--config-root <dir>` | `scan`, `heal`: read Asterisk, FreeSWITCH and Kamailio configs under this directory instead of `/`. |
| `-V`, `--version` | Print the version. |

`pq-doctor <command> --help` lists the rest, e.g. `--namespace`, `--all-ports` and `--sni`.

## Reading the results

| Status (`--json` value) | Meaning |
|---|---|
| **PQ ready** (`+`, `pq`) | A hybrid ML-KEM group was negotiated, or is offered by default by this version (rows say "inferred" when that's a guess). |
| **partly ready** (`~`, `partial`) | Some of the path is PQ. For example, the server accepts ML-KEM but picks a classical group, or Tailscale's control plane is PQ while its WireGuard data plane isn't. |
| **not PQ ready** (`x`, `not_pq`) | Classical only, or no TLS at all. Each row says why and usually what to change. |
| **unknown** (`?`, `unknown`) | The component is there, but pq-doctor couldn't tell. The detail column says why. |
| **info** (`i`, `info`) | A note, not a verdict: SSH keys (no PQ keys exist yet), running containers (checked with `pq-doctor docker`), unreadable QUIC connections in a capture, or what an app package declares. Never fails `--strict`. |

The labels are for people; `--json`, CSV and SARIF levels keep the values in brackets, so scripts should read `--json` rather than the table text. [How pq-doctor decides](https://fakiolinho.github.io/pq-doctor/concepts/how-it-works/) explains exactly how each row is decided.

## What to fix first

`pq-doctor heal` orders the plan for you: one action per distinct fix, each listing the rows it fixes, in three groups (`heal --brief` prints one line per action):

1. **Do first:** network-facing services (HTTPS, SSH, SMTP, SIP, databases reachable from the network), the system TLS library they link, and anything that accepts plaintext from the network.
2. **Then:** outbound clients and runtimes (API calls, database clients, curl, git), tunnels, and databases bound to loopback.
3. **Optional:** developer tools, old runtime versions installed, browsers, and local-only listeners.

Within that, weigh long-lived data: health, financial or legal records, anything that must stay secret for 10+ years, are what "harvest now, decrypt later" targets.

Most fixes are upgrades rather than code changes: move to a distro with OpenSSL 3.5+ (e.g. Ubuntu 26.04, Debian 13, RHEL 10), PostgreSQL 18 with `ssl_groups`, JDK 25.0.5+ or 27+, or OpenSSH 10. Then remove old `ssl_ecdh_curve`, `KexAlgorithms` or `namedGroups` overrides.

## Your stack

[**The coverage guide**](https://fakiolinho.github.io/pq-doctor/concepts/coverage/) goes through the stack piece by piece: PHP, Ruby and Rails, Python, Node, Go, Rust, Java, C/C++; HTTP/2, HTTP/3, gRPC, WebSockets; PostgreSQL, MySQL, Redis, MongoDB, Elasticsearch, Meilisearch; Grafana, ELK, OpenTelemetry, Datadog; Kafka, RabbitMQ, NATS, MQTT; SIP, SRTP, WebRTC, PBX, CCaaS; WhatsApp, Telegram, Viber, Messenger; Kubernetes, service meshes, Docker and Swarm. For each one it covers what decides whether it's PQ, the status as of late 2026, and how to check it.

## In CI

The [composite action](https://fakiolinho.github.io/pq-doctor/guides/github-action/) installs a pinned pq-doctor and runs one command:

```yaml
- uses: actions/checkout@v4
- uses: fakiolinho/pq-doctor@v0.65.4
  with:
    command: audit
    args: >-
      . --no-host --strict --fix
      --target https://staging.example.com
      --target postgres://staging-db.internal
```

`audit` combines source checks and live endpoint probes into one report, one
verdict, a job summary and inline code annotations. On a GitHub-hosted runner,
the `audit` step of this workflow took **272 ms** (three endpoint probes and a
68-source-file scan).

Or install it yourself:

```yaml
- name: Post-quantum gate
  run: |
    curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh
    pq-doctor probe --strict --fix https://staging.example.com postgres://staging-db.internal
```

Add the [post-quantum badge](https://fakiolinho.github.io/pq-doctor/guides/ci/#a-post-quantum-badge) for `passing · 94%` in your README.

## Safety

- **Offline by default.** With no flags, nothing leaves the machine: `scan` connects only to its own ports on `127.0.0.1`, and outbound rows are inferred from library versions. `--online` opts in to one HTTPS request per runtime to `https://pq.cloudflareresearch.com/cdn-cgi/trace` (which reports the negotiated group), a TLS handshake (no HTTP request, no credentials) with the hosts `gh` is logged in to, and a Post-Quantum Index fetch for `code`/`audit` deployment images. `probe`, `k8s`, `swarm`, `nomad`, `mesh`, `docker` and `--domain` contact only what you name or what the cluster, daemon or API lists; `ecs` and `cloud` run the aws, gcloud or az CLI only with `--online`; `push` sends a report only to the URL you give. pq-doctor never listens on a port, except `trace-server`, which you start explicitly. No telemetry, no update checks.
- **Repo CI only.** The repository's Scorecard workflow publishes aggregate
  posture results to the public OpenSSF Scorecard API (`publish_results: true`)
  so the badge works. Set it to `false` to keep the results private; the SARIF
  upload to code scanning is unaffected. This is the CI workflow, not the
  `pq-doctor` CLI.
- **Air-gapped, enforced.** `network = "off"` in `/etc/pq-doctor/config.toml` (or `PQ_DOCTOR_NETWORK=off`, or `--airgapped`): every connection goes through one gate in the code, which then refuses anything but this machine, whatever the flags, and looks up no names. Every run ends with what it contacted (`Contacted: nothing outside this machine`), also as `contacted` in `--json`. `pq-doctor trace-server` and `--trace-url` keep the outbound checks working inside a closed network. See [Air-gapped and regulated networks](https://fakiolinho.github.io/pq-doctor/guides/air-gapped/).
- **No root needed.** Run it as an ordinary user. If something was unreadable, the scan ends with one line saying what root (or which Linux capability) would add; run it as root (or with the capabilities) to include that. There's no flag to set.
- **Read-only.** It runs version commands and config dumps, and performs TLS/SSH handshakes and one IKE_SA_INIT over UDP (`ike://`). It never authenticates, sends application data or changes configuration, and writes no file unless you give `-o`. `heal` only prints a plan.
- **One exception, in `docker` mode.** To see inside a container, it copies its own binary to `/tmp/.pq-doctor` there, runs it (as root, read-only), and deletes it when done. Nothing else in the container changes. `docker --no-exec` and `image` don't touch containers at all.
- **Gentle and recognisable probes.** `--rate` and `--parallel` limit `probe` and `k8s`; the probing guide publishes pq-doctor's ClientHello and JA4 fingerprints for allow-lists.
- **Shareable reports.** `--redact` replaces host names, IPs, paths and user names in any output with stable pseudonyms.
- **Approve it first.** `--plan` prints what any command would read and contact, then exits. [Security, network and privileges](https://fakiolinho.github.io/pq-doctor/reference/security/) lists every read, egress rule and privilege per command, with ready-to-paste AWS security group, Kubernetes NetworkPolicy and proxy allow-lists, and maps the defaults to the AWS Well-Architected Security pillar.
- **Captures stay local.** `pcap` reads the capture file only. `pcap --probe --online` also does TLS handshakes (no HTTP request, no data) with the named servers of connections that started before the capture, on their ports (usually 443/tcp); `--probe` without `--online` stops with an error.
- **Private reports.** Files written with `-o/--output` are created with mode 0600 on unix: they hold host names, addresses and versions.
- **The probes do not require certificate validation**, by design: they have to work on `127.0.0.1`, self-signed origins and internal CAs. `probe` records the presented chain; `signatures` checks its links, signatures, validity and hostname without a trust-anchor lookup or revocation check. The Kubernetes API connection *is* fully trusted, because it carries a token.

## Docs

**[fakiolinho.github.io/pq-doctor](https://fakiolinho.github.io/pq-doctor/)**

- [Quickstart](https://fakiolinho.github.io/pq-doctor/getting-started/quickstart/): install to first fix in five minutes
- [Fix what's red (heal)](https://fakiolinho.github.io/pq-doctor/guides/heal/): how the fix plan is built
- [Telephony and voice AI](https://fakiolinho.github.io/pq-doctor/guides/telephony/): PBX configs, SIP/WSS/TURN, provider lists
- [VPNs and appliances](https://fakiolinho.github.io/pq-doctor/guides/vpn/): IKEv2 probe (RFC 9370 ML-KEM), strongSwan, Libreswan, WireGuard, appliance firmware
- [CBOM and certificate inventory](https://fakiolinho.github.io/pq-doctor/reference/cbom/)
- [Docker](https://fakiolinho.github.io/pq-doctor/guides/docker/): audit running containers, probe Docker networks, CI gates in images
- [Container images](https://fakiolinho.github.io/pq-doctor/guides/images/): audit an image without running it
- [Kubernetes](https://fakiolinho.github.io/pq-doctor/guides/kubernetes/): Helm chart, in-cluster audits, RBAC, CronJob
- [Other runtimes and orchestrators](https://fakiolinho.github.io/pq-doctor/guides/orchestrators/): Podman, containerd, Incus, Swarm, Nomad, OpenShift, ECS/Fargate, service meshes
- [Cloud accounts](https://fakiolinho.github.io/pq-doctor/guides/cloud/): AWS, Google Cloud and Azure, with minimal IAM policies and an offline review flow
- [Push reports to a fleet server](https://fakiolinho.github.io/pq-doctor/guides/push/): `pq-doctor push` from cron, a systemd timer or CI
- [Scan a fleet](https://fakiolinho.github.io/pq-doctor/guides/fleet/): `scan --json` everywhere (AWS Systems Manager, GCP OS Config, Azure Run Command, a Kubernetes DaemonSet), then `pq-doctor merge`
- [Verify a download](https://fakiolinho.github.io/pq-doctor/getting-started/verify/): cosign, attestations, checksums, SBOM
- [Post-quantum readiness attestations](https://fakiolinho.github.io/pq-doctor/guides/attestation/): scoped claims, subject binding, PQ signatures and verification
- [Coverage guide](https://fakiolinho.github.io/pq-doctor/concepts/coverage/): languages, protocols, databases, observability, telephony, messaging, containers
- [Version matrix](https://fakiolinho.github.io/pq-doctor/reference/version-matrix/): first PQ-ready versions for languages, runtimes, TLS libraries and common platforms
- [How pq-doctor decides](https://fakiolinho.github.io/pq-doctor/concepts/how-it-works/): the exact test behind every row
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md) · [Releasing](RELEASING.md)

## Running a fleet?

pq-doctor measures one host, cluster or account at a time. For a ranked view across a fleet, with signed evidence packs and retention, the same team builds [Hammer Control](https://hammercontrol.com/?utm_source=github&utm_medium=readme&utm_campaign=2027q1), a commercial product. `pq-doctor push` and `pq-doctor push-attestation` send reports to it.

## How pq-doctor is built

pq-doctor is written with AI coding agents, directed and reviewed by its maintainer. That is how one person shipped this much in three weeks, and it is also why nothing here asks for your trust:

- 778 tests cover verdicts in both directions (PQ ready, not PQ ready, unknown).
- End to end fixtures run real handshakes on eight Linux distributions.
- Every row says what kind of evidence is behind it, and inferred rows are labelled.
- The public reports publish their scripts, raw output and hand checks.

If a row is wrong, open a "wrong verdict" issue. Those are fixed first.

## Citing

If you use pq-doctor in research, documentation or policy work, cite the software:

> Fakiolas, M. (2026). *pq-doctor: post-quantum readiness audit, layer by layer* (Version 0.65.4) [Computer software]. HelloWorld PC. https://doi.org/10.5281/zenodo.25815052

Machine-readable software metadata is in [CITATION.cff](CITATION.cff); the [How to cite](https://fakiolinho.github.io/pq-doctor/how-to-cite/) page has BibTeX and measured-row examples. Dataset: Fakiolas, M. (2026). *Post-Quantum Index: measured post-quantum readiness of software versions* [Dataset]. HelloWorld PC. https://postquantumindex.org/data/ DOI: https://doi.org/10.5281/zenodo.25835401 (concept DOI, all versions); version 1.1.7: https://doi.org/10.5281/zenodo.25835402 (CC BY 4.0; [CITATION.cff](index/CITATION.cff)).

## License

[MIT](LICENSE). pq-doctor is created and maintained by Marios Fakiolas and HelloWorld.

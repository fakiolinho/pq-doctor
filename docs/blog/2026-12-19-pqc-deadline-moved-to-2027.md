# The PQC target moved to 2027. Measure what your stack actually negotiates.

*19 December 2026 · Marios Fakiolas*

On 18 December 2026, Microsoft moved its target for critical products and services to hybrid post-quantum cryptography from 2029 to the **end of 2027**. The reason is not a new quantum breakthrough. It is AI-accelerated risk: recent frontier-model findings show AI can discover new attacks on the mathematics behind classical cryptography, on top of the long-standing "harvest now, decrypt later" threat ([Microsoft Security blog](https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/)).

Microsoft also joined Amazon, Anthropic, Apple, Cloudflare, Google, Meta, OpenAI and Oracle in a joint statement supporting accelerated PQC adoption, and joined the Linux Foundation's [Post-Quantum Cryptography Alliance](https://pqca.org/) to work on **cryptographic agility** — an industry standard for changing algorithms through configuration instead of rewriting applications.

Whether your organisation sets 2027, 2028 or 2030, the practical question is the same: **where does your stack still negotiate classical key exchange today?** That is what [pq-doctor](https://fakiolinho.github.io/pq-doctor/) answers.

## Why a living inventory is hard

Most inventories start from an asset list, a spreadsheet or a source-code scan. Those are useful, but they miss the layer that decides the handshake:

- an old distro with OpenSSL 3.0 that cannot offer ML-KEM;
- an nginx or Apache config with a pinned `ssl_ecdh_curve` or `SSLOpenSSLConfCmd Curves` from years ago;
- a PostgreSQL version that cannot use PQ groups even when linked against OpenSSL 3.5;
- a runtime with its own TLS library, or a language runtime that needs an explicit `jdk.tls.namedGroups` setting;
- an outbound call from PHP, Python, Node or a tunnel that silently falls back to X25519;
- real visitors in your access logs whose client never offered ML-KEM.

You cannot read most of that from source code or a CMDB.

## What pq-doctor does

pq-doctor is a free, MIT-licensed, single static binary that runs where the software runs: hosts, containers, Kubernetes, cloud accounts, packet captures, mobile app packages and VPNs. It labels every row with the kind of evidence behind it:

- **Negotiated** — a real handshake it made (the strongest evidence: it actually happened);
- **Observed** — groups recorded in your own access logs;
- **Configured** — parsed from config dumps such as `nginx -T`, OpenSSL crypto policies, Java security properties or SSH configs;
- **Inferred** — a version-based estimate, always marked as such.

A real run on a stock Ubuntu 24.04 server with nginx, PHP, PostgreSQL and Asterisk starts like this:

```text
Verdict: 2 of 10 layers PQ ready (20%); 8 need action.
Fix first: System OpenSSL, HTTPS on this box (:443), nginx config, Asterisk SIP signalling (+4 more)

This machine
● System OpenSSL            not PQ ready  OpenSSL 3.0.13: doesn't support X25519MLKEM768 (tested)
● HTTPS on this box (:443)  not PQ ready  TLS 1.3, classical only: X25519; cert RSA-2048 (classical)
● nginx config              not PQ ready  OpenSSL 3.0.13 has no ML-KEM; no ssl_ecdh_curve override
● PostgreSQL (:5432)        not PQ ready  TLS 1.3, classical only: secp256r1; cert RSA-2048 (classical)
```

The readiness verdict is only half the point. Every command can also emit:

- a CycloneDX 1.6 **CBOM** and certificate inventory for a security register;
- **JSON** with a stable schema, signed Ed25519 reports (optional ML-DSA-65 co-signature) and offline `verify-report`;
- **SARIF** for GitHub code scanning, **Prometheus** metrics and optional **OTLP/HTTP metrics** for monitoring;
- **baseline and `diff`** output to see what regressed or got fixed between runs, including `--fail-on-new` in CI.

It also probes protocol layers an outside scanner usually misses: `probe quic://cloudflare.com` performs a QUIC/HTTP/3 handshake and reports the selected group (`X25519MLKEM768`) without needing the certificate, while `probe ike://`, `sips://`, `postgres://`, `ldap://` and others check the protocol you actually run.

## From finding to fix plan, with crypto-agility

pq-doctor changes nothing by itself. `pq-doctor heal` turns every red row into exact, ordered steps for your OS: which package or distro upgrade gets OpenSSL 3.5+, which config line to remove, how to reload, and how to verify.

That is where crypto-agility becomes concrete. A PQ-ready library with a pinned classical group list is still not PQ ready. `heal` flags the pins that break agility:

- nginx `ssl_ecdh_curve` and Apache `SSLOpenSSLConfCmd Curves` / `Groups` restricted to classical groups;
- sshd `KexAlgorithms` or a crypto policy that excludes ML-KEM;
- Java `jdk.tls.namedGroups` omitting `X25519MLKEM768`;
- TLS protocol pins below TLS 1.3.

The direction is to prefer modern library defaults and hybrid ML-KEM (`X25519MLKEM768` in TLS, `mlkem768x25519-sha256` in SSH), keep algorithm choices in configuration rather than code, and keep the libraries current. The default profile treats negotiated hybrids as PQ ready; `--profile cnsa2` is the stricter pure-ML-KEM-1024 route for CNSA 2.0 environments. See [Hybrid cryptography and crypto-agility](https://fakiolinho.github.io/pq-doctor/concepts/crypto-agility/) for the full framing.

## How it fits with enterprise platforms

pq-doctor is not a cloud dashboard, a source-code scanner or a replacement for Microsoft Security Exposure Management, Perception or MDASH. It is the **bottom-up runtime evidence and fix plan** that those top-down inventories need: a dated record of what each host, container, cluster and endpoint actually negotiated, exportable as CBOM, signed JSON, SARIF or OTLP. For a fleet, the free CLI can be run from cron, CI or the Kubernetes CronJob, and `pq-doctor merge` combines saved reports offline. A paid control plane (Hammer Control) is optional for central history, evidence and SSO; the CLI stays free and MIT.

## Try it

```bash
# Linux, macOS, FreeBSD: verified binary
curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh

# Homebrew (macOS, Linux) or Cargo
brew install fakiolinho/tap/pq-doctor
cargo binstall pq-doctor
```

```powershell
# Windows
irm https://fakiolinho.github.io/pq-doctor/install.ps1 | iex
winget install fakiolinho.pq-doctor
```

Then, on a server you care about:

```bash
pq-doctor scan                 # audit this host, read-only, offline by default
pq-doctor heal                 # the ordered fix plan
pq-doctor probe quic://example.com
pq-doctor scan --json --sign-key key.pem > report.json
pq-doctor scan --cbom > cbom.json
```

Install paths also include signed apt and dnf repositories, Fedora COPR, openSUSE OBS, Scoop, static binaries, `.deb`/`.rpm` and `ghcr.io/fakiolinho/pq-doctor`. See [Installation](https://fakiolinho.github.io/pq-doctor/getting-started/installation/) and the [Quickstart](https://fakiolinho.github.io/pq-doctor/getting-started/quickstart/).

If the 2027 target is real for your organisation, the first deliverable is not an upgrade plan — it is a reliable answer to "what is classical today?" That is a 30-second run.

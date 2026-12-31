# How pq-doctor decides

Every row in the table is one of four kinds of evidence. The detail column always tells you which kind.

| Evidence | Strength | Used for |
|---|---|---|
| **Negotiated**: a handshake pq-doctor made, or a request a runtime made and the server reported back | Strongest: it happened | Inbound TLS, SSH server, databases, SMTP, outbound runtimes, `probe`, `k8s` |
| **Observed**: groups recorded in your access logs | Strongest for *real* clients | `logs` |
| **Configured**: a config dump (`nginx -T`) | Good for catching pins and overrides | nginx |
| **Inferred**: a library or tool version (marked "inferred") | Weakest: says what the defaults would do | System OpenSSL, SSH client, Java, cloudflared, and outbound rows without `--online` (the default) |

## What "post-quantum" means here

pq-doctor checks **key exchange**: whether a session key was agreed with a hybrid post-quantum mechanism.

- **TLS 1.3:** `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (RFC 10024), pure `MLKEM768`/`MLKEM1024`, or the pre-standard `X25519Kyber768Draft00`.
- **SSH:** `mlkem768x25519-sha256` (RFC 10042), `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512`.

That is what protects recorded traffic from future decryption. **Authentication** (certificates, the server's handshake signature, SSH host keys) is a separate migration, reported on its own classical-tier axis (`--profile nist`) with NIST status and change dates. Every TLS row shows the handshake signature scheme so you can see it, and the verdict only turns on key exchange.

## TLS probes

For each TLS endpoint pq-doctor makes **two handshakes** with its own TLS client (rustls with aws-lc-rs, independent of the host's OpenSSL):

1. **PQ only.** It offers only `X25519MLKEM768` and `SecP256r1MLKEM768`, over TLS 1.3. If the server completes the handshake, it supports PQ. If it answers `handshake_failure`, it has no PQ group in common.
2. **Mixed, PQ first.** It offers `X25519MLKEM768, X25519, P-256, P-384`, like a modern browser, and records which group the server picks, the TLS version, and the signature scheme.

| Result | Status |
|---|---|
| 1 succeeds, and 2 picks a PQ group | PQ ready |
| 1 succeeds, but 2 picks a classical group | partly ready: the server supports PQ but prefers classical |
| 1 fails, 2 succeeds | not PQ ready |
| Neither connects | unknown (the connection error is shown) |

Certificates and handshake signatures are **not used to reject endpoints**. The probe asks which key exchange is used, not who the server is, and it has to work against `127.0.0.1`, self-signed origins, internal CAs and old X.509 v1 certificates. `pq-doctor signatures` uses the same handshakes to grade the algorithms presented and checks the presented certificate chain's links, signatures, validity and hostname without a trust-anchor lookup or revocation check. No credentials or application data are ever sent.

Protocol-specific openings, before the TLS handshake:

- **PostgreSQL:** sends an `SSLRequest`. If the server answers `N`, TLS is turned off.
- **SMTP:** `EHLO`, then `STARTTLS` (ports 25 and 587).
- **Redis, MongoDB, Elasticsearch, Kibana, Meilisearch, OTLP, Grafana, Kafka:** a plain TLS attempt. If the handshake fails, the row reports the port as probably plaintext.
- **MySQL/MariaDB:** reads the server's greeting (which carries its version), then sends an `SSLRequest` with no user name or password. If the greeting doesn't offer TLS, TLS is turned off. pq-doctor never logs in.

## SSH probe

SSH servers send their list of key-exchange algorithms (`SSH_MSG_KEXINIT`) **in the clear**, before any authentication. pq-doctor sends a version banner, reads that packet, and closes the connection. If any PQ algorithm is offered, the row is post-quantum. The host-key algorithms are listed so you can see which are classical; `--profile nist` adds their NIST tier and change dates.

In SSH the *client's* preference decides what's used. A server that offers ML-KEM gets it from any OpenSSH 9.9+ client (sntrup761 from 9.0+). The **SSH client** row checks your client side from `ssh -V`.

## Outbound runtimes

With `--online`, each runtime found on the host (curl, PHP's curl extension, Ruby, Node.js, Python) runs a tiny snippet that fetches `https://pq.cloudflareresearch.com/cdn-cgi/trace`. Cloudflare's response includes `kex=<group>`: the group that runtime actually negotiated, with whatever OpenSSL it links and whatever system crypto policy applies. That is the strongest evidence available. It catches, for example, a PHP built against a different OpenSSL than the system one, or a RHEL crypto policy that removes ML-KEM.

By default, nothing leaves the host. The row is inferred from the TLS library version instead: OpenSSL ≥ 3.5 offers `X25519MLKEM768` by default. LibreSSL before 4.x has no ML-KEM, so it's not PQ ready. For LibreSSL 4.x, BoringSSL and the rest the row says unknown, because the version alone doesn't tell.

**The system OpenSSL** is tested rather than read from its version: pq-doctor runs `openssl s_client -groups X25519MLKEM768` against a closed local port. A library that doesn't know the group refuses before connecting; one that knows it gets as far as the connection error. Nothing leaves the machine.

**RHEL-family crypto policies** sit between OpenSSL and every program. pq-doctor reads the active policy's OpenSSL group list (`/etc/crypto-policies/back-ends/opensslcnf.config`). If it has no ML-KEM, the OpenSSL and nginx rows say so, even when the version would suggest otherwise.

**Go-built CLIs** are judged from the Go toolchain version embedded in each binary's build info, so nothing is executed. **Browsers** are judged from their version (app bundle on macOS, `--version` on Linux), and **installed runtimes** by asking each one which TLS library it uses.

**Java** is read from every runtime's `release` and `java.security` (including JDK 8's `lib/security`), and for a listening service from the JDK it actually ran, its command line, `@argfiles` and JVM environment. JDK 25.0.5+ or 27+ enables `X25519MLKEM768` by default (JEP 527), unless `jdk.tls.namedGroups`, `jdk.tls.disabledAlgorithms` or a protocol pin (or a `-D`/environment override) removes it, or a third-party provider is ahead of SunJSSE. A `-jar` application and wildcard classpaths are inspected for bundled providers (manifest `Class-Path`, nested `BOOT-INF/lib`/`WEB-INF/lib`, and the jars in the wildcard directory); a provider, or a jar that cannot be read, makes the row unknown.

## nginx

- `nginx -V` gives the OpenSSL nginx was built with, and the one it's *running* with if they differ. ≥ 3.5 means PQ by default.
- `nginx -T` (needs root) dumps the full config. Any `ssl_ecdh_curve` that lists only classical groups makes the row not PQ ready, even if another server block is fine, because a pinned server is not PQ for its clients.
- The **HTTPS on this box** row is the live handshake to `127.0.0.1:443`, using SNI `localhost` (so it hits the default server).

## Logs: offered vs delivered

A server that supports PQ only helps clients that support it too. Old Android, Java 8 services, embedded devices and many API clients fall back to classical **silently**. `pq-doctor logs` reads access-log lines, finds the key-exchange group token on each line (named, like `X25519MLKEM768`, or hex, like `0x11ec`), and reports the PQ share and a per-group breakdown.

Turn it on in nginx:

```nginx
log_format pq '$remote_addr [$time_local] "$request" $status $ssl_protocol $ssl_curve';
access_log /var/log/nginx/pq.log pq;
```

Behind Cloudflare, your origin's clients are Cloudflare's edge (which prefers PQ), so the number shows the Cloudflare-to-origin leg. Cloudflare Radar shows the visitor-to-edge leg.

## Coverage

The verdict line counts how much of what pq-doctor judged is PQ ready: "17 of 31 judged rows PQ ready (54%)". It is in the terminal verdict, the HTML report and `--json` (`coverage`), and `--min-coverage` gates on it.

- **What counts:** every judged row: `pq`, `partial` and `not_pq`. Unknown rows (could not be tested: DNS failure, timeout, connection refused) and info rows (SSH keys, containers not looked inside yet, notes) are shown but left out of the denominator. The verdict and coverage line report them separately (`N row(s) could not be tested`, `N info row(s) not judged`).
- **Partly ready (`partial`) counts as not yet PQ ready.** Only `pq` rows are in the numerator.
- **Unreachable is not a pass.** A declared target that ends `unknown` makes `--strict` or `--min-coverage` exit 3, so a network failure cannot slip through as green; `--allow-unreachable` restores the old exit 0 behaviour.
- **Rounded down:** 99.6% is 99%, so 100% means every judged row is PQ ready.
- **Nothing judged, no number:** with no judged row, coverage is `null` in JSON and left out of the table, never 0% or 100%. `--strict` and `--min-coverage` exit 3, like a declared target that could not be tested.
- **`logs` counts connections,** not rows: the share of handshakes in the log that negotiated a post-quantum group (the `Post-quantum share` row). `pcap` and `app` count their rows like every other command, and show coverage in the tally under the table.

### Why coverage and not a score

Coverage is a count, never a score. Every judged row weighs the same, and there is no grade.

- **A score hides the one row that matters.** A weighted number can look good while the public HTTPS endpoint that every client uses is still classical. "Fix first" in the verdict says which rows matter most, servers before clients, and that list is where to start, whatever the percentage says.
- **A grade reads like a certification.** pq-doctor reports what it saw from one vantage point; it doesn't certify a system. "A-" invites a conclusion the evidence doesn't support.
- **A count can be checked.** Anyone can recount 17 of 31 from the rows, chart it over time from `--json`, and see exactly which rows moved it.

Use coverage to track progress and to gate CI before you reach zero red rows (`--min-coverage 80`), and `--strict` once you get there.

## Known limits

- **Key exchange by default.** `scan`, `probe` and the orchestrator/cloud commands grade key exchange; signatures are reported there, and graded separately by `pq-doctor keys` (certificate/SSH key files, `code-crypto-inventory` for source API use, and `pq-doctor signatures` for live endpoint certificate/handshake/SSH host-key algorithms and the presented certificate chain). Trust-anchor and revocation validation of chains, client certificates and signing private keys/signed-artifact verification are not graded; `pq-doctor code` inventories data-at-rest encryption, key-custody/KMS/HSM/keystore and code-signing/notarization references as source/config evidence, while deployed storage encryption, key custody and signed artifacts are not verified.
- **TCP, plus IKEv2.** HTTP/3 (QUIC), DTLS (WebRTC media) and WireGuard are not probed; IKEv2 is, over UDP (`probe ike://`, [VPNs](../guides/vpn.md)). `pq-doctor pcap` does read QUIC handshakes from a capture.
- **One vantage point.** A probe shows what *pq-doctor's* client gets. A path through a proxy, load balancer or mesh sidecar can differ. Run it from where the real clients are.
- **NATS** uses a mid-protocol TLS upgrade that isn't implemented yet.

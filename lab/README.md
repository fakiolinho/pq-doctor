# PQ LAB v1

Public endpoints for testing post-quantum TLS handshakes. One Rust binary
(`pq-lab`), one TOML config, no database, no accounts, no admin interface.
Owner: HelloWorld PC.

Anyone can run the profile's client-side checks without building a server:
**K1, K2, K3, K4** (key exchange), **C4, C6** (classical fallback preference
and interim path) and **A1, A2, A3, A6** (authentication).
Mutual TLS (A5) is the next milestone after lab-v0.2.0.

- Landing page and docs: <https://lab.postquantumindex.org/> (the landing page shows your browser's own K1/A1 result first)
- LLM guide: <https://lab.postquantumindex.org/llms.txt>
- Redoc: <https://lab.postquantumindex.org/docs>
- OpenAPI 3.1: <https://lab.postquantumindex.org/openapi.json>
- Postman collection: <https://lab.postquantumindex.org/postman.json>
- Test roots and fingerprints: <https://lab.postquantumindex.org/roots/>
- Status and certificate expiry: <https://lab.postquantumindex.org/status>
- Privacy: <https://lab.postquantumindex.org/privacy.txt>
- Changelog: <https://lab.postquantumindex.org/changelog>

The index-site page is <https://postquantumindex.org/test-your-client/>.
The hostname table on that page, on the landing page and in `/docs` comes
from one shared data file: [`lab/hostnames.json`](hostnames.json).

## Hostnames

TLS 1.3 only on every hostname. Unknown or missing SNI receives a fatal
`handshake_failure` (alert 40) and never a default certificate.

| Hostname | Certificate | Groups | Purpose | Checks |
|---|---|---|---|---|
| `lab.postquantumindex.org` | public CA | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024, X25519, secp256r1, secp384r1 | Front door: landing page, docs, API description. Same groups as hello. | K1, K3, A1 |
| `hello.lab.postquantumindex.org` | public CA | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024, X25519, secp256r1, secp384r1 | Reads back what the client offered. Server prefers hybrids. | K1, K3, A1 |
| `pq-only.lab.postquantumindex.org` | public CA | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024 | Only PQ and hybrid groups; a classical-only client gets `handshake_failure`. | K2, A1 |
| `p384-only.lab.postquantumindex.org` | public CA | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024, secp384r1 | Interim path: only hybrid, ML-KEM and secp384r1 groups, and only P-384 and RSA >=3072-bit signature schemes. Completing passes C6; `classical.fallback_exercised` is false for hybrid or ML-KEM and true for secp384r1. | C6, A1 |
| `classical.lab.postquantumindex.org` | public CA | X25519, secp256r1, secp384r1 | Classical-only negative control; reports the chosen group in `negotiated.group` and `classical.negotiated_group`, and writes the offered order and chosen group to `check_notes.C4`. Picking X25519 or P-256 when P-384 was offered fails C4. | C4, A1 |
| `mldsa44.lab.postquantumindex.org` | test CA | hello groups | All ML-DSA-44 chain. | A1, A2, A6 |
| `mldsa65.lab.postquantumindex.org` | test CA | hello groups | All ML-DSA-65 chain (CertificateVerify ML-DSA-65). | A1, A2, A6 |
| `mldsa87.lab.postquantumindex.org` | test CA | SecP384r1MLKEM1024, MLKEM1024 | All ML-DSA-87 chain, CNSA 2.0 shape. | A1, A2, A6, K4 |
| `mixed.lab.postquantumindex.org` | test CA | hello groups | ML-DSA-65 leaf under a classical intermediate and root. | A1, A3 |

Server preference is enforced from the parsed ClientHello: the first group in
the hostname's order that the client supports is used, so a client that puts
`X25519` before `X25519MLKEM768` still negotiates the hybrid. A client with a
hybrid in `supported_groups` but only a classical key share gets a
HelloRetryRequest and then the hybrid (K3). The `classical` control host is
the exception: it honors the client's `supported_groups` order so C4 can
measure whether the client picks secp384r1 when X25519, secp256r1 and
secp384r1 are all offered.

On ML-DSA and mixed hosts, receiving the handshake JSON at all is the A2 or
A3 pass. A6 on each ML-DSA host reports `pass` for the parameter set that host
serves; a client completes A6 by getting `pass` at `mldsa44`, `mldsa65` and
`mldsa87`. K3 is reported as `not_triggered` with a one-line reason in
`check_notes` when the client did not put a hybrid in `supported_groups` with
only a classical key share. Check IDs and pass conditions are defined in
[`index/profile/checks.yaml`](../index/profile/checks.yaml); the landing page
and `/llms.txt` state which host and client behaviour triggers each check.
K1/K2/K3/K4 are not all answered by every host: K4 exists only on `mldsa87`,
and K3 needs the classical-only key-share behaviour on `hello`/`lab`. C4 is
reported only on `classical` (with the offer order and chosen group in
`check_notes.C4`); C6 is reported only on `p384-only` (a completed handshake
passes; a client that gets `handshake_failure` fails).
K2: Server: accepts a ClientHello that offers only post-quantum groups.
Client: completes against a server that accepts only post-quantum groups.
`pq_only_offer` records whether the client's own ClientHello offered only
post-quantum groups.

## HTTP surface

On every hostname: `GET /` (handshake JSON; landing HTML on the base
hostname), `GET /hello.json`, `GET /healthz`, `GET /readyz`, `GET /version`.
On the base hostname also: `GET /docs`, `GET /openapi.json`,
`GET /postman.json`, `GET /status`, `GET /roots/`, direct root PEM downloads
at `GET /roots/<root>.pem`, `GET /llms.txt`, `GET /privacy.txt`,
`GET /changelog`, `GET /.well-known/security.txt`, `GET /robots.txt`, and the
embedded docs/landing assets under `/assets/` (including `/assets/mark.svg`
and `/assets/hammer-control.svg`). Base-only paths return a JSON 404 on the
other eight hostnames.

HEAD is allowed wherever GET is. No request bodies are read. Other methods:
405 JSON; other paths: 404 JSON. Errors have stable `code` and plain
`message`. JSON has `Cache-Control: no-store`,
`Access-Control-Allow-Origin: *`, rate-limit headers, `X-Request-Id`
(random, not stored), `X-Content-Type-Options: nosniff` and
`Referrer-Policy: no-referrer`. HTML has a CSP allowing only the service's
own files. HSTS (without `includeSubDomains`) is sent on the base hostname
only. No redirects.

`/readyz` is 200 only if every certificate is loaded and valid for more than
7 days, every public leaf key is at least 384 bits (`public_leaf_key`),
OpenSSL is 3.5+, and the counters file is writable; otherwise 503 with a JSON
list of checks.

## Handshake JSON

`service`, `version`, `commit`, `endpoint`, `time`, `negotiated`
(`tls_version`, `group`, `cipher_suite`, `hello_retry_request`,
`server_signature_algorithm`), `client_hello` (`supported_groups`,
`key_share_groups`, `signature_algorithms`, `signature_algorithms_cert`,
`supported_versions`, `cipher_suites`, `alpn`), `pq_only_offer`, `classical`,
`checks`, `check_notes`, `chain` (`kind`, `fingerprints`). Code points are
given as `Name (0xhex)`. `pq_only_offer` is true when the caller's
`supported_groups` contained at least one group and every group was PQ or
hybrid; it is false for a mixed offer (for example `X25519MLKEM768` plus
`X25519`). K2: Server: accepts a ClientHello that offers only post-quantum
groups. Client: completes against a server that accepts only post-quantum
groups. `pq_only_offer` records whether the client's own ClientHello offered
only post-quantum groups. `classical` is the NIST classical-tier view from pq-doctor's single
tier implementation: `negotiated_group` (`identifier`, `status`,
`changes_on`, `classical_component`), `server_signature` (`identifier`,
`status`, `changes_on`), `client_fallback` (the first classical group in the
caller's `supported_groups` with its tier, or null), `client_signature_offers`
(each offered scheme with `status`, `changes_on` and the sign-timeline note
"a peer could not newly sign with this from <date>"), `nist_catalog`
(`dataset_version`, `sha256`) and `as_of` (today UTC). Unknown code points
report `unknown_identifier`, never a status. The ClientHello is read from the
first TLS record before the TLS library sees it (2 s limit, 16 KB cap) using
pq-doctor's parser through the library dependency. A first record that is not
a TLS handshake is closed without a reply. Unit tests for the parser and
record handling are in `lab/src/tls.rs`.

## Running locally with the dev CA

One command generates a throwaway dev CA and certificates under `lab/.dev/`
(gitignored; never the production CA):

```sh
OPENSSL_BIN=/path/to/openssl-3.5-or-newer lab/testca/dev-ca.sh
cargo run -p pq-lab -- --config lab/.dev/config.toml
```

`dev-ca.sh` writes `lab/.dev/config.toml` on `127.0.0.1:8443` with metrics on
`127.0.0.1:9101` and dev roots in `lab/.dev/state/roots/`. Try:

```sh
curl -sS --cacert lab/.dev/state/roots/public.pem \
  --resolve hello.lab.postquantumindex.org:8443:127.0.0.1 \
  https://hello.lab.postquantumindex.org:8443/hello.json | jq .

curl -sS --cacert lab/.dev/state/roots/mldsa65.pem \
  --resolve mldsa65.lab.postquantumindex.org:8443:127.0.0.1 \
  https://mldsa65.lab.postquantumindex.org:8443/hello.json | jq .
```

Tests:

```sh
cargo build                                            # pq-doctor and pq-lab
cargo test -p pq-lab
cargo test -p pq-doctor --lib                          # parser tests
cargo clippy -p pq-lab --all-targets -- -D warnings
OPENSSL_BIN=/path/to/openssl lab/scripts/check_generated.sh
python3 lab/scripts/contract_test.py --config lab/.dev/config.toml
OPENSSL_BIN=/path/to/openssl python3 lab/scripts/hygiene_test.py --config lab/.dev/config.toml
OPENSSL_BIN=/path/to/openssl python3 lab/scripts/test_roots.py --config lab/.dev/config.toml
sudo OPENSSL_BIN=/path/to/openssl python3 lab/scripts/test_page_commands.py --config lab/.dev/config.toml --pq-doctor target/debug/pq-doctor
OPENSSL_BIN=/path/to/openssl bash lab/scripts/nameconstraints_test.sh
python3 lab/scripts/check_deploy_hygiene.py
python3 lab/scripts/check_tag_guards.py
```

`test_page_commands.py` extracts the 27 command blocks from the rendered
landing page and runs each in an empty directory against a local instance on
port 443 (it maps the lab hostnames in `/etc/hosts` for the test only). The
landing commands need OpenSSL 3.5+ and a curl linked against it; on macOS use
Homebrew `curl` and `openssl@3`, because the system LibreSSL 3.3 lacks ML-KEM
groups.

`lab/scripts/capture_examples.sh` refreshes the real captured response
examples under `lab/examples/`. `lab/scripts/capture_clients.sh` reproduces
the per-hostname client captures (OpenSSL 3.5 s_client in Debian 13,
pq-doctor, Go 1.28rc1 and Java 26, plus the expected failures). See
[`lab/examples/README.md`](examples/README.md).

## Certificates

Public hostnames use one Let's Encrypt certificate for
`lab.postquantumindex.org` and `*.lab.postquantumindex.org`, issued by
certbot with its DNS-01 Cloudflare plugin on the server and renewed by
`certbot.timer`. The key is ECDSA on secp384r1 (`--key-type ecdsa
--elliptic-curve secp384r1`); the leaf is P-384, so `/status` reports
`sig=ecdsa_secp384r1_sha384` on base, hello, pq-only, p384-only and classical,
and `/readyz` fails if any public leaf key is under 384 bits. A deploy hook
copies the renewed files with group `pq-lab` readability and sends SIGHUP; the
service also polls certificate/key mtimes every 15 seconds and swaps contexts
without dropping open connections.

Test CA hostnames use roots and intermediate keys from
[`lab/testca/`](testca/). Root keys are generated on the owner's machine by
`lab/testca/init-ca.sh` and stay offline in its `offline/` directory; they
never go on the server or in the repo. Intermediate keys sign 30-day leaves
on the server (`lab/testca/issue-leaves.sh`, weekly timer). Every root and
intermediate carries a critical `nameConstraints` extension permitting only
`lab.postquantumindex.org` (production roots use the stricter
`.lab.postquantumindex.org` form; test leaves are subdomains). Committed
public roots and fingerprints are in [`lab/testca/roots/`](testca/roots/) and
[`lab/testca/roots.json`](testca/roots.json).

### Test CA key types

The same table is published as `key_types` at `/roots/` (and the landing page
root block). Leaf keys under the classical chains are P-384; the `mixed` leaf
is intentionally ML-DSA-65 under the classical P-384 root/intermediate.

| Role | Name | Key type |
|---|---|---|
| root | `classical` | EC P-384 (secp384r1) |
| root | `mldsa44` | ML-DSA-44 |
| root | `mldsa65` | ML-DSA-65 |
| root | `mldsa87` | ML-DSA-87 |
| intermediate | `classical-int` | EC P-384 (secp384r1) |
| intermediate | `mldsa44-int` | ML-DSA-44 |
| intermediate | `mldsa65-int` | ML-DSA-65 |
| intermediate | `mldsa87-int` | ML-DSA-87 |
| leaf | `public` | EC P-384 (secp384r1) |
| leaf | `mixed` | ML-DSA-65 |

Trust a test root only for a single request/process. The name constraint
means a test root cannot be used to impersonate any other site.

## Hygiene, privacy and limits

- 360 connections per 60 s per IPv4 address or IPv6 /64 prefix, in memory,
  never logged (one measured full pq-doctor profile run is 102 connections, so
  three runs fit per minute). `429` carries `Retry-After` seconds. `/healthz`
  and loopback are exempt. Per-source concurrency cap 32; 2 s handshake
  timeout, 5 s total connection, 2,000 concurrent connections. HTTP/1.1 only
  over TLS 1.3 (HTTP/2 is not served); port 80 is closed by design.
- Nothing per visitor is stored: no IP addresses, no ClientHello contents,
  no fingerprints, no user agents. Logs to journald are structured JSON with
  time, endpoint, status, duration and handshake outcome only. Only aggregate
  counters are kept in memory and flushed hourly to one file: per endpoint
  completed/failed handshakes, how many hellos offered a hybrid group, how
  many offered ML-DSA.
- Prometheus metrics (handshakes by endpoint/outcome, latency, open
  connections, certificate days remaining) listen on `127.0.0.1:9101` only
  and are never on the public listener.
- One TOML config validated at start; unknown keys or a missing certificate
  refuse to start. No outbound connections, no redirects, no `unsafe` code in
  `lab/` (`#![forbid(unsafe_code)]`). Test roots are only trusted for names
  under `lab.postquantumindex.org`; never add them to a system trust store.

## Releases and tags

`lab` is a workspace member of the pq-doctor repository with `publish =
false`. It is not published to crates.io, has no Docker image, and creates no
GitHub Release or Zenodo DOI. Service versions are `lab-v<semver>` tags only;
a tag must point at a commit on `main` and match `lab/Cargo.toml`. The `Lab`
workflow checks that ancestry, builds one Debian 13 Linux binary and
`SHA256SUMS`, signs `SHA256SUMS` with the repository secret
`PQ_LAB_SIGNING_KEY` (Ed25519), and publishes the binary, `SHA256SUMS`,
`SHA256SUMS.sig`, `TAG` and `COMMIT` to the `lab-releases` branch. `/version`
reports the full commit, which must exist on `main`. Never move or recreate an
existing tag: `lab-v0.1.0` stays at `e63cedf1` (not an ancestor of `main`) and
`lab-v0.1.1` is cut from `main`. Data packages use `data-v<semver>` tags;
those only run the dataset draft workflow (never a pq-doctor release or
publication). pq-doctor keeps `v<semver>` tags for its Release workflow and
software DOI. `lab/scripts/check_tag_guards.py` fails CI if a workflow gains a
tag trigger that could match `lab-v` or `data-v` outside the allowed
namespaces.

## Deploying

See [`lab/RUNBOOK.md`](RUNBOOK.md) for creating the server, DNS, first deploy,
certificates, renewal, rotating intermediates and what to do when `/readyz` is
red. Deployment is pull-based: the `Lab` workflow signs and publishes release
artifacts on a `lab-v<semver>` tag, and on the server an unprivileged systemd
timer (`pq-lab-updater`) checks for a newer tag, verifies the signature and
checksum with the on-server public key, and installs through one root-owned
helper (`pq-lab-install`), which restarts the service and rolls back if
`/readyz` is not green within 60 s or `/version` does not match. CI needs no
cloud token or SSH key. The owner creates the signing keypair, adds the
private half as the `PQ_LAB_SIGNING_KEY` GitHub secret, installs the public
half and timer with `lab/deploy/setup-updater.sh`, and deploys by hand until
then; no account or key is created by this repository. Scripts and systemd
units are in [`lab/deploy/`](deploy/). No cloud accounts, DNS records or
payment methods are created by this repository; the owner runs those steps.

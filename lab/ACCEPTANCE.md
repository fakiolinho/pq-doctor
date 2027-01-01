# PQ LAB v1 acceptance report (section 14)

Date: 2026-12-31, updated 2027-01-01 for lab-v0.2.1 review fixes. Environment
for local runs: macOS arm64 with Homebrew OpenSSL 3.6.1 for development, plus
a **Debian 13 container with OpenSSL 3.5.10** mirroring the CI job (all steps
passed there). The production VM, DNS records and tags are owner steps and
were not created. Captures are from a **local build**; the owner has not
deployed `lab-v0.2.1` yet.

## Build and repo

- `cargo build` at the repository root builds both workspace members
  (`pq-doctor` and `pq-lab`). Existing cross-platform/release jobs and
  scripts now use `-p pq-doctor` so adding the `lab` member cannot break the
  musl, macOS, Windows or FreeBSD builds.
- Published pq-doctor file list before/after (`cargo package -p pq-doctor
  --list`): **only `src/lib.rs` was added**. `src/lib.rs` contains only
  `pub mod parser` (the parser extracted from `src/pcap.rs`; no parser copy).
  `cargo publish -p pq-doctor --dry-run --locked` passed (`Packaged 89 files`).
- `cargo fmt --all --check`, `cargo test -p pq-lab --locked`,
  `cargo test -p pq-doctor --locked` (3 parser tests in the library and all
  existing integration tests), `cargo clippy -p pq-lab --all-targets --locked
  -- -D warnings`, and `cargo clippy -p pq-doctor --all-targets --locked -- -D
  warnings` all pass.
- Tag guard (`lab/scripts/check_tag_guards.py`):

  ```
  tag guards OK: release.yml triggers only on v* (with a lab-v/data-v guard), lab.yml only builds a lab-v artifact, zenodo-dataset.yml only creates unpublished data-v* Zenodo drafts; lab-v/data-v tags match no release or publish workflow
  ```

  `fnmatch("lab-v0.1.0", "v*")` is false, `fnmatch("data-v1.0.0", "v*")` is
  false; only `release.yml` may publish crates/Docker/GitHub Releases, and its
  version job explicitly rejects anything not matching `v[0-9]*`. Zenodo's
  external integration triggers only on a GitHub Release; `lab-v*` creates
  none (only the `Lab` workflow run, with test + release-build artifact).
  Workflow run list for a pushed `lab-v0.1.0` tag: `Lab` only (guard, test,
  release build artifact); `Release` is not triggered. `CI` ignores `lab/**`;
  changes outside `lab/**` do not trigger `Lab`. Parser tests run in both
  workflows (`cargo test -p pq-doctor` and `cargo test -p pq-doctor --lib`).
- `lab/SPIKE.md` records option 1 (`tokio` + `openssl` + `tokio-openssl`,
  system OpenSSL 3.5+ on Debian 13) passing all three spike checks, with
  crate versions and the missing/surprising APIs. No unsafe code in `lab/`
  (`#![forbid(unsafe_code)]`).

## TLS behaviour

Captured results are stored under `lab/examples/captures/` (see
`lab/examples/README.md`). Every capture in the table and in the examples is
a **local build** capture (Debian 13 / OpenSSL 3.5.10, tag `lab-v0.2.1`,
owner deploy pending). OpenSSL 3.5.10 s_client (Debian 13), pq-doctor 0.65.4,
Go 1.28rc1 and Java 26.0.2.1 were run against a local build of pq-lab for
every hostname.

| Hostname | OpenSSL 3.5 (local build) | pq-doctor (local build) | Go 1.28rc1 (local build) | Java 26 (local build) |
|---|---|---|---|---|
| base | TLS1.3 X25519MLKEM768 | pq, X25519MLKEM768 | 200 TLS1.3 | 200 TLS1.3 |
| hello | TLS1.3 X25519MLKEM768 | pq, X25519MLKEM768 | 200 TLS1.3 | 200 TLS1.3 |
| pq-only | TLS1.3 X25519MLKEM768 | pq, X25519MLKEM768 | 200 TLS1.3 | K2 fail, handshake_failure (40) |
| p384-only | TLS1.3 X25519MLKEM768 | pq, C6 pass | 200 TLS1.3, C6 pass, fallback_exercised=false | TLS1.3 secp384r1, C6 pass, fallback_exercised=true |
| classical | TLS1.3 X25519 | not_pq (expected control) | 200 TLS1.3 secp384r1, C4 pass | 200 TLS1.3 X25519, C4 fail |
| mldsa44 | ML-DSA-44, X25519MLKEM768 | pq, ML-DSA-44 chain | 200 TLS1.3, A2 pass | A2 fail, handshake_failure (40) |
| mldsa65 | ML-DSA-65, X25519MLKEM768 | pq, ML-DSA-65 chain | 200 TLS1.3, A2 pass | A2 fail, handshake_failure (40) |
| mldsa87 | ML-DSA-87, SecP384r1MLKEM1024 | handshake via `--profile cnsa2` | 200 TLS1.3, A2 pass | A2 fail, handshake_failure (40) |
| mixed | ML-DSA-65 leaf, X25519MLKEM768 | pq, mixed chain | 200 TLS1.3, A3 pass | A3 fail, handshake_failure (40) |

¹ Go 1.28rc1 now includes ML-DSA in its certificate signature list and
completes the ML-DSA and mixed hosts. Java 26 failures are recorded as
`A2=fail alert=handshake_failure (40)` on the ML-DSA hosts (and A3/K2 where
applicable), not as an error string. A classical-only OpenSSL client
(`-groups X25519`) against pq-only fails with alert 40
(`lab/examples/captures/openssl/pq-only-classical.txt`). K3 was verified:
`-groups X25519:X25519MLKEM768` to hello yields
`hello_retry_request:true`, K3 `pass`, negotiated X25519MLKEM768 even though
X25519 was listed first (server preference enforced).

- Browser: headless Chrome loaded `https://hello.lab.postquantumindex.org/hello.json`
  with host resolution mapped to the local instance and returned valid JSON
  (`endpoint=hello`, `group=X25519MLKEM768 (0x11ec)`, checks A1/K1 pass, K3
  not_applicable). Production uses the public Let's Encrypt certificate, so
  the browser sees a trusted chain.
- `/docs`: headless Chrome rendered Redoc from embedded files with all other
  hosts mapped to NOTFOUND; DOM contains the rendered API (`PQ LAB v1`,
  `Handshake JSON`, `Redoc`), and the page/CSP references only its own
  `/assets/*` and `/openapi.json`.
- nameConstraints (`lab/examples/captures/nameconstraints.txt`): a leaf for
  `evil.example` signed by the test intermediate is rejected by OpenSSL
  (`error 47 ... permitted subtree violation`) and Go (`x509: a root or
  intermediate certificate is not authorized to sign for this name`), while
  a `mixed.lab.postquantumindex.org` leaf from the same intermediate is OK in
  both. Production roots have critical `nameConstraints` permitting
  `.lab.postquantumindex.org`.
- Unknown or missing SNI receives a fatal `handshake_failure` (alert 40) and
  no default certificate (verified in the spike and service tests).
- TLS 1.3 only: 1.2 and below refused.

## Service

- **Generated-file test**: passes; after deliberately changing
  `lab/openapi.json` (`"title": "TAMPERED"`) it exited 1 with
  `FAIL: lab/openapi.json differs from the generated document`; reverted and
  it passed. Postman is generated from OpenAPI in CI and checked the same
  way.
- **Contract test**: `lab/scripts/contract_test.py` calls every documented
  path (54 responses) on a local instance and validates JSON against the
  OpenAPI 3.1 schema: passes. After deliberately changing
  `HandshakeJson.properties.endpoint.type` to `integer`, it exited 1 with 15
  schema failures (`'hello' is not of type 'integer'`); reverted and passed.
- **Postman**: collection v2.1 has one request per hostname (9 requests),
  example responses from captured handshakes, and collection variable
  `base_domain`. Newman imported and ran it against the local instance:
  **requests 8, failed 0** (local trust of dev roots and a `SecP384r1MLKEM1024`
  group for mldsa87 needed by the local client).
- **`/readyz` 503**: with a leaf swapped for a 3-day certificate and SIGHUP
  sent, `/readyz` returned 503 with `certificates` false and
  `"mldsa65 expires in 2 days"`; restoring the 30-day leaf and SIGHUP
  returned 200. Real 503 response stored at
  `lab/examples/responses/readyz-503.json`.
- **Metrics isolation**: public listener returns 404 JSON for `/metrics`;
  `http://127.0.0.1:9101/metrics` serves Prometheus text with
  `pq_lab_handshakes_total`, latency histogram, `pq_lab_open_connections` and
  `pq_lab_certificate_days_remaining`. Config with a non-loopback metrics
  address refuses to start.
- **Limits and timeouts** (`lab/scripts/hygiene_test.py`): an idle TCP
  connection closes within the 2 s handshake timeout; an idle post-handshake
  connection closes within the 5 s cap; 360 connections per minute per source
  are allowed and the next gets 429 with `Retry-After` and rate-limit headers.
  The same script verifies headers, HSTS base-only without
  `includeSubDomains`, CSP, HEAD without body, 405/404 JSON errors, config
  refusal on unknown key/missing cert, and `/docs` own-files-only.
- **Privacy**: after 1,000 test connections the structured log and runtime
  state files (counters, self-probe status) contain no `127.0.0.*` visitor
  address and no ClientHello contents; log lines have exactly `time`,
  `endpoint`, `status`, `duration_ms`, `handshake`. Counters flush to the one
  file with per-endpoint completed/failed and hybrid/ML-DSA hello totals.
- **Docs**: `lab/README.md`, `lab/RUNBOOK.md`, `lab/SECURITY.md`,
  `lab/SPIKE.md`, `lab/examples/README.md`, and the index-site page
  `/test-your-client/` (hostname table from `lab/hostnames.json`, commands
  for curl/OpenSSL/Go/Java/Python/Node, roots trust, JSON fields, limits,
  privacy, changelog).
- **Nightly workflow**: `.github/workflows/endpoints.yml` has the
  `lab-probe` job using `lab/scripts/nightly_probe.py` and pq-doctor against
  every hostname; it fails on missing TLS 1.3/cert expiry <= 7 days and opens
  or updates a `lab-endpoints` issue. `/status` shows the last host self-probe
  time and per-endpoint results from `lab/scripts/self-probe.py`.
- **Certificates/reload**: service reloads changed cert/key files every 15 s
  or on SIGHUP without dropping open connections; `lab/testca/dev-ca.sh`
  generates a separate dev CA in one command; production roots/fingerprints
  are committed under `lab/testca/roots/` and `lab/testca/roots.json`;
  production root keys were generated locally and remain in gitignored
  `lab/testca/.ca/offline/` (never in repo or on the server).

## Debian 13 / OpenSSL 3.5 container run

The full CI lab sequence (`fmt`, clippy, tests, parser tests, build, dev CA,
generated-file check, contract test, hygiene test, tag guard) was executed in
a fresh `debian:13` container with system OpenSSL 3.5.10 and ended with
`ALL_DEBIAN_13_OK`.

## lab-v0.2.1 review-fix captures (local build)

The owner has not deployed `lab-v0.2.1`. The following captures are marked
**local build**; after the owner deploys, rerun each against the live hostnames
and paste the live output.

| Item | Capture | Source |
|---|---|---|
| 1 | `/status` `sig=ecdsa_secp384r1_sha384` on base, hello, pq-only, p384-only, classical; `/readyz` `public_leaf_key` ok | local build |
| 1 | OpenSSL 3.5, Go 1.28rc1, Java 26 handshake server signature `ecdsa_secp384r1_sha384 (0x0503)` | local build |
| 2 | `/roots/` and landing page key-type table (root/intermediate/leaf) | local build |
| 3 | `classical` JSON: `negotiated_group`, `server_signature`, `client_fallback`, `client_signature_offers`, `nist_catalog`, `as_of` | local build |
| 3 | `classical.fallback_exercised`: false for p384-only hybrid, true for p384-only secp384r1 | local build |
| 3 | `check_notes.C4` on classical: supported_groups order and group chosen | local build |
| 5 | `p384-only` handshake on OpenSSL 3.5, Go 1.28rc1 (hybrid, C6 pass) and Java 26 (secp384r1, C6 pass) | local build |
| 6 | `classical` chosen group: OpenSSL 3.5 X25519 (C4 fail) / secp384r1 first (C4 pass), Go 1.28rc1 secp384r1 (C4 pass), Java 26 X25519 (C4 fail) | local build |
| earlier | classical-only X25519 to `pq-only`: handshake_failure (alert 40) | local build |
| earlier | unknown SNI and missing SNI to `lab`: handshake_failure (alert 40) | local build |
| earlier | forced HRR on `hello` (`X25519:X25519MLKEM768`): X25519MLKEM768, `hello_retry_request:true`, A1/K1/K3 pass | local build |
| earlier | OpenSSL 3.5, Go 1.28rc1 and Java 26 with only each ML-DSA host's own root; Java 26 A2 fail handshake_failure (40) | local build |
| earlier | name constraints: foreign `evil.example` rejected by OpenSSL and Go; `.lab.postquantumindex.org` accepted | local build |

## Pull-deploy follow-up (after lab-v0.1.0)

The old push/SSH/firewall deploy workflow and its helper scripts were
removed. CI needs no cloud token or SSH key. On a `lab-v<semver>` tag that is
an ancestor of `main`, the `Lab` workflow builds the Debian 13 binary and `SHA256SUMS`,
signs `SHA256SUMS` with Ed25519 (`PQ_LAB_SIGNING_KEY`) and publishes the
artifact to the `lab-releases` branch. On the server the unprivileged
`pq-lab-updater.timer` verifies the signature with
`/etc/pq-lab/release-signing.pub.pem` and checksum, then calls the one
root-owned helper `/usr/local/sbin/pq-lab-install`, which accepts only staged
files, restarts `pq-lab`, and rolls back if `/readyz` is not green within
60 s or `/version` does not report the installed tag and full commit.

Owner steps still required (not run here): generating the signing keypair,
adding the private half as the GitHub secret `PQ_LAB_SIGNING_KEY`, installing
`lab/deploy/setup-updater.sh` with the public key and setting
`PQ_LAB_RELEASES_URL` (no default; fails if unset), copying intermediates,
issuing the public certificate, deploying `lab-v0.1.1` (cut from a commit on
`main`) by hand until the timer is installed, and never moving
`lab-v0.1.0` (it points at `e63cedf1`, not an ancestor of `main`). All steps
are in `lab/RUNBOOK.md`.

Local checks added for these remarks: `lab/scripts/check_deploy_hygiene.py`
(no old SSH/cloud/IP leftovers; signing, ancestry, updater/helper, rollback),
`lab/scripts/test_page_commands.py` (extracts the 27 command blocks from the
rendered landing page and runs them in clean directories against a local
instance; ML-DSA/mixed download their root first, public hosts use the
default trust store), `lab/scripts/test_roots.py` (page, `/roots/`,
`/roots/<file>` and repository fingerprints and PEM agree, DER one-line
command reproduces them), K2 `pq_only_offer` integration tests for PQ-only
and mixed offers, and the 8.8p1 banner fixture fix.

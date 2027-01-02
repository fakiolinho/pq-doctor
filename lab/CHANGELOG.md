# pq-lab changelog

Behaviour changes, newest first. A behaviour change is a new hostname or an
entry here, never silent.

## Unreleased

- Retired the pull-deploy path (signed SHA256SUMS, `lab-releases` branch,
  `pq-lab-updater` timer, `pq-lab-install` helper). Deploys now run from the
  Lab workflow when a reviewed lab pull request is merged to `main`: gate,
  release build, bundle checksum verified before backup, install, live
  verification, automatic rollback. CI holds the SSH key and Hetzner token by
  the owner's choice; the signing keypair, `PQ_LAB_SIGNING_KEY`,
  `setup-updater.sh` and `PQ_LAB_RELEASES_URL` are no longer required.

## 0.2.1

- C4 is reported only on `classical`; `p384-only` and every other host no
  longer report it. On `classical`, `check_notes.C4` records the client's
  `supported_groups` order and the group chosen.
- Added check C6 (interim path) for `p384-only`: client completes against a
  server offering only P-384 or RSA >=3072-bit signature schemes and only
  hybrid, ML-KEM or secp384r1 groups. A completed handshake passes; a client
  that gets `handshake_failure` fails. The profile now has 23 checks.
- On `p384-only`, `classical.fallback_exercised` is false when a hybrid or
  ML-KEM group was negotiated and true when secp384r1 was negotiated.
- Captures in `lab/examples/` and `lab/ACCEPTANCE.md` are marked as local
  build captures until the owner deploys and they are rerun against the live
  hostnames. Java 26 on the ML-DSA hosts is recorded as A2 fail with the
  named alert.
- Deployment: pushes to `main` that touch `lab/` now run the Lab workflow
  tests, release build and live deploy job; the deploy reissues the public
  certificate on P-384 when needed, verifies `/readyz` and the `/version`
  commit, restores the SSH firewall, and rolls back on failure.

## 0.2.0

- Public leaf certificate is ECDSA on secp384r1 (P-384) for the base and
  wildcard names; `/status` reports `sig=ecdsa_secp384r1_sha384` on base,
  hello, pq-only, p384-only and classical. `/readyz` adds `public_leaf_key`
  and fails if any public leaf key is under 384 bits.
- Test CA key types are documented in one table in `lab/README.md` and
  published at `/roots/` (classical root/intermediate EC P-384; ML-DSA-44/65/87
  roots/intermediates; public leaf EC P-384; mixed leaf ML-DSA-65).
- Handshake JSON adds `classical`: NIST classical-tier status for the
  negotiated group (with `classical_component`), server signature, first
  classical client fallback, every offered client signature scheme on the
  SIGN timeline with the date note, `nist_catalog` (`dataset_version`,
  `sha256`) and `as_of` (today UTC), using pq-doctor's single tier function.
  Unknown code points report `unknown_identifier`, never a status.
- Landing page under "Your handshake" adds the fallback line and the
  classical signature-scheme counts, links the NIST timelines page and shows
  the catalog version.
- New host `p384-only.lab.postquantumindex.org`: public P-384 leaf, only
  hybrid/ML-KEM/secp384r1 groups, only P-384 and RSA >=3072-bit signature
  schemes; check C4. Added to hostnames.json, OpenAPI, Postman, llms.txt and
  self-probe. `classical` keeps its groups and reports the chosen group.
- K2 uses one sentence across checks.yaml, landing page, llms.txt and OpenAPI.
- Added `lab/MTC.md` (Merkle Tree Certificates design note) and `lab/MTLS.md`
  (A5 mutual TLS design note; A5 moved to the next milestone after this one).
- OpenSSH 8.8p1 fixture banner suffix fix carried from 0.1.1.

## 0.1.0

### 0.1.0 fixes

- Exposed examples now come from the Debian 13 / OpenSSL 3.5 build, never a
  developer machine. `/readyz` no longer includes filesystem paths.
- OpenAPI: `info.contact`, real schemas for `/openapi.json` and
  `/postman.json`, distinct 404/405/429 examples, and base-only paths document
  the 404 returned on the other non-base hostnames. Added `/llms.txt`, direct
  `/roots/<root>.pem` downloads, and embedded landing assets.
- Rate limit: 360 connections per 60 s keyed by IPv4 address or IPv6 /64;
  bucket map has a hard 4096-entry cap with oldest-first eviction; loopback
  and `/healthz` are exempt; per-source concurrency cap 32. `Retry-After` is
  stated on the landing page and in docs.
- Deployment is pull-based: only `lab-v<semver>` tags that are ancestors of
  `main` build and sign (Ed25519) a Debian 13 artifact and `SHA256SUMS`, and
  the Lab workflow publishes them to the `lab-releases` branch. On the server
  an unprivileged timer verifies the signature/checksum and installs through
  one root-owned helper, which restarts `pq-lab` and rolls back if `/readyz`
  is not green within 60 s or `/version` does not match the tag and full
  commit. CI needs no cloud token or SSH key; the owner installs the public
  key and timer and can deploy by hand until then. `/version` reports the tag
  and the full commit on `main`. `lab-v0.1.0` is never moved; `lab-v0.1.1` is
  cut from `main`.
- Copy-paste commands for ML-DSA and mixed hosts download the test root from
  `/roots/<name>.pem` then use the local file; public hosts use the default
  trust store (no `-CAfile`). Root fingerprints state they are SHA-256 over
  the DER certificate, print a reproducible one-line command, and are tested
  identical on the landing page, `/roots/`, direct downloads and the repo.
- K2 has one meaning across checks.yaml, the landing page, `/llms.txt`,
  OpenAPI and docs; `pq_only_offer` reports whether the caller's ClientHello
  offered only PQ/hybrid groups (tested with PQ-only and mixed offers).
- The 8.8p1 OpenSSH fixture banner no longer carries an invalid Ubuntu suffix.
- K3 reports `not_triggered` with a one-line reason in `check_notes` when the
  client did not send a hybrid in supported_groups with a classical-only key
  share.
- K2 is now stated as the client-side check "completes against a server that
  accepts only post-quantum groups" (server side: "accepts a ClientHello with
  only PQ groups"); `pq_only_offer` reports whether the caller's own
  ClientHello was PQ-only.
- Landing page: live "Your handshake" result, per-hostname copy-paste
  commands, root trust block with PEM downloads and name constraints, check
  explanations, Post-Quantum Index branding, port 80/HTTP2 notes. Added the
  Post-Quantum Index mark/favicon, sponsor links/card, full footer and
  responsive mobile layout; `/assets/mark.svg` and
  `/assets/hammer-control.svg` are served on the base hostname. The API docs
  page carries the same branding, sponsor link and footer. Hostname command
  blocks have Copy buttons and lightweight shell syntax highlighting.

- First public endpoint set: `lab`, `hello`, `pq-only`, `classical`, `mldsa44`,
  `mldsa65`, `mldsa87` and `mixed` under `lab.postquantumindex.org`.
- TLS 1.3 only on every hostname. Unknown or missing SNI receives a fatal
  handshake_failure alert and never a default certificate.
- `hello` and `lab` offer hybrids first, then pure ML-KEM, then classical groups.
  `pq-only` accepts only PQ and hybrid groups. `classical` is the negative
  control. `mldsa87` offers only SecP384r1MLKEM1024 and MLKEM1024.
- Handshake JSON reports K1, K2, K3, K4, A1, A2, A3 and A6 at the hosts that
  can decide them. On the ML-DSA and mixed hosts, receiving the JSON is the A2
  or A3 pass.
- No request bodies are read; no visitor addresses or ClientHello contents are
  stored. Only aggregate counters are kept, flushed hourly to one file.

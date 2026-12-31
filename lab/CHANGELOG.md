# pq-lab changelog

Behaviour changes, newest first. A behaviour change is a new hostname or an
entry here, never silent.

## 0.1.0

### 0.1.0 fixes

- Exposed examples now come from the Debian 13 / OpenSSL 3.5 build, never a
  developer machine. `/readyz` no longer includes filesystem paths.
- OpenAPI: `info.contact`, real schemas for `/openapi.json` and
  `/postman.json`, distinct 404/405/429 examples, and base-only paths document
  the 404 returned on the other seven hostnames. Added `/llms.txt`, direct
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

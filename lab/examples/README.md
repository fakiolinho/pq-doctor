# PQ LAB captured examples

Everything here is a real capture from a local build of `pq-lab` built and run
in the Debian 13 / OpenSSL 3.5.10 x86_64 container (the same environment as
production, with `PQ_LAB_TAG=lab-v0.2.1`), using the dev CA
(`lab/testca/dev-ca.sh`), not hand-written. These are **local build**
captures: the owner has not deployed `lab-v0.2.1`; rerun them against the live
hostnames after deployment. Regenerate the handshake and response examples
with `lab/scripts/capture_examples_container.sh`.

- `handshake/<endpoint>.json` — the JSON served by `GET /hello.json` on each
  hostname (base, hello, pq-only, p384-only, classical, mldsa44, mldsa65, mldsa87,
  mixed), including `pq_only_offer` (true for a PQ-only offer, false for a
  mixed offer), the `classical` NIST tier object, `classical.fallback_exercised`
  on p384-only (false for hybrid/ML-KEM, true for secp384r1), C6 on p384-only
  and `check_notes.C4` on classical (offered order and group chosen). These are
  also attached to the OpenAPI document and Postman collection as example
  responses.
- `responses/` — real response bodies for `/readyz` (200 and 503 with a
  3-day leaf), `/version` (reports tag `lab-v0.2.1` and the full commit on Debian x86_64),
  `/status` (after the host self-probe, including p384-only C6), `/roots/` (with `sha256_over:
  "DER-encoded certificate (not the PEM text)"`, the reproducible one-line
  command and the test CA `key_types` table), `/healthz`, and the
  status-specific JSON errors `error-404.json` (`not_found`),
  `error-405.json` (`method_not_allowed`) and `error-429.json`
  (`rate_limited`, captured from a non-loopback source).
- `captures/openssl/` — OpenSSL 3.5.10 s_client from Debian 13 per hostname,
  plus `pq-only-classical.txt`: a classical-only client (`-groups X25519`)
  against `pq-only` fails with `handshake_failure` (alert 40).
- `captures/pq-doctor/` — `pq-doctor probe --json` per hostname (mldsa87
  uses `--profile cnsa2`, matching its CNSA 2.0 shape).
- `captures/go/` — Go 1.28rc1 client (`lab/clients/go/main.go`). Public hosts
  negotiate TLS 1.3 and return 200; `classical` negotiates secp384r1 (C4
  pass); `p384-only` negotiates X25519MLKEM768 (C6 pass,
  `fallback_exercised:false`); the ML-DSA and mixed hosts also complete
  (A2/A3 pass).
- `captures/java/` — Java 26 (`lab/clients/java/LabClient.java`, Temurin
  26.0.2.1). Public hosts and `p384-only` negotiate TLS 1.3 (`p384-only`
  selects secp384r1, C6 pass, `fallback_exercised:true`); `classical`
  selects X25519 (C4 fail). `pq-only` fails K2 with `handshake_failure`
  (alert 40; Java 26 offers no ML-KEM groups). On the ML-DSA hosts Java 26 is
  recorded as `A2=fail alert=handshake_failure (40)` (no ML-DSA certificate
  verification), and on mixed as `A3=fail alert=handshake_failure (40)`, not
  as an error string.

Re-run captures with `lab/scripts/capture_examples.sh` and
`lab/scripts/capture_clients.sh` (Docker is used for Debian 13 OpenSSL 3.5,
Go 1.28rc1 and Java 26).

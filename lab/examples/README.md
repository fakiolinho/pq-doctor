# PQ LAB captured examples

Everything here is a real capture from a `pq-lab` built and run in the
Debian 13 / OpenSSL 3.5.10 x86_64 container (the same environment as
production, with `PQ_LAB_TAG=lab-v0.2.0`), using the dev CA
(`lab/testca/dev-ca.sh`), not hand-written. Regenerate with
`lab/scripts/capture_examples_container.sh`.

- `handshake/<endpoint>.json` — the JSON served by `GET /hello.json` on each
  hostname (base, hello, pq-only, p384-only, classical, mldsa44, mldsa65, mldsa87,
  mixed), including `pq_only_offer` (true for a PQ-only offer, false for a
  mixed offer) and the `classical` NIST tier object. These are also attached to the OpenAPI document and Postman
  collection as example responses.
- `responses/` — real response bodies for `/readyz` (200 and 503 with a
  3-day leaf), `/version` (reports tag `lab-v0.2.0` and the full commit on Debian x86_64),
  `/status` (after the host self-probe), `/roots/` (with `sha256_over:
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
- `captures/go/` — Go 1.27.5 client (`lab/clients/go/main.go`). Public hosts
  negotiate TLS 1.3 and return 200. The ML-DSA and mixed hosts fail with
  `remote error: tls: handshake failure`: Go 1.27 deliberately omits ML-DSA
  from `signature_algorithms_cert` (go.dev/issue/82536), so the server has
  no certificate signature scheme the client says it accepts. This is a
  client interop gap, recorded as captured.
- `captures/java/` — Java 21 (`lab/clients/java/LabClient.java`, Temurin
  21.0.13). Public hosts negotiate TLS 1.3. `pq-only` fails with
  `handshake_failure` (JDK 21 offers no ML-KEM groups; the expected
  classical-only failure). The ML-DSA and mixed hosts fail with
  `handshake_failure` as expected (JDK 21 has no ML-DSA certificate
  verification).

Re-run captures with `lab/scripts/capture_examples.sh` and
`lab/scripts/capture_clients.sh` (Docker is used for Debian 13 OpenSSL 3.5,
Go and Java).

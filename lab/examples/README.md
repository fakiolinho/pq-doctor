# PQ LAB captured examples

Everything here is a real capture from a local `pq-lab` running with the dev
CA (`lab/testca/dev-ca.sh`), not hand-written.

- `handshake/<endpoint>.json` — the JSON served by `GET /hello.json` on each
  hostname (base, hello, pq-only, classical, mldsa44, mldsa65, mldsa87,
  mixed). These are also attached to the OpenAPI document and Postman
  collection as example responses.
- `responses/` — real response bodies for `/readyz` (200 and 503 with a
  3-day leaf), `/version`, `/status` (after the host self-probe),
  `/roots/`, `/healthz` and a 404 JSON error.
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

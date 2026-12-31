# Mutual TLS (A5) — next milestone design note

Mutual TLS (A5) is the next milestone after lab-v0.2.0. It is no longer
described as "v2, later".

## Host design

A future mTLS host (for example `mtls.lab.postquantumindex.org`) will:

- request an ML-DSA client certificate from the PQ LAB test CA during the TLS
  1.3 handshake (`CertificateRequest` with ML-DSA signature schemes), and
- report in the handshake JSON whether a client certificate was presented and
  whether it verified against the test CA's ML-DSA root/intermediate chain.

The handshake JSON should add an `mtls` object with at least:

- `client_certificate_requested` — true when the server sent a
  `CertificateRequest`;
- `client_certificate_presented` — true when the client sent a certificate;
- `client_certificate_verified` — true only when the presented certificate
  chains to the configured test CA root and the CertificateVerify signature
  verifies;
- `client_certificate_key_algorithm` and `client_certificate_signature_algorithm`
  — the presented key and signature algorithms, or null;
- `client_certificate_sha256` — SHA-256 of the DER client leaf, or null.

A client that presents no certificate or a certificate that fails verification
should receive a named TLS alert and a JSON/error report that does not claim a
pass. The test CA will need an ML-DSA client leaf and a documented trust root;
no root private key goes on the server. The profile check A5 remains the
two-direction check (client presents an ML-DSA certificate and the server
verifies it; the server also presents an ML-DSA chain the client verifies).

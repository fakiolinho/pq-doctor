# Merkle Tree Certificates (MTC) — design note

This note describes what a future PQ LAB host serving a Merkle Tree Certificate
would need from its CA, what the handshake JSON would report, and which client
versions to test when a CA reaches general availability. It is a design note
only; no MTC code is implemented in lab-v0.2.0.

## What the host needs from a CA

A host serving an MTC certificate needs the CA to operate an MTC-capable
issuance service and a public Merkle tree log, not just an X.509 chain:

- **MTC profile support:** the CA must issue certificates in the MTC format
  (short-lived certificate entry plus a Merkle inclusion proof and the
  transparency-log signed tree head / checkpoint), not only ordinary X.509
  certificates. The host must be able to obtain a fresh proof for each
  certificate it serves and know the log's trust anchors and checkpoint
  verification rules.
- **Log and checkpoint access:** the host needs the current signed tree head
  (or a cosigned checkpoint) and inclusion proof for its certificate, plus a
  way to refresh them before certificate rotation or log growth. The host
  should not need the CA's private keys; it needs the public log keys,
  checkpoint format, tree head update policy, and the CA's issuance endpoint
  or ACME/profile extension.
- **Short-lived issuance and renewal:** MTC certificates are expected to be
  short-lived and tied to the log's freshness window. The host needs an
  automated renewal path that replaces both the certificate entry and its
  proof, with enough overlap to avoid serving an expired or stale proof.
- **Name and trust constraints:** the CA must enforce the same name constraints
  and certificate policies the lab needs (`*.lab.postquantumindex.org` only
  for the test CA), and publish the log's trust anchors and revocation or
  freshness semantics so clients can decide whether a proof is current.
- **Operational metadata:** log ID, tree size, checkpoint timestamp, inclusion
  proof path, certificate entry bytes, and the CA/log key algorithms should be
  available to the host in a form it can serve alongside the TLS handshake.

## What the handshake JSON would report

A future MTC-enabled `pq-lab` endpoint would keep the existing handshake JSON
fields and add an `mtc` object (or an MTC-specific chain kind) with:

- `log_id` and `tree_size` — which Merkle tree and checkpoint the proof is
  against.
- `checkpoint_timestamp` and `checkpoint_verified` — the signed tree head time
  and whether the host verified the checkpoint against its configured log
  public key.
- `inclusion_proof_verified` — whether the client could verify the certificate
  entry's inclusion proof (or `not_present` when the client did not send/verify
  an MTC proof).
- `certificate_entry_sha256` and `proof_sha256` — hashes of the served entry
  and proof.
- `log_key_algorithm` and `certificate_key_algorithm` — the log signing key
  and leaf key algorithms (for example ML-DSA-65 or ECDSA P-384), with the
  same NIST classical-tier status fields used by the `classical` object.
- `chain.kind` — a distinct value such as `mtc` rather than `public` or
  `mldsa65`, so clients can tell an MTC proof from an X.509 chain.

The JSON would still describe the caller's own handshake and would never
report a trust decision for another client.

## Client versions to test at CA general availability

When a public CA reaches general availability for MTC, test at least:

- **OpenSSL 3.5+** (Debian 13 system OpenSSL 3.5.10 and current OpenSSL 3.6/4.x)
  with `s_client` and a client that can verify the MTC checkpoint/proof.
- **Go** current stable and the next release candidate (the lab currently
  tests Go 1.28rc1; MTC support may land in `crypto/tls`/`crypto/x509` or a
  separate verifier).
- **Java** current LTS and latest JDK (the lab currently tests Temurin 26;
  record whether the JDK TLS provider verifies MTC proofs or requires an
  application-level verifier).
- **Browsers:** current Chrome, Firefox and Safari stable channels, plus their
  next beta/early-preview channel where MTC verification is available.
- **curl** built against the tested OpenSSL/rustls/other TLS stack, and
  **Python** with its linked OpenSSL, because both expose the underlying
  library's MTC support differently.

Record the exact versions and whether the client verifies the proof, rejects
it, or cannot parse it; a missing MTC implementation is an interop gap, not a
server failure.

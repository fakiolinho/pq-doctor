# Check mapping onto result rows

Profile version: **1.2**. This maps result-row fields onto the twenty-three
fixed check IDs: the eleven original checks (`K1–K4`, `A1–A6`, `R1`) plus the
classical-tier group (`C1–C6`), the SSH group (`S1–S3`) and the Merkle Tree
Certificate group (`M1–M3`). A field that does not mean exactly what the check
requires yields `not_tested` with its reason (or `not_applicable` where the
check's role or protocol does not apply). Nothing is inferred from version
strings or configuration claims.

Profile 1.0 rows remain `profile_version: "1.0"` with the eleven original
checks. A row gets `profile_version: "1.2"` only when all 23 check cells are
filled under the 1.2 rules: a measured result, `not_applicable` with the role
or protocol reason, or `not_tested` with the reason. No cell is empty.

Transaction-signature products (`bitcoin-core`, `ethereum-geth`, `solana`) are
not TLS/SSH transport rows, so all 23 checks are `not_applicable` for those
rows and they are excluded from check applicability counts.

Result values are `pass`, `fail`, `not_tested`, `could_not_test`,
`interop_gap` and `not_applicable`. Dated checks (`C1`, `C2`, `C3`) additionally
allow `deprecated` with `changes_on` and `not_in_nist_catalog` with the mapping
note as `reason`; every dated result stores `as_of` and the NIST catalog
version. **A result for a dated check is always read with its `as_of` date**;
it is not a timeless verdict. Levels are data in `checks.yaml`: level 1 covers
`K1–K3`; level 2 covers `A1–A6` and is judged only when level 1 passes,
otherwise it reads `not_evaluated`. K4 is not in a level: it is reported
separately as `higher_parameter_sets`, copied from the K4 cell, never folded
into a level. Groups `C`, `S` and `M` sit beside the levels and do not change
them. There is no composite score.

K3 on server rows stays `not_tested` while only one reference peer can build
the needed ClientHello. One capable peer can produce a `fail`. A `pass` needs
two.

## Applicability matrix

`applies_to` gives the role; `protocols` gives the transport or issuance
protocol from `checks.yaml`. Where a role or protocol is not listed for a
check, that cell is `not_applicable` with the role or protocol as its reason.

| Check | Group | applies_to | protocols | Client | Server | Notes |
|---|---|---|---|---|---|---|
| K1 | K | both | tls, ssh, ike | applicable | applicable | For SSH, record the selected `method` to tell `mlkem768x25519` and `sntrup761x25519` apart |
| K2 | K | both | tls | applicable | applicable | Server and client sentences are role-specific; clients record `pq_only_offer` |
| K3 | K | both | tls | applicable | applicable | TLS HelloRetryRequest retry path; client cells are `not_applicable` when the client offers no post-quantum group without sending its key share |
| K4 | K | both | tls, ssh | applicable | applicable | Higher ML-KEM parameter sets; SSH is `not_tested` with the named reason unless the server kex list offers an ML-KEM-1024 method, and never `fail` |
| A1 | A | client | tls | applicable | not_applicable | Server rows have no ClientHello signature_algorithms |
| A2 | A | client | tls | applicable | not_applicable | All-ML-DSA chain verification |
| A3 | A | client | tls | applicable | not_applicable | Mixed chain requires `test_chain.ca_key` P-384 or RSA 3072 or larger |
| A4 | A | server | tls | not_applicable | applicable | ML-DSA server certificate and CertificateVerify |
| A5 | A | both | tls | applicable | applicable | Mutual TLS, one result per direction |
| A6 | A | both | tls | applicable | applicable | ML-DSA-44, ML-DSA-65 and ML-DSA-87 |
| R1 | R | both | tls | applicable | applicable | Not applicable when no check failed |
| C1 | C | both | tls, ssh, ike | applicable | applicable | Dated key-exchange classical tier; `not_in_nist_catalog` is its own result |
| C2 | C | server | tls, ssh | not_applicable | applicable | Dated leaf/handshake signature tier (TLS) or negotiated and offered host-key tiers (SSH); only the product's own key (`certificate_origin`) |
| C3 | C | server | tls | not_applicable | applicable | Dated served-chain tier; only the product's own chain (`certificate_origin`); records `p256_ca_in_chain` |
| C4 | C | client | tls | applicable | not_applicable | Classical-only fallback preference, measured only on the classical-only reference server |
| C5 | C | both | tls, ssh, ike | applicable | applicable | DSA, IKE groups 22–24, finite-field groups under 2048 bits, SSH `ssh-dss` host/user keys, `diffie-hellman-group1-sha1`, and group-exchange with a minimum under 2048 bits |
| C6 | C | client | tls | applicable | not_applicable | Interim path: restricted P-384/RSA-3072+ and hybrid/ML-KEM/secp384r1 reference server; records `classical_path_exercised` |
| S1 | S | server | ssh | not_applicable | applicable | Offers a composite ML-DSA host key in the default configuration as shipped |
| S2 | S | client | ssh | applicable | not_applicable | Verifies a composite ML-DSA host key offered alone |
| S3 | S | both | ssh | applicable | applicable | Composite ML-DSA user-key login |
| M1 | M | client | tls | applicable | not_applicable | Merkle Tree Certificate client, `measurable_now: false` |
| M2 | M | server | tls | not_applicable | applicable | Merkle Tree Certificate server, `measurable_now: false` |
| M3 | M | client | tls, acme | applicable | not_applicable | Merkle Tree Certificate issuance by an ACME client, `measurable_now: false` |

Protocol summaries:

- **TLS-only products:** TLS checks apply by role, including `C2` and `C3` on
  server rows when the certificate is the product's own; `S1–S3` are
  `not_applicable` (SSH-only protocol). `M1–M3` are defined but not measurable
  now.
- **SSH products:** `S1–S3` apply by role; `A1–A6` and `M1–M3` are
  `not_applicable`, as are the TLS-only checks (`K2`, `K3`, `C3`, `C4`, `R1`).
  `K1`, `K4`, `C1`, `C2` and `C5` apply to SSH by role; `C2` reports the
  negotiated host-key tier and the offered host-key types with their tiers,
  and `K4` never fails for a missing ML-KEM-1024 method.
- **IKE rows:** `K1`, `C1` and `C5` apply by role; certificate, SSH and Merkle
  checks are `not_applicable`; other checks are `not_applicable` unless their
  protocol list includes `ike`.
- **Blockchain / transaction-signature rows:** all 23 checks are
  `not_applicable`.

## Check mapping

| Check | Row fields | Mapping |
|---|---|---|
| K1 | `verdict`, `key_exchange`, and for SSH `method` | `pass` when `verdict` is `ready` and a key-exchange group is recorded; `fail` when `not_ready` or `partial` (the compact check grid shows a failed level while the paper table keeps the existing “partly” count). For SSH the result records `method`, so `mlkem768x25519` and `sntrup761x25519` are told apart. OpenSSH `sntrup761x25519` rows are counted by the existing ready verdict, exactly as in the draft figures. |
| K2 | `pq_only_handshake` (structured v2 result), `pq_only_offer` (clients) | Server: `pass` only when it accepts a ClientHello that offers only post-quantum groups. Client: `pass` only when it completes against a server that accepts only post-quantum groups, and the result records `pq_only_offer` for the client's own ClientHello. Structured result from a real handshake against a peer restricted to post-quantum groups: `pass` when both reference peers completed at `X25519MLKEM768` in all three repetitions after controls passed, `fail` when the measured handshake failed, `unstable` maps to `could_not_test` (never published as a verdict), and a missing field is `not_tested`. The stored result keeps the client probe stdout/stderr, server trace output, commands, peer stack names, certificate/chain fingerprints where relevant, evidence paths and SHA-256 hashes. |
| K3 | `retry_handshake` (structured v2 result) | Structured result from the retry-path handshake: `pass` when the initial ClientHello carries hybrid in `supported_groups` with only a classical `key_share`, the server sends HelloRetryRequest, and the final ServerHello selects `X25519MLKEM768`, with both reference peers and three repetitions after controls passed. The OpenSSL trace proves the HRR exchange; the Go peer proves final negotiation on a second stack. K3 applies only when a retry onto a post-quantum group can be triggered, which requires the client to offer a post-quantum group without sending its key share; otherwise a client cell is `not_applicable` with the offered groups and key shares from the K1 wire capture. Missing evidence is `not_tested`. |
| K4 | `cnsa2_key_exchange`, `cnsa2_verdict`, `cnsa2_detail`, and SSH `ssh_kex` | TLS: `pass` only where a pure `MLKEM1024` handshake was recorded (`cnsa2_verdict: ready`, `cnsa2_key_exchange: MLKEM1024`); `fail` where the detail records that a pure ML-KEM-1024-only handshake was rejected; otherwise `not_tested` because no handshake at that group is recorded. SSH: `pass` only when the server's own kex list contains an ML-KEM-1024 method and it is negotiated; otherwise `not_tested` with reason `no ML-KEM-1024 key exchange method offered by this implementation`; never `fail` on SSH. |
| A1 | `signature_algorithms`, `mldsa_signature_algorithms` (clients) | `pass` when an ML-DSA-44/65/87 algorithm is listed; `fail` when the lists were captured and none is listed; `not_tested` when the ClientHello lists were not captured. Servers are `not_applicable`. |
| A2 | `signature_mldsa_chain` (clients) | `pass` when `signature_mldsa_chain.signature_verdict` is `ready`; `fail` when `not_ready`; `interop_gap` when `signature_verdict` is `interop_gap` with `interop_gap_evidence` (the two Go 1.27 rows); `could_not_test` when the chain handshake was not run or unknown without interop evidence. Servers are `not_applicable`. |
| A3 | `signature_mixed_chain`, `test_chain.ca_key` (clients) | `pass` when `signature_mixed_chain.signature_verdict` is `ready` and `test_chain.ca_key` is P-384 or RSA 3072 or larger; `fail` when `not_ready`; `could_not_test` when not run/unknown or the chain does not name a P-384 or RSA 3072+ CA; `not_tested` without a stored chain. Servers are `not_applicable`. The P-384 test chain is the one C2/A3 use; the older P-256 mixed chain is not accepted for A3. |
| A4 | `signature_mldsa`, `signature_verdict` (servers) | `pass` when the server signature verdict is `ready` or `partial` and ML-DSA certificate evidence is recorded (partial servers still present/sign ML-DSA; their overall signature verdict is partial because the client-auth side accepts classical algorithms); `fail` when `not_ready`; `could_not_test` when `not_measured`; `not_tested` when no signature measurement exists. Clients are `not_applicable`. |
| A5 | `mtls_handshake` (structured v2 result) | Structured mutual-TLS result from a real handshake where the client presents the ML-DSA-65 client fixture and each reference server verifies it. `pass` requires the verified client certificate on both peer stacks, three repetitions, controls, probe output and certificate/chain fingerprints (client and server). Missing field is `not_tested`. |
| A6 | `signature_cases.all_mldsa_44`, `all_mldsa_65`, `all_mldsa_87` (structured v2 results) | `pass` only when all three all-ML-DSA parameter sets completed on both reference peers in three repetitions with controls, probe output and chain fingerprints/PEM hashes. A failed set is `fail`; partial or unstable evidence maps to `could_not_test`; no structured cases is `not_tested`. The mixed and mTLS cases may be stored beside them; they do not stand in for the three all-ML-DSA sets. |
| R1 | Recorded alert in `detail` / `signature_detail` / `cnsa2_detail` | `not_applicable` when no check failed. When a check failed: `pass` if a named TLS alert is recorded; `fail` if the record says close/reset/timeout/non-TLS without a named alert; otherwise `not_tested` because no named alert is recorded. |
| C1 | `key_exchange` (TLS/SSH) or `ike_groups` (IKE) plus the NIST tier function | Dated. An ML-KEM hybrid or pure ML-KEM is `pass`. For a classical group map the NIST tier status on `as_of`: `acceptable` -> `pass`; `deprecated` -> `deprecated` with `changes_on`; `disallowed` -> `fail`; `legacy_use` -> `pass` with a note; `not_in_nist_catalog` -> `not_in_nist_catalog` with the mapping note as the reason (X25519 and sntrup761x25519 are neither pass, fail nor deprecated); `not_determined` and `unknown_identifier` -> `not_tested` with the reason. Every result stores `as_of` and `catalog_version`; always read it with `as_of`. |
| C2 | `certificate_key`, `signature` (TLS server leaf and handshake signature) or `ssh_host_keys`, `ssh_negotiated_host_key`, `ssh_host_key_tiers` (SSH server), plus `certificate_origin` and the NIST tier function | Dated, server only, TLS and SSH. Only judged when the key is the product's own: `certificate_origin: product_default` or `public`; when `certificate_origin: harness` the result is `not_tested` with reason `certificate supplied by the harness`. TLS: `pass` when the leaf key and handshake signature algorithm are acceptable on `as_of`; either deprecated maps to `deprecated` with `changes_on`; either disallowed maps to `fail`; `not_in_nist_catalog` stays as is with its reason; missing parameters or evidence map to `not_tested` with the missing name. SSH: the tier of the host-key type negotiated with a default client plus the list of host key types offered with their tiers; `pass` when the negotiated host-key type is acceptable on `as_of`, with the same dated status mapping. Every result stores `as_of` and `catalog_version`. Clients are `not_applicable`. |
| C3 | Served certificate `chain`, `raw_report`, `certificate_origin`, and the NIST tier function; `p256_ca_in_chain`; `chrome_date` for public web endpoints | Dated, server only, TLS. Only judged when the served chain is the product's own: `certificate_origin: product_default` or `public`; when `certificate_origin: harness` the result is `not_tested` with reason `certificate supplied by the harness`. `pass` when every CA key in the served chain is acceptable on `as_of`; a deprecated CA key maps to `deprecated` with `changes_on`; a disallowed CA key maps to `fail`; `not_in_nist_catalog` stays as is with its reason; a missing captured chain is `not_tested` with reason `chain not stored`. Record `p256_ca_in_chain`. Where `p256_ca_in_chain` is true and the row is a public web endpoint, record the Chrome date `2027-03-15`. Every result stores `as_of` and `catalog_version`; always read it with `as_of`. Clients are `not_applicable`. |
| C4 | Classical-only reference-server handshake fields: selected group and `supported_groups` order | Client only. `pass` when, against a classical-only reference server offering `X25519`, `secp256r1` and `secp384r1`, the client selects `secp384r1` or larger; `fail` when it selects a smaller group; `could_not_test` for close/reset/timeout/non-TLS; `not_tested` without the reference handshake. Servers are `not_applicable`. C4 stays a preference and is measured only on the classical-only server. |
| C5 | Stored certificate, SSH host/user key, TLS and IKE evidence for offered/accepted algorithms | `pass` when no DSA (including SSH `ssh-dss` host or user keys), no IKE groups 22 to 24, no finite-field group under 2048 bits, no SSH `diffie-hellman-group1-sha1`, and no SSH group-exchange with a minimum under 2048 bits is offered or accepted; `fail` when one is observed; `not_tested` where the raw report cannot show the relevant TLS 1.2 or IKE evidence (absence of evidence is not pass). |
| C6 | `interim_path_handshake`: selected group, server signature algorithm, offered groups/schemes, `classical_path_exercised` | Client only, TLS, not dated. Reference server offers only P-384 or RSA 3072-bit and larger signature schemes, and only hybrid, ML-KEM or secp384r1 groups. `pass` when the client completes; `fail` when the handshake fails; `could_not_test` for close/reset/timeout; `not_tested` without the handshake. Record `classical_path_exercised: true` when secp384r1 was negotiated and `false` when a hybrid or ML-KEM group was negotiated. Servers are `not_applicable`. |
| S1 | `ssh_host_keys` from an SSH server KEXINIT | Server, SSH only. `pass` when the server offers a composite ML-DSA host key type in the default configuration as shipped; `fail` when host keys were captured and none is composite ML-DSA; `could_not_test` for close/reset/timeout; `not_tested` when no host-key list was captured. Non-SSH rows are `not_applicable`. |
| S2 | SSH client handshake against a reference server offering only a composite ML-DSA host key | Client, SSH only. `pass` when the client completes against a server offering only that host-key type; `fail` when the client rejects it; `could_not_test` for close/reset/timeout; `not_tested` without the handshake. Non-SSH rows are `not_applicable`. |
| S3 | SSH user-authentication transcript with a composite ML-DSA user key | Both roles, SSH only. `pass` when login with a composite ML-DSA user key succeeds; `fail` when user authentication is rejected; `could_not_test` for close/reset/timeout; `not_tested` without the login transcript. Non-SSH rows are `not_applicable`. |
| M1 | Stored handshake with a Merkle Tree Certificate verified by the client | Client, TLS; `measurable_now: false`. Reference: IETF `draft-ietf-plants-merkle-tree-certs-09` sections 7 and 8; Chrome Quantum-resistant Root Program Policy v1.0.0 sections 2.4.3.2 and 2.4.5. When measured: `pass` when the client verifies a Merkle Tree Certificate chain, `fail` when it does not, otherwise `not_tested` with the missing evidence. Servers and SSH rows are `not_applicable`. |
| M2 | Stored handshake with a Merkle Tree Certificate presented by the server | Server, TLS; `measurable_now: false`. Reference: IETF `draft-ietf-plants-merkle-tree-certs-09` sections 6 and 8; Chrome Quantum-resistant Root Program Policy v1.0.0 sections 2.4.3.2 and 2.4.5. When measured: `pass` when the server presents a Merkle Tree Certificate, `fail` when it does not, otherwise `not_tested`. Clients and SSH rows are `not_applicable`. |
| M3 | Stored ACME issuance transcript for a Merkle Tree Certificate | Client / ACME issuance, TLS and ACME; `measurable_now: false`. Reference: IETF `draft-ietf-plants-merkle-tree-certs-09` section 9 (ACME Extensions); Chrome Quantum-resistant Root Program Policy v1.0.0 sections 2.4.2 and 2.4.3.2. When measured: `pass` when an ACME client obtains a Merkle Tree Certificate, `fail` when issuance fails, otherwise `not_tested`. Servers and SSH rows are `not_applicable`. |

## Per-row shape

Each row carries `profile_version` (`"1.0"` for rows judged before all 23 cells
were filled; `"1.1"` only when all 23 cells are filled under the 1.1 rules),
`checks` with the applicable check IDs (the eleven original IDs for profile
1.0, all twenty-three for profile 1.1 and 1.2), computed `levels: {"1": ...,
"2": ...}`, and `higher_parameter_sets` copied from K4. Each check payload carries `result`, `evidence`, `peers`, `repeats` and
`controls_passed`; dated results also carry `as_of`, `catalog_version` and,
when deprecated, `changes_on` (or `reason` for `not_in_nist_catalog`). K1 SSH
results carry `method`; K2 client results carry `pq_only_offer`; A3 results
carry `test_chain.ca_key`; C2/C3 results carry `certificate_origin` (and the
C3 Chrome date for public web endpoints when `p256_ca_in_chain` is true); C6
results carry `classical_path_exercised`. Existing v1 rows have one peer, one
run and `controls_passed: null`; nothing is invented. Structured v2 checks
carry their measured peer list, three repeats and controls status. Level 1
covers K1–K3; level 2 covers A1–A6 and is `not_evaluated` unless level 1
passes. A level is `pass` only when every applicable check is `pass`, is
`fail` if any applicable check is `fail`, and is otherwise `incomplete`.
K4 is reported separately as `higher_parameter_sets`. There is no composite
score.

## Staged evidence before the next data release

The published 1.1.7 snapshot and package files stay frozen; profile 1.2 reads
the same profile 1.1 overlay cells without re-measuring and writes its own
overlay under `index/results/overlays/profile-1.2/`. The published 1.1.7
snapshot and package files remain frozen during profile 1.1 steps and the
overnight run. New structured measurements are staged under
`index/results/evidence/profile-checks-v2/` (K2, K3, A5, A6), the profile 1.1
evidence directory (A3 P-384 chain, C4, C6 and SSH S1–S3 measurements) and the
profile 1.1 overlay under `index/results/overlays/profile-1.1/`. Provisional
results stay in that overlay; no existing row in `index/results/latest.json`
or the frozen 1.1.7 snapshot is relabelled or edited. `scripts/gap_report_v2.py`
overlays staged fields when it computes per-check coverage. A row is
re-measured and merged into the snapshot and signed manifest only at a future
data release.

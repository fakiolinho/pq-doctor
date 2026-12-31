# Check mapping onto result rows

Profile version: **1.1**. This maps result-row fields onto the twenty-two fixed
check IDs: the eleven original checks (`K1–K4`, `A1–A6`, `R1`) plus the
classical-tier group (`C1–C5`), the SSH group (`S1–S3`) and the Merkle Tree
Certificate group (`M1–M3`). A field that does not mean exactly what the check
requires yields `not_tested` with its reason (or `not_applicable` where the
check's role or protocol does not apply). Nothing is inferred from version
strings or configuration claims.

Profile 1.0 rows remain `profile_version: "1.0"` with the eleven original
checks. A row gets `profile_version: "1.1"` only when all 22 check cells are
filled under the 1.1 rules: a measured result, `not_applicable` with the role
or protocol reason, or `not_tested` with the reason. No cell is empty.

Transaction-signature products (`bitcoin-core`, `ethereum-geth`, `solana`) are
not TLS/SSH transport rows, so all 22 checks are `not_applicable` for those
rows and they are excluded from check applicability counts.

Result values are `pass`, `fail`, `not_tested`, `could_not_test`,
`interop_gap` and `not_applicable`. Dated checks (`C1`, `C2`, `C3`) additionally
allow `deprecated` with `changes_on`; every dated result stores `as_of` and the
NIST catalog version. Levels are unchanged: level 1 is `K1–K4`, level 2 is
`A1–A6` as they apply. Groups `C`, `S` and `M` sit beside the levels and do not
change them. There is no composite score.

## Applicability matrix

`applies_to` gives the role; `protocols` gives the transport or issuance
protocol from `checks.yaml`. Where a role or protocol is not listed for a
check, that cell is `not_applicable` with the role or protocol as its reason.

| Check | Group | applies_to | protocols | Client | Server | Notes |
|---|---|---|---|---|---|---|
| K1 | K | both | tls, ssh, ike | applicable | applicable | For SSH, record the selected `method` to tell `mlkem768x25519` and `sntrup761x25519` apart |
| K2 | K | both | tls | applicable | applicable | Server and client sentences are role-specific; clients record `pq_only_offer` |
| K3 | K | both | tls | applicable | applicable | TLS HelloRetryRequest retry path |
| K4 | K | both | tls, ssh | applicable | applicable | Higher ML-KEM parameter sets |
| A1 | A | client | tls | applicable | not_applicable | Server rows have no ClientHello signature_algorithms |
| A2 | A | client | tls | applicable | not_applicable | All-ML-DSA chain verification |
| A3 | A | client | tls | applicable | not_applicable | Mixed chain requires `test_chain.ca_key` P-384 or RSA 3072 or larger |
| A4 | A | server | tls | not_applicable | applicable | ML-DSA server certificate and CertificateVerify |
| A5 | A | both | tls | applicable | applicable | Mutual TLS, one result per direction |
| A6 | A | both | tls | applicable | applicable | ML-DSA-44, ML-DSA-65 and ML-DSA-87 |
| R1 | R | both | tls | applicable | applicable | Not applicable when no check failed |
| C1 | C | both | tls, ssh, ike | applicable | applicable | Dated key-exchange classical tier |
| C2 | C | server | tls | not_applicable | applicable | Dated leaf key and handshake signature tier |
| C3 | C | server | tls | not_applicable | applicable | Dated served-chain tier; records `p256_ca_in_chain` |
| C4 | C | client | tls | applicable | not_applicable | Classical-only fallback reference server |
| C5 | C | both | tls, ssh, ike | applicable | applicable | DSA, IKE groups 22–24 and finite-field groups under 2048 bits |
| S1 | S | server | ssh | not_applicable | applicable | Offers a composite ML-DSA host key |
| S2 | S | client | ssh | applicable | not_applicable | Verifies a composite ML-DSA host key |
| S3 | S | both | ssh | applicable | applicable | Composite ML-DSA user-key login |
| M1 | M | client | tls | applicable | not_applicable | Merkle Tree Certificate client, `measurable_now: false` |
| M2 | M | server | tls | not_applicable | applicable | Merkle Tree Certificate server, `measurable_now: false` |
| M3 | M | client | tls, acme | applicable | not_applicable | Merkle Tree Certificate issuance by an ACME client, `measurable_now: false` |

Protocol summaries:

- **TLS-only products:** TLS checks apply by role; `S1–S3` are `not_applicable`
  (SSH-only protocol). `M1–M3` are defined but not measurable now.
- **SSH products:** `S1–S3` apply by role; `A1–A6` and `M1–M3` are
  `not_applicable`, as are the TLS-only checks (`K2`, `K3`, `C2`, `C3`, `C4`,
  `R1`). `K1`, `K4`, `C1` and `C5` apply to SSH by role.
- **IKE rows:** `K1`, `C1` and `C5` apply by role; certificate, SSH and Merkle
  checks are `not_applicable`; other checks are `not_applicable` unless their
  protocol list includes `ike`.
- **Blockchain / transaction-signature rows:** all 22 checks are
  `not_applicable`.

## Check mapping

| Check | Row fields | Mapping |
|---|---|---|
| K1 | `verdict`, `key_exchange`, and for SSH `method` | `pass` when `verdict` is `ready` and a key-exchange group is recorded; `fail` when `not_ready`; `partial` when the row verdict is `partial` (the compact check grid shows a failed level while the paper table keeps the existing “partly” count). For SSH the result records `method`, so `mlkem768x25519` and `sntrup761x25519` are told apart. OpenSSH `sntrup761x25519` rows are counted by the existing ready verdict, exactly as in the draft figures. |
| K2 | `pq_only_handshake` (structured v2 result), `pq_only_offer` (clients) | Server: `pass` only when it accepts a ClientHello that offers only post-quantum groups. Client: `pass` only when it completes against a server that accepts only post-quantum groups, and the result records `pq_only_offer` for the client's own ClientHello. Structured result from a real handshake against a peer restricted to post-quantum groups: `pass` when both reference peers completed at `X25519MLKEM768` in all three repetitions after controls passed, `fail` when the measured handshake failed, `unstable` maps to `could_not_test` (never published as a verdict), and a missing field is `not_tested`. The stored result keeps the client probe stdout/stderr, server trace output, commands, peer stack names, certificate/chain fingerprints where relevant, evidence paths and SHA-256 hashes. |
| K3 | `retry_handshake` (structured v2 result) | Structured result from the retry-path handshake: `pass` when the initial ClientHello carries hybrid in `supported_groups` with only a classical `key_share`, the server sends HelloRetryRequest, and the final ServerHello selects `X25519MLKEM768`, with both reference peers and three repetitions after controls passed. The OpenSSL trace proves the HRR exchange; the Go peer proves final negotiation on a second stack. Missing evidence is `not_tested`. |
| K4 | `cnsa2_key_exchange`, `cnsa2_verdict`, `cnsa2_detail` | `pass` only where a pure `MLKEM1024` handshake was recorded (`cnsa2_verdict: ready`, `cnsa2_key_exchange: MLKEM1024`); `fail` where the detail records that a pure ML-KEM-1024-only handshake was rejected; otherwise `not_tested` because no handshake at that group is recorded. |
| A1 | `signature_algorithms`, `mldsa_signature_algorithms` (clients) | `pass` when an ML-DSA-44/65/87 algorithm is listed; `fail` when the lists were captured and none is listed; `not_tested` when the ClientHello lists were not captured. Servers are `not_applicable`. |
| A2 | `signature_mldsa_chain` (clients) | `pass` when `signature_mldsa_chain.signature_verdict` is `ready`; `fail` when `not_ready`; `interop_gap` when `signature_verdict` is `interop_gap` with `interop_gap_evidence` (the two Go 1.27 rows); `could_not_test` when the chain handshake was not run or unknown without interop evidence. Servers are `not_applicable`. |
| A3 | `signature_mixed_chain`, `test_chain.ca_key` (clients) | `pass` when `signature_mixed_chain.signature_verdict` is `ready` and `test_chain.ca_key` is P-384 or RSA 3072 or larger; `fail` when `not_ready`; `could_not_test` when not run/unknown or the chain does not name a P-384 or RSA 3072+ CA; `not_tested` without a stored chain. Servers are `not_applicable`. |
| A4 | `signature_mldsa`, `signature_verdict` (servers) | `pass` when the server signature verdict is `ready` or `partial` and ML-DSA certificate evidence is recorded (partial servers still present/sign ML-DSA; their overall signature verdict is partial because the client-auth side accepts classical algorithms); `fail` when `not_ready`; `could_not_test` when `not_measured`; `not_tested` when no signature measurement exists. Clients are `not_applicable`. |
| A5 | `mtls_handshake` (structured v2 result) | Structured mutual-TLS result from a real handshake where the client presents the ML-DSA-65 client fixture and each reference server verifies it. `pass` requires the verified client certificate on both peer stacks, three repetitions, controls, probe output and certificate/chain fingerprints (client and server). Missing field is `not_tested`. |
| A6 | `signature_cases.all_mldsa_44`, `all_mldsa_65`, `all_mldsa_87` (structured v2 results) | `pass` only when all three all-ML-DSA parameter sets completed on both reference peers in three repetitions with controls, probe output and chain fingerprints/PEM hashes. A failed set is `fail`; partial or unstable evidence maps to `could_not_test`; no structured cases is `not_tested`. The mixed and mTLS cases may be stored beside them; they do not stand in for the three all-ML-DSA sets. |
| R1 | Recorded alert in `detail` / `signature_detail` / `cnsa2_detail` | `not_applicable` when no check failed. When a check failed: `pass` if a named TLS alert is recorded; `fail` if the record says close/reset/timeout/non-TLS without a named alert; otherwise `not_tested` because no named alert is recorded. |
| C1 | `key_exchange` (TLS/SSH) or `ike_groups` (IKE) plus the NIST tier function | Dated. `pass` when the negotiated group is an ML-KEM hybrid or pure ML-KEM, or a classical group whose NIST status is `acceptable` on `as_of`. A classical group with status `deprecated` on `as_of` maps to `deprecated` with `changes_on`; `disallowed` maps to `fail`; `not_in_nist_catalog`/`unknown_identifier`/`not_determined` map to `not_tested` with the tier reason. Every result stores `as_of` and `catalog_version`. |
| C2 | `certificate_key`, `signature` (TLS server leaf and handshake signature) plus the NIST tier function | Dated, server only. `pass` when the leaf key and handshake signature algorithm are acceptable on `as_of`; either `deprecated` with `changes_on` maps to `deprecated`; either `disallowed` maps to `fail`; missing parameters or evidence map to `not_tested` with the missing name. Every result stores `as_of` and `catalog_version`. Clients are `not_applicable`. |
| C3 | Served certificate `chain`, raw report and the NIST tier function; `p256_ca_in_chain`; `chrome_date` for public web endpoints | Dated, server only. `pass` when every CA key in the served chain is acceptable on `as_of`; a deprecated CA key maps to `deprecated` with `changes_on`; a disallowed CA key maps to `fail`; a missing captured chain is `not_tested` with reason `chain not stored`. Record `p256_ca_in_chain`. Where `p256_ca_in_chain` is true and the row is a public web endpoint, record the Chrome date `2027-03-15`. Every result stores `as_of` and `catalog_version`. Clients are `not_applicable`. |
| C4 | Classical-only reference-server handshake fields: selected group and `supported_groups` order | Client only. `pass` when, against a classical-only reference server offering `X25519`, `secp256r1` and `secp384r1`, the client selects `secp384r1` or larger; `fail` when it selects a smaller group; `could_not_test` for close/reset/timeout/non-TLS; `not_tested` without the reference handshake. Servers are `not_applicable`. |
| C5 | Stored certificate, SSH, TLS and IKE evidence for offered/accepted algorithms | `pass` when no DSA, no IKE groups 22 to 24, and no finite-field group under 2048 bits is offered or accepted; `fail` when one is observed; `not_tested` where the raw report cannot show the relevant TLS 1.2 or IKE evidence (absence of evidence is not pass). |
| S1 | `ssh_host_keys` from an SSH server KEXINIT | Server, SSH only. `pass` when the server offers a composite ML-DSA host key type; `fail` when host keys were captured and none is composite ML-DSA; `could_not_test` for close/reset/timeout; `not_tested` when no host-key list was captured. Non-SSH rows are `not_applicable`. |
| S2 | SSH client handshake against a reference server offering only a composite ML-DSA host key | Client, SSH only. `pass` when the client completes against a server offering only that host-key type; `fail` when the client rejects it; `could_not_test` for close/reset/timeout; `not_tested` without the handshake. Non-SSH rows are `not_applicable`. |
| S3 | SSH user-authentication transcript with a composite ML-DSA user key | Both roles, SSH only. `pass` when login with a composite ML-DSA user key succeeds; `fail` when user authentication is rejected; `could_not_test` for close/reset/timeout; `not_tested` without the login transcript. Non-SSH rows are `not_applicable`. |
| M1 | Stored handshake with a Merkle Tree Certificate verified by the client | Client, TLS; `measurable_now: false`. When measured: `pass` when the client verifies a Merkle Tree Certificate chain, `fail` when it does not, otherwise `not_tested` with the missing evidence. Servers and SSH rows are `not_applicable`. |
| M2 | Stored handshake with a Merkle Tree Certificate presented by the server | Server, TLS; `measurable_now: false`. When measured: `pass` when the server presents a Merkle Tree Certificate, `fail` when it does not, otherwise `not_tested`. Clients and SSH rows are `not_applicable`. |
| M3 | Stored ACME issuance transcript for a Merkle Tree Certificate | Client / ACME issuance, TLS and ACME; `measurable_now: false`. When measured: `pass` when an ACME client obtains a Merkle Tree Certificate, `fail` when issuance fails, otherwise `not_tested`. Servers and SSH rows are `not_applicable`. |

## Per-row shape

Each row carries `profile_version` (`"1.0"` for rows judged before all 22 cells
were filled; `"1.1"` only when all 22 cells are filled under the 1.1 rules),
`checks` with the applicable check IDs (the eleven original IDs for profile
1.0, all twenty-two for profile 1.1), and computed `levels: {"1": ..., "2":
...}`. Each check payload carries `result`, `evidence`, `peers`, `repeats` and
`controls_passed`; dated results also carry `as_of`, `catalog_version` and,
when deprecated, `changes_on`. K1 SSH results carry `method`; K2 client results
carry `pq_only_offer`; A3 results carry `test_chain.ca_key`; C3 results carry
`p256_ca_in_chain` (and the Chrome date for public web endpoints when true).
Existing v1 rows have one peer, one run and `controls_passed: null`; nothing is
invented. Structured v2 checks carry their measured peer list, three repeats
and controls status. Level 1 covers K1–K4; level 2 covers A1–A6. A level is
`pass` only when every applicable check is `pass`, is `fail` if any applicable
check is `fail`, and is otherwise `incomplete`. There is no composite score.

## Staged evidence before the next data release

The published 1.1.7 snapshot and package files are frozen during steps 3 and 4.
New structured profile-check measurements are stored under
`index/results/evidence/profile-checks-v2/<case-slug>/profile-checks.json`
together with the raw probe stdout/stderr, server traces and B7 controls.
`scripts/measure_profile_checks.py` writes that evidence and never mutates the
frozen snapshot. `scripts/gap_report_v2.py` overlays these staged fields when it
computes per-check coverage, without relabelling rows as `methodology_version:
"2"`; the row is re-measured and merged into the snapshot and signed manifest
only at the data release. The first staged row is
`elixir/1.19/client/default/debian-slim`, which reaches `pass` for both profile
levels while its row remains v1 until the release merge.

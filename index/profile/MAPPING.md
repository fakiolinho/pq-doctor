# Check mapping onto result rows

Profile version: **1.0**. This maps result-row fields onto the eleven fixed
check IDs. A field that does not mean exactly what the check requires yields
`not_tested` (or `not_applicable` where the check's role does not apply).
Nothing is inferred from version strings or configuration claims.

Transaction-signature products (`bitcoin-core`, `ethereum-geth`, `solana`) are
not TLS/SSH transport rows, so all eleven checks are `not_applicable` for those
four rows and they are excluded from check applicability counts.

| Check | Row fields | Mapping |
|---|---|---|
| K1 | `verdict`, `key_exchange` of the row/default case | `pass` when `verdict` is `ready` and a key-exchange group is recorded; `fail` when `not_ready`; `partial` when the row verdict is `partial` (the compact check grid shows a failed level while the paper table keeps the existing “partly” count). OpenSSH `sntrup761x25519` rows are counted by the existing ready verdict, exactly as in the draft figures. |
| K2 | `pq_only_handshake` (structured v2 result) | Structured result from a real handshake against a peer restricted to post-quantum groups: `pass` when both reference peers completed at `X25519MLKEM768` in all three repetitions after controls passed, `fail` when the measured handshake failed, `unstable` maps to `could_not_test` (never published as a verdict), and a missing field is `not_tested`. The stored result keeps the client probe stdout/stderr, server trace output, commands, peer stack names, certificate/chain fingerprints where relevant, evidence paths and SHA-256 hashes. |
| K3 | `retry_handshake` (structured v2 result) | Structured result from the retry-path handshake: `pass` when the initial ClientHello carries hybrid in `supported_groups` with only a classical `key_share`, the server sends HelloRetryRequest, and the final ServerHello selects `X25519MLKEM768`, with both reference peers and three repetitions after controls passed. The OpenSSL trace proves the HRR exchange; the Go peer proves final negotiation on a second stack. Missing evidence is `not_tested`. |
| K4 | `cnsa2_key_exchange`, `cnsa2_verdict`, `cnsa2_detail` | `pass` only where a pure `MLKEM1024` handshake was recorded (`cnsa2_verdict: ready`, `cnsa2_key_exchange: MLKEM1024`); `fail` where the detail records that a pure ML-KEM-1024-only handshake was rejected; otherwise `not_tested` because no handshake at that group is recorded. |
| A1 | `signature_algorithms`, `mldsa_signature_algorithms` (clients) | `pass` when an ML-DSA-44/65/87 algorithm is listed; `fail` when the lists were captured and none is listed; `not_tested` when the ClientHello lists were not captured. Servers are `not_applicable`. |
| A2 | `signature_mldsa_chain` (clients) | `pass` when `signature_mldsa_chain.signature_verdict` is `ready`; `fail` when `not_ready`; `interop_gap` when `signature_verdict` is `interop_gap` with `interop_gap_evidence` (the two Go 1.27 rows); `could_not_test` when the chain handshake was not run or unknown without interop evidence. Servers are `not_applicable`. |
| A3 | `signature_mixed_chain` (clients) | `pass` when `signature_mixed_chain.signature_verdict` is `ready`; `fail` when `not_ready`; `could_not_test` when not run/unknown. Servers are `not_applicable`. |
| A4 | `signature_mldsa`, `signature_verdict` (servers) | `pass` when the server signature verdict is `ready` or `partial` and ML-DSA certificate evidence is recorded (partial servers still present/sign ML-DSA; their overall signature verdict is partial because the client-auth side accepts classical algorithms); `fail` when `not_ready`; `could_not_test` when `not_measured`; `not_tested` when no signature measurement exists. Clients are `not_applicable`. |
| A5 | `mtls_handshake` (structured v2 result) | Structured mutual-TLS result from a real handshake where the client presents the ML-DSA-65 client fixture and each reference server verifies it. `pass` requires the verified client certificate on both peer stacks, three repetitions, controls, probe output and certificate/chain fingerprints (client and server). Missing field is `not_tested`. |
| A6 | `signature_cases.all_mldsa_44`, `all_mldsa_65`, `all_mldsa_87` (structured v2 results) | `pass` only when all three all-ML-DSA parameter sets completed on both reference peers in three repetitions with controls, probe output and chain fingerprints/PEM hashes. A failed set is `fail`; partial or unstable evidence maps to `could_not_test`; no structured cases is `not_tested`. The mixed and mTLS cases may be stored beside them; they do not stand in for the three all-ML-DSA sets. |
| R1 | Recorded alert in `detail` / `signature_detail` / `cnsa2_detail` | `not_applicable` when no check failed. When a check failed: `pass` if a named TLS alert is recorded; `fail` if the record says close/reset/timeout/non-TLS without a named alert; otherwise `not_tested` because no named alert is recorded. |

## Per-row shape

Each row carries `profile_version: "1.0"`, `checks` with all eleven IDs (each
with `result`, `evidence`, `peers`, `repeats`, `controls_passed`), and computed
`levels: {"1": ..., "2": ...}`. Existing v1 rows have one peer, one run and
`controls_passed: null`; nothing is invented. Structured v2 checks carry their
measured peer list, three repeats and controls status. Level 1 covers K1–K4;
level 2 covers A1–A6. A level is `pass` only when every applicable check is
`pass`, is `fail` if any applicable check is `fail`, and is otherwise
`incomplete`. There is no composite score.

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

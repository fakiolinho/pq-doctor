# Check mapping onto existing rows

Profile version: **1.0**. This maps the existing `index/results/latest.json`
fields onto the eleven fixed check IDs. It adds no measurement. A field that
does not mean exactly what the check requires yields `not_tested` (or
`not_applicable` where the check's role does not apply).

Transaction-signature products (`bitcoin-core`, `ethereum-geth`, `solana`) are
not TLS/SSH transport rows, so all eleven checks are `not_applicable` for those
four rows and they are excluded from check applicability counts.

| Check | Existing fields | Mapping |
|---|---|---|
| K1 | `verdict`, `key_exchange` of the row/default case | `pass` when `verdict` is `ready` and a key-exchange group is recorded; `fail` when `not_ready`; `partial` when the row verdict is `partial` (the compact check grid shows a failed level while the paper table keeps the existing “partly” count). OpenSSH `sntrup761x25519` rows are counted by the existing ready verdict, exactly as in the draft figures. |
| K2 | PQ-only probe result (servers) | No stored structured PQ-only probe field exists in the 30 Dec snapshot: all rows are `not_tested` (clients are `not_tested` as instructed). |
| K3 | Retry path with hybrid supported group and classical-only key share | The index harness does not run this case: all rows are `not_tested`. |
| K4 | `cnsa2_key_exchange`, `cnsa2_verdict`, `cnsa2_detail` | `pass` only where a pure `MLKEM1024` handshake was recorded (`cnsa2_verdict: ready`, `cnsa2_key_exchange: MLKEM1024`); `fail` where the detail records that a pure ML-KEM-1024-only handshake was rejected; otherwise `not_tested` because no handshake at that group is recorded. |
| A1 | `signature_algorithms`, `mldsa_signature_algorithms` (clients) | `pass` when an ML-DSA-44/65/87 algorithm is listed; `fail` when the lists were captured and none is listed; `not_tested` when the ClientHello lists were not captured. Servers are `not_applicable`. |
| A2 | `signature_mldsa_chain` (clients) | `pass` when `signature_mldsa_chain.signature_verdict` is `ready`; `fail` when `not_ready`; `interop_gap` when `signature_verdict` is `interop_gap` with `interop_gap_evidence` (the two Go 1.27 rows); `could_not_test` when the chain handshake was not run or unknown without interop evidence. Servers are `not_applicable`. |
| A3 | `signature_mixed_chain` (clients) | `pass` when `signature_mixed_chain.signature_verdict` is `ready`; `fail` when `not_ready`; `could_not_test` when not run/unknown. Servers are `not_applicable`. |
| A4 | `signature_mldsa`, `signature_verdict` (servers) | `pass` when the server signature verdict is `ready` or `partial` and ML-DSA certificate evidence is recorded (partial servers still present/sign ML-DSA; their overall signature verdict is partial because the client-auth side accepts classical algorithms); `fail` when `not_ready`; `could_not_test` when `not_measured`; `not_tested` when no signature measurement exists. Clients are `not_applicable`. |
| A5 | Mutual-TLS direction results | No stored mutual-TLS result exists: all rows are `not_tested`. |
| A6 | Per-parameter-set ML-DSA results | Today’s stored chains run **ML-DSA-65** only (`mldsa` and mixed chain), not ML-DSA-44 and ML-DSA-87; therefore no row has all three sets and all rows are `not_tested`. |
| R1 | Recorded alert in `detail` / `signature_detail` / `cnsa2_detail` | `not_applicable` when no check failed. When a check failed: `pass` if a named TLS alert is recorded; `fail` if the record says close/reset/timeout/non-TLS without a named alert; otherwise `not_tested` because no named alert is recorded. |

## Per-row shape

Each row carries `profile_version: "1.0"`, `checks` with all eleven IDs (each
with `result`, `evidence`, `peers`, `repeats`, `controls_passed`), and computed
`levels: {"1": ..., "2": ...}`. Existing rows have one peer, one run and
`controls_passed: null`; nothing is invented. Level 1 covers K1–K4; level 2
covers A1–A6. A level is `pass` only when every applicable check is `pass`, is
`fail` if any applicable check is `fail`, and is otherwise `incomplete`.

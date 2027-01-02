# Track 2 — Day-two client pass (2027-01-02)

## Run ledger

| Run id | True status | Exit code | Start (UTC) | Completed / ended (UTC) | Rows | Cells run / reused | Notes |
|---|---|---:|---|---|---:|---:|---|
| `20270102T081705Z-b97849` | **INTERRUPTED** after 125 of 126 rows; no summary; no end-of-run gates | 1 | 2027-01-02T08:17:05Z | ~2027-01-02T08:54:22Z (log mtime) | 125 of 126 committed | n/a (no summary) | Uncaught `CalledProcessError` in `refresh_overlay`; marker `STATUS.md` added. |
| `20270102T085623Z-dfaf75` | **REUSE-ONLY** run; 0 cells measured; 882 reused from `b97849`; origin check failed by design flaw | 4 | 2027-01-02T08:56:23Z | 2027-01-02T09:02:40Z (`completed_at`; process ended 09:02:47Z) | 126 | 0 / 882 | Summary exists; origin check failed because the reuse-only run id was not cited in the overlay cases/index. Marker `STATUS.md` added. |
| `20270102T091720Z-7c71c9` | Full forced pass; 123 rows ok, 3 failed; origin passed; 6 `attempt_attribution` violations; health gate passed | 1 | 2027-01-02T09:17:20Z | 2027-01-02T10:03:59Z | 126 | 882 / 0 | Wall 2498 s. Failed rows: `ruby/3.1/client/default/debian`, `openssl/3.3/client/default/alpine`, `go/1.25/client/default/debian`. |
| `20270102T103904Z-07c744` | Repair run; 10 rows ok, 0 failed; all consistency gates 0; health gate passed; origin passed | 0 | 2027-01-02T10:39:04Z | 2027-01-02T10:40:51Z | 10 | 34 / 36 | Wall 88.7 s. `rerun_affected_cells_only: true`; repaired the 3 failed rows, 7 TCP-timeout cells, `node/23/client/default/debian` R1 inputs, and all 6 attribution-violation cells. |

Repair origin line:

```text
[origin] passed: origin/main 908efffbcd25619acc9a133644c882725dee35bf contains and cites run 20270102T103904Z-07c744
```

## Checks measured on 2027-01-02

- **Measured by the day-two client pass:** `K2`, `K3`, `A5`, `A6`, `A3`, `C4`, `C6` (7 checks × 126 rows = 882 cells).
- **Derived from measured checks:** `R1` (recomputed from `K2`, `K3`, `A3`, `A5`, `A6`, `C6`).
- **Plainly not re-measured on 2027-01-02:** **`K1`, `A1`, `A2`, `C1`, `C5`.** Their values in the overlay are carried from the frozen/latest row evidence, not re-measured by this pass. Other non-client-pass checks (`A4`, `K4`, `C2`, `C3`, `S1`–`S3`, `M1`–`M3`) are also not measured by `profile_fast.py`.

Final repaired overlay gates: `{"a2_a6": 0, "attempt_attribution": 0, "evidence_commit": 0, "fail_without_capture": 0, "missing_reason": 0}`; health gate final `passed=True`, `violations=0`; TCP-timeout `could_not_test` cells remaining: **0**.

## Per-check result counts (final day-two overlay, 126 client rows)

| Check | pass | fail | not_tested | interop_gap | not_applicable |
|---|---:|---:|---:|---:|---:|
| K1 | 93 | 33 | 0 | 0 | 0 |
| K2 | 93 | 33 | 0 | 0 | 0 |
| K3 | 17 | 0 | 109 | 0 | 0 |
| K4 | 3 | 0 | 123 | 0 | 0 |
| A1 | 75 | 51 | 0 | 0 | 0 |
| A2 | 73 | 51 | 0 | 2 | 0 |
| A3 | 75 | 51 | 0 | 0 | 0 |
| A4 | 0 | 0 | 0 | 0 | 126 |
| A5 | 76 | 50 | 0 | 0 | 0 |
| A6 | 73 | 53 | 0 | 0 | 0 |
| R1 | 53 | 0 | 0 | 0 | 73 |
| C1 | 126 | 0 | 0 | 0 | 0 |
| C2 | 0 | 0 | 0 | 0 | 126 |
| C3 | 0 | 0 | 0 | 0 | 126 |
| C4 | 7 | 117 | 0 | 2 | 0 |
| C5 | 0 | 83 | 43 | 0 | 0 |
| C6 | 126 | 0 | 0 | 0 | 0 |
| S1 | 0 | 0 | 0 | 0 | 126 |
| S2 | 0 | 0 | 0 | 0 | 126 |
| S3 | 0 | 0 | 0 | 0 | 126 |
| M1 | 0 | 0 | 126 | 0 | 0 |
| M2 | 0 | 0 | 0 | 0 | 126 |
| M3 | 0 | 0 | 126 | 0 | 0 |

## Same-day comparison: final day-two overlay vs `20270102T081705Z-b97849`

Comparison unit: cell result verdict, 126 rows × 7 measured checks = **882 cells**; missing cells: **0**. Reason-text-only differences are not counted as result differences.
- Identical results: **880 / 882**
- Differing results: **2** (`K2` 1, `A6` 1)

| Row | Check | Final result (2027-01-02) | `b97849` result | Final evidence path | `b97849` evidence path |
|---|---|---|---|---|---|
| `python/3.9/client/default/debian-slim` | K2 | pass | could_not_test (TCP connect timed out after 5.0s) | `index/results/overlays/profile-1.1/fast-pass/20270102T091720Z-7c71c9/evidence/profile-checks-v2/python-3.9-client-default-debian-slim/K2/openssl-run1.stderr.txt` | `index/results/overlays/profile-1.1/fast-pass/20270102T081705Z-b97849/evidence/profile-checks-v2/python-3.9-client-default-debian-slim/K2/openssl-run1.stderr.txt` |
| `ruby/3.3/client/default/debian` | A6 | pass | could_not_test (A6 `all_mldsa_44` unstable) | `index/results/overlays/profile-1.1/fast-pass/20270102T091720Z-7c71c9/evidence/profile-checks-v2/ruby-3.3-client-default-debian/A6-all_mldsa_44/openssl-run1.stderr.txt` | `index/results/overlays/profile-1.1/fast-pass/20270102T081705Z-b97849/evidence/profile-checks-v2/ruby-3.3-client-default-debian/A6-all_mldsa_44/openssl-run1.stderr.txt` |

## Day-one comparison: final day-two overlay vs accepted overlay at `d040ede46`

Comparison unit: cell result verdict, 126 rows × 7 measured checks = **882 cells**; missing cells: **0**. Reason-text-only differences are not counted as result differences.
- Identical results: **881 / 882**
- Differing results: **1** (`A5` 1)

| Row | Check | Final result (2027-01-02) | `d040ede46` result | Final evidence path | `d040ede46` evidence path |
|---|---|---|---|---|---|
| `curl/8.13/client/default/alpine` | A5 | fail (client error before TLS handshake: curl could not load PEM client certificate) | could_not_test (classical P-384 mTLS control also failed) | `index/results/overlays/profile-1.1/fast-pass/20270102T091720Z-7c71c9/evidence/profile-checks-v2/curl-8.13-client-default-alpine/A5/openssl-run1.stderr.txt` | `index/results/overlays/profile-1.1/fast-pass/20270101T181213Z-2be50e/evidence/profile-checks-v2/curl-8.13-client-default-alpine/A5/openssl-run1.stderr.txt` |

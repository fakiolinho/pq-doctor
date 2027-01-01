# Step 8 — old harness versus fast harness

Generated from committed old baseline `index/results/overlays/profile-1.1/step0-baseline` and new run `20270101T152628Z-2de3f3` (harness `8888f6a96`).

- Post-pass cleanup commit `934358f98` removes two redundant socket patterns from A5 runtime-cert matching; they were shadowed by the socket-error branch and did not change any measured result. Cell cache keys intentionally change, so future reuse will re-measure cells.

## Voided runs and overlay restoration

- Voided runs are marked in their `summary.json` and in `index/results/overlays/profile-1.1/index.json`; overlay loading skips any run whose summary carries `void`.
  - `20270101T130404Z-a8344a` — **void: host mount race, do not use**
  - `20270101T131939Z-e8db59` — **void: host mount race, do not use**
- Overlay cases were restored to the previous reviewed state (commit before the void fast-pass run); no overlay cell references run `20270101T131939Z-e8db59` or the earlier `20270101T130404Z-a8344a` smoke run.

## Wall time, throughput and reuse

| Harness | Rows | Wall seconds | Rows / minute | Cells reused |
|---|---:|---:|---:|---:|
| Old harness (Step 0 sample, 4 workers) | 15 | 2106.87 | 0.427 | n/a |
| Fast harness (full pass, 10 workers) | 126 | 1656.42 | 4.564 | 35 |

- New pass cells run: **847**, reused: **35**, total: **882**.
- New pass worker wall: **1619.0 s**; end-to-end process wall including preparation and controls: **1656.42 s**.
- Peak container memory: **902.6 MiB**; peak `index/results` disk use: **679688 KiB** (samples: 164).
- Repair runs after transient Docker daemon errors (same harness commit): `20270101T155442Z-d8c5ea` completed `curl/8.16/client/default/alpine, deno/2.8/client/default/debian, php/8.4/client/default/debian-cli` (3 rows, 21 cells, 226.11 s process wall).
- Start-limit retry cost: no retry rounds (0 cells in round 1, 0 cells in round 2; 0 s retry wall cost).

## Four pre-Step-8 checks

- **Attempt attribution gate:** 0 violations.
- **TLS tickets/resumption:** disabled on OpenSSL (`-no_ticket -no_cache`) and Go (`SessionTicketsDisabled: true`); every attempt records `resumption_disabled: true` and gate requires it.
- **Dirty-tree guard:** uncommitted harness paths refuse cell reuse and provenance writes; harness was clean for this pass.
- **Health gate:** evaluated every 25 rows and at the end (could_not_test > 10% of rows, pass count drop > 15% vs last accepted reviewed run, or A2 pass + A6 fail at the same parameter set); final result: **passed** (0 violations).
- **Start limits:** floor **5.0 s**; calibrated limit = max(5.0, 2 x calibrated p95).
- **Start limits by client family:**

| Family | Calibrated limit (s) | Final p50 (s) | Final p95 (s) | Attempts | Initial start timeouts | Final start timeouts |
|---|---:|---:|---:|---:|---:|---:|
| aws-lc | 5.0 | 0.2756 | 0.3671 | 54 | 0 | 0 |
| boringssl | 5.0 | 0.2804 | 0.3589 | 42 | 0 | 0 |
| bun | 5.0 | 0.2965 | 0.4554 | 144 | 0 | 0 |
| curl | 5.0 | 0.2838 | 0.4973 | 576 | 0 | 0 |
| dart | 5.0 | 0.2993 | 0.4427 | 144 | 0 | 0 |
| deno | 5.0 | 0.2975 | 0.4301 | 324 | 0 | 0 |
| dotnet | 5.0 | 0.2917 | 0.4519 | 168 | 0 | 0 |
| elixir | 5.0 | 0.2962 | 0.4994 | 252 | 0 | 0 |
| erlang | 5.0 | 0.2993 | 0.501 | 198 | 0 | 0 |
| go | 5.0 | 0.2812 | 0.4816 | 504 | 0 | 0 |
| java | 5.0 | 0.2779 | 0.4618 | 210 | 0 | 0 |
| libressl | 5.0 | 0.2944 | 0.4071 | 48 | 0 | 0 |
| node | 5.0 | 0.2933 | 0.5025 | 576 | 0 | 0 |
| openssl | 5.0 | 0.2911 | 0.5079 | 444 | 0 | 0 |
| perl | 5.0 | 0.3038 | 0.504 | 240 | 0 | 0 |
| php | 5.0 | 0.2913 | 0.5168 | 672 | 0 | 0 |
| python | 5.0 | 0.2827 | 0.522 | 768 | 0 | 0 |
| ruby | 5.0 | 0.2872 | 0.5335 | 480 | 0 | 0 |
| rust | 5.0 | 0.327 | 0.5091 | 84 | 0 | 0 |
| wolfssl | 5.0 | 0.321 | 0.4621 | 96 | 0 | 0 |

Start-limit retry rounds: **0**; round 1: 0 cells (0 s), round 2: 0 cells (0 s).

## Health gate

- Mount race was noticed in the 15-row baseline comparison after the void pass (19 result/reason differences, including bogus PEM/CA/key failures and start timeout reasons), then traced to host bind-mount races for persistent-client TLS files and `/etc/hosts`.
- Row-25 replay of the void run: could_not_test exceeded 10% on every gated check (K2=16, K3=15, A5=18, A6=22, A3=17, C4=17, C6=19 of 25 rows) and pass counts dropped >15% on K2 (19->7), K3 (5->2), A5 (12->0), A3 (14->2), C6 (22->6). **Both the could_not_test gate and the pass-drop gate would have stopped the void run at row 25; the A2 pass/A6 fail same-parameter gate would not.**

| Check | could_not_test | % rows | Baseline pass | Current pass | Pass drop % |
|---|---:|---:|---:|---:|---:|
| A1 | 0 | 0.0 | 75 | 75 | 0.0 |
| A2 | 0 | 0.0 | 73 | 73 | 0.0 |
| A3 | 4 | 3.17 | 68 | 73 | -7.35 |
| A4 | 0 | 0.0 | 0 | 0 | 0.0 |
| A5 | 12 | 9.52 | 24 | 60 | -150.0 |
| A6 | 10 | 7.94 | 8 | 65 | -712.5 |
| C1 | 0 | 0.0 | 126 | 126 | 0.0 |
| C2 | 0 | 0.0 | 0 | 0 | 0.0 |
| C3 | 0 | 0.0 | 0 | 0 | 0.0 |
| C4 | 3 | 2.38 | 5 | 7 | -40.0 |
| C5 | 0 | 0.0 | 0 | 0 | 0.0 |
| C6 | 3 | 2.38 | 110 | 123 | -11.82 |
| K1 | 0 | 0.0 | 93 | 93 | 0.0 |
| K2 | 3 | 2.38 | 85 | 90 | -5.88 |
| K3 | 3 | 2.38 | 14 | 16 | -14.29 |
| K4 | 0 | 0.0 | 3 | 3 | 0.0 |
| M1 | 0 | 0.0 | 0 | 0 | 0.0 |
| M2 | 0 | 0.0 | 0 | 0 | 0.0 |
| M3 | 0 | 0.0 | 0 | 0 | 0.0 |
| R1 | 0 | 0.0 | 23 | 23 | 0.0 |
| S1 | 0 | 0.0 | 0 | 0 | 0.0 |
| S2 | 0 | 0.0 | 0 | 0 | 0.0 |
| S3 | 0 | 0.0 | 0 | 0 | 0.0 |

## Shared-state audit

- Audit: `index/results/overlays/profile-1.1/shared-state-audit.md` lists host paths, container names, networks, ports, environment variables and temp files with per-worker proof or fix (container-local TLS upload, `--add-host subject:<worker-proxy>`, cache build locks + atomic rename, per-worker networks/containers/proxy configs).
- Committed isolation test: `scripts/test_profile_shared_state.py` — two workers run the same row concurrently for 20 rounds with different certificate fixtures (`mldsa44`/`mldsa87`); **20/20 rounds, 80/80 attempts passed**, each attempt containing only its own fixture certificate and its own attempt id.

## Per-cell comparison on the 15-row sample

- Unchanged cells (result and reason identical): **99 / 105**.
- Corrected cells (listed with old/new/cause/capture): **6**.
- Unclassified differences (block new harness): **0**.

### Corrected cells

| Row | Check | Old result / reason | New result / reason | Cause | Capture |
|---|---|---|---|---|---|
| `bun/1.4/client/default/debian` | A5 | could_not_test — certificate could not be verified: TypeError: FailedToOpenSocket: Was there a typo in the url or port? | could_not_test — client error before TLS handshake: TypeError: FailedToOpenSocket: Was there a typo in the url or port? | Fast harness classifies socket errors separately from certificate-trust errors; old baseline mislabeled Bun's local FailedToOpenSocket failure as a trust error. Result stays could_not_test; reason corrected. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-checks-v2/bun-1.4-client-default-debian/A5/openssl-run1.stderr.txt; old: index/results/overlays/profile-1.1/step0-baseline/captures/bun-1.4-client-default-debian/v2/A5/openssl-run1.stderr.txt |
| `go/1.27/client/default/alpine` | A5 | not_tested — harness cannot present a client certificate for this client | pass | Corrected Go mTLS client-key handling converts the ML-DSA-65 client key to seed-only before Go 1.27 reads it; old baseline lacked the conversion and reported not_tested. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152007Z-f7c754/evidence/profile-checks-v2/go-1.27-client-default-alpine/A5/openssl-run1.server.log (CN=pq-index-client; pass); old: index/results/overlays/profile-1.1/step0-baseline/captures/go-1.27-client-default-alpine/v2/A5/openssl-run1.stderr.txt (ML-DSA key seed/expanded rejection) |
| `dotnet/10/client/default/ubuntu2604` | C4 | could_not_test — certificate could not be verified: reference handshake timed out after 40s | fail | Old harness ran `dotnet run` per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the .NET client to Request.dll, completing the classical-fallback handshake and exposing the actual fail result. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-1.1/dotnet-10-client-default-ubuntu2604/c4/C4/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dotnet-10-client-default-ubuntu2604/p11/c4/C4/openssl-run1.stderr.txt (reference handshake timed out after 40s) |
| `dotnet/10/client/default/ubuntu2604` | C6 | could_not_test — certificate could not be verified: reference handshake timed out after 40s | pass | Old harness ran `dotnet run` per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the .NET client to Request.dll, completing the interim-path handshake and exposing the actual pass result. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-1.1/dotnet-10-client-default-ubuntu2604/c6/C6/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dotnet-10-client-default-ubuntu2604/p11/c6/C6/openssl-run1.stderr.txt (reference handshake timed out after 40s) |
| `dart/3.12/client/default/debian` | C4 | could_not_test — certificate could not be verified: reference handshake timed out after 40s | fail | Old harness ran Dart in JIT mode per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the Dart client with `dart compile exe`, completing the classical-fallback handshake and exposing the actual fail result. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-1.1/dart-3.12-client-default-debian/c4/C4/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dart-3.12-client-default-debian/p11/c4/C4/openssl-run1.stderr.txt (reference handshake timed out after 40s) |
| `dart/3.12/client/default/debian` | C6 | could_not_test — certificate could not be verified: reference handshake timed out after 40s | pass | Old harness ran Dart in JIT mode per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the Dart client with `dart compile exe`, completing the interim-path handshake and exposing the actual pass result. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-1.1/dart-3.12-client-default-debian/c6/C6/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dart-3.12-client-default-debian/p11/c6/C6/openssl-run1.stderr.txt (reference handshake timed out after 40s) |

## Result counts per check on the 15-row sample (old vs new)

| Check | Old counts | New counts |
|---|---|---|
| K2 | {"fail": 2, "pass": 13} | {"fail": 2, "pass": 13} |
| K3 | {"not_tested": 13, "pass": 2} | {"not_tested": 13, "pass": 2} |
| A5 | {"could_not_test": 1, "not_tested": 8, "pass": 6} | {"could_not_test": 1, "not_tested": 7, "pass": 7} |
| A6 | {"could_not_test": 1, "fail": 6, "pass": 8} | {"could_not_test": 1, "fail": 6, "pass": 8} |
| A3 | {"fail": 6, "pass": 9} | {"fail": 6, "pass": 9} |
| C4 | {"could_not_test": 2, "fail": 10, "pass": 3} | {"fail": 12, "pass": 3} |
| C6 | {"could_not_test": 2, "pass": 13} | {"pass": 15} |

## 23-cell sources: this pass versus baseline evidence

| Row | From this pass | From baseline evidence | Baseline evidence date | Pass checks |
|---|---:|---:|---|---|
| `node/22/client/default/alpine` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `bun/1.4/client/default/debian` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `java/25/client/default/temurin-jdk` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `go/1.27/client/default/alpine` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `go/1.23/client/default/alpine` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `dotnet/10/client/default/ubuntu2604` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `dart/3.12/client/default/debian` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `openssl/3.5/client/default/alpine` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `rust/0.23/client/default/rustls-test` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `python/3.12/client/default/alpine` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `php/8.4/client/default/alpine` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `ruby/3.4/client/default/alpine` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `perl/5.42/client/default/debian-trixie` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `libressl/4.4/client/default/alpine` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |
| `wolfssl/5.9/client/default/alpine` | 7 | 16 | 2026-12-30 | A3, A5, A6, C4, C6, K2, K3 |

Overall overlay: **882 cells from this pass, 5926 from baseline evidence across 296 rows**.
Row source distribution (pass/base count -> rows): 0/23 -> 170, 7/16 -> 126.

## Consistency gates

{
  "a2_a6": 0,
  "attempt_attribution": 0,
  "evidence_commit": 0,
  "fail_without_capture": 0
}

Full-pass summary recorded failed rows on initial run: curl/8.16/client/default/alpine, deno/2.8/client/default/debian, php/8.4/client/default/debian-cli; all 126 rows are present in final merged evidence after repair runs, and the gates above are evaluated live from the refreshed overlay.

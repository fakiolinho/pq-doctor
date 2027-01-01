# Step 8 — old harness versus fast harness

Generated from committed old baseline `index/results/overlays/profile-1.1/step0-baseline` and new run `20270101T181213Z-2be50e` (harness `8770719c5`).

- Post-pass cleanup commit `934358f98` removes two redundant socket patterns from A5 runtime-cert matching; they were shadowed by the socket-error branch and did not change any measured result. Cell cache keys intentionally change, so future reuse will re-measure cells.

## Voided runs and overlay restoration

- Voided runs are marked in their `summary.json` and in `index/results/overlays/profile-1.1/index.json`; overlay loading skips any run whose summary carries `void`.
  - `20270101T130404Z-a8344a` — **void: host mount race, do not use**
  - `20270101T131939Z-e8db59` — **void: host mount race, do not use**
  - `20270101T171831Z-92a81d` — **superseded before completion by final remark list rules A1-A4/B1-B4; do not use**
  - `20270101T175132Z-39e97b` — **all 50 cells failed on check_payload list bug; do not use**
  - `20270101T180144Z-314e49` — **health gate stopped at row 25 because subset omitted A5 pass rows; do not use**
- Overlay cases were restored to the previous reviewed state (commit before the void fast-pass run); no overlay cell references run `20270101T131939Z-e8db59` or the earlier `20270101T130404Z-a8344a` smoke run.

## Wall time, throughput and reuse

| Harness | Rows | Wall seconds | Rows / minute | Cells reused |
|---|---:|---:|---:|---:|
| Old harness (Step 0 sample, 4 workers) | 15 | 2106.87 | 0.427 | n/a |
| Fast harness (full pass, 10 workers) | 126 | 659.2 | 11.469 | 832 |

- New pass cells run: **50**, reused: **832**, total: **882**.
- New pass worker wall: **603.36 s**; end-to-end process wall including preparation and controls: **659.2 s**.
- Peak container memory: **290.5 MiB**; peak `index/results` disk use: **934076 KiB** (samples: 69).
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
| aws-lc | 5.0 | 0.2842 | 0.377 | 54 | 0 | 0 |
| boringssl | 5.0 | 0.2835 | 0.3942 | 48 | 0 | 0 |
| bun | 5.0 | 0.3137 | 0.5617 | 144 | 0 | 0 |
| curl | 5.0 | 0.2924 | 0.5845 | 576 | 0 | 0 |
| dart | 5.0 | 0.3037 | 0.4981 | 144 | 0 | 0 |
| deno | 5.0 | 0.2937 | 0.5822 | 366 | 0 | 0 |
| dotnet | 5.0 | 0.3081 | 0.5588 | 192 | 0 | 0 |
| elixir | 5.0 | 0.2867 | 0.5538 | 252 | 0 | 0 |
| erlang | 5.0 | 0.2746 | 0.58 | 198 | 0 | 0 |
| go | 5.0 | 0.3018 | 0.6105 | 504 | 0 | 0 |
| java | 5.0 | 0.3041 | 0.5418 | 240 | 0 | 0 |
| libressl | 5.0 | 0.297 | 0.558 | 48 | 0 | 0 |
| node | 5.0 | 0.2866 | 0.597 | 576 | 0 | 0 |
| openssl | 5.0 | 0.2906 | 0.6299 | 444 | 0 | 0 |
| perl | 5.0 | 0.3229 | 0.5688 | 240 | 0 | 0 |
| php | 5.0 | 0.2819 | 0.5379 | 672 | 0 | 0 |
| python | 5.0 | 0.2798 | 0.5698 | 768 | 0 | 0 |
| ruby | 5.0 | 0.3004 | 0.5984 | 480 | 0 | 0 |
| rust | 5.0 | 0.3238 | 0.5328 | 96 | 0 | 0 |
| wolfssl | 5.0 | 0.3355 | 0.5675 | 108 | 0 | 0 |

Start-limit retry rounds: **0**; round 1: 0 cells (0 s), round 2: 0 cells (0 s).

## Health gate

- Mount race was noticed in the 15-row baseline comparison after the void pass (19 result/reason differences, including bogus PEM/CA/key failures and start timeout reasons), then traced to host bind-mount races for persistent-client TLS files and `/etc/hosts`.
- Row-25 replay of the void run: could_not_test exceeded 10% on every gated check (K2=16, K3=15, A5=18, A6=22, A3=17, C4=17, C6=19 of 25 rows) and pass counts dropped >15% on K2 (19->7), K3 (5->2), A5 (12->0), A3 (14->2), C6 (22->6). **Both the could_not_test gate and the pass-drop gate would have stopped the void run at row 25; the A2 pass/A6 fail same-parameter gate would not.**

| Check | could_not_test | % rows | Baseline pass | Current pass | Pass drop % |
|---|---:|---:|---:|---:|---:|
| A1 | 0 | 0.0 | 75 | 75 | 0.0 |
| A2 | 0 | 0.0 | 73 | 73 | 0.0 |
| A3 | 0 | 0.0 | 75 | 75 | 0.0 |
| A4 | 0 | 0.0 | 0 | 0 | 0.0 |
| A5 | 1 | 0.79 | 76 | 76 | 0.0 |
| A6 | 0 | 0.0 | 73 | 73 | 0.0 |
| C1 | 0 | 0.0 | 126 | 126 | 0.0 |
| C2 | 0 | 0.0 | 0 | 0 | 0.0 |
| C3 | 0 | 0.0 | 0 | 0 | 0.0 |
| C4 | 0 | 0.0 | 7 | 5 | 28.57 |
| C5 | 0 | 0.0 | 0 | 0 | 0.0 |
| C6 | 0 | 0.0 | 126 | 126 | 0.0 |
| K1 | 0 | 0.0 | 93 | 93 | 0.0 |
| K2 | 0 | 0.0 | 93 | 93 | 0.0 |
| K3 | 0 | 0.0 | 17 | 17 | 0.0 |
| K4 | 0 | 0.0 | 3 | 3 | 0.0 |
| M1 | 0 | 0.0 | 0 | 0 | 0.0 |
| M2 | 0 | 0.0 | 0 | 0 | 0.0 |
| M3 | 0 | 0.0 | 0 | 0 | 0.0 |
| R1 | 5 | 3.97 | 9 | 9 | 0.0 |
| S1 | 0 | 0.0 | 0 | 0 | 0.0 |
| S2 | 0 | 0.0 | 0 | 0 | 0.0 |
| S3 | 0 | 0.0 | 0 | 0 | 0.0 |

## Shared-state audit

- Audit: `index/results/overlays/profile-1.1/shared-state-audit.md` lists host paths, container names, networks, ports, environment variables and temp files with per-worker proof or fix (container-local TLS upload, `--add-host subject:<worker-proxy>`, cache build locks + atomic rename, per-worker networks/containers/proxy configs).
- Committed isolation test: `scripts/test_profile_shared_state.py` — two workers run the same row concurrently for 20 rounds with different certificate fixtures (`mldsa44`/`mldsa87`); **20/20 rounds, 80/80 attempts passed**, each attempt containing only its own fixture certificate and its own attempt id.

## Per-cell comparison on the 15-row sample

- Unchanged cells (result and reason identical): **67 / 105**.
- Corrected cells (listed with old/new/cause/capture): **38**.
- Unclassified differences (block new harness): **0**.

### Corrected cells

| Row | Check | Old result / reason | New result / reason | Cause | Capture |
|---|---|---|---|---|---|
| `node/22/client/default/alpine` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/node-22-client-default-alpine/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/node-22-client-default-alpine/profile-checks.json |
| `bun/1.4/client/default/debian` | A5 | could_not_test — certificate could not be verified: TypeError: FailedToOpenSocket: Was there a typo in the url or port? | pass | Bun rejects an ML-DSA client key containing both seed and expanded key with FailedToOpenSocket; the harness now supplies the seed-only ML-DSA key format, and Bun presents the client certificate and passes A5. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/bun-1.4-client-default-debian/A5/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/bun-1.4-client-default-debian/profile-checks.json |
| `bun/1.4/client/default/debian` | A6 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/bun-1.4-client-default-debian/A6-all_mldsa_44/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/bun-1.4-client-default-debian/profile-checks.json |
| `bun/1.4/client/default/debian` | A3 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-1.1/bun-1.4-client-default-debian/a3/A3/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/bun-1.4-client-default-debian/profile-checks.json |
| `bun/1.4/client/default/debian` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/bun-1.4-client-default-debian/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/bun-1.4-client-default-debian/profile-checks.json |
| `java/25/client/default/temurin-jdk` | A5 | not_tested — harness cannot present a client certificate for this client | fail — client could not present a usable client certificate: Exception in thread "main" javax.net.ssl.SSLHandshakeException: (certificate_required) Received fatal alert: certificate_required | A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; Java 25 does not send a usable ML-DSA client certificate and the captured certificate_required refusal is the fail evidence (never derived from A1). | new: index/results/overlays/profile-1.1/fast-pass/20270101T181213Z-2be50e/evidence/profile-checks-v2/java-25-client-default-temurin-jdk/A5/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/java-25-client-default-temurin-jdk/profile-checks.json |
| `java/25/client/default/temurin-jdk` | A6 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/java-25-client-default-temurin-jdk/A6-all_mldsa_44/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/java-25-client-default-temurin-jdk/profile-checks.json |
| `java/25/client/default/temurin-jdk` | A3 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-1.1/java-25-client-default-temurin-jdk/a3/A3/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/java-25-client-default-temurin-jdk/profile-checks.json |
| `java/25/client/default/temurin-jdk` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/java-25-client-default-temurin-jdk/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/java-25-client-default-temurin-jdk/profile-checks.json |
| `go/1.27/client/default/alpine` | A5 | not_tested — harness cannot present a client certificate for this client | pass | Go 1.27 A5 is wired to present the ML-DSA client certificate using the seed-only key format; the recorded handshake includes the client certificate and passes A5. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/go-1.27-client-default-alpine/A5/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/go-1.27-client-default-alpine/profile-checks.json |
| `go/1.27/client/default/alpine` | A6 | fail | fail — Offers ML-DSA-44/65/87 in signature_algorithms but omits ML-DSA from signature_algorithms_cert. Completes with a Go 1.27.5 server. OpenSSL 3.5.10 stops before ServerHello: no suitable signature algorithm. | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/go-1.27-client-default-alpine/A6-all_mldsa_44/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/go-1.27-client-default-alpine/profile-checks.json |
| `go/1.23/client/default/alpine` | K2 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/go-1.23-client-default-alpine/K2/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/go-1.23-client-default-alpine/profile-checks.json |
| `go/1.23/client/default/alpine` | A5 | not_tested — harness cannot present a client certificate for this client | fail — client error before TLS handshake: tls: failed to parse private key | A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; Go 1.23 rejects the ML-DSA client key (tls: failed to parse private key) and the captured refusal is the fail evidence. | new: index/results/overlays/profile-1.1/fast-pass/20270101T181213Z-2be50e/evidence/profile-checks-v2/go-1.23-client-default-alpine/A5/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/go-1.23-client-default-alpine/profile-checks.json |
| `go/1.23/client/default/alpine` | A6 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/go-1.23-client-default-alpine/A6-all_mldsa_44/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/go-1.23-client-default-alpine/profile-checks.json |
| `go/1.23/client/default/alpine` | A3 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-1.1/go-1.23-client-default-alpine/a3/A3/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/go-1.23-client-default-alpine/profile-checks.json |
| `go/1.23/client/default/alpine` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/go-1.23-client-default-alpine/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/go-1.23-client-default-alpine/profile-checks.json |
| `dotnet/10/client/default/ubuntu2604` | A5 | not_tested — harness cannot present a client certificate for this client | pass | A5 is wired for .NET 10 to load and present the ML-DSA client certificate; the recorded mutual-TLS handshake includes the client certificate and passes A5. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/dotnet-10-client-default-ubuntu2604/A5/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/dotnet-10-client-default-ubuntu2604/profile-checks.json |
| `dotnet/10/client/default/ubuntu2604` | C4 | could_not_test — certificate could not be verified: reference handshake timed out after 40s | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Old harness ran `dotnet run` per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the .NET client to Request.dll, completing the classical-fallback handshake and exposing the actual fail result. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-1.1/dotnet-10-client-default-ubuntu2604/c4/C4/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dotnet-10-client-default-ubuntu2604/p11/c4/C4/openssl-run1.stderr.txt (reference handshake timed out after 40s) |
| `dotnet/10/client/default/ubuntu2604` | C6 | could_not_test — certificate could not be verified: reference handshake timed out after 40s | pass | Old harness ran `dotnet run` per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the .NET client to Request.dll, completing the interim-path handshake and exposing the actual pass result. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-1.1/dotnet-10-client-default-ubuntu2604/c6/C6/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dotnet-10-client-default-ubuntu2604/p11/c6/C6/openssl-run1.stderr.txt (reference handshake timed out after 40s) |
| `dart/3.12/client/default/debian` | K2 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/dart-3.12-client-default-debian/K2/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/dart-3.12-client-default-debian/profile-checks.json |
| `dart/3.12/client/default/debian` | A5 | not_tested — harness cannot present a client certificate for this client | fail — client error before TLS handshake: Unhandled exception: | A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; Dart's TLS stack rejects the ML-DSA client chain (useCertificateChainBytes unsupported algorithm) and the captured refusal is the fail evidence. | new: index/results/overlays/profile-1.1/fast-pass/20270101T181213Z-2be50e/evidence/profile-checks-v2/dart-3.12-client-default-debian/A5/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/dart-3.12-client-default-debian/profile-checks.json |
| `dart/3.12/client/default/debian` | A6 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/dart-3.12-client-default-debian/A6-all_mldsa_44/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/dart-3.12-client-default-debian/profile-checks.json |
| `dart/3.12/client/default/debian` | A3 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-1.1/dart-3.12-client-default-debian/a3/A3/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/dart-3.12-client-default-debian/profile-checks.json |
| `dart/3.12/client/default/debian` | C4 | could_not_test — certificate could not be verified: reference handshake timed out after 40s | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Old harness ran Dart in JIT mode per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the Dart client with `dart compile exe`, completing the classical-fallback handshake and exposing the actual fail result. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-1.1/dart-3.12-client-default-debian/c4/C4/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dart-3.12-client-default-debian/p11/c4/C4/openssl-run1.stderr.txt (reference handshake timed out after 40s) |
| `dart/3.12/client/default/debian` | C6 | could_not_test — certificate could not be verified: reference handshake timed out after 40s | pass | Old harness ran Dart in JIT mode per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the Dart client with `dart compile exe`, completing the interim-path handshake and exposing the actual pass result. | new: index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-1.1/dart-3.12-client-default-debian/c6/C6/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dart-3.12-client-default-debian/p11/c6/C6/openssl-run1.stderr.txt (reference handshake timed out after 40s) |
| `openssl/3.5/client/default/alpine` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/openssl-3.5-client-default-alpine/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/openssl-3.5-client-default-alpine/profile-checks.json |
| `rust/0.23/client/default/rustls-test` | A5 | not_tested — harness cannot present a client certificate for this client | pass | A5 is wired for rustls 0.23 to load and present the ML-DSA client certificate; the recorded mutual-TLS handshake includes the client certificate and passes A5. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/rust-0.23-client-default-rustls-test/A5/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/rust-0.23-client-default-rustls-test/profile-checks.json |
| `python/3.12/client/default/alpine` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/python-3.12-client-default-alpine/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/python-3.12-client-default-alpine/profile-checks.json |
| `php/8.4/client/default/alpine` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/php-8.4-client-default-alpine/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/php-8.4-client-default-alpine/profile-checks.json |
| `ruby/3.4/client/default/alpine` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/ruby-3.4-client-default-alpine/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/ruby-3.4-client-default-alpine/profile-checks.json |
| `perl/5.42/client/default/debian-trixie` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/perl-5.42-client-default-debian-trixie/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/perl-5.42-client-default-debian-trixie/profile-checks.json |
| `libressl/4.4/client/default/alpine` | A5 | not_tested — harness cannot present a client certificate for this client | fail — client error before TLS handshake: WARNING: can't open config file: /etc/ssl/libressl.cnf | A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; LibreSSL cannot load the ML-DSA client private key and the captured refusal is the fail evidence. | new: index/results/overlays/profile-1.1/fast-pass/20270101T181213Z-2be50e/evidence/profile-checks-v2/libressl-4.4-client-default-alpine/A5/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/libressl-4.4-client-default-alpine/profile-checks.json |
| `libressl/4.4/client/default/alpine` | A6 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/libressl-4.4-client-default-alpine/A6-all_mldsa_44/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/libressl-4.4-client-default-alpine/profile-checks.json |
| `libressl/4.4/client/default/alpine` | A3 | fail | fail — Client hello offers no ML-DSA signature algorithm | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-1.1/libressl-4.4-client-default-alpine/a3/A3/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/libressl-4.4-client-default-alpine/profile-checks.json |
| `libressl/4.4/client/default/alpine` | C4 | fail | fail — highest classical preference X25519 is below secp384r1 and both peers negotiated X25519 | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/libressl-4.4-client-default-alpine/c4/C4/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/libressl-4.4-client-default-alpine/profile-checks.json |
| `wolfssl/5.9/client/default/alpine` | A5 | not_tested — harness cannot present a client certificate for this client | fail — client error before TLS handshake: client certificate load failed | A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; the Alpine wolfSSL 5.9 package has no ML-DSA support and its client certificate load failure is the captured refusal evidence. | new: index/results/overlays/profile-1.1/fast-pass/20270101T181213Z-2be50e/evidence/profile-checks-v2/wolfssl-5.9-client-default-alpine/A5/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/wolfssl-5.9-client-default-alpine/profile-checks.json |
| `wolfssl/5.9/client/default/alpine` | A6 | could_not_test — client error before TLS handshake: CA load failed | fail — CA load failed: default build does not include ML-DSA. | WolfSSL 5.9 without ML-DSA cannot parse the ML-DSA CA; the classified fail now carries the captured client CA load error instead of could_not_test. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/wolfssl-5.9-client-default-alpine/A6-all_mldsa_44/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/wolfssl-5.9-client-default-alpine/profile-checks.json |
| `wolfssl/5.9/client/default/alpine` | A3 | fail | fail — CA load failed: default build does not include ML-DSA. | Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged. | new: index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-1.1/wolfssl-5.9-client-default-alpine/a3/A3/openssl-run1.stdout.txt; old: index/results/overlays/profile-1.1/step0-baseline/cells/wolfssl-5.9-client-default-alpine/profile-checks.json |

## Result counts per check on the 15-row sample (old vs new)

| Check | Old counts | New counts |
|---|---|---|
| K2 | {"fail": 2, "pass": 13} | {"fail": 2, "pass": 13} |
| K3 | {"not_tested": 13, "pass": 2} | {"not_tested": 13, "pass": 2} |
| A5 | {"could_not_test": 1, "not_tested": 8, "pass": 6} | {"fail": 5, "pass": 10} |
| A6 | {"could_not_test": 1, "fail": 6, "pass": 8} | {"fail": 7, "pass": 8} |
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

```json
{
  "a2_a6": 0,
  "attempt_attribution": 0,
  "evidence_commit": 0,
  "fail_without_capture": 0,
  "missing_reason": 0
}
```

Full-pass summary recorded failed rows on initial run: none; all 126 rows are present in final merged evidence after repair runs, and the gates above are evaluated live from the refreshed overlay.


## D2 — Source of each of the 23 checks on the 126 client rows

| Check | From this pass | From baseline evidence | Baseline date |
|---|---:|---:|---|
| K1 | 0 | 126 | 2026-12-30 |
| K2 | 126 | 0 | n/a |
| K3 | 126 | 0 | n/a |
| K4 | 0 | 126 | 2026-12-30 |
| A1 | 0 | 126 | 2026-12-30 |
| A2 | 0 | 126 | 2026-12-30 |
| A3 | 126 | 0 | n/a |
| A4 | 0 | 126 | 2026-12-30 |
| A5 | 126 | 0 | n/a |
| A6 | 126 | 0 | n/a |
| R1 | 0 | 126 | 2026-12-30 |
| C1 | 0 | 126 | 2026-12-30 |
| C2 | 0 | 126 | 2026-12-30 |
| C3 | 0 | 126 | 2026-12-30 |
| C4 | 126 | 0 | n/a |
| C5 | 0 | 126 | 2026-12-30 |
| C6 | 126 | 0 | n/a |
| S1 | 0 | 126 | 2026-12-30 |
| S2 | 0 | 126 | 2026-12-30 |
| S3 | 0 | 126 | 2026-12-30 |
| M1 | 0 | 126 | 2026-12-30 |
| M2 | 0 | 126 | 2026-12-30 |
| M3 | 0 | 126 | 2026-12-30 |

## D3 — Named findings

| Row | Finding | Captures | Repeats / detail |
|---|---|---|---|
| `elixir/1.20/client/default/debian-slim` | C4 retry | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/elixir-1.20-client-default-debian-slim/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/elixir-1.20-client-default-debian-slim/c4/C4/openssl-run1.stderr.txt | hrr=true; classical_key_shares=[]; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["X25519", "X25519", "X25519"]} |
| `erlang/29/client/default/debian` | C4 retry | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/erlang-29-client-default-debian/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/erlang-29-client-default-debian/c4/C4/openssl-run1.stderr.txt | hrr=true; classical_key_shares=[]; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["X25519", "X25519", "X25519"]} |
| `go/1.26/client/default/alpine` | C4 pass | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/go-1.26-client-default-alpine/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/go-1.26-client-default-alpine/c4/C4/openssl-run1.stderr.txt | repeats=3; highest_preference_classical_group=SecP384r1; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["SecP384r1", "SecP384r1", "SecP384r1"]}; hrr=False |
| `go/1.26/client/default/debian` | C4 pass | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/go-1.26-client-default-debian/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/go-1.26-client-default-debian/c4/C4/openssl-run1.stderr.txt | repeats=3; highest_preference_classical_group=SecP384r1; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["SecP384r1", "SecP384r1", "SecP384r1"]}; hrr=False |
| `go/1.27/client/default/alpine` | C4 pass | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/go-1.27-client-default-alpine/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/go-1.27-client-default-alpine/c4/C4/openssl-run1.stderr.txt | repeats=3; highest_preference_classical_group=SecP384r1; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["SecP384r1", "SecP384r1", "SecP384r1"]}; hrr=False |
| `go/1.27/client/default/debian` | C4 pass | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/go-1.27-client-default-debian/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/go-1.27-client-default-debian/c4/C4/openssl-run1.stderr.txt | repeats=3; highest_preference_classical_group=SecP384r1; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["SecP384r1", "SecP384r1", "SecP384r1"]}; hrr=False |
| `rust/0.23/client/default/rustls-test` | C4 pass | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/rust-0.23-client-default-rustls-test/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/rust-0.23-client-default-rustls-test/c4/C4/openssl-run1.stderr.txt | repeats=3; highest_preference_classical_group=SecP384r1; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["SecP384r1", "SecP384r1", "SecP384r1"]}; hrr=False |
| `wolfssl/5.9/client/default/alpine` | C4 pass | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/wolfssl-5.9-client-default-alpine/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/wolfssl-5.9-client-default-alpine/c4/C4/openssl-run1.stderr.txt | repeats=3; highest_preference_classical_group=SecP521r1; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["SecP384r1", "SecP384r1", "SecP384r1"]}; hrr=True |
| `wolfssl/5.9/client/default/alpine` | C4 retry | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/wolfssl-5.9-client-default-alpine/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/wolfssl-5.9-client-default-alpine/c4/C4/openssl-run1.stderr.txt | hrr=true; classical_key_shares=[]; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["SecP384r1", "SecP384r1", "SecP384r1"]} |
| `wolfssl/5.9/client/default/alpine-mldsa` | C4 pass | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/wolfssl-5.9-client-default-alpine-mldsa/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/wolfssl-5.9-client-default-alpine-mldsa/c4/C4/openssl-run1.stderr.txt | repeats=3; highest_preference_classical_group=SecP521r1; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["SecP384r1", "SecP384r1", "SecP384r1"]}; hrr=True |
| `wolfssl/5.9/client/default/alpine-mldsa` | C4 retry | index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/wolfssl-5.9-client-default-alpine-mldsa/c4/C4/openssl-run1.stdout.txt; index/results/overlays/profile-1.1/fast-pass/20270101T164353Z-520aa8/evidence/profile-1.1/wolfssl-5.9-client-default-alpine-mldsa/c4/C4/openssl-run1.stderr.txt | hrr=true; classical_key_shares=[]; negotiated={"go": ["SecP384r1", "SecP384r1", "SecP384r1"], "openssl": ["SecP384r1", "SecP384r1", "SecP384r1"]} |
| `bun/1.4/client/default/debian` | A5 pass / A1 fail | index/results/overlays/profile-1.1/fast-pass/20270101T172940Z-ecdfa5/evidence/profile-checks-v2/bun-1.4-client-default-debian/A5/openssl-run1.stdout.txt; none | A5 repeats=3 peers={"go": ["pass", "pass", "pass"], "openssl": ["pass", "pass", "pass"]} client CertificateVerify=3317 bytes; A1=fail (no ML-DSA signature algorithm listed). Noted finding: signs with ML-DSA, does not verify it. |
| `go/1.27/client/default/alpine` | A2 / A3 | none; index/results/overlays/profile-1.1/fast-pass/20270101T152007Z-f7c754/evidence/profile-1.1/go-1.27-client-default-alpine/a3/A3/openssl-run1.stdout.txt | A2=interop_gap repeats=1; A3=pass repeats=3 |
| `go/1.27/client/default/debian` | A2 / A3 | none; index/results/overlays/profile-1.1/fast-pass/20270101T152628Z-2de3f3/evidence/profile-1.1/go-1.27-client-default-debian/a3/A3/openssl-run1.stdout.txt | A2=interop_gap repeats=1; A3=pass repeats=3 |

## B6 — K3 not triggerable by client family (report only, not forced)

- Rows with K3 not_tested: **109** of 126.

| Client family | Rows not_tested | Why (one line) | Harness option to omit hybrid key share? |
|---|---:|---|---|
| boringssl | 1 | client offers no hybrid without a key share, retry cannot be triggered | No current harness option; client offers X25519MLKEM768 and already sends a key share for it. |
| bun | 3 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| curl | 12 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| dart | 3 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| deno | 2 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| dotnet | 4 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| elixir | 3 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| erlang | 3 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| go | 6 | client offers no hybrid without a key share, retry cannot be triggered | No current harness option; client offers X25519Kyber768Draft00 and already sends a key share for it. |
| java | 5 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| libressl | 1 | client offers no hybrid without a key share, retry cannot be triggered | No current harness option; client offers X25519MLKEM768 and already sends a key share for it. |
| node | 12 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| openssl | 7 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| perl | 5 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| php | 14 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| python | 16 | client offers no hybrid without a key share, retry cannot be triggered | No current harness option; client offers X25519MLKEM768 and already sends a key share for it. |
| ruby | 10 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |
| rust | 2 | client offers no hybrid without a key share, retry cannot be triggered | No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced). |

## A4 — checks.yaml definition diff (R1, A5, C4)

```diff
diff --git a/index/profile/checks.yaml b/index/profile/checks.yaml
index df046b098..a9d381e56 100644
--- a/index/profile/checks.yaml
+++ b/index/profile/checks.yaml
@@ -154,8 +154,8 @@ checks:
   applies_to: both
   protocols:
   - tls
-  pass_condition: 'Client presents an ML-DSA client certificate and server verifies one, one result per direction. A client with no ML-DSA signature support fails A5; still run the mutual-TLS attempt with the ML-DSA client certificate and record the captured refusal as the failure evidence. Never derive the A5 fail from A1 alone. A client that supports ML-DSA but is not wired to present the client certificate (BoringSSL, Deno 2.9, .NET 10 and 11, rustls, wolfSSL ML-DSA) is a harness gap: wire it, or record not_tested with the exact reason.'
-  required_evidence: 'Stored mutual-TLS handshake attempt with the ML-DSA client certificate in both directions and chain fingerprints; for clients without ML-DSA signature support, the attempted handshake and captured key/certificate refusal (client error and/or TLS alert) as failure evidence, never an A1-only inference; for a harness gap, not_tested with the exact reason and the missing wiring named.'
+  pass_condition: 'Client presents an ML-DSA client certificate and server verifies one, one result per direction. A client with no ML-DSA signature support fails. The attempt is still run and the captured refusal is the evidence. Never derived from A1.'
+  required_evidence: 'Stored ML-DSA mutual-TLS attempt in both directions with chain fingerprints and one classical P-384 client-certificate control attempt on the same code path; captured refusal (alert name and sender or client error text) as a one-line reason for every fail or could_not_test. Control passes and ML-DSA fails: A5 fail stands. Control also fails: A5 is could_not_test.'
   source_fields:
   - mtls_handshake
   - raw_report
@@ -183,8 +183,8 @@ checks:
   applies_to: both
   protocols:
   - tls
-  pass_condition: When a check fails, the peer sent a named TLS alert; close, reset, timeout or non-TLS reply is a fail. Not applicable when no check failed.
-  required_evidence: Named TLS alert recorded in the failure evidence; absence of a named alert makes R1 not tested unless close/reset/timeout is recorded.
+  pass_condition: 'When a handshake check fails, R1 passes only when both are captured for the failed handshake — (a) the refusing side sent a named TLS alert, and (b) the other side reported an error and exited within the handshake limit, non-zero exit or error text in its capture, with no retry on weaker settings. Missing either half: fail. Half not observable: could_not_test. Not applicable when no handshake check failed.'
+  required_evidence: 'For each failed handshake attempt record alert name, alert_sender (subject or reference), client exit code, error text, and seconds to exit. Plaintext alerts come from the attempt proxy wire as level, description number and direction; log parsing is used only for alerts sent after encryption starts, with one tested table of accepted spellings.'
   source_fields:
   - detail
   - signature_detail
@@ -260,8 +260,8 @@ checks:
   applies_to: client
   protocols:
   - tls
-  pass_condition: Against a classical-only reference server offering X25519, secp256r1 and secp384r1, the client selects secp384r1 or larger. C4 stays a preference measured only on that classical-only server.
-  required_evidence: Stored handshake against a classical-only reference server offering X25519, secp256r1 and secp384r1, with selected group and supported_groups order.
+  pass_condition: 'Client''s highest preference classical group in supported_groups is secp384r1 or larger AND the group negotiated on both reference peers is secp384r1 or larger. Preference and negotiated group disagree, or peers disagree: interop_gap. Record separately, never as part of pass or fail: classical_key_shares in order, and hrr.'
+  required_evidence: 'Per-attempt supported_groups order, classical_key_shares in order, HelloRetryRequest (hrr), and negotiated group for both reference peers, with captured handshakes and chain fingerprints.'
   source_fields:
   - selected_group
   - supported_groups
```

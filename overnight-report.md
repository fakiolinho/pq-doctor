# Profile 1.1 overnight run — morning report

Generated: 2027-01-01T06:00:50Z. Provisional overlay only; frozen snapshot 1.1.7 and `index/results/latest.json` were not edited.

## Queue results

- Q1 computed checks: `index/results/overlays/profile-1.1/` covers **296** rows with all 23 cells.
- Q2 K2/K3/A5/A6: **117** staged structured v2 profile-check measurements.
- Q3/Q4 A3 on P-384 CA, C4, C6: **134** staged profile 1.1 measurement files.
- Q5 no-cert server runs: **22** product files; generated default certificate: **0**
- Q6 public endpoints: **40** endpoints probed into `endpoints.json`.

## Provisional check results

| Check | pass | fail | deprecated | not_in_nist_catalog | not_tested | could_not_test | interop_gap | not_applicable |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| K1 | 201 | 90 | 0 | 0 | 0 | 0 | 0 | 5 |
| K2 | 62 | 55 | 0 | 0 | 165 | 0 | 0 | 14 |
| K3 | 3 | 114 | 0 | 0 | 165 | 0 | 0 | 14 |
| K4 | 5 | 5 | 0 | 0 | 280 | 0 | 0 | 6 |
| A1 | 75 | 51 | 0 | 0 | 0 | 0 | 0 | 170 |
| A2 | 73 | 51 | 0 | 0 | 0 | 0 | 2 | 170 |
| A3 | 66 | 60 | 0 | 0 | 0 | 0 | 0 | 170 |
| A4 | 96 | 60 | 0 | 0 | 0 | 0 | 0 | 140 |
| A5 | 3 | 114 | 0 | 0 | 165 | 0 | 0 | 14 |
| A6 | 56 | 61 | 0 | 0 | 165 | 0 | 0 | 14 |
| R1 | 136 | 8 | 0 | 0 | 62 | 0 | 0 | 90 |
| C1 | 228 | 0 | 10 | 42 | 11 | 0 | 0 | 5 |
| C2 | 29 | 0 | 0 | 0 | 135 | 0 | 0 | 132 |
| C3 | 29 | 0 | 0 | 0 | 127 | 0 | 0 | 140 |
| C4 | 7 | 116 | 0 | 0 | 3 | 0 | 0 | 170 |
| C5 | 157 | 122 | 0 | 0 | 12 | 0 | 0 | 5 |
| C6 | 108 | 15 | 0 | 0 | 3 | 0 | 0 | 170 |
| S1 | 1 | 7 | 0 | 0 | 0 | 0 | 0 | 288 |
| S2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 296 |
| S3 | 1 | 6 | 0 | 0 | 0 | 1 | 0 | 288 |
| M1 | 0 | 0 | 0 | 0 | 126 | 0 | 0 | 170 |
| M2 | 0 | 0 | 0 | 0 | 156 | 0 | 0 | 140 |
| M3 | 0 | 0 | 0 | 0 | 126 | 0 | 0 | 170 |

## Open items and limits

- Published rows remain profile 1.0; no row was relabelled to profile 1.1 and no data release was made.
- M1–M3 remain `not_tested` where applicable (`measurable_now: false`).
- A product-default no-cert run can capture a generated certificate but not always a full handshake signature; such C2/C3 cells stay `not_tested` with the missing evidence reason.
- SSH S2 has no client rows in the current index; S1/S3 are measured against existing SSH server rows where possible.
- Site copy and generated profile pages were not rebuilt during the overnight run.

## Footer

- Base commit before this report commit: `a9100d43`
- Tests: `Ran 134 tests in 52.562s` — status: **OK**
- Rows at profile 1.1: **0 / 296**
- Open: owner review of the provisional overlay and any further data-release work; profile 1.1 sites/copy and full row relabelling remain pending.

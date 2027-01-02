# Track 3 — Server-role harness

- Status: complete — 5-row smoke gate run `20270102T165225Z-b25b06`.
- Branch: `design/server-role-harness`.
- Harness commit: `b6dbb828d`.
- Run tree: `index/results/overlays/profile-1.1/server-role/20270102T165225Z-b25b06/`.
- Case files: `index/results/overlays/profile-1.1/server-role/20270102T165225Z-b25b06/cases/*.json`.
- Summary: `index/results/overlays/profile-1.1/server-role/20270102T165225Z-b25b06/summary.json`.
- Controls: `index/results/overlays/profile-1.1/server-role/20270102T165225Z-b25b06/controls/controls.json`.
- Level rule: profile 1.2 (`index_profile.compute_profile_levels`); K4 reported separately as `higher_parameter_sets`.
- As of: `2027-01-02`; NIST catalog: `0.1.0`.

## Smoke rows

| Row | Protocol | Certificate origin | Level 1 | Level 2 | K4 (higher_parameter_sets) |
|---|---|---|---|---|---|
| `nginx/1.31/server/default/debian` | tls | harness | incomplete | not_evaluated | not_tested |
| `apache-httpd/2.4/server/default/debian` | tls | harness | incomplete | not_evaluated | not_tested |
| `haproxy/3.5/server/default/debian` | tls | harness | incomplete | not_evaluated | not_tested |
| `postgresql/19/server/default/debian` | tls | harness | fail | not_evaluated | not_tested |
| `openssh/10/server/default/alpine-test` | ssh | product_default | pass | incomplete | not_tested |

## Per-check result counts (5 rows)

| Check | Counts |
|---|---|
| K1 | {"fail": 1, "pass": 4} |
| K2 | {"fail": 1, "not_applicable": 1, "pass": 3} |
| K3 | {"fail": 1, "not_applicable": 1, "not_tested": 3} |
| K4 | {"not_tested": 5} |
| A1 | {"not_applicable": 5} |
| A2 | {"not_applicable": 5} |
| A3 | {"not_applicable": 5} |
| A4 | {"not_applicable": 1, "pass": 4} |
| A5 | {"not_applicable": 1, "pass": 4} |
| A6 | {"not_applicable": 1, "pass": 4} |
| R1 | {"not_applicable": 4, "pass": 1} |
| C1 | {"not_in_nist_catalog": 1, "pass": 4} |
| C2 | {"deprecated": 1, "not_tested": 4} |
| C3 | {"not_applicable": 1, "not_tested": 4} |
| C4 | {"not_applicable": 5} |
| C5 | {"pass": 5} |
| C6 | {"not_applicable": 5} |
| S1 | {"not_applicable": 4, "pass": 1} |
| S2 | {"not_applicable": 5} |
| S3 | {"not_applicable": 4, "pass": 1} |
| M1 | {"not_applicable": 5} |
| M2 | {"not_applicable": 1, "not_tested": 4} |
| M3 | {"not_applicable": 5} |

Total cells: 115; every row carries all 23 profile 1.1 cells.

## Gates and controls

```json
{
  "consistency_gates": {
    "attempt_attribution": 0,
    "cells": 0,
    "certificate_origin": 0,
    "evidence_or_source": 0,
    "fail_without_capture": 0,
    "missing_reason": 0,
    "not_derived": 0,
    "values": 0
  },
  "controls_checks": {
    "A1": true,
    "A2": true,
    "A3": true,
    "A4": true,
    "A5": true,
    "A6": true,
    "C1": true,
    "C2": true,
    "C3": true,
    "C4": true,
    "C5": true,
    "C6": true,
    "K1": true,
    "K2": true,
    "K3": true,
    "K4": true,
    "M1": true,
    "M2": true,
    "M3": true,
    "R1": true,
    "S1": true,
    "S2": true,
    "S3": true
  },
  "controls_passed": true,
  "dirty_tree_guard": true,
  "health_gate_passed": true
}
```

## Fail capture files

Fail cells point at per-attempt captures under the run id (client trace/keylog/stdout/stderr, proxy wire log, subject server log) written once for this run.

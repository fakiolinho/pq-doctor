# Track 3 — Server-role harness

- Status: complete — 5-row smoke gate run `20270102T170819Z-3382b0`.
- Branch: `design/server-role-harness`.
- Harness commit: `bed94121a`.
- Run tree: `index/results/overlays/profile-1.1/server-role/20270102T170819Z-3382b0/`.
- Case files: `index/results/overlays/profile-1.1/server-role/20270102T170819Z-3382b0/cases/*.json`.
- Summary: `index/results/overlays/profile-1.1/server-role/20270102T170819Z-3382b0/summary.json`.
- Controls: `index/results/overlays/profile-1.1/server-role/20270102T170819Z-3382b0/controls/controls.json`.
- Level rule: profile 1.2 (`index_profile.compute_profile_levels`); K4 reported separately as `higher_parameter_sets`.
- As of: `2027-01-02`; NIST catalog: `0.1.0`.

## Smoke rows

| Row | Protocol | Certificate origin | Level 1 | Level 2 | K4 (higher_parameter_sets) |
|---|---|---|---|---|---|
| `caddy/2.11/server/default/alpine` | tls | harness | incomplete | not_evaluated | not_tested |
| `traefik/3.8/server/default/alpine` | tls | harness | incomplete | not_evaluated | pass |
| `envoy/1.40/server/default/ubuntu2204` | tls | harness | incomplete | not_evaluated | not_tested |
| `tomcat/11.0/server/default/temurin-noble` | tls | harness | fail | not_evaluated | pass |
| `openlitespeed/1.9.6/server/default/lsphp84` | tls | harness | incomplete | not_evaluated | not_tested |

## Per-check result counts (5 rows)

| Check | Counts |
|---|---|
| K1 | {"pass": 5} |
| K2 | {"pass": 5} |
| K3 | {"fail": 1, "not_tested": 4} |
| K4 | {"not_tested": 3, "pass": 2} |
| A1 | {"not_applicable": 5} |
| A2 | {"not_applicable": 5} |
| A3 | {"not_applicable": 5} |
| A4 | {"fail": 2, "pass": 3} |
| A5 | {"fail": 3, "pass": 2} |
| A6 | {"fail": 2, "pass": 3} |
| R1 | {"fail": 1, "not_applicable": 2, "pass": 2} |
| C1 | {"pass": 5} |
| C2 | {"not_tested": 5} |
| C3 | {"not_tested": 5} |
| C4 | {"not_applicable": 5} |
| C5 | {"pass": 5} |
| C6 | {"not_applicable": 5} |
| S1 | {"not_applicable": 5} |
| S2 | {"not_applicable": 5} |
| S3 | {"not_applicable": 5} |
| M1 | {"not_applicable": 5} |
| M2 | {"not_tested": 5} |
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
    "key_log_files": 0,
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

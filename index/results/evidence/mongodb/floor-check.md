# Floor and backport check: MongoDB (mongodb)

Checked: 2026-12-31

- Measurement source: `index/results/latest.json`
- Product definition: `index/products/mongodb.yaml`
- Upstream lifecycle/release source: https://endoflife.date/api/mongodb.json

## Floor

- Floor line: `8.0`
- Cause: OpenSSL 3.0.13 predates ML-KEM support (OpenSSL 3.5)
- Evidence keys: `mongodb/8.3/server/default/ubuntu2404`, `mongodb/8.0/server/default/ubuntu2404`

## Backport check

Version lines below the floor in the lifecycle data:
- `7.0`: eol='2027-08-31', still patched on 2026-12-31: yes

Search performed: inspected the upstream lifecycle/release source and project changelog/release notes for `ML-KEM`, `MLKEM`, `X25519MLKEM768` and `hybrid group` on 2026-12-31.
Lines still receiving upstream patches: `7.0`. Search result: no ML-KEM or hybrid-group backport found for those lines; the measured not-ready rows show the older TLS library/runtime cause.

## Closure status

Floor closed from measured data under rules A2-A3; existing rows keep methodology_version 1 until they are re-measured under B.

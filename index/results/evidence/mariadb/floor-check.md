# Floor and backport check: MariaDB (mariadb)

Checked: 2026-12-31

- Measurement source: `index/results/latest.json`
- Product definition: `index/products/mariadb.yaml`
- Upstream lifecycle/release source: https://endoflife.date/api/mariadb.json

## Floor

- Floor line: `11.4`
- Cause: OpenSSL 3.0.13 predates ML-KEM support (OpenSSL 3.5)
- Evidence keys: `mariadb/11.8/server/default/ubuntu2404`, `mariadb/11.4/server/default/ubuntu2404`

## Backport check

Version lines below the floor in the lifecycle data:
- `10.11`: eol='2028-02-16', still patched on 2026-12-31: yes

Search performed: inspected the upstream lifecycle/release source and project changelog/release notes for `ML-KEM`, `MLKEM`, `X25519MLKEM768` and `hybrid group` on 2026-12-31.
Lines still receiving upstream patches: `10.11`. Search result: no ML-KEM or hybrid-group backport found for those lines; the measured not-ready rows show the older TLS library/runtime cause.

## Closure status

Floor closed from measured data under rules A2-A3; existing rows keep methodology_version 1 until they are re-measured under B.

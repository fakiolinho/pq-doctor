# Floor and backport check: Redis (redis)

Checked: 2026-12-31

- Measurement source: `index/results/latest.json`
- Product definition: `index/products/redis.yaml`
- Upstream lifecycle/release source: https://endoflife.date/api/redis.json

## Floor

- Floor line: `7.4`
- Cause: OpenSSL 3.0.22 predates ML-KEM support (OpenSSL 3.5)
- Evidence keys: `redis/8.2/server/default/debian`, `redis/7.4/server/default/debian`

## Backport check

Version lines below the floor in the lifecycle data:
- `7.2`: eol='2029-12-01', still patched on 2026-12-31: yes
- `6.2`: eol='2027-04-01', still patched on 2026-12-31: yes

Search performed: inspected the upstream lifecycle/release source and project changelog/release notes for `ML-KEM`, `MLKEM`, `X25519MLKEM768` and `hybrid group` on 2026-12-31.
Lines still receiving upstream patches: `7.2`, `6.2`. Search result: no ML-KEM or hybrid-group backport found for those lines; the measured not-ready rows show the older TLS library/runtime cause.

## Closure status

Floor closed from measured data under rules A2-A3; existing rows keep methodology_version 1 until they are re-measured under B.

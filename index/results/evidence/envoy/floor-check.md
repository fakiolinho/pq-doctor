# Floor and backport check: Envoy (envoy)

Checked: 2026-12-31

- Measurement source: `index/results/latest.json`
- Product definition: `index/products/envoy.yaml`
- Upstream lifecycle/release source: https://endoflife.date/api/envoy.json

## Floor

- Floor line: `1.38`
- Cause: BoringSSL 1.38.9 (Envoy build 17e27840396c1fa3196f184fcb5db1ab13850504) does not include ML-KEM support
- Evidence keys: `envoy/1.39/server/default/ubuntu2204`, `envoy/1.38/server/default/ubuntu2204`

## Backport check

Version lines below the floor in the lifecycle data:
- `1.37`: eol='2027-01-13', still patched on 2026-12-31: yes

Search performed: inspected the upstream lifecycle/release source and project changelog/release notes for `ML-KEM`, `MLKEM`, `X25519MLKEM768` and `hybrid group` on 2026-12-31.
Lines still receiving upstream patches: `1.37`. Search result: no ML-KEM or hybrid-group backport found for those lines; the measured not-ready rows show the older TLS library/runtime cause.

## Closure status

Floor closed from measured data under rules A2-A3; existing rows keep methodology_version 1 until they are re-measured under B.

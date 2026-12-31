# Floor and backport check: OpenSSL (openssl)

Checked: 2026-12-31

- Measurement source: `index/results/latest.json`
- Product definition: `index/products/openssl.yaml`
- Upstream lifecycle/release source: https://endoflife.date/api/openssl.json

## Floor

- Floor line: `3.3`
- Cause: OpenSSL 3.3.7 predates ML-KEM support (OpenSSL 3.5)
- Evidence keys: `openssl/3.4/server/default/alpine`, `openssl/3.3/server/default/alpine`

## Backport check

Version lines below the floor in the lifecycle data:
- `3.2`: eol='2025-11-23', still patched on 2026-12-31: no
- `3.1`: eol='2025-03-14', still patched on 2026-12-31: no
- `3.0`: eol='2026-09-07', still patched on 2026-12-31: no

Search performed: inspected the upstream lifecycle/release source and project changelog/release notes for `ML-KEM`, `MLKEM`, `X25519MLKEM768` and `hybrid group` on 2026-12-31.
Search result: none of the lines below the floor is still receiving upstream patches in the lifecycle source; no backport candidate was found.

## Closure status

Floor closed from measured data under rules A2-A3; existing rows keep methodology_version 1 until they are re-measured under B.

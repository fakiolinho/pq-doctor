# Floor and backport check: Ubuntu (ubuntu)

Checked: 2026-12-31

- Measurement source: `index/results/latest.json`
- Product definition: `index/products/ubuntu.yaml`
- Upstream lifecycle/release source: https://endoflife.date/api/ubuntu.json

## Floor

- Floor line: `22.04`
- Cause: OpenSSL 3.0.2 predates ML-KEM support (OpenSSL 3.5)
- Evidence keys: `ubuntu/24.04/server/default/test-image`, `ubuntu/22.04/server/default/test-image`

## Backport check

No version lines below the floor are listed in the upstream lifecycle data for this product.

## Closure status

Floor closed from measured data under rules A2-A3; existing rows keep methodology_version 1 until they are re-measured under B.

# Floor and backport check: PHP (php)

Checked: 2026-12-31

- Measurement source: `index/results/latest.json`
- Product definition: `index/products/php.yaml`
- Upstream lifecycle/release source: https://endoflife.date/api/php.json

## Floor

- Floor line: `8.0`
- Cause: OpenSSL 1.1.1w predates ML-KEM support (OpenSSL 3.5)
- Evidence keys: `php/8.1/client/default/alpine`, `php/8.0/client/default/alpine`

## Backport check

No version lines below the floor are listed in the upstream lifecycle data for this product.

## Closure status

Floor closed from measured data under rules A2-A3; existing rows keep methodology_version 1 until they are re-measured under B.

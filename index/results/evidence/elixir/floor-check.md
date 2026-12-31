# Floor and backport check: Elixir (elixir)

Checked: 2026-12-31

- Measurement source: `index/results/latest.json`
- Product definition: `index/products/elixir.yaml`
- Upstream lifecycle/release source: https://endoflife.date/api/elixir.json

## Floor

- Floor line: `1.16`
- Cause: OpenSSL 3.0.22 (OTP 26) predates ML-KEM support (OpenSSL 3.5)
- Evidence keys: `elixir/1.17/client/default/debian-slim`, `elixir/1.16/client/default/debian-slim`

## Backport check

No version lines below the floor are listed in the upstream lifecycle data for this product.

## Closure status

Floor closed from measured data under rules A2-A3; existing rows keep methodology_version 1 until they are re-measured under B.

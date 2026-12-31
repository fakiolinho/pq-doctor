# Floor and backport check: Java (OpenJDK) (java)

Checked: 2026-12-31

- Measurement source: `index/results/latest.json`
- Product definition: `index/products/java.yaml`
- Upstream lifecycle/release source: https://endoflife.date/api/java.json

## Floor

- Floor line: `17`
- Cause: SunJSSE 17.0.21.1 does not include ML-KEM support (JDK 527 hybrid key exchange)
- Evidence keys: `java/21/client/default/temurin-jdk`, `java/17/client/default/temurin-jdk`

## Backport check

No version lines below the floor are listed in the upstream lifecycle data for this product.

## Closure status

Floor closed from measured data under rules A2-A3; existing rows keep methodology_version 1 until they are re-measured under B.

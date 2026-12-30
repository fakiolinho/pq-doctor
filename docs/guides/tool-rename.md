# Tool rename assessment

The public product name is already **Post-Quantum Index** everywhere on the site; the measurement
CLI remains **`pq-doctor`**. A full CLI/package rename (`pq-doctor` to another name) is a breaking
change with wide blast radius and is intentionally not executed as part of the index roadmap
without an explicit product decision.

## What a rename would touch

- Binary name, crates/release assets, GitHub Action, Helm chart, Krew plugin, Docker extension,
  completions and man pages.
- Package names (`pq-doctor` on crates.io, PyPI/npm query packages, Homebrew tap, Debian/RPM
  packaging) and every install command.
- Documentation URLs, JSON schema `tool` field, report signatures/pack formats, push protocol,
  and existing users' scripts and saved reports.
- The Post-Quantum Index attribution string (`Post-Quantum Index, pq-doctor and HelloWorld PC`),
  site copy, methodology and the data licence attribution.

## Current position

- Keep **Post-Quantum Index** as the public site/data product name; keep `pq-doctor` for the
  measuring tool.
- Avoid a second public CLI name for index queries: `pq-doctor index` now queries the published
  dataset, and `/data/v1/index.json`, the embed and the `postquantumindex-data` package sources use
  the product name.
- If a rename is chosen later, stage it as aliases first (new binary name forwarding to the old
  one, dual-published packages, schema `tool` accepting both names) before removing the old name.

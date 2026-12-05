## Before you open this

- [ ] There's an issue for this change, or it's small enough not to need one: Fixes #
- [ ] I read [CONTRIBUTING.md](https://github.com/fakiolinho/pq-doctor/blob/main/CONTRIBUTING.md).

## What this changes

<!-- One or two sentences: what changes for someone using pq-doctor, and why. -->

## Type of change

- [ ] New check or probe
- [ ] Fix to a verdict
- [ ] Fix plan (`heal`) change
- [ ] Coverage guide update (with a source link)
- [ ] Other bug fix or feature
- [ ] Documentation, packaging, build, CI or tooling

## Verdict checklist

<!-- For checks, probes and heal. Tick what applies; say why if something doesn't. -->

- [ ] No path to a false post-quantum: when unsure, the row is unknown.
- [ ] Tested in both directions: a case that reports PQ and one that doesn't.
- [ ] Still read-only: no authentication, no application data, no config changes, no new RBAC.
- [ ] Any new outside contact has an off switch and is documented in the README's Safety section.
- [ ] A new check id has an entry in the [findings glossary](../docs/reference/findings.md) and a `heal` remedy.

## Docs

- [ ] User-visible changes are in `CHANGELOG.md` under Unreleased.
- [ ] Docs and README are updated, and `mkdocs build --strict` passes (if docs changed).

## How it was tested

- [ ] `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
- [ ] Linux e2e (`e2e/Dockerfile.*`) if host checks changed
- [ ] `./e2e/k8s.sh` if Kubernetes mode changed
- [ ] Run against a real target (say which below)

<!-- What you ran by hand, and what it printed. -->

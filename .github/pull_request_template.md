## What this changes

<!-- One or two sentences: what changes for someone using pq-doctor, and why. Link the issue if there is one (Fixes #123). -->

## Type of change

- [ ] New check or probe
- [ ] Fix to a verdict
- [ ] Coverage guide update (with a source link)
- [ ] Other bug fix or feature
- [ ] Documentation, build, CI or tooling

## Verdict checklist

- [ ] No path to a false post-quantum: when unsure, the row is unknown.
- [ ] Tested in both directions: a case that reports PQ and one that doesn't.
- [ ] Still read-only: no authentication, no application data, no config changes, no new RBAC.
- [ ] Any new outside contact has an off switch and is documented in the README's Safety section.

## How it was tested

- [ ] `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
- [ ] Linux e2e (`e2e/Dockerfile.debian`) if host checks changed
- [ ] `./e2e/k8s.sh` if Kubernetes mode changed
- [ ] Run against a real target (say which)

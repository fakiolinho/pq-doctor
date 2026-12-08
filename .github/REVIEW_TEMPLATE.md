# Review comment template

GitHub does not auto-fill review comments. Copy the summary below into the
review, or save it as a [saved reply](https://docs.github.com/en/get-started/writing-on-github/working-with-saved-replies).
For inline comments, start with one of the labels.

## Review summary

**Verdict:** approve / request changes / comment

**Type:** new check or probe / verdict fix / heal / coverage guide / bug fix or feature / docs, packaging, build, CI

**Checked**

- [ ] No path to a false post-quantum: when unsure, the row is unknown.
- [ ] Tested in both directions: a case that reports PQ and one that doesn't.
- [ ] Still read-only: no authentication, no application data, no config changes, no new RBAC.
- [ ] Any new outside contact has an off switch and is documented in the README's Safety section.
- [ ] A new check id has a findings glossary entry and a `heal` remedy.
- [ ] No secrets, private keys or AI co-author trailers.
- [ ] `cargo fmt --check`, clippy `-D warnings`, `cargo test`, and `mkdocs build --strict` if docs changed.
- [ ] `CHANGELOG.md` and docs updated.
- [ ] No speculative abstractions or crate restructuring.

**Blocking**

- ...

**Non-blocking**

- ...

**Tested**

- ...

## Inline labels

- `blocking:` must be fixed before merge.
- `security:` privilege, secret, outside contact or read-only boundary issue.
- `question:` I need to understand this before deciding.
- `suggestion:` I would prefer this, but it does not block.
- `nit:` style or wording only.
- `praise:` something worth keeping.

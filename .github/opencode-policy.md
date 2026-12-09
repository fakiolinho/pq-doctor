# OpenCode policy

## Review

- No false post-quantum claims: every verdict needs evidence, and inferred
  rows say so.
- Tests in both directions (PQ, not PQ, unknown) for behaviour changes.
- Read-only by default; no network unless `--online` is explicit.
- A check, output or JSON change updates the findings glossary, JSON schema,
  `heal` and docs together.
- No speculative abstractions.

## Fix

- Follow the existing patterns in the touched files.
- Keep the smallest change that addresses the comment.
- Run `scripts/opencode-gate.sh` before committing.
- Do not edit `.github/workflows/**`.

## Skip

- `target/`
- `site/`
- generated lockfiles unless the change requires them

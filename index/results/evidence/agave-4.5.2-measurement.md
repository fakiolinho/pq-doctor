# Agave 4.5.2 signing measurement (2026-12-29)

The retired Solana Labs CLI 1.18 row was replaced with the current Agave release from Anza.
Agave v4.5.2 was published on 2026-12-22 and is the latest stable release checked on 2026-12-29.

- Release: `https://github.com/anza-xyz/agave/releases/tag/v4.5.2`
- Release commit in `solana --version`: `cc3309b5`
- Official tarball: `https://github.com/anza-xyz/agave/releases/download/v4.5.2/solana-release-x86_64-unknown-linux-gnu.tar.bz2`
- Tarball SHA-256: `57705a1dc97306cdf5c43026c0b4baaa99c3b4601fc07c40dd42abc0f38a3933`
- Fixture: `index/harness/signing/agave/Dockerfile.4.5.2`
- Base image: `ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09`
- Built fixture image ID (CI native amd64): `sha256:33bf58782e1ecee66a2ba99983e14dc4944f2bf0b28a7d9610a433f5180271ce`
- Tool: pq-doctor 0.64.0 Linux x86_64 release binary, SHA-256 `c2989383b0067812ad1a50924e5f624aeed7a7c59b32b92d670cea91db007827` (verified against the release `SHA256SUMS`)
- Command: `pq-doctor blockchain --probe solana --json` inside the fixture with `--network none`
- CI run: `https://github.com/fakiolinho/pq-doctor/actions/runs/52597350641` (pq-doctor 0.64.0, tested 2026-12-29T19:33:00Z)
- Raw report: `index/results/raw/2026-12-29/solana-4.5-server-default-agave.json` (SHA-256 `79627760a8506b541cc6c4082e8e95830bbc9271049a7a5afd7829049754f6b8`)
- Case key: `solana/4.5/server/default/agave`
- Result: test message signed with Ed25519 (classical); not PQ ready

The Agave release ships an x86_64 binary only, so the Dockerfile builds with
`--platform=linux/amd64`. The row was first measured locally under Docker emulation on arm64, then
rerun in the full index CI run on the pinned base digest and tarball hash; CI is the recorded result
and supplies the CI run link.

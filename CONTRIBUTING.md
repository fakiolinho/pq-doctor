# Contributing to pq-doctor

Thanks for helping. People use pq-doctor to decide whether their traffic is protected against harvest-now-decrypt-later, so a wrong post-quantum is worse than no tool at all. That shapes how we work: every verdict is backed by evidence, every check is tested in both directions, and anything uncertain says so.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to help

- **Report a wrong verdict** with the command, the target or a minimal server config, and `--json` output.
- **Report a security problem privately.** A false post-quantum, leaked credentials, or crafted input that crashes the tool all count. See [SECURITY.md](SECURITY.md). Please don't open a public issue for these.
- **Add a check** for a layer you run: a database, broker, PBX, runtime or tunnel. [docs/concepts/coverage.md](docs/concepts/coverage.md) lists what's missing (rows marked "n/a").
- **Keep the coverage guide honest.** The ecosystem moves monthly. Corrections with a link to a primary source are very welcome.
- **Improve the docs.** If something confused you, it will confuse the next person.
- **Propose a feature** in an issue before writing a large change.

Every issue starts from a form ([new issue](https://github.com/fakiolinho/pq-doctor/issues/new/choose)): **Wrong verdict**, **Bug**, **Fix plan (heal)**, **New check** or **Feature request**. Each one asks the same few questions first (searched existing issues, on the latest release) and then the version, OS and install method, so we can reproduce it without a round trip.

## Set up

You need Rust (stable, 1.89+) and a C compiler (for `aws-lc-rs`). Docker is optional, for the end-to-end checks.

```bash
git clone https://github.com/fakiolinho/pq-doctor && cd pq-doctor
```

```bash
cargo build
```

## The checks

These are the checks CI runs on every pull request. Run them locally before you push.

| Check | Command |
|---|---|
| Format | `cargo fmt --check` |
| Lint | `cargo clippy --all-targets -- -D warnings` |
| Tests | `cargo test --locked` |
| Linux e2e (nginx, sshd, PHP, PostgreSQL) | `docker build -f e2e/Dockerfile.debian -t pq-doctor-e2e . && docker run --rm pq-doctor-e2e` |
| Linux e2e, old server + `heal` (Ubuntu 24.04) | `docker build -f e2e/Dockerfile.ubuntu2404 -t pq-doctor-e2e-2404 . && docker run --rm pq-doctor-e2e-2404` |
| Kubernetes e2e (needs minikube) | `./e2e/k8s.sh` |
| Docs | `uvx --with-requirements docs/requirements.txt mkdocs build --strict` |
| CBOM schema | see the `cbom` job in `.github/workflows/ci.yml` (`scripts/validate_cbom.py`) |
| Package | `cargo publish --dry-run` |

To preview the docs site while you edit: `uvx --with-requirements docs/requirements.txt mkdocs serve`.

The unit tests include real TLS handshakes against local rustls servers: one that offers ML-KEM and one that doesn't. No network access is needed.

## How the code is organised

| Path | What it is |
|---|---|
| `src/main.rs` | The CLI: commands, flags, output and exit codes |
| `src/report.rs` | Findings, statuses and the table renderer |
| `src/tls.rs` | TLS probes (PQ-only and mixed handshakes, PostgreSQL SSLRequest, SMTP STARTTLS) |
| `src/ssh.rs` | SSH probe (reads the server's KEXINIT) |
| `src/host.rs` | The host audit: local ports, config dumps, runtimes, tunnels |
| `src/target.rs` | Probe targets, port-to-protocol guessing, parallel probing |
| `src/cert.rs` | Certificate parsing for the inventory |
| `src/cbom.rs` | CycloneDX 1.6 CBOM output |
| `src/telephony.rs` | Asterisk, FreeSWITCH and Kamailio config checks |
| `src/docker.rs` | `pq-doctor docker`: copies a static binary into containers, runs the audit, cleans up |
| `src/ui.rs` | Terminal output: rows, colors, wrapping |
| `src/heal.rs` | Remedies: OS detection and the fix plan for each check |
| `src/k8s.rs` | Kubernetes discovery and the minimal API client |
| `src/logs.rs` | Access-log analysis (`$ssl_curve`) |
| `src/version.rs` | Parsing TLS library versions from command output |
| `e2e/` | Docker and minikube end-to-end runs |
| `deploy/k8s/` | RBAC and CronJob manifests |
| `docs/`, `mkdocs.yml` | The documentation site (MkDocs Material, deployed to GitHub Pages) |

## Rules for changes

1. **Evidence over inference.** Prefer a real handshake or request to a version check. When a row is inferred, its detail says "inferred".
2. **Never a false green.** When pq-doctor can't tell, the row is unknown, not PQ ready. A connection failure is never reported as not PQ ready or PQ ready.
3. **Test both directions.** Every new check needs a test where it reports PQ and one where it doesn't. Parsers of untrusted input (banners, replies, logs, API bodies) need malformed-input tests too.
4. **Read-only, always.** Checks run version commands, read config and perform handshakes. They never authenticate, send application data, change configuration or need write access. The one documented exception is `docker` mode's temporary copy of itself at `/tmp/.pq-doctor`, which it must always remove. Kubernetes RBAC stays at `list` on Services and Ingresses.
5. **No new outside contact** without a flag to turn it off and a line in the README's Safety section.
6. **Explain every row.** The detail column says what was seen and, for not PQ ready, what to change.
7. **Every not PQ ready row gets a remedy.** A new check adds its fix to `src/heal.rs`, with a test. Remedies print instructions; they never run them.
8. **Cite the coverage guide.** Status claims in `docs/concepts/coverage.md` link a primary source or are marked "(verify)".
9. **Small pull requests.** One check or fix per pull request is easier to review and to revert.

## Commit messages and pull requests

- Write the subject line in the imperative ("Add MongoDB probe"), under about 70 characters. Use the body to explain *why*.
- Fill in the pull request template.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under "Unreleased" for anything a user would notice.
- CI must pass. A maintainer reviews every pull request.

## Releases

Maintainers release by pushing a version tag. See [RELEASING.md](RELEASING.md).

## Licence

pq-doctor is MIT-licensed. By contributing, you agree that your contributions are licensed under the same terms.

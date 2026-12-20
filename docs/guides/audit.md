# Audit a project end to end

`pq-doctor audit [PATH]` combines the checks you usually want on a project in one report:

1. **Source code and deployment configs** (`pq-doctor code`): PHP/Laravel, Node/JavaScript/TypeScript, Go, Java, Python, Ruby, Rust, Bash, C, Swift, Kotlin, Objective-C, Terraform, CloudFormation, Dockerfile/Compose/Kubernetes/Helm TLS pins, OpenSSL config, PostgreSQL `sslmode`, outbound call sites and PQ crypto use.
2. **This host** (unless `--no-host`): the same audit as `pq-doctor scan`.
3. **Endpoints** you name with `--target`: the same probes as `pq-doctor probe`.

```bash
pq-doctor audit .                              # code + this host
pq-doctor audit . --no-host                    # code only (fast, CI-friendly)
pq-doctor audit . --target https://api.example.com --target postgres://db.example:5432
pq-doctor audit . --fix                        # one prioritized fix plan
pq-doctor audit . --json -o audit.json         # scope: audit
pq-doctor audit . --strict                     # exit 2 when something is not PQ ready
```

`code` auto-detects the repository root from any subdirectory (it walks up to manifests such as `composer.json`, `package.json`, `go.mod`, `pom.xml`, `Package.swift`, `pyproject.toml`, `Gemfile`, `Cargo.toml`, `.tf`, `template.yaml`, `Dockerfile`, `compose.yaml` or `.git`), so running `pq-doctor audit .` from `app/Http`, `src/` or `cmd/` still audits the whole repository. When `--no-host` is given and no `--asset` is set, the report's `asset` is the repository directory name.

The report uses the usual table, `--json`, `--format sarif`, `--cbom`, `--fix`, `--redact`, signing and OTLP options. `--plan` shows the host reads, code path and targets before anything runs.

For a vendor or bank handoff, `pq-doctor bundle` runs the same audit and writes the signed JSON report, HTML, Markdown, CBOM and methodology into one verifiable zip, with optional `--supplier`, `--owner` and `--environment` labels:

```bash
pq-doctor bundle . --no-host --supplier "Acme Payments" --owner "Platform Security" \
  --environment production -o acme-evidence.zip --sign-key pq-signing.pem
```

See [Vendor evidence bundles](verify.md#vendor-evidence-bundles).

For a code-only CI gate use `pq-doctor code . --strict --format sarif`; for a production-edge watch use `pq-doctor probe`. See [Check source code](code.md) and [Audit this machine](host-audit.md).

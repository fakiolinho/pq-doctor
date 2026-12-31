# CLI reference

```
pq-doctor [OPTIONS] [COMMAND]
```

Start with `pq-doctor scan`. With no command, pq-doctor runs `scan`, so older scripts keep working.

By default pq-doctor contacts nothing beyond the machine it runs on and needs no root. `--online` opts in to network checks, and running as root adds root-only reads; `--plan` shows what any command would read and contact. Air-gapped mode (`--airgapped`, `PQ_DOCTOR_NETWORK=off`, or `network = "off"` in `/etc/pq-doctor/config.toml`) refuses everything but this machine, whatever the flags. Every audit ends with a line on stderr naming what it contacted outside this machine (`Contacted: nothing outside this machine`). [Security, network and privileges](security.md) lists it all per command.

## Commands

| Command | What it does | Guide |
|---|---|---|
| `scan` | Audit this machine from the inside (the default when no command is given) | [Audit this machine](../guides/host-audit.md) |
| `heal [--from <FILE>]` | Fix plan for this host, or for a saved `--json` report | [Fix what's red](../guides/heal.md) |
| `probe <TARGETS>...` | Probe endpoints | [Probe endpoints](../guides/probing.md) |
| `http <URL>` | Send an HTTPS request that requires post-quantum key exchange; nothing is sent before a PQ TLS 1.3 handshake and certificate verification | [HTTP requests](http.md), [guide](../guides/pq-only-requests.md) |
| `docker [CONTAINERS]...` | Audit running containers from the host: Docker, Podman, nerdctl (containerd) or Incus (`--engine`); `--no-exec`: without exec'ing into them | [Docker](../guides/docker.md), [Other runtimes](../guides/orchestrators.md#podman-containerd-and-incus) |
| `image <REF\|FILE\|->` | Audit a container image without running it: a `docker save` or OCI archive, an OCI layout directory, stdin, or an image the local Docker daemon has | [Container images](../guides/images.md) |
| `cluster` | Audit the current kubectl context's cluster from here: runs `k8s` there as a short-lived Job and prints its report. Also `kubectl pq-doctor` (krew) | [Kubernetes](../guides/kubernetes.md#kubectl-pq-doctor) |
| `k8s` | Discover and probe a Kubernetes or OpenShift cluster: Services, Ingresses, Gateway API listeners, Routes (run as a pod) | [Kubernetes](../guides/kubernetes.md) |
| `swarm [SERVICES]...` | Probe Docker Swarm services' published ports | [Docker Swarm](../guides/orchestrators.md#docker-swarm) |
| `nomad` | Probe the services in Nomad's service catalog | [Nomad](../guides/orchestrators.md#nomad) |
| `ecs` | Amazon ECS/Fargate: each load balancer listener's TLS policy, then the listener | [Amazon ECS and Fargate](../guides/orchestrators.md#amazon-ecs-and-fargate) |
| `mesh` | Istio, Linkerd and Consul: the mesh's own mTLS between services, from version and configuration | [Service meshes](../guides/orchestrators.md#service-meshes) |
| `cloud aws\|gcp\|azure` | An AWS account, Google Cloud project or Azure subscription: every load balancer, CDN, API and app front end's TLS policy, the managed certificates, and data-at-rest/key-custody inventory across AWS (KMS keys, S3, RDS instances/clusters, DynamoDB, Redshift, ElastiCache, OpenSearch, ECR, EFS, EBS volumes/snapshots), GCP (buckets, disks, Cloud SQL, BigQuery, Spanner, Filestore, Bigtable, Firestore, Cloud KMS) and Azure (Key Vault keys, Storage, disks, SQL TDE, Cosmos DB, PostgreSQL/MySQL flexible servers, Container Registry), through the cloud's own CLI | [Cloud accounts](../guides/cloud.md) |
| `pcap <FILES>...` | Per-connection verdicts from a packet capture, for any device | [Check any device from a packet capture](../guides/pcap.md) |
| `app <PACKAGES>...` | The TLS stacks a mobile app ships (APK, AAB, IPA, `.app`) and whether they can offer ML-KEM | [Check a mobile app](../guides/apps.md) |
| `code [PATH]` | Audit source code, IaC and deployment configs: PHP/Laravel, Node/JavaScript/TypeScript, Go, Java, Python, Ruby, Rust, Bash, C, Swift, Kotlin, Objective-C, Terraform, CloudFormation, Dockerfiles, Compose, Kubernetes/Helm, nginx/Apache/HAProxy configs and Ingress annotations. TLS pins, database TLS, outbound HTTP, application public-key crypto APIs/JWT algorithms and PQ crypto libraries. Read-only and offline; `--diff`/`--write` for safe fixes | [Check source code](../guides/code.md) |
| `audit [PATH]` | Audit a project end to end: source code, this host (unless `--no-host`) and `--target` endpoints in one report | [Audit a project end to end](../guides/audit.md) |
| `bundle [PATH]` | The same audit, packaged as a signed vendor evidence bundle (`.zip`): signed JSON report, HTML, Markdown, CBOM, methodology and labels in the `jackline-control-evidence-pack/1` format. Needs `-o FILE.zip` and `--sign-key` | [Vendor evidence bundles](../guides/verify.md#vendor-evidence-bundles) |
| `attest [PATH]` | The same audit, packaged as a signed post-quantum readiness attestation (`.zip`): adds `attestation.json` with scoped claims, subject binding, evidence hashes, ruleset digest, validity, nonce and limitations. Requires `-o FILE.zip`, `--sign-key` and `--sign-pq-key` | [Post-quantum readiness attestations](../guides/attestation.md) |
| `countersign <PACK>` | Add an independent assessor's Ed25519 + ML-DSA-65 countersignature (`ASSESSOR.json`) to a verified attestation pack without changing the operator's manifest. Requires `-o FILE.zip`, `--sign-key` and `--sign-pq-key` | [Independent assessor endorsement](../guides/attestation.md#independent-assessor-endorsement) |
| `transparency <PACK>` | Issue a signed transparency (`--status logged`) or revocation (`--status revoked`) statement for an attestation pack. Requires `-o FILE.json`, `--sign-key` and `--sign-pq-key` | [Transparency and revocation](../guides/attestation.md#transparency-and-revocation-statements) |
| `logs <FILES>...` | PQ share of real connections from access logs | [Measure real visitors](../guides/delivered-pq.md) |
| `verify <PACK>` | Check a signed evidence pack offline: signature, signer and every file; optional attestation, assessor, transparency, policy and live target checks | [Verify an evidence pack offline](../guides/verify.md) |
| `verify-report <FILE>` | Check a signed `--json` report offline: Ed25519 signature, optional ML-DSA-65 co-signature and signer | [Signed reports](../guides/verify.md#signed-reports) |
| `push <URL>` | Send this host's scan (or a saved `--json` report) to a fleet server that accepts pq-doctor JSON. Contacts only the URL you give; `--online` additionally enables the scan's outbound checks | [Push reports to a fleet server](../guides/push.md) |
| `push-attestation <URL>` | Upload a signed attestation pack (`.zip`) and optional transparency statement as multipart/form-data to a fleet or evidence server such as Hammer Control. Contacts only the URL you give; token from `PQ_DOCTOR_TOKEN` | [Uploading to a control plane](../guides/attestation.md#uploading-to-a-control-plane) |
| `mcp` | Speak the Model Context Protocol (MCP) over stdin/stdout for AI agents: `pq_doctor_scan`, `pq_doctor_probe`, `pq_doctor_code`, `pq_doctor_keys`, `pq_doctor_signatures`, `pq_doctor_verify`, `pq_doctor_verify_report`, `pq_doctor_info` | [MCP server for AI agents](../guides/mcp.md) |
| `keys <PATH>` | Audit certificate files, SSH public keys and keystore/truststore metadata for post-quantum signature readiness; parse PEM/DER certificates and SSH public keys, JKS trusted certificates/private-key chains (without decryption), recognize PKCS#12/JCEKS/BCFKS, grade algorithms, emit a CycloneDX CBOM with `--cbom`. Read-only and offline | [Audit certificates, SSH keys and keystores](../guides/keys.md) |
| `blockchain [PATH]...` | Grade blockchain public keys and signatures in JSON signing reports and text files, or run `--probe bitcoin\|ethereum\|solana` against the installed product CLI with a throwaway key. Read-only and offline; never reads private keys | [Grade blockchain signatures](../guides/blockchain.md) |
| `signatures <TARGETS>...` | Grade live TLS certificate keys, certificate signatures, presented certificate-chain algorithms and handshake signatures, and SSH host-key algorithms for post-quantum readiness. Read-only handshakes; no application data; checks presented chain links/validity/hostname without trust-anchor validation; `--cbom` exports evidence | [Grade live endpoint signatures](../guides/signatures.md) |
| `merge <REPORTS...\|DIR\|->` | Combine saved `--json` reports (files, directories, stdin or NDJSON) into one fleet view: each asset's coverage, what to fix first across the fleet, every row. Reads only local files | [Scan a fleet](../guides/fleet.md) |
| `diff <BEFORE> <AFTER>` | Compare two saved `--json` reports: new, regressed, fixed, improved, changed and removed rows. Reads only local files | |
| `trace-server` | Serve a self-hosted trace endpoint for the outbound checks (`--trace-url`) on an internal network. The only command that listens | [Air-gapped and regulated networks](../guides/air-gapped.md#a-trace-server-inside-the-network) |
| `completions <SHELL>` | Print a shell completion script: `bash`, `zsh`, `fish`, `powershell` or `elvish` | [Shell completions](../getting-started/installation.md#shell-completions-and-man-page) |
| `man` | Print the man page (roff) | [Man page](../getting-started/installation.md#shell-completions-and-man-page) |

## Options for every command

While a scan runs for more than a moment, a spinner on stderr shows what pq-doctor is checking and for how long. It appears only on a terminal (not in pipes, CI logs, or when `CI` is set), and it's erased before the results print, so `--json`, `--cbom`, `--format html` and redirected output are unchanged.

These go before or after the command name.

| Option | Default | Effect |
|---|---|---|
| `--format <FORMAT>` | table | `table` (aligned rows for a terminal), `json` ([JSON](json.md)), `html` (a self-contained [HTML report](../guides/html-report.md)), `markdown` (a short summary and a table of every row with its status label, for issues, PRs and wikis; the same document as the HTML report's Markdown export), `sarif` (SARIF 2.1.0 for [GitHub code scanning](../guides/ci.md#github-code-scanning-sarif): one rule per check, a result per row that is not PQ ready, partly ready or unknown) or `prometheus` (Prometheus/OpenMetrics text exposition for a textfile collector; [Prometheus metrics](../guides/prometheus.md)) |
| `-o, --output <FILE>` | stdout | Write the output to this file instead of stdout (any format, also `--cbom`). Created with mode 0600 on unix (an existing file is truncated and tightened to 0600). Prints `Wrote <FILE>` on stderr. |
| `--github-summary <FILE>` | | Append a compact Markdown summary (verdict or no-verdict state, rows that need attention, concrete next step) to FILE. The GitHub Action passes `$GITHUB_STEP_SUMMARY`; the normal output still prints. |
| `--github-annotations` | off | Emit GitHub Actions workflow annotations on stderr: inline file/line `error`/`warning` annotations for `code` findings, a `notice` at the first source location for info rows, and job-level `error`/`warning` annotations for other judged rows. Capped so large repos are not flooded. |
| `--json` | off | Same as `--format json` |
| `--asset <NAME>` | the hostname; for `k8s` the cluster, for `probe` with one target its `host:port` ([by scope](json.md#asset-by-scope)) | The `asset` field of the report (JSON, HTML, Markdown, SARIF): the name a fleet tool files it under. 1 to 256 characters, no control characters ([identity fields](json.md#the-envelope)) |
| `--asset-label <KEY=VALUE>` | | Add a label to the report's `labels` object, e.g. `--asset-label env=prod --asset-label team=payments` (repeatable; the last value wins for a repeated key). Keys: 1 to 63 of `A-Z a-z 0-9 _ . -`; values: up to 256 characters, no control characters. Anything else exits 1. `--asset-label supplier=...` wins over `--supplier` for the same key |
| `--supplier <NAME>` | | Shortcut for `--asset-label supplier=NAME`: the supplier or vendor the report is about. 1 to 256 characters after trimming, no control characters |
| `--owner <NAME>` | | Shortcut for `--asset-label owner=NAME`: the team or person accountable for the asset. Same value rules |
| `--environment <NAME>` | | Shortcut for `--asset-label environment=NAME`: e.g. `production`, `staging`, `dr`. Same value rules |
| `-v`, `--verbose` | off | Expand summary rows: one line per installed runtime version, running container, listening service, captured connection or file in an app package |
| `--style <LAYOUT>` | plain | `plain` (aligned rows) or `boxed` (a bordered table) |
| `--color <WHEN>` | auto | `auto` (color only on a terminal, never when `NO_COLOR` is set), `always` or `never` |
| `--online` | off | Allow outbound checks: one HTTPS request per runtime to `pq.cloudflareresearch.com:443`, a TLS handshake with gh's API hosts, (for `code`/`audit`) fetching the Post-Quantum Index from `postquantumindex.org:443` for deployment-image verdicts, (for `docker`) pulling the image and testing outbound rows inside containers, (for `ecs` and `cloud`) running the aws, gcloud or az CLI, which contacts the cloud's APIs, and (with `verify --live`) re-probing the targets recorded in an attestation. Without it nothing leaves the machine and outbound rows are inferred from library versions. `--offline` is still accepted and does nothing |
| `--airgapped` | off | Connect to nothing but this machine (loopback and its own addresses, as literal IPs or `localhost`) and look up no names, whatever the other flags. `--online` is then an error, and a command whose targets are elsewhere stops with exit 1 before any connection. Also on with `PQ_DOCTOR_NETWORK=off`, or machine-wide (beyond any flag) with `network = "off"` in `/etc/pq-doctor/config.toml` (`%ProgramData%\pq-doctor\config.toml` on Windows). See [Air-gapped and regulated networks](../guides/air-gapped.md) |
| `--trace-url <URL>` | Cloudflare's | The HTTPS URL the outbound checks fetch to see what each client negotiates, e.g. a [`trace-server`](../guides/air-gapped.md#a-trace-server-inside-the-network). Needs `--online` unless it is on this machine. Also set by `trace_url` in the config file; the flag wins |
| `--redact` | off | Replace host names, IP addresses, file paths and user names in the output (every format, and the closing contact line) with stable pseudonyms, and leave out `machine_id`, for reports shared outside the team. Statuses, checks, versions and groups stay. See [Redacted reports](security.md#redacted-reports) |
| `--redact-key <KEY>` | random per run | The key for `--redact`'s pseudonyms (implies `--redact`): the same key gives the same pseudonyms across runs, so redacted reports can be compared. Also `PQ_DOCTOR_REDACT_KEY` |
| `--sign-key <FILE>` | | Sign JSON report output (and `push`) with this Ed25519 PKCS#8 private key (PEM or DER), adding a top-level `signature` field. Requires `--json` (or `--format json`), or `push`. Also signs `bundle`, `attest`, `countersign` and `transparency` artifacts. Not with `--cbom`. Verify with `verify-report` or `verify`. See [Signed reports](../guides/verify.md#signed-reports) |
| `--sign-pq-key <FILE>` | | Optional ML-DSA-65 PKCS#8 private key (PEM or DER) to add a post-quantum co-signature when `--sign-key` is given. Required for `attest`, `countersign` and `transparency`; optional for `bundle` |
| `--otel-endpoint <URL>` | from `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT` if unset | Export OTLP/HTTP JSON metrics for the report to this collector base URL (`/v1/metrics` is appended); off by default. Remote endpoints must be `https://`; `http://` only on this machine. Headers/token come from environment variables only. See [OTLP metrics export](../guides/otlp.md) |
| `--plan` | off | Dry run: print what the command would read, run and connect to (local ports; outbound host, port and protocol) and the privileges it needs, then exit 0 without doing it. With `--json`, as JSON. For a report format (`json`, `html`, `markdown`, `sarif`) it also lists the local reads behind the [identity fields](json.md#machine-identity); with `--otel-endpoint` it lists the OTLP destination |
| `-h, --help` | | Help: the command's own options, then these |
| `-V, --version` | | Version |

Coverage counts **judged rows**: rows with a verdict (`pq`, `partial` or `not_pq`). Unknown and info rows are shown in the table but excluded from the denominator; the coverage line says `; N row(s) could not be tested` and `; N info row(s) not judged` when present. Partly ready counts as not yet PQ ready, and `logs` counts connections instead of rows.

## Options per command

Each command takes only the options that mean something for it; any other is an error (exit 1) that names the commands it belongs to, e.g. `heal --cbom` or `pcap --ssh-port`. `pq-doctor <command> --help` lists the command's own options.

| Option | Default | Effect | Commands |
|---|---|---|---|
| `--strict` | off | Exit 2 if any judged row is not PQ ready, 3 if nothing was judged or a declared target could not be tested (see [Exit status](#exit-status)); for `merge`, over every asset's rows | all but `verify`, `verify-report`, `push`, `diff`, `completions`, `man` |
| `--strict-partial` | off | Like `--strict` (implies it), but partly ready rows also fail with exit 2 | commands with `--strict` |
| `--min-coverage <PERCENT>` | | Exit 2 if fewer than PERCENT (0 to 100) of the judged rows are PQ ready, 3 if nothing was judged or a declared target could not be tested. Partly ready counts as not yet PQ ready; unknown and info rows are left out; `logs` counts connections. With or without `--strict` ([Coverage](../concepts/how-it-works.md#coverage)) | all but `verify`, `verify-report`, `push`, `diff`, `completions`, `man` |
| `--allow-unreachable` | off | Only waive declared targets that ended `unknown` for `dns`, `refused` or `timeout`. Hosts that answered without a TLS verdict (`not_tls`, `closed`, `reset`, `tls_alert`, `other`) keep exit 3, and zero judged rows still exits 3 | commands with `--strict`/`--min-coverage` except `merge`, `diff`, `verify`, `verify-report`, `push`, `completions`, `man` |
| `--profile <PROFILE>` | `pq` | What PQ ready means: `pq` (any ML-KEM key exchange), `cnsa2` (CNSA 2.0 key establishment, strictly: pure ML-KEM-1024 that the TLS server selects, `mlkem1024-sha384` first for SSH; everything else is not PQ ready; adds up to two TLS handshakes per TLS target; [CNSA 2.0](../guides/cnsa2.md)), `fips` (final FIPS 203 ML-KEM only), or `nist` (verdicts unchanged; adds the NIST classical-tier status/change date, table column, `findings[].nist` and `nist_catalog`; `--strict --profile nist` also exits 2 when any component is disallowed for new use; [NIST timelines](../guides/nist-timelines.md)). `keys`, `signatures`, `blockchain` and `code` accept only `nist` (not `cnsa2`/`fips`) | all but `merge`, `diff`, `verify`, `verify-report`, `push`, `completions`, `man` |
| `--as-of <YYYY-MM-DD>` | today (UTC) | Judge NIST catalog tiers on that date (for example `2028-01-01` or `2033-01-01`). Invalid dates exit 1; requires `--profile nist` (`--as-of needs --profile nist`) | every command |
| `--nist-catalog <FILE>` | vendored `data/nist/0.1.0/crypto-status.json` | Load a newer NIST catalog JSON for tier lookups; validated against the vendored catalog schema and refused (exit 1) when invalid; requires `--profile nist` (`--nist-catalog needs --profile nist`). `nist_catalog` records `source`, `path`, `matches_vendored`, `retrieved_at` from a sibling `SOURCE.json` or `null`, and a warning when it does not match the shipped dataset | every command |
| `--fix` | off | Print a fix plan after the table | `scan`, `probe`, `keys`, `signatures`, `blockchain`, `docker`, `image`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `cloud`, `logs`, `pcap`, `app`, `code`, `audit` |
| `--brief` | off | Hide the detail column. With `--fix`, and on `heal`: one line per action in the plan | `scan`, `heal`, `probe`, `keys`, `signatures`, `docker`, `image`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `cloud`, `logs`, `pcap`, `app`, `code`, `audit` |
| `--cbom` | off | Print a CycloneDX 1.6 CBOM instead of a table ([CBOM](cbom.md)); not with `--json` or `--format` | `scan`, `probe`, `docker`, `image`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `cloud`, `logs`, `pcap`, `app`, `code`, `keys`, `signatures`, `audit`, `merge` |
| `--timeout <S>` | 5 | Per-connection timeout in seconds | `scan`, `heal`, `probe`, `signatures`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `cloud`, `docker`, `pcap`, `audit` |
| `--ssh-port`, `--https-port`, `--config-root` | | [`scan` options](#scan) | `scan`, `heal` |
| `--domain <NAME>` | | [`scan` options](#scan) | `scan` |

With no command, pq-doctor runs `scan` and takes its options: `pq-doctor --domain example.com --strict` is `pq-doctor scan --domain example.com --strict`, and `scan`'s options also work before the word `scan`. Before any other command they are an error, as after it.

## `scan`

Audit this machine from the inside: its TLS libraries, the services listening on it, outbound clients, runtimes and developer tools. It needs no root and contacts nothing beyond this machine unless you add `--online`. It also takes `--strict`, `--min-coverage`, `--fix`, `--brief`, `--cbom` and `--timeout` (see [Options per command](#options-per-command)). Guide: [Audit this machine](../guides/host-audit.md).

| Option | Default | Effect |
|---|---|---|
| `--ssh-port <PORT>` | 22 | Local SSH port (also `heal`) |
| `--https-port <PORT>` | 443 | Local HTTPS port (also `heal`) |
| `--domain <NAME>` | | Also check this host's public name from the outside (HTTPS, SSH) and compare with the inside view (repeatable) |
| `--config-root <DIR>` | `/` | Read Asterisk, FreeSWITCH and Kamailio configs under this directory (also `heal`) |

## `heal`

The fix plan for this host (it runs the same audit as `scan` and takes its `--ssh-port`, `--https-port`, `--config-root` and `--timeout`), or for a saved report. Guide: [Fix what's red](../guides/heal.md).

| Option | Effect |
|---|---|
| `--from <FILE>` | Heal a report saved with `--json` instead of auditing this host (not with the host audit options or `--timeout`: nothing is audited) |
| `--brief` | The summary and one line per action, without the commands |
| `--json` | The report with a `fix` per row, plus the ranked `actions` ([JSON output](json.md)) |

## `http`

`pq-doctor http <URL>` sends one HTTPS request that requires post-quantum key exchange: no request bytes leave the machine until TLS 1.3 completes with an allowed PQ group and the certificate is verified. It has its own options (`-X/--request`, `-I/--head`, `-d/--data`, `-H/--header`, `-L/--location`, `--groups`, `--cacert`, `--sni`, `--connect-timeout`, `--max-time`, `--fail`) and its own exit codes; see the [HTTP reference](http.md) and the [guide](../guides/pq-only-requests.md). `--json` prints the HTTP result object rather than the report envelope, and `-o/--output` writes the response body.

## `probe`

| Option | Effect |
|---|---|
| `<TARGETS>...` | `host[:port]` (`host:500` is IKE), `https://`, `tls://`, `ssh://`, `ike://` (IKEv2 over UDP 500; [VPNs](../guides/vpn.md)), `quic://` (QUIC/HTTP/3 over UDP 443), `postgres://`, `mysql://`, `ldap://`, `ldaps://`, `mssql://`, `oracle://`, `cockroach://`, `yugabyte://`, `nats://`, `kafka://`, `amqps://`, `mqtts://`, `etcd://`, `consul://`, `vault://`, `smtp://`, `sips://`, `wss://`, `turns://`, `rdp://`, `redis://`, `mongodb://`, `qdrant://` and more (see the probing guide) |
| `-f, --file <FILE>` | Read more targets from a file: one per line, `#` comments (repeatable) |
| `--sni <NAME>` | SNI to send instead of the target host |
| `--parallel <N>` | Targets probed at once (default 16, 1 to 1024) |
| `--rate <N>` | At most N new connections per second across all probes, evenly spaced (`10`, `10/s`, `0.5`); default no limit ([Probing etiquette](../guides/probing.md#probing-etiquette)) |

## `docker`

| Option | Default | Effect |
|---|---|---|
| `[CONTAINERS]...` | all running | Names or IDs to audit |
| `--engine <ENGINE>` | the first of `docker`, `podman`, `nerdctl` on `PATH` | The engine's CLI: `docker`, `podman` (rootless too), `nerdctl` (containerd) or `incus` (LXC system containers: needs `--binary`, no `--no-exec`; VMs are left out). See [Other runtimes](../guides/orchestrators.md#podman-containerd-and-incus) |
| `--image <REF>` | `ghcr.io/fakiolinho/pq-doctor:<version>` | Image to take the static Linux binary from |
| `--binary <PATH>` | | Use this static Linux binary instead |
| `--no-exec` | off | Don't exec into containers: read each one's filesystem from the host (`docker export`, streamed, never written to disk) and judge its OS, OpenSSL, runtimes and Go binaries by version, as `image` does. No handshakes inside, listening services aren't checked. Not with `--image` or `--binary` ([Without exec](../guides/docker.md#without-exec-docker-no-exec)) |

## `image`

Audit a container image without running it: its OS, system OpenSSL, runtimes (Node.js, Python, Ruby, PHP, curl, Java) and Go binaries, judged from versions found in its layers (every verdict is inferred). Layers (tar, gzip, zstd) are read in memory as a stream, never extracted, with limits against archive bombs. Guide: [Container images](../guides/images.md).

| Option | Effect |
|---|---|
| `<REF\|FILE\|->` | A `docker save` or OCI archive (`.tar`, `.tar.gz`), an OCI layout directory, `-` for an archive on stdin (`docker save myimg \| pq-doctor image -`), or a reference the local Docker daemon has (`docker image save`, streamed). A reference the daemon doesn't have is pulled only with `--online` |

It also takes `--strict`, `--min-coverage`, `--fix`, `--brief` and `--cbom`. The report's `scope` is `image`; its `asset` is the reference or the archive's tag ([by scope](json.md#asset-by-scope)).

## `k8s`

| Option | Default | Effect |
|---|---|---|
| `-n, --namespace <NS>` | all | Only these namespaces (repeatable) |
| `--exclude-namespace <NS>` | none | Skip these (repeatable) |
| `--all-ports` | off | Try TLS on every TCP port |
| `--no-ingresses` | off | Services only (no Ingresses, Gateway API listeners or OpenShift Routes) |
| `--parallel <N>` | 16 | Concurrent probes (1 to 1024) |
| `--rate <N>` | | At most N new connections per second across all probes ([Probing etiquette](../guides/probing.md#probing-etiquette)) |
| `--services-json <FILE>` | | Use `kubectl get svc -A -o json` output instead of the API |
| `--ingresses-json <FILE>` | | Use `kubectl get ingress -A -o json` output instead of the API |
| `--routes-json <FILE>` | | Use `oc get routes -A -o json` output instead of the API |
| `--gateways-json <FILE>` | | Use `kubectl get gateways -A -o json` output instead of the API |
| `--gateway-routes-json <FILE>` | | Use saved HTTPRoute/GRPCRoute/TLSRoute JSON (a combined List or one kind's list) instead of the API; needs `--gateways-json` |

On OpenShift, `k8s` also lists Routes (`route.openshift.io/v1`) and probes each host with TLS on 443; on plain Kubernetes the Route API is absent and nothing is said. When the Gateway API CRDs (`gateway.networking.k8s.io/v1`) are installed, `k8s` lists Gateways and HTTPRoute/GRPCRoute/TLSRoute resources, probing each HTTPS/TLS/GRPC listener's hostname, attached route hostnames, or Gateway addresses on its port; absent CRDs are silently skipped. Manifest for the restricted-v2 SCC: `deploy/k8s/pq-doctor-openshift.yaml` ([OpenShift](../guides/orchestrators.md#openshift)).

## `swarm`

Probe the published TCP ports of Docker Swarm services (`docker service ls`, `docker service inspect`, on a manager) on one address: the routing mesh answers on every node. The report's `scope` is `swarm`; its `asset` is the swarm's cluster ID. Guide: [Docker Swarm](../guides/orchestrators.md#docker-swarm).

| Option | Default | Effect |
|---|---|---|
| `[SERVICES]...` | all | Service names or IDs |
| `--swarm-host <ADDR>` | the remote daemon's host, else the node's advertised address | Probe published ports on this address |
| `--all-ports` | off | Try TLS on every published TCP port |
| `--parallel <N>`, `--rate <N>` | 16, none | As for `k8s` |
| `--services-json <FILE>` | | Use `docker service inspect` output instead of the docker CLI (needs `--swarm-host`) |

## `nomad`

Probe each registration in Nomad's service catalog (`GET /v1/services`, `GET /v1/service/<name>`, read-only) at its address and port. Reads `NOMAD_ADDR`, `NOMAD_TOKEN`, `NOMAD_CACERT`, `NOMAD_CLIENT_CERT`/`NOMAD_CLIENT_KEY`, `NOMAD_TLS_SERVER_NAME`, `NOMAD_NAMESPACE` and `NOMAD_REGION`; the API certificate is always verified. The report's `scope` is `nomad`. Guide: [Nomad](../guides/orchestrators.md#nomad).

| Option | Default | Effect |
|---|---|---|
| `-n, --namespace <NS>` | `NOMAD_NAMESPACE`, else every namespace (`*`) | Only this namespace |
| `--all-ports` | off | Try TLS on every registration's port |
| `--parallel <N>`, `--rate <N>` | 16, none | As for `k8s` |
| `--services-json <FILE>` | | Use `nomad service info -json <name>` output instead of the API (repeatable) |

## `ecs`

Amazon ECS (EC2 and Fargate): follow each service to its target groups, load balancers and listeners; judge each HTTPS or TLS listener's SSL policy by name (AWS's PQ policies have `PQ` in the name), then probe the listener at the load balancer's DNS name. Without `--from-json` it runs the aws CLI (read-only `list-*`/`describe-*` calls), which contacts the AWS APIs with your credentials: that needs `--online` and is refused air-gapped. The report's `scope` is `ecs`; its `asset` is the cluster ARN. Guide: [Amazon ECS and Fargate](../guides/orchestrators.md#amazon-ecs-and-fargate).

| Option | Default | Effect |
|---|---|---|
| `--cluster <NAME>` | every cluster | ECS clusters to list (repeatable) |
| `--region <REGION>` | `AWS_REGION`, `AWS_DEFAULT_REGION`, the CLI profile's | The aws CLI's region |
| `--from-json <FILE>` | | Saved aws CLI JSON instead of running it: `aws ecs describe-services`, `aws elbv2 describe-target-groups`, `describe-load-balancers`, `describe-listeners` (repeatable; recognised by content) |
| `--no-probe` | off | Only judge the TLS policies; connect to nothing |
| `--parallel <N>`, `--rate <N>` | 16, none | As for `k8s` |

## `mesh`

Judge a service mesh's own mTLS between services (Istio, Linkerd, Consul), which probes never reach, from the control plane's version and configuration. Every verdict is inferred. In a pod it lists Deployments, DaemonSets, StatefulSets and Consul `meshes` in the mesh namespaces, with the opt-in RBAC in `deploy/k8s/pq-doctor-mesh.yaml`. The report's `scope` is `mesh`; its `asset` is the cluster, as for `k8s`. Guide: [Service meshes](../guides/orchestrators.md#service-meshes).

| Option | Default | Effect |
|---|---|---|
| `-n, --namespace <NS>` | `istio-system`, `linkerd`, `consul` | Namespaces to look in (repeatable) |
| `--from-json <FILE>` | | kubectl JSON (`kubectl get deploy,ds,sts -n istio-system -o json`, `kubectl get meshes.consul.hashicorp.com -A -o json`) or `consul config read -kind mesh -name mesh` output, instead of the API (repeatable) |

## `cloud`

`pq-doctor cloud aws|gcp|azure`: every TLS-terminating resource in an AWS account (ALB/NLB listeners, CloudFront, API Gateway custom domains), a Google Cloud project (target HTTPS and SSL proxies and their SSL policies) or an Azure subscription (Front Door, Application Gateway, App Service), judged from its TLS settings with no connection, and the managed certificates (ACM, Certificate Manager and Compute SSL certificates, Key Vault) as info rows and CBOM certificates. It also inventories data-at-rest/key-custody settings: on AWS KMS keys (key spec/usage/rotation as reported), S3 bucket encryption, RDS instance/cluster and EFS storage encryption, DynamoDB table encryption, EBS volume/default encryption, SQS queue and SNS topic encryption (`aws-kms-key`, `aws-s3-encryption`, `aws-rds-encryption`, `aws-rds-cluster-encryption`, `aws-dynamodb-encryption`, `aws-redshift-encryption`, `aws-elasticache-encryption`, `aws-opensearch-encryption`, `aws-ecr-encryption`, `aws-efs-encryption`, `aws-ebs-volume-encryption`, `aws-ebs-snapshot-encryption`, `aws-ebs-default-encryption`, `aws-sqs-encryption`, `aws-sns-encryption`); on GCP Cloud Storage bucket, Compute disk/snapshot, Cloud SQL, BigQuery dataset, Cloud Spanner, Filestore, Bigtable, Firestore and AlloyDB cluster encryption plus live/saved Cloud KMS keys (`gcp-bucket-encryption`, `gcp-disk-encryption`, `gcp-snapshot-encryption`, `gcp-cloudsql-encryption`, `gcp-bigquery-encryption`, `gcp-spanner-encryption`, `gcp-filestore-encryption`, `gcp-bigtable-encryption`, `gcp-firestore-encryption`, `gcp-alloydb-encryption`, `gcp-kms-key`); on Azure Key Vault key types, Storage account, managed disk, Azure SQL TDE, Cosmos DB account, PostgreSQL/MySQL flexible-server, Redis cache, Service Bus namespace and Container Registry encryption (`azure-keyvault-key`, `azure-storage-encryption`, `azure-disk-encryption`, `azure-sql-encryption`, `azure-cosmosdb-encryption`, `azure-postgres-encryption`, `azure-mysql-encryption`, `azure-redis-encryption`, `azure-servicebus-encryption`, `azure-acr-encryption`). Without `--from-json` it runs the cloud's CLI (`aws`, `gcloud`, `az`; read-only list/describe calls), which contacts the cloud's APIs with your credentials: that needs `--online` and is refused air-gapped. The report's `scope` is `cloud-aws`, `cloud-gcp` or `cloud-azure`; its `asset` the account, project or subscription id; its `labels` `cloud` (and `regions` for AWS). Guide: [Cloud accounts](../guides/cloud.md).

| Option | Default | Effect |
|---|---|---|
| `aws`, `gcp`, `azure` | | Which cloud (required) |
| `--region <REGION>` | `AWS_REGION`, `AWS_DEFAULT_REGION`, the CLI profile's | aws: a region to scan (repeatable) |
| `--all-regions` | off | aws: every region enabled in the account (`aws ec2 describe-regions`) |
| `--project <ID>` | `gcloud config get-value project` | gcp: the project |
| `--subscription <ID>` | the az CLI's current one | azure: the subscription (name or id) |
| `--from-json <FILE\|DIR>` | | Saved CLI JSON instead of running the CLI: files, or directories of `*.json` files (repeatable; recognised by content). The commands are in the guide |
| `--probe` | off | Also connect to the public endpoints found for a TLS handshake each (named targets: refused air-gapped) |
| `--parallel <N>`, `--rate <N>` | 16, none | As for `k8s`, with `--probe` |

## `pcap`

| Option | Effect |
|---|---|
| `<FILES>...` | Capture files: `.pcap` or `.pcapng` from tcpdump, Wireshark, dumpcap or tshark. Several files are read as one capture. |
| `--probe` | For connections that started before the capture and have no handshake to judge, contact their servers (named from DNS answers or other connections' SNI) and do the same TLS handshakes as `probe`, to report what the server accepts. Off by default: without it, `pcap` sends nothing. Needs `--online`; without it `--probe` stops with an error. |

Reads TLS ClientHello/ServerHello and SSH KEXINIT messages over TCP (IPv4 and IPv6; Ethernet, Linux cooked, raw IP and loopback link types) and gives a verdict per connection, plus the ClientHello/ServerHello in QUIC v1 and v2 Initial packets on UDP/443 (decrypted with the keys anyone can derive from the client's connection ID), grouped into one row per server, with a summary of who to fix on top (`summary` in `--json`). DNS answers in the capture (UDP and TCP port 53) name servers; macOS pktap captures (pcapng) add the process behind each connection. Without `--probe` it reads the file only and sends nothing.

## `app`

| Option | Effect |
|---|---|
| `<PACKAGES>...` | App packages: `.apk`, `.aab`, `.ipa`, or an `.app` directory (iOS or macOS). Each is read on its own. |

Reads the manifest or `Info.plist`, native libraries, dex files and framework binaries, and gives one row per TLS stack (Flutter, Cronet, OkHttp and the platform TLS, Conscrypt, bundled OpenSSL, Go, the Apple system TLS against the minimum OS) plus App Transport Security, cleartext and network security config rows. Reads the package locally, extracts and runs nothing, and sends nothing.

## `code`

Audit source code, IaC and deployment configs for post-quantum gaps across PHP/Laravel, Node/JavaScript/TypeScript, Go, Java, Python, Ruby, Rust, Bash, C, Swift, Kotlin, Objective-C, Terraform, CloudFormation, Dockerfiles, Compose, Kubernetes manifests and Helm values. Read-only and offline by default; with `--online`, Dockerfile and Compose images are also matched against the Post-Quantum Index (`https://postquantumindex.org/data/v1/index.json`) and use measured verdicts when available. Never runs the scanned code or reads `.env`; walks up from `PATH` to the repository root (`composer.json`, `package.json`, `go.mod`, `pom.xml`, `Package.swift`, `pyproject.toml`, `Gemfile`, `Cargo.toml`, `.tf`, `template.yaml`, `Dockerfile`, `compose.yaml` or `.git`). Guide: [Check source code](../guides/code.md).

| Option | Default | Effect |
|---|---|---|
| `[PATH]` | `.` | Repository or source directory to scan (root is auto-detected) |
| `--diff` | off | Print a unified diff of safe fixes on stdout without writing (table output only), with the why and prerequisites for each fix on stderr so stdout stays pipeable to `git apply` or `-o` |
| `--write` | off | Apply the safe fixes, checking each line still matches the scan, then re-scan |

It reports `code-pq-crypto` (info), `code-crypto-inventory` (not PQ ready / partly ready), `code-data-at-rest` (pq / partly ready / not PQ ready / info: symmetric ciphers and storage-encryption config), `code-key-custody` (pq / partly ready / not PQ ready / info: KMS/HSM/Vault/PKCS#11/keystore references and key specs), `code-cloud-tls` (not PQ ready / partly ready / info: CloudFront, ALB/NLB, Kubernetes/Helm TLS config gaps), `code-cloud-storage` (not PQ ready / info: RDS/EBS/S3 encryption defaults in IaC), `code-signing` (pq / partly ready / not PQ ready / info: code-signing and notarization commands/config and explicit signing algorithms), `code-<stack>-tls` / `code-deploy-tls` (not PQ ready), `code-openssl-conf` (not PQ ready), `code-laravel-db` (not PQ ready / info, cross-checked with Dockerfile PDO extensions), `code-<stack>-runtime` (info notes pointing to the runtime checks; browser/frontend JS and tooling scripts excluded) and `code-deploy-runtime` (info or inferred `not PQ ready` from Dockerfile/Compose base images; `--online` adds measured Post-Quantum Index verdicts, dates and evidence URLs when an image matches a measured product version). SARIF locations point at the real files and lines from the report's items. It takes `--strict`, `--min-coverage`, `--fix`, `--brief`, `--cbom` and `--profile nist` (NIST tier for JOSE/COSE identifiers and other evidence; `cnsa2`/`fips` are rejected). The report's `scope` is `code`.

## `keys`

```
pq-doctor keys [PATH...] [--strict] [--min-coverage PERCENT] [--cbom]
```

Scans files and directories (default `.`) for PEM/DER certificates, X.509 CRLs, PKCS#7/CMS certificate bundles, SSH public-key lines (`known_hosts`, `authorized_keys`, `*.pub`) and keystore/truststore metadata (JKS parsed without passwords for trusted certificates and private-key chains; PKCS#12/JCEKS/BCFKS recognized metadata-only), grades the certificate public key and signature algorithm (and SSH key type / JKS private-key leaf key) as `pq`, `partial`, `not_pq` or `unknown`, and reports one row per asset plus `info` keystore rows. It reads at most 1 MiB per file, 5,000 files and 64 MiB total, skips known large directories and symlinks, never decrypts private keys, prints no key material and contacts nothing. `--cbom` emits a CycloneDX 1.6 CBOM; `--strict`, `--min-coverage`, `--fix`, `--brief` and `--redact` work as with other report commands. `--profile cnsa2`/`fips` is a usage error: this command grades signature algorithms, not CNSA 2.0 key establishment; `--profile nist` adds the NIST classical tier and change dates for each certificate and SSH key. Scope is `keys`. See [Audit certificates and SSH keys](../guides/keys.md).

## `signatures`

```
pq-doctor signatures [TARGETS]... [--file FILE] [--sni NAME] [--parallel N] [--rate R] [--timeout S] [--strict] [--min-coverage PERCENT] [--cbom]
```

Probes TLS and SSH endpoints and grades the **signature/authentication algorithms they present**: TLS certificate public key, certificate signature, presented certificate-chain key/signature algorithms and handshake signature scheme; SSH host-key algorithms offered in `KEXINIT`. It also checks the presented chain's issuer/subject links, signatures, validity periods, CA constraints and hostname match, without a trust-anchor lookup or revocation check. Targets use the same syntax as `probe` (`host[:port]`, `https://`, `ssh://`, `postgres://`, ...). Verdicts are `pq`, `partial`, `not_pq` or `unknown`; QUIC targets are `unknown` (the certificate is hidden in the encrypted handshake) and IKEv2 targets are `unknown` (no `IKE_AUTH` is exchanged). It performs read-only handshakes, sends no application data and does not send `probe`'s `HEAD /` request. It needs no `--online` for named targets, is refused air-gapped for targets elsewhere, and `--profile cnsa2`/`fips` is not applicable; `--profile nist` adds the NIST classical tier, the presented chain listing (leaf first, last issuer, P-256 CA note when present) and change dates. Scope is `signatures`; asset is the endpoint for one target, like `probe`. See [Grade live endpoint signatures](../guides/signatures.md).

## `audit`

Audit a project end to end. Guide: [Audit a project end to end](../guides/audit.md).

| Option | Default | Effect |
|---|---|---|
| `[PATH]` | `.` | Repository or source directory for the `code` scan |
| `--target <TARGET>` | none | Also probe an endpoint (repeatable): `host[:port]`, `https://`, `ssh://`, `postgres://`, ... |
| `--no-host` | off | Skip the local host audit; run only source code and `--target` probes |

The report's `scope` is `audit`; it accepts `--strict`, `--min-coverage`, `--profile`, `--fix`, `--brief`, `--cbom` and `--timeout`. With `--no-host` and no `--asset`, the report is filed under the repository directory name.

## `bundle`

```
pq-doctor bundle [PATH] [--target <TARGET>]... [--no-host] -o <FILE.zip> --sign-key <FILE> [--sign-pq-key <FILE>] [options]
```

Runs the same audit as `audit` and writes one signed vendor evidence bundle zip in the `jackline-control-evidence-pack/1` format: the signed `report.json` (`scope` `audit`), `report.html`, `report.md`, `cbom.json` (CycloneDX 1.6, with the report's labels in `metadata.properties`), `README.txt` (scope, methodology, labels and summary) and the signed `MANIFEST.json`. Verify the whole zip offline with `pq-doctor verify <FILE.zip> --key <FINGERPRINT>`. Guide: [Vendor evidence bundles](../guides/verify.md#vendor-evidence-bundles).

| Option | Default | Effect |
|---|---|---|
| `[PATH]` | `.` | Repository or source directory for the `code` scan |
| `--target <TARGET>` | none | Also probe an endpoint (repeatable): `host[:port]`, `https://`, `ssh://`, `postgres://`, ... |
| `--no-host` | off | Skip the local host audit; run only source code and `--target` probes |
| `-o, --output <FILE.zip>` | required | Where to write the bundle zip (mode 0600 on unix) |
| `--sign-key <FILE>` | required | Ed25519 PKCS#8 private key (PEM or DER) that signs the report and the bundle manifest |
| `--sign-pq-key <FILE>` | none | Optional ML-DSA-65 PKCS#8 private key for a post-quantum co-signature on both |

It also takes `--asset`, the label flags (`--asset-label`, `--supplier`, `--owner`, `--environment`), `--strict`, `--min-coverage`, `--profile`, `--redact` (labels are kept), `--timeout` and `--plan`. It writes the zip itself, so `--json`, `--format` and `--cbom` are usage errors.

## `attest`

```
pq-doctor attest [PATH] [--target <TARGET>]... [--no-host] -o <FILE.zip> --sign-key <FILE> --sign-pq-key <FILE> [--valid-days DAYS] [--nonce NONCE] [options]
```

Runs the same audit and packages the same files as `bundle`, plus `attestation.json` in the `pq-doctor-attestation/4` format: the subject and labels bound to `report.json`, explicit claims (`transport-key-exchange`, `authentication-signatures` graded from `auth-evidence.json`, `symmetric-and-data-at-rest` graded from `data-evidence.json` plus `cloud-evidence.json`, `cryptographic-inventory`), hashes of every evidence file, ruleset id and digest, validity window, optional challenge nonce and limitations. It probes the `--target` endpoints for signature readiness, scans `PATH` for certificate/SSH public-key files (including JKS metadata), adding `auth-evidence.json`, records the source/config data-at-rest and key-custody inventory from `PATH` as `data-evidence.json`, and optionally reads saved cloud CLI JSON (`--cloud aws|gcp|azure --cloud-json FILE|DIR`) into `cloud-evidence.json` without contacting any cloud API; data-evidence rows list keystore/truststore paths without opening them; auth-evidence `keys` metadata parses JKS/truststore certificates without passwords and never decrypts private keys. `--redact` redacts all evidence rows and attestation targets like report findings. Legacy `pq-doctor-attestation/3`, `/2` and `/1` packs remain verifiable. The report and manifest are signed with Ed25519 and ML-DSA-65; `pq-doctor verify` requires the ML-DSA-65 co-signature and validates the attestation semantics (subject, claims against the report's counts/coverage and evidence files, evidence coverage, ruleset digest and expiry). Guide: [Post-quantum readiness attestations](../guides/attestation.md).

| Option | Default | Effect |
|---|---|---|
| `[PATH]`, `--target`, `--no-host`, `-o`, `--sign-key` | | As for `bundle` |
| `--sign-pq-key <FILE>` | required | ML-DSA-65 PKCS#8 private key (PEM or DER); an attestation needs a post-quantum signature |
| `--valid-days <DAYS>` | `90` | Validity window, 1 to 3650 days from creation. `verify` rejects an expired attestation |
| `--nonce <NONCE>` | none | Optional challenge nonce to bind the attestation to a verifier's request (1 to 256 characters, no control characters) |
| `--cloud <PROVIDER>` `--cloud-json <FILE\|DIR>` | none | Include cloud/KMS data-at-rest rows from saved cloud CLI JSON (`aws`, `gcp`, `azure`) as `cloud-evidence.json`; no cloud API is contacted. Repeatable `--cloud-json`; both flags are required together |

It also takes `--asset`, the label flags, `--strict`, `--min-coverage`, `--profile`, `--redact`, `--timeout` and `--plan`. `--json`, `--format` and `--cbom` are usage errors.

## `countersign`

```
pq-doctor countersign <PACK> -o <FILE.zip> --sign-key <FILE> --sign-pq-key <FILE> [--key <KEY>] [--pq-key <KEY>] [--assessor <NAME>] [--statement <TEXT>]
```

Verify an attestation pack and add an independent assessor's countersignature. The original `MANIFEST.json`, signatures and evidence files are unchanged; the output zip adds `ASSESSOR.json` (`pq-doctor-assessor-endorsement/1`) containing the assessor name, statement, review timestamp and the SHA-256 of the pack's exact manifest, signed with Ed25519 and ML-DSA-65. `verify` checks this sidecar when present.

| Option | Default | Effect |
|---|---|---|
| `<PACK>` | | The attestation pack to countersign; it must verify and contain `attestation.json` |
| `-o, --output <FILE.zip>` | required | Write the countersigned pack here (mode 0600 on unix) |
| `--sign-key <FILE>`, `--sign-pq-key <FILE>` | required | The assessor's Ed25519 and ML-DSA-65 PKCS#8 private keys (PEM or DER) |
| `--key <KEY>` | none | Pin the operator signer of the input pack (base64 Ed25519 key or fingerprint) |
| `--assessor <NAME>` | none | Assessor or organisation name recorded in `ASSESSOR.json` |
| `--statement <TEXT>` | reviewed and countersigned | Statement the assessor signs (1 to 2000 characters, no control characters) |

A pack already carrying `ASSESSOR.json` is refused; one endorsement per pack. `--plan` lists the pack read and the output write. Guide: [Post-quantum readiness attestations](../guides/attestation.md#independent-assessor-endorsement).

## `transparency`

```
pq-doctor transparency <PACK> -o <FILE.json> --sign-key <FILE> --sign-pq-key <FILE> [--key <KEY>] [--pq-key <KEY>] [--status logged|revoked] [--log <NAME>] [--reason <TEXT>]
```

Verify an attestation pack and issue a detached `pq-doctor-transparency/1` statement recording the exact `MANIFEST.json` and `attestation.json` SHA-256 hashes and a status, signed with Ed25519 and ML-DSA-65 by the log or registry operator. `pq-doctor verify <PACK> --transparency <FILE>` checks it offline; a `revoked` statement makes verification fail.

| Option | Default | Effect |
|---|---|---|
| `<PACK>` | | The attestation pack to record; it must verify and contain `attestation.json` |
| `-o, --output <FILE.json>` | required | Write the statement here (mode 0600 on unix) |
| `--sign-key <FILE>`, `--sign-pq-key <FILE>` | required | The log operator's Ed25519 and ML-DSA-65 PKCS#8 private keys (PEM or DER) |
| `--key <KEY>` | none | Pin the operator signer of the input pack (base64 Ed25519 key or fingerprint) |
| `--status <STATUS>` | `logged` | `logged` or `revoked` |
| `--log <NAME>` | none | Log name or URL recorded in the statement (1 to 256 characters, no control characters) |
| `--reason <TEXT>` | none | Reason recorded with a revocation (1 to 2000 characters, no control characters) |

## `logs`

| Option | Effect |
|---|---|
| `<FILES>...` | Access logs whose lines include the group (nginx `$ssl_curve`) |

`logs --json` uses the same envelope as every other command (`scope` `logs`), with the line and group counts in `summary` ([JSON output](json.md#logs-json)).

## `verify`

| Option | Effect |
|---|---|
| `<PACK>` | An evidence pack: a zip in the `jackline-control-evidence-pack/1` format (as exported by Hammer Control, or built by `pq-doctor bundle`/`attest`), with `MANIFEST.json` and `MANIFEST.json.sig` |
| `--key <KEY>` | The signer you expect: its base64 Ed25519 public key, or its fingerprint (32 hex digits, colons optional, any case). Without it, the key inside the pack is used and the output says the signer is not pinned |
| `--assessor-key <KEY>` | Pin the independent assessor's Ed25519 key or fingerprint; the pack must carry a valid `ASSESSOR.json` endorsement |
| `--transparency <FILE>` | A signed `pq-doctor-transparency/1` statement (JSON) to check against the pack; `revoked` makes verification fail |
| `--transparency-key <KEY>` | Pin the transparency signer's Ed25519 key or fingerprint (requires `--transparency`) |
| `--policy <FILE>` | Enforce a local `pq-doctor-policy/1` JSON policy: required attestation/PQ signature, pinned or allow-listed operator/assessor/transparency keys, profile/transport status allow-lists, maximum ages and live requirement |
| `--pq-key <KEY>` | Pin the ML-DSA-65 co-signer key or fingerprint (base64 public key or 32 hex digits); fails if the pack has no PQ co-signature or uses another key |
| `--assessor-pq-key <KEY>` | Pin the assessor's ML-DSA-65 key or fingerprint (base64 public key or 32 hex digits) |
| `--transparency-pq-key <KEY>` | Pin the transparency signer's ML-DSA-65 key or fingerprint (requires `--transparency`) |
| `--live` | Re-probe the `subject.targets` endpoints recorded in the attestation and compare each live verdict with the attested status; requires `--online`, contacts the targets only after the pack verifies, and fails on mismatch. `--plan` lists it |

Checks, in order, and reports every problem: the format is known; the Ed25519 signature over the manifest's exact bytes verifies (and the ML-DSA-65 co-signature, when the pack has one); the signer matches `--key`; every listed file is present with its size and SHA-256; no file is unlisted. If the pack lists `attestation.json`, it also validates the `pq-doctor-attestation/4` (or legacy `/3` / `/2` / `/1`) document: required ML-DSA-65 co-signature, timestamps and expiry, subject match with `report.json`, ruleset digest, claims against the report's counts/coverage and `auth-evidence.json`/`data-evidence.json`/`cloud-evidence.json`, evidence coverage and limitations. If the pack has `ASSESSOR.json`, it validates the assessor's Ed25519 + ML-DSA-65 endorsement over the exact manifest hash and checks `--assessor-key` when given. If `--transparency` is given, it validates the statement's Ed25519 + ML-DSA-65 signatures, hashes, timestamp, status and optional pin; a revoked status fails verification. With `--policy FILE`, it enforces the policy JSON (`pq-doctor-policy/1`): `require_attestation`, `require_pq_signature`, `require_operator_pin`, `require_assessor`, `require_assessor_pin`, `require_transparency`, `require_transparency_pin`, allow-lists `operator_keys`/`assessor_keys`/`transparency_keys`, `max_age_days`, `max_transparency_age_days`, `allowed_profiles`, `allowed_attestation_formats`, `allowed_transport_status`, `allowed_signature_status`, `allowed_data_at_rest_status` and `require_live`. With `--live --online`, it re-probes the endpoints in `attestation.subject.targets` and fails if a live verdict differs from the attested one. Exits 0 when the pack verifies, 2 when it doesn't, 1 when the file isn't a readable zip, a policy is malformed, or on a usage error. Table or `--json` (`--format html` and `--format prometheus` are usage errors); `-v` lists every file. Reads the zip in memory only (at most 512 MiB per file, 1 GiB in all, 100,000 entries), extracts nothing, never opens an entry name as a path, and contacts nothing unless `--live --online` is given (which probes the attestation's `subject.targets`; refused air-gapped). See [Verify an evidence pack offline](../guides/verify.md) and [Post-quantum readiness attestations](../guides/attestation.md).

## `verify-report`

| Option | Effect |
|---|---|
| `<FILE>` | A saved `--json` report, signed with `--sign-key` (`-` reads stdin) |
| `--key <KEY>` | The signer you expect: its base64 Ed25519 public key, or its fingerprint (32 hex digits, colons optional, any case). Without it, the key inside the report is used and the output says the signer is not pinned |

Checks that the report is a pq-doctor JSON document; that the `signature` metadata is `pq-doctor-report-signature/2` with algorithm `Ed25519`; that its fingerprint matches its public key; that the Ed25519 signature verifies over the canonical report JSON without the `signature` field followed by the canonical signature metadata without signature values (object keys sorted, no whitespace); that the optional ML-DSA-65 `signature.pq` co-signature verifies over the same bound bytes when present; and that the signer matches `--key` when given. Reports every problem. Exits 0 when verified, 2 when not (unsigned, changed, wrong key, bad metadata or co-signature), 1 when the file isn't readable JSON or on a usage error. Table or `--json` (`--format html` and `--format prometheus` are usage errors); contacts nothing. See [Signed reports](../guides/verify.md#signed-reports).

## `push`

```
PQ_DOCTOR_TOKEN=... pq-doctor push <URL> [--file <FILE>] [--ca <FILE>]
```

| Option | Default | Effect |
|---|---|---|
| `<URL>` | | The server's ingest URL, e.g. `https://control.example/api/v1/reports`. HTTPS only; `http://` is accepted only for a server on this machine (`127.0.0.1`, `localhost`, its own address), for testing |
| `--file <FILE>` | scan | Send this saved `--json` report as it is, byte for byte, instead of scanning. `-` reads stdin. It must be a pq-doctor report (`"tool": "pq-doctor"` and a `findings` list) |
| `--ca <FILE>` | | Also trust the CA certificates in this PEM file, for a server with a private CA. The Mozilla roots are always trusted. There is no option to skip certificate checks |
| `--ssh-port`, `--https-port`, `--config-root`, `--domain`, `--timeout` | as `scan` | The scan's options, without `--file`. `--timeout` is also the connect timeout to the server |

Without `--file`, `push` runs the same audit as `scan` and sends its JSON report; the global `--asset` and `--asset-label` name it. With `--sign-key`, the JSON sent (from the scan or read with `--file`) is signed first; without it, `--file` is sent byte for byte. With `--file` the report already names its asset and labels, so `--asset`, `--asset-label`, `--supplier`, `--owner` and `--environment` are an error. `push` contacts only the URL you give, like `probe`'s targets: no `--online` needed. The scan inside it stays offline unless you add `--online`, which additionally turns on the scan's outbound checks, as it would for `scan --online`.

The token comes from the `PQ_DOCTOR_TOKEN` environment variable only. There is no flag for it, so it never shows in a process list or shell history, and pq-doctor never prints it, not in errors and not in `--plan`. It is sent as `Authorization: Bearer`. A missing token exits 1 before anything is read or sent.

The connection goes through the [network gate](security.md#the-network-gate-and-air-gapped-mode) as `push`, a target you name: allowed by default, refused air-gapped for anything but this machine, and listed in the contact line. TLS 1.3 or 1.2 with X25519MLKEM768 offered first. One `POST` with `Content-Type: application/json`, gzip-compressed (`Content-Encoding: gzip`) when the report is over 64 KiB. Redirects are not followed, so the token goes only to the URL you give.

| Server answers | pq-doctor |
|---|---|
| 201 | `Pushed <asset> to <host> (created)`, exit 0 |
| 200 with `{"status":"duplicate"}` | `Pushed <asset> to <host> (duplicate: already stored)`, exit 0 |
| 401 | `token rejected (bad or revoked)`, exit 1 |
| 403 | `outside this token's label scope`, exit 1 |
| 413 | `report too large (server limit)`, exit 1 |
| 422 | The server's `{"error": "..."}` message, exit 1 |
| 429 | Waits as `Retry-After` says (seconds or an HTTP date, at most 60 s; 5 s without one) and tries once more; a second 429 exits 1 |
| Anything else | The status and the start of the body, exit 1 |

With `--json` it prints what was delivered: `{"status": "created", "http_status": 201, "asset": "web-01", "url_host": "control.example"}`. `push` reports delivery only: its exit status is 0 or 1, never a PQ verdict, and it takes no `--strict` or `--min-coverage`. Run `pq-doctor scan --strict` separately for that.

## `push-attestation`

```
PQ_DOCTOR_TOKEN=... pq-doctor push-attestation <URL> --file <PACK.zip> [--transparency <FILE>] [--ca <FILE>]
```

Uploads a signed attestation pack to a server that accepts pq-doctor attestations, e.g. Hammer Control's `https://api.hammercontrol.com/v1/attestations`. The body is `multipart/form-data` with `pack` (`application/zip`) and, when given, `transparency` (`application/json`, a detached `pq-doctor-transparency/1` statement). The pack and statement are sent byte for byte; the server verifies them with `pq-doctor verify --json --policy ...` and returns its stored attestation id/status.

| Option | Default | Effect |
|---|---|---|
| `<URL>` | | The attestation import URL (`https://api.hammercontrol.com/v1/attestations`). HTTPS only; `http://` is accepted only for a server on this machine, for testing |
| `--file <FILE>` | required | The signed attestation pack (`.zip`, at most 50 MiB). `-` reads stdin |
| `--transparency <FILE>` | none | Optional detached transparency/revocation statement (JSON, at most 64 KiB); `-` reads stdin |
| `--ca <FILE>` | | Also trust the CA certificates in this PEM file, for a server with a private CA; Mozilla roots are always trusted |
| `--timeout <SECONDS>` | `5` | Connect timeout |

Like `push`, it uses only `PQ_DOCTOR_TOKEN` (never printed), goes through the network gate as a named target (no `--online` needed; refused air-gapped for anything but this machine), offers X25519MLKEM768 first and checks the certificate. `--asset`, labels and `--redact` are rejected: set those when you create the pack with `pq-doctor attest` / `--redact`. Redirects are not followed; a 429 retries once as `Retry-After` says. `--plan` lists the files read, token source, URL/path and multipart upload without reading or sending anything.

| Server answers | pq-doctor |
|---|---|
| 201 / 202 | `Uploaded attestation to <host> (accepted, <status>, <id>)`, exit 0 |
| 200 with `"duplicate": true` or `"status": "duplicate"` | `Uploaded attestation to <host> (duplicate: already stored, <status>, <id>)`, exit 0 |
| 401 | `token rejected (bad or revoked)`, exit 1 |
| 403 | `outside this token's scope`, exit 1 |
| 413 | `attestation pack too large (server limit)`, exit 1 |
| 422 | The server's `error`/`message`/`reason`, exit 1 |
| 429 | Waits as `Retry-After` says (at most 60 s; 5 s without one) and tries once more; a second 429 exits 1 |
| Anything else | The status and start of the body, exit 1 |

With `--json` it prints what was delivered: `{"status":"created","http_status":202,"attestation_id":"att_...","attestation_status":"pending","url_host":"api.hammercontrol.com"}`. It reports delivery only (exit 0 or 1), never a PQ verdict; verification runs on the receiving server.

## `mcp`

```
pq-doctor mcp
```

Runs a read-only stdio Model Context Protocol server for AI agents. It speaks newline-delimited JSON-RPC 2.0 on stdin/stdout and takes no report output flags (`--json`, `--format`, `--output`, `--plan` and `--cbom` are refused). The tools are `pq_doctor_info`, `pq_doctor_scan`, `pq_doctor_probe`, `pq_doctor_code`, `pq_doctor_keys`, `pq_doctor_signatures`, `pq_doctor_verify` and `pq_doctor_verify_report`; each runs the same binary with `--json`, so the normal network gate, air-gap, redaction and report limits apply. `verify` and `verify-report` return exit-2 verdicts as normal tool results; unreadable input or usage errors are tool errors. No signing keys or write operations are exposed. See [MCP server for AI agents](../guides/mcp.md).

## `merge`

```
pq-doctor merge <REPORTS...|DIR|-> [--all] [--group-by BY] [--strict] [--min-coverage PERCENT] [--cbom]
```

| Option | Default | Effect |
|---|---|---|
| `<REPORTS...\|DIR\|->` | | Saved `--json` reports: files, directories (every `*.json` and `*.ndjson` under them, recursively, in name order; links to directories are not followed) or `-` for stdin. A file can hold one report or several in a row (NDJSON, `cat *.json`, `kubectl logs` output); at most 64 MiB each |
| `--all` | off | Keep every report. Without it, only the newest (by `generated_at_unix`) per asset and scope is kept |
| `--group-by <BY>` | `asset` | Group the table, HTML and Markdown by `asset`, `os` (host audits; other scopes are `not a host audit`), `scope` or `label:<KEY>` (an `--asset-label` key; `<KEY> not set` for assets without it) |
| `--cbom` | off | One CycloneDX 1.6 CBOM of every report's components, each named under its asset |
| `--strict`, `--min-coverage` | | Judge the fleet's totals: every row with a verdict, from every asset. Same exit status as every command. There is no `--profile`: each report keeps its verdicts, and the fleet's `profile` is theirs, or `mixed` |

Each document must be a pq-doctor report (`"tool": "pq-doctor"`, `schema_version` 1.x, a `findings` list). Anything else (not JSON, another tool's JSON, a 2.x report, a fleet report) is skipped with a warning on stderr naming the file, the line for multi-report files, and why; with nothing left to merge it exits 1, as it does for a path that doesn't exist.

The output is a fleet: a line per asset (scope, signature status, coverage, not PQ ready / partly ready / unknown counts, worst status), the checks that are not PQ ready on the most assets ("fix first across the fleet"), then the totals. `--json` prints the [fleet report](json.md#fleet-reports-merge): `scope` `fleet`, an `assets` list (each with its report's `signature` status: `verified`, `unsigned` or `invalid`; table and Markdown show `verified+pq` when an ML-DSA-65 co-signature also verified), and every row with its `asset` and an id prefixed `<asset>/`. Signed and unsigned reports are both accepted; an invalid signature is flagged, not hidden. With `--sign-key`, the merged fleet report itself is signed. `--format html` adds a searchable assets table to the [HTML report](../guides/html-report.md); `markdown` gives the totals and the assets table; `sarif` puts each result under its own asset; `--format prometheus` gives fleet totals and per-asset coverage, counts and rows ([Prometheus metrics](../guides/prometheus.md)). `--redact` pseudonymises every asset and host name the way it does for one report. `--plan` lists the files it would read. `merge` contacts nothing. See [Scan a fleet](../guides/fleet.md).

## `diff`

```
pq-doctor diff <BEFORE> <AFTER> [--fail-on-new] [--format table|json|markdown|prometheus]
```

Compares two saved `--json` reports (single-host or `merge` fleet reports) without contacting anything. Rows are matched by asset and stable finding id, falling back to check + layer when an id is missing or changed; unchanged rows are counted but not listed.

| Kind | Meaning |
|---|---|
| `new` | A row in `AFTER` that was not in `BEFORE` |
| `regressed` | A row got worse (for example `pq` → `partial` or `not_pq`) |
| `fixed` | A row became PQ ready (any status → `pq`) |
| `improved` | A row got better but is not PQ ready yet |
| `changed` | Same status, different detail |
| `removed` | A row in `BEFORE` that is absent from `AFTER` |

The table and Markdown output list changes with the before → after status and the row's fix hint when it has one; `--json` prints a diff document with `summary` and `changes` (see [JSON output](json.md#diff-reports-diff)); `--format prometheus` prints change counts and one sample per changed row ([Prometheus metrics](../guides/prometheus.md)). `--fail-on-new` exits 2 if any new row is not PQ ready (`not_pq`, `partial` or `unknown`) or any row regressed; exit 0 otherwise. `--format html` and `--format sarif` are not available for `diff`. `--redact` pseudonymises both reports consistently before comparing.

## `trace-server`

| Option | Default | Effect |
|---|---|---|
| `--listen <ADDR:PORT>` | `127.0.0.1:8443` | Where to listen. Only there: the default keeps it on this machine |
| `--cert <FILE>`, `--key <FILE>` | generated | Certificate chain and private key (PEM), e.g. from your internal CA. Give both or neither |
| `--name <NAME>` | | Another DNS name or IP for the generated certificate (repeatable); it always covers `localhost`, `127.0.0.1`, `::1` and the listen address |
| `--cert-out <FILE>` | stdout | Write the generated certificate (public) to this file instead of printing it |

Answers `GET /cdn-cgi/trace` over HTTPS with Cloudflare-style `key=value` lines, including `kex=` (the group the connection negotiated, X25519MLKEM768 offered first) and `tls=`. Prints the trace URL and the certificate's SHA-256 fingerprint at start, one line per request on stderr, and runs until stopped.

## `completions` and `man`

| Command | Prints |
|---|---|
| `completions bash` | bash completion script (bash-completion) |
| `completions zsh` | zsh completion function (`_pq-doctor`) |
| `completions fish` | fish completions |
| `completions powershell` | PowerShell `Register-ArgumentCompleter` script |
| `completions elvish` | elvish completions |
| `man` | One man page (section 1) for the whole CLI: the global options, then each command with its own synopsis and options, exit status and environment |

Both are generated from the same definition as `--help`, so they always match the binary. The release archives, `.deb`/`.rpm` packages, Homebrew and `install.sh` already install them; see [Shell completions and man page](../getting-started/installation.md#shell-completions-and-man-page) for manual setup.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Success (and, with `--strict`, nothing is not PQ ready; with `--min-coverage`, coverage is at or above the threshold). Also `--help`, `--version` and `--plan` |
| 1 | pq-doctor failed: bad arguments or an option the command doesn't take (a usage error), unreadable input, no Kubernetes credentials, a contact air-gapped mode refuses (`--online`, a target elsewhere), an image archive a limit refuses, or a `push` the server didn't accept |
| 2 | `--strict` and at least one row is not PQ ready (for `logs`: at least one classical connection), `--strict-partial` and at least one row is partly ready, or coverage is below `--min-coverage` (`bundle` and `attest` included). For `verify`: the evidence pack did not verify; an attestation is expired, tampered or missing its required ML-DSA-65 signature; an assessor endorsement is invalid or misses `--assessor-key`; a transparency statement is invalid, mismatched or revoked; the policy gate rejects the pack; or live re-verification finds a mismatched target. For `verify-report`: the report did not verify (unsigned, changed, wrong key or bad co-signature). For `diff --fail-on-new`: a new non-PQ-ready row or a regression. With `--strict --profile nist`, also any row with a component disallowed for new use on `--as-of`; `gate.reasons` carries `post_quantum` and/or `nist_disallowed`, and the `NIST tier disallowed` line lists only `gate.nist_disallowed_rows` |
| 3 | A gate (`--strict`, `--strict-partial` or `--min-coverage`), and nothing was judged: no row is `pq`, `partial` or `not_pq` (a log without `$ssl_curve`, a capture without handshakes, a scan that found nothing), or a declared target could not be tested (unless `--allow-unreachable`; zero judged rows still exits 3). For `http`: TLS failed for another reason (certificate, name, or TLS 1.3 unsupported). For `http`, 2 also means PQ refused |
| 4 | `http --fail` only: HTTP response status 400 or above (the request was sent) |

Partly ready and unknown rows do not fail `--strict` by themselves; partly ready rows count as not yet PQ ready in coverage and fail `--strict-partial`, while unknown and info rows are outside the denominator. Unknown rows from declared targets fail the gate with exit 3; unknown rows the scan discovered on its own do not. Partly ready rows pass unless `--strict-partial` is set. A declared target that cannot be tested makes `--strict`, `--strict-partial` or `--min-coverage` exit 3 unless `--allow-unreachable` is given for a `dns`, `refused` or `timeout` failure; `--allow-unreachable` never waives a host that answered without a verdict or the zero-judged exit 3. Exit 2 prints a closing line before `Contacted:` with the failing rows (or the coverage shortfall); `gate.failed_rows` in JSON carries the rows. A usage error is never 2, so a typo in a CI flag can't pass for "not PQ ready".

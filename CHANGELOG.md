# Changelog

All notable changes to pq-doctor are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

## 0.65.2 - 2026-12-30

### Added

- **Structured TLS handshake outcomes and the gate object.** `HandshakeOutcome` now records the captured bytes and rustls alert (alert name, closed/reset before any TLS reply, closed/reset after bytes, non-TLS first bytes, timeout with the real seconds, wrong version, other) instead of guessing a refusal; closed/reset alone with no successful classical handshake is `unknown`. Adds `--strict-partial`, the top-level `gate` object in JSON, Markdown, GitHub summaries and SARIF run properties, `findings[].declared`, `--min-coverage`/`--strict` flag names in gate messages, reason-specific fix-plan titles and a one-line gate-pass notice for partly ready or allowed unreachable targets. Schema version is 1.14.

### Fixed

- **Timeout, non-TLS and timeout-shaped errors.** A read timeout now appears as `no reply within N s (timeout)` with gate reason `timed out after N s` and a `--timeout` plan step, not a raw `os error`; ports that answer without TLS show at most 16 printable first bytes (`the port answered, but not with TLS (first bytes: 'HTTP/1.1 400')`, gate reason `not a TLS service`); DNS and connection-refused rows show concise text while JSON `detail` keeps the original error.
- **Gate truthfulness.** `--allow-unreachable` only waives declared unreachable targets and never waives the zero-judged exit 3; unknown rows from declared targets exit 3 while scan-discovered unknown rows do not; gate messages name the active flag(s) and end with `Add --allow-unreachable to skip targets that cannot be reached.`; fix plans separate `First: targets that could not be tested`, print a single group heading without repeating the summary line, and use a single blank line before gate messages. CI docs include the full gate truth table; the TLS findings glossary, JSON reference and schema describe the new outcomes.

## 0.65.1 - 2026-12-30

### Fixed

- **Strict declared-target tracking.** Under `--strict` or `--min-coverage`, an unreachable declared target (DNS failure, timeout, connection refused) now exits **3** with a `Could not test (exit 3): ...` message before `Contacted:`; exit 2 still wins when a row is not PQ ready. Unknown rows are outside the judged coverage denominator (`coverage.total = pq + partial + not_pq`) and the verdict/HTML/Markdown/job summary explain could-not-test and info rows. Fix plans separate could-not-test actions from fixes and follow-up checks, list them first, and show action ranges as `Actions 1 to 2`. `audit --json` now includes the source-scan `summary` counts; `--allow-unreachable` restores the old gate behaviour. Outputs use real singular/plural forms and `code` plan/footer repetition was removed. GitLab/GitHub CI examples use generic hosts and document exit 3, `--allow-unreachable`, and third-party scheduling.

- **CI output accuracy and readability.** The verdict no longer claims "nothing classical found": it reports that key exchange is PQ ready and, when classical certificates or signatures are present, points to the Classical public-key exposure section. Counts say rows (judged rows in the denominator) and explain excluded info rows. Node declarations name their source (`package.json engines.node`, `.nvmrc`, `.node-version`), ranges such as `>=22.0.0` call out that 22.0 to 22.19 lack ML-KEM, and code scans include scanned/excluded file counts in both the footer and JSON `summary`. Fix plans split info rows into follow-up checks, use short untruncated titles, full group headings, clear step counts, omit `Needs root` when none need it, and state the runtime measurement limit without presuming an upgrade is needed. Hidden row items are shown inline up to five (and say "and N more, add -v" above that). The installer has a quiet mode used by the action. In text reports the `Contacted:` line prints on stdout as the last line; machine formats keep it on stderr. Certificate-signature exposure names the certificate, issuer and leaf/intermediate/root/cross-signed role and groups rows per certificate. Docs now cover the GitHub Action workflow, a GitLab CI guide, strict/fix semantics, third-party target jobs and measured runtime.

## 0.65.0 - 2026-12-30

### Added

- **Mobile platforms and clients index category (harness and pages only; no emulator/simulator verdict is published before the physical-device check).** Adds Android, iOS and Flutter client harnesses, weekly emulator/simulator workflow, `emulator`/`simulator`/`device` evidence levels, mobile result fields and `platform_image_id`, `tls_stack_kind` validation from two ClientHello captures, separate mobile summary counts, limits blocks and the "Which of my users negotiate post-quantum?" guide. Adds mobile exclusions to requests.
- **`pq-doctor http` command.** Sends an HTTPS request that requires post-quantum key exchange: no request line, header or body leaves the machine until TLS 1.3 completes with an allowed post-quantum group and the certificate is verified, with no classical fallback and no retries. Supports body input, custom headers, redirects with per-hop verification, stable exit codes, JSON output, `--cacert`/`--sni`, and reference/guide docs with failure texts generated from the same message source as the binary.
- **JavaScript stack coverage in `pq-doctor scan`.** Adds outbound rows for `npm`, `Yarn` and `pnpm` (using the Node.js TLS runtime they run on), plus `Bun` (BoringSSL) and `Deno` (Rust TLS), with `--online` handshake testing, heal plans and docs.
- **GitHub Actions job summary and annotations.** `pq-doctor --github-summary` writes a compact Markdown summary (verdict or explicit no-verdict state, actionable rows and next steps, capped), and `--github-annotations` emits inline file/line annotations for `code` findings plus job-level errors/warnings for other rows. The composite action enables both by default, exposes `exit-code`, and stays compatible with older binaries by feature-detecting the flags.

### Fixed

- **Clearer `code` output and logo in CI logs.** Table output now always prints the pq-doctor wordmark, colored on a terminal and monochrome when piped or in CI. Runtime rows spell out concrete upgrade targets (`Node 24.x LTS` or `22.20+ LTS`, `Go 1.24+`, `JDK 27+`, `Python 3.14.6+`, `rustls 0.23.27+` or `OpenSSL 3.5+`), identify the first outbound call site inline, and explain when `--strict` exits 3 because source-only rows have no PQ verdict. pq-bot comments (GitHub Action, GitLab component, Bitbucket Pipe) list the nearest measured PQ-ready upgrade target, and the CI guide documents GitLab and Bitbucket pipeline examples.

## 0.64.0 - 2026-12-29

### Added

- **`pq-doctor blockchain` command.** Grades blockchain public keys and signatures in JSON signing reports and text files, and runs local signing probes with `--probe bitcoin|ethereum|solana` that generate a throwaway key, sign and verify a test message with the product CLI. Covers secp256k1 ECDSA, Ed25519, DER ECDSA and explicit post-quantum scheme names such as ML-DSA, SLH-DSA, XMSS, Falcon and SPHINCS+. Read-only and offline; never parses or prints private keys. Adds `tests/blockchain.rs` and a guide.
- **Blockchain and cryptocurrency category.** Adds `bitcoin-core`, `ethereum-geth` and `solana` with a signing harness that runs the released `pq-doctor blockchain --probe` command inside each pinned official image, signs a test message and stores pq-doctor's raw report. Adds a roadmap of pending blockchain products.
- **Signature measurement in the index.** Client and server TLS results now record a separate signature verdict and detail from the presented TLS certificate key and signature, handshake signature, or SSH host keys. Client-side TLS cases run a second handshake with an ML-DSA-65 test certificate to measure client signature support, and a third handshake against a pure ML-KEM-1024 server to measure the CNSA 2.0 client profile. Server-side TLS cases run a second start with an ML-DSA-65 test certificate and record whether the server serves an ML-DSA certificate. Host-image cases test the image's nginx with an ML-DSA-65 test certificate, and Cassandra uses a PKCS12 keystore built from the same test certificate. SSH host keys remain the product's offered algorithms. The v1 JSON and product pages expose the signature fields alongside the key-exchange verdict. Protocols where the probe does not present a certificate, such as WireGuard, remain Not measured.

### Fixed

- **Bot version lines follow each product's release scheme.** Product definitions now declare `line_depth` (1 or 2), the v1 index exposes it, and pq-bot uses it for both change labels and PR-versus-issue decisions. Python 3.8 to 3.11, Alpine 3.20 to 3.22, Go 1.23 to 1.27, Ruby 3.1 to 3.4, Erlang 27 to 29 and PHP 8.0 to 8.4 are now major-line changes that open an issue instead of a PR. Adds tests for Python 3.8 and Alpine 3.20.

## 0.63.0 - 2026-12-28

### Added

- **Independent TLS group enumeration.** `pq-doctor probe --enumerate-groups` runs one independent TLS 1.3 handshake per named group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`) plus an independent TLS 1.2 handshake, with no gating between probes. Evidence records `group_probes` as accepted, refused (TLS alert) or unknown (timeout/reset/closed). Adds pure ML-KEM-768 and TLS 1.2 evidence fields and bumps the report schema to 1.13. The public lab self-check reaches 144 correct, 0 wrong and 0 abstained across the 144 accuracy cells.
- **pq-doctor GitHub bot.** Adds the `pq-bot` composite action with comment mode (sticky PR comments with measured verdicts and evidence), upgrade mode (Dependabot-style PRs for Dockerfile, Compose and supported manifest constraints, with major-bump issues, EOL filtering, variant matching, digest refusal, signed snapshot verification and a default cap of 3 PRs), configuration example, tests and docs.

### Fixed

- **FIPS 203 profile on host rows.** A host-scan row whose detail says the TLS library lacks ML-KEM, or that the default crypto policy does not offer it, no longer passes the FIPS 203 profile; only final ML-KEM evidence counts. Adds regression tests in both directions (ready and not ready), including an IKE detail saying the responder chose a proposal without ML-KEM. The Post-Quantum Index also corrects the previously published host rows and IKE profile results.

## 0.62.1 - 2026-12-27

### Added

- **Post-Quantum Index MCP.** Adds the hosted remote MCP endpoint `https://postquantumindex.org/mcp` (Streamable HTTP JSON-RPC 2.0, read-only, no API key) with `pq_index_search`, `pq_index_lookup`, `pq_index_catalog` and `pq_index_reports`, plus the `pq_doctor_index` tool in the local `pq-doctor mcp` stdio server for querying the public index dataset and signed receipts. Adds `/data/reports.json` and `/mcp.json` metadata.

## 0.62.0 - 2026-12-26

### Added

- **FIPS 203 algorithm profile.** `--profile fips` judges key exchange with a strict final ML-KEM rule: only final standardised ML-KEM groups such as `X25519MLKEM768` or `MLKEM1024` count, draft Kyber names do not, and rows inferred only from a version are unknown. Works with the existing `--profile fips` profile output, fleet/export profiles and docs (`docs/guides/fips.md`); it checks algorithm and group names only, not CMVP validation or an active FIPS provider. The Post-Quantum Index harness records optional FIPS results when the binary supports the profile.

- **`pq-doctor index` query command.** Looks up a product version in the public Post-Quantum Index compact dataset (`/data/v1/index.json`) and prints the measured verdict, key exchange, evidence URL and signed receipt links. Supports `--json` and `--source` for a local dataset file; contacts only the index host and is listed in the contact line.
- **Post-Quantum Index system.** Adds `index/` product definitions, schemas, harnesses (host, server-tls, server-ssh, client-tls, os-runner, cluster), result collection and change control, plus `scripts/build_index.py`, `scripts/index_ci.py`, `.github/workflows/index.yml`, the standalone Compass-themed index site at `postquantumindex.org` (custom HTML/CSS/JS generated by `scripts/build_index_site.py`, no MkDocs UI), methodology/data/changelog/badge pages and the Index dispute issue template. Initial definitions cover Ubuntu 24.04, OpenSSL 3.5 (server and client) and nginx 1.30/1.31; CI validates definitions and runs harness self-tests.

## 0.61.0 - 2026-12-25

### Added

- **FreeBSD port and Fedora/EPEL packaging recipes.** `packaging/freebsd/security/pq-doctor` contains the FreeBSD port skeleton (`USES=cargo`, `Makefile.crates`, `distinfo`, `pkg-descr`), built/installed/packaged and linted on real FreeBSD 15.1. `packaging/fedora/pq-doctor.spec` plus `make-vendor-tarball.sh` build the release source with vendored crates and install completions/man page, verified in Fedora 43 and AlmaLinux 9 (EPEL-like) containers. Adds the path-filtered `Packaging recipes` CI workflow; port submission/EPEL review still need external accounts/reviewers.

- **GCP/Azure contract playground.** `scripts/gcp-azure-playground.sh` replays sanitized recorded `gcloud`/`az` outputs through fake CLI shims, verifies live-fetch rows match `--from-json`, contact lines, `--plan`, fixes and redaction for GCP (28 rows) and Azure (31 rows), and optionally runs `fsouza/fake-gcs-server` in Docker for GCS bucket metadata coverage. CI runs it alongside the AWS Moto playground.

- **Cloud data-at-rest expansion, phase 4.** `pq-doctor cloud` now also inventories AWS SQS queue encryption (`aws-sqs-encryption`) and SNS topic encryption (`aws-sns-encryption`), GCP Compute snapshots (`gcp-snapshot-encryption`) and AlloyDB clusters (`gcp-alloydb-encryption`), and Azure Cache for Redis (`azure-redis-encryption`) and Service Bus namespaces (`azure-servicebus-encryption`). Adds live read-only CLI calls, offline JSON ingestion, redaction, `--plan` commands/IAM roles, fixes where applicable, attestation cloud-evidence checks, fixtures, fake-CLI tests and docs; the local Moto AWS playground now seeds SQS/SNS (34 rows across 18 checks).


- **Cloud deployment-config checks in `pq-doctor code`.** `code-cloud-tls` flags CloudFront viewer/origin protocol and legacy minimum protocol versions, ALB/NLB HTTPS/TLS listeners without `ssl_policy`, plaintext HTTP listeners, Kubernetes ingress redirect/allow-http annotations, Gateway HTTP listeners, Ingress without `spec.tls` (info) and Helm values disabling ingress TLS. `code-cloud-storage` flags RDS clusters/instances, EBS volumes/EC2 block devices and EBS default-encryption settings that omit encryption, plus S3 buckets with no explicit encryption configuration (info, inferred default). `code-terraform-tls`/`code-cloudformation-tls` now also flag classical TLS 1.3 ELB policies without a PQ part. Adds docs, fixes, schema-validated tests and `(inferred)` source/config evidence.

## 0.60.0 - 2026-12-25

### Added

- **Per-check cloud status policy gates.** `verify --policy` adds `cloud_check_statuses`, a map of cloud-evidence check names to allowed statuses (for example `{"aws-opensearch-encryption":["pq"]}`). Every row for a named check must be in its list, and missing checks, v1-v3 packs or packs without v4 cloud evidence fail closed; unknown checks/statuses and empty lists fail policy loading. `verify --json` exposes `attestation.cloud_evidence.check_statuses`.

## 0.59.0 - 2026-12-25

### Added

- **Local AWS playground.** `scripts/aws-playground.sh` runs Moto in Docker, seeds real resources through the AWS CLI and asserts `pq-doctor cloud aws --online` rows, statuses and fixes; CI runs it on every push and pull request. Also filters `ec2 describe-snapshots` rows whose `OwnerId` is not the caller's account.
- **Cloud data-at-rest expansion, phase 3.** `pq-doctor cloud` now also inventories AWS OpenSearch domain encryption (`aws-opensearch-encryption`) and ECR repository encryption (`aws-ecr-encryption`), GCP Firestore database encryption (`gcp-firestore-encryption`), and Azure Container Registry encryption (`azure-acr-encryption`). Includes live read-only CLI calls, offline JSON ingestion, redaction, `--plan` commands/IAM roles, attestation cloud-evidence classification, fixes where applicable, fixtures/tests and docs.

## 0.58.0 - 2026-12-25

### Added

- **Cloud data-at-rest expansion, phase 2.** `pq-doctor cloud` now also inventories AWS Redshift cluster encryption (`aws-redshift-encryption`), ElastiCache replication-group encryption (`aws-elasticache-encryption`) and EBS snapshot encryption (`aws-ebs-snapshot-encryption`); GCP Filestore (`gcp-filestore-encryption`) and Bigtable (`gcp-bigtable-encryption`) encryption; and Azure PostgreSQL/MySQL Flexible Server encryption (`azure-postgres-encryption`, `azure-mysql-encryption`). Includes live read-only CLI calls, offline JSON ingestion, redaction, `--plan` commands/IAM roles, attestation cloud-evidence classification, fixes for non-PQ states, fixtures, live-fetch tests and docs.

## 0.57.0 - 2026-12-25

### Added

- **Cloud data-at-rest expansion.** `pq-doctor cloud` now also inventories AWS RDS cluster storage encryption (`aws-rds-cluster-encryption`) and DynamoDB table encryption (`aws-dynamodb-encryption`), GCP BigQuery dataset (`gcp-bigquery-encryption`) and Cloud Spanner instance (`gcp-spanner-encryption`) encryption, and Azure SQL database TDE (`azure-sql-encryption`) and Cosmos DB account (`azure-cosmosdb-encryption`) encryption, including live read-only CLI calls, offline JSON ingestion, redaction, attestation cloud-evidence classification, `--plan` commands/IAM permissions, fixes where applicable and docs/fixtures/tests.

## 0.56.0 - 2026-12-24

### Security

- **Security hardening from the deep audit.** `--redact` now covers signed attestation targets, cloud account/resource names across `heal --from`/`merge`/`diff`/`attest --cloud`, `verify`/`verify-report`, relative and Windows drive paths, single-label certificate CN/SANs, JWK `kid`s and fatal error messages. Report signatures move to `pq-doctor-report-signature/2`, binding the Ed25519 and ML-DSA-65 signatures to the signature metadata so PQ blocks cannot be swapped or stripped; legacy `/1` signatures are rejected. Empty or truncated `MANIFEST.json.mldsa65.sig`/`MANIFEST.json.sig` now fail verification. Verify rejects duplicate names, header-inconsistent/overlapping zips, over-limit manifests and zip-bomb budget error bypasses; `verify --live` refuses unverified packs and requires `--online`. Policy gates fail closed on invalid signatures, future-dated statements and `policy.passed` follows full verification. MCP path arguments are protected with `--`, request/child output are bounded, OTLP custom header values are redacted and framing headers rejected, private-key reads are size/file bounded, OCI layouts reject symlink/FIFO escapes and decompression bombs, and Docker temp directories use private randomized paths. Added `--pq-key` / `--assessor-pq-key` / `--transparency-pq-key`, `--pq-key` pins on `countersign`/`transparency`, and policy `operator_pq_keys` / `assessor_pq_keys` / `transparency_pq_keys` to pin ML-DSA-65 keys; `keys` file reads use `O_NOFOLLOW`/regular-file checks. Certificates presented in chains must pass leaf `CA:FALSE`/`serverAuth` EKU, `keyCertSign` Key Usage, `pathLenConstraint`, legacy MD5/SHA-1 and unsupported critical-extension checks. JSON parsers for reports, policies, attestations, evidence, assessor/transparency statements, manifests and pushed reports reject duplicate object keys. Also bounded fleet parsing and report-id deduplication, bplist arrays and offsets, ZIP/tar offset arithmetic and normalized/duplicate entry names, pcap flow maps, Docker CLI output and container names (no leading `-`), Apache/telephony/workstation config/binary reads and cloud JSON files; OTLP env-only exports print a stderr notice.

### Added

- **OpenSSH algorithm configuration inventory in `pq-doctor code`.** Scans `sshd_config`/`ssh_config` (and `.d` drop-ins) for explicit `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`/`PubkeyAcceptedKeyTypes` and `HostKey` directives; grades hybrid ML-KEM/sntrup key exchange and ML-DSA/SLH-DSA signature lists (`pq`/`partial`/`not_pq`/`unknown`) as `code-ssh` source/config evidence, with per-line items and fix guidance. Docs and tests updated.

## 0.55.0 - 2026-12-24

### Added

- **X.509 CRL inventory in `pq-doctor keys`.** PEM (`BEGIN X509 CRL`) and DER CRLs become `x509-crl` rows graded by CRL signature algorithm, with issuer, revoked count, CRL number, this/next update and SHA-256 evidence (`evidence.crl`, report schema `1.11`); CRL signatures and revocation status are not verified. Docs/glossary/schema/tests updated.

## 0.54.0 - 2026-12-24

### Added

- **Certificate Policies, CRL/OCSP/AIA metadata and OpenSSL `TRUSTED CERTIFICATE` PEM support in `pq-doctor keys`.** `x509-cert` evidence gains `policies`, `crl_urls`, `ocsp_urls` and `ca_issuer_urls` (URLs redacted; reported only, never fetched or queried; report schema `1.10`); PEM `TRUSTED CERTIFICATE` blocks are parsed as certificates. Docs/schema/tests updated.

## 0.53.0 - 2026-12-24

### Added

- **PKCS#7/CMS certificate bundle inventory in `pq-doctor keys`.** `.p7b`/DER and PEM `PKCS7`/`CMS` bundles have their X.509 certificates extracted and graded as `x509-cert` rows (chain evidence attached when linked); CMS signatures and encapsulated content are not verified. Docs/tests updated.

## 0.52.0 - 2026-12-23

### Added

- **Certificate Basic Constraints and key identifiers in `pq-doctor keys`.** `x509-cert` evidence now includes `is_ca`/`path_len` (Basic Constraints) and `ski`/`aki` (Subject/Authority Key Identifier, hex; report schema `1.9`). Docs/schema/tests updated.
- **Policy cloud-check coverage gate.** `pq-doctor verify --policy` adds `required_cloud_checks` requiring each named cloud/KMS check (e.g. `aws-kms-key`, `gcp-kms-key`) to be present in v4 `cloud-evidence.json`; unknown names fail policy loading and v1-v3 packs fail closed. `verify --json` exposes the unique `checks` present in `attestation.cloud_evidence`. Docs and tests updated.
- **Certificate SAN and Key Usage evidence in `pq-doctor keys`.** `x509-cert` evidence now includes `sans` (DNS, IP, URI, email Subject Alternative Names, redacted with the certificate) and `key_usage` (`digitalSignature`, `keyEncipherment`, `keyCertSign`, ...; report schema `1.8`). Docs/schema/tests updated.
- **Policy cloud-evidence gates.** `pq-doctor verify --policy` adds `require_cloud_evidence` (v4 `cloud-evidence.json` must contain at least one cloud/KMS row from a provider) and `allowed_cloud_providers` (`aws`/`gcp`/`azure`, failing closed on v1-v3 or mismatched/empty providers). `verify --json` exposes `attestation.cloud_evidence` (`format`, `provider`, `rows`) for v4 packs. Docs and tests updated.
- **Private-key header detection in `pq-doctor keys`.** PEM/OpenSSH private-key headers (`ENCRYPTED PRIVATE KEY`, `PRIVATE KEY`, `RSA/EC/DSA PRIVATE KEY`, `OPENSSH PRIVATE KEY`) become metadata-only `private-key` `info` rows by header only; bodies are never decoded, decrypted, parsed or printed, and unencrypted keys are flagged for encrypted/HSM storage and rotation. Docs/glossary/JSON references and tests updated.

## 0.51.0 - 2026-12-23

### Added

- **Certificate validity/EKU details and DER public-key scan in `pq-doctor keys`.** `x509-cert` details now note expired/not-yet-valid/near-expiry dates and non-code-signing EKU purposes; single DER SubjectPublicKeyInfo/RSA public-key files are inventoried as `pem-key` rows alongside PEM public keys. Docs and tests updated.

## 0.50.0 - 2026-12-23

### Added

- **PEM public-key inventory in `pq-doctor keys`.** `BEGIN PUBLIC KEY` (SubjectPublicKeyInfo) and `BEGIN RSA PUBLIC KEY` (PKCS#1) files become `pem-key` rows with key algorithm, size, curve and PQ flag (ML-DSA/ML-KEM/SLH-DSA `pq`, RSA/EC/EdDSA `not_pq`, unknown `unknown`); public-key-only evidence (`protocol: pem`, `public_key`, report schema `1.7`) feeds CBOM/exposure and attestation auth-evidence; no private material is read or printed. Docs/glossary/JSON references and tests updated.

## 0.49.0 - 2026-12-23

### Added

- **JWK/JWKS public-key metadata inventory in `pq-doctor keys`.** `*.json`/`*.jwks`/`*.jwk` files with a JWK or `keys` array become `jwk-key` rows with `kty`, `kid`, `alg`, `crv`, `use` and `key_ops` only (key material `n`/`e`/`x`/`y`/`k`/`d` is never serialized or printed). AKP `ML-DSA*`/`ML-KEM*`/`SLH-DSA` keys are `pq`, RSA/EC/OKP/DSA `not_pq`, symmetric `oct` `info`, unknown `unknown`. Adds `evidence.jwk` (report schema `1.6`), CBOM/exposure integration, attestation auth-evidence allow-list, docs/glossary/JSON references and tests.

## 0.48.0 - 2026-12-23

### Added

- **SSH certificate CA signature verification.** `pq-doctor keys` now verifies OpenSSH certificate CA signatures for Ed25519, RSA (`rsa-sha2-256`/`rsa-sha2-512`/`ssh-rsa`) and ECDSA (nistp256/384/521) CAs, reports `CA signature verified` / `does not verify` / `not verified (algorithm unsupported)`, and notes expired/not-yet-valid certificate dates in `ssh-cert` details. CA trust and certificate use remain unverified. Docs/tests updated.

## 0.47.0 - 2026-12-23

### Added

- **SSH certificate parsing in `pq-doctor keys`.** OpenSSH `*-cert-v01@openssh.com` public-key blobs are parsed for leaf key type, user/host type, key id, principals, validity and signing CA public-key algorithm (`ssh-cert` rows; leaf+CA PQ `pq`, one PQ `partial`, both classical `not_pq`, unknown `unknown`); leaf and CA key types feed `ssh_host_keys`/CBOM/exposure. CA signatures, CA trust and certificate use are not verified. Adds attestation auth-evidence allow-list entry, docs/glossary/JSON references and tests.

## 0.46.0 - 2026-12-23

### Added

- **AWS EBS volume encryption inventory.** `cloud aws` now lists EBS volumes with `aws ec2 describe-volumes` and adds one `aws-ebs-volume-encryption` row per volume: `Encrypted=true` (AES-256 with a symmetric KMS key, key id in detail) `pq`, `Encrypted=false` `not_pq` with snapshot/encrypted-copy/new-volume fix, missing metadata `info`. Adds IAM `ec2:DescribeVolumes`, plan command, attestation cloud-evidence allow-list, fixtures/docs/glossary/JSON references and tests.

## 0.45.0 - 2026-12-23

### Added

- **mTLS/client-certificate configuration inventory in `pq-doctor code`.** Adds a `code-mtls` row for server-side client-certificate configuration across nginx, Apache, HAProxy, Kubernetes ingress-nginx, Envoy/Istio, Node, Python, Go, Java, rustls and OpenSSL. Always `info`: references CA/client certificates for inspection with `pq-doctor keys`, points to `signatures`/`probe` for live `CertificateRequest` schemes, and lists a migration fix plan. Docs, glossary, JSON check list, README/MCP scope and tests updated.

## 0.44.0 - 2026-12-23

### Changed

- **Starter policies require attestation v4, and attestation limitations reflect chain checks.** `examples/policies/basic-attestation.json`, `supplier-assurance.json` and `fintech-cnsa2-live.json` now set `allowed_attestation_formats: ["pq-doctor-attestation/4"]`; docs explain further `allowed_signature_status` / `allowed_data_at_rest_status` gates. Attestation limitation text now says presented TLS/local certificate-chain checks are graded from the evidence while trust-anchor/revocation validation, code-signing private keys, keystore contents, provider key specs and deployed storage encryption remain out of scope.

## 0.43.0 - 2026-12-23

### Added

- **Local certificate chain validation in `pq-doctor keys`.** Linked multi-certificate PEM bundles (any order) are resolved leaf-first and checked for issuer/subject links, signatures, expiry and CA constraints; JKS private-key certificate chains get the same checks with chain evidence (`chain`, `chain_valid`, `chain_issues`) and a chain note on the leaf/private-key row. A PQ JKS leaf with a non-PQ chain becomes `partial`. Both use present-chain validation only (no trust-anchor lookup or revocation check). Docs and tests updated.

## 0.42.0 - 2026-12-23

### Added

- **mTLS client-certificate request visibility.** `probe` and `signatures` now record whether a TLS server sends a `CertificateRequest` and which signature schemes it accepts for client certificates (`client_auth_requested`, `client_auth_signatures`; report schema `1.5`), without sending any client certificate. Details note the request and schemes; a classical-only client-certificate request downgrades an otherwise PQ `signatures` row to `partial`. Client-auth schemes feed the CBOM and classical exposure, and docs/schema/MCP scope/tests are updated.

### Fixed

- **Attestation key inventory with JKS private-key rows.** `auth-evidence.json` now accepts `keystore-private-key` rows (JKS private-key entries graded from their leaf certificate's public-key algorithm), so `pq-doctor attest` over a path containing a JKS keystore with a private-key entry produces a pack that `pq-doctor verify` accepts; encrypted key material is still skipped and never decrypted or printed. Docs updated and an end-to-end JKS attest/verify test added.

## 0.41.0 - 2026-12-23

### Added

- **GCP Cloud KMS live enumeration.** `cloud gcp --online` now enumerates Cloud KMS keys live: `gcloud kms locations list`, then `gcloud kms keyrings list --location=<location>` per location and `gcloud kms keys list --location=<location> --keyring=<keyring>` per key ring (capped at 100 locations / 500 key rings; disabled API or missing permission becomes a note and the rest of the report continues). Adds `cloudkms.googleapis.com` to contacted hosts, `roles/cloudkms.viewer`/list permissions to the plan, and keeps saved `gcloud kms keys list` output working with `--from-json`. Docs and tests updated.

## 0.40.0 - 2026-12-22

### Added

- **Code-signing and notarization inventory.** `pq-doctor code` adds a `code-signing` row for source/config references to code-signing and notarization: Apple `codesign`/`notarytool`/`stapler`/Xcode settings, Windows Authenticode `signtool`/`osslsigncode`/`pesign`, Android `apksigner`/Gradle `signingConfigs`, Java `jarsigner`, GPG/OpenPGP, `ssh-keygen -Y sign`, `cosign`/`notation`, OpenSSL detached signing, package signing, Electron Builder/Tauri configs, and explicit signing-key/signature algorithms (`keyAlgorithm`, `sigalg`, `--default-new-key-algo`/`Key-Type`, `key-type`). Explicit ML-DSA/SLH-DSA is `pq`, explicit RSA/EC/ECDSA/EdDSA/Ed25519/DSA is `not PQ ready`, mixed config is `partly ready`, and tooling/config without a visible key algorithm is `info`. Gradle `.gradle` build files are now scanned too. `pq-doctor keys` parses X.509 Extended Key Usage (`eku` in certificate/chain evidence, report schema `1.4`) and labels `codeSigning` certificates. Docs, findings glossary, JSON schema/check list, MCP scope and tests updated.

## 0.39.0 - 2026-12-22

### Added

- **Presented certificate-chain validation.** `pq-doctor signatures` and `probe` now capture the full certificate chain a TLS server presents (leaf plus intermediates) and check every certificate's validity, issuer/subject links, signature under the next certificate's key, CA constraints and the leaf hostname match (SAN, CN fallback), without a trust-anchor lookup or revocation check. Chain evidence is serialized as `chain`, `chain_valid`, `chain_issues` and `hostname_matches` (schema version `1.3`), included in `signatures` detail/CBOM and in classical exposure, and redacted with `--redact`. A presented chain containing a non-PQ certificate downgrades an otherwise PQ `signatures` row to `partial`. Docs, schema, MCP scope and tests updated.

## 0.38.0 - 2026-12-22

### Added

- **Cloud data-at-rest/KMS depth.** `cloud aws` adds EFS storage encryption (`aws-efs-encryption`: `Encrypted` true `pq` / false `not_pq`, fix via encrypted file system and migration). `cloud gcp` adds Cloud SQL instance encryption (`gcp-cloudsql-encryption`: AES-256 Google-managed/CMEK `pq` inferred) and saved Cloud KMS key inventory (`gcp-kms-key`: symmetric/PQ algorithms `pq`, AES-128/HMAC-224 `partial`, RSA/EC `not_pq`, missing/unknown `info`; `gcloud kms keys list` output via `--from-json`, not collected live). `cloud azure` adds managed disk encryption (`azure-disk-encryption`: platform-managed `pq`, customer-managed Key Vault key/missing metadata `info`) and Key Vault rotation-policy metadata when readable. Adds CLI/plan entries, fixtures, docs/glossary/JSON references and tests.
- **Attestation v4 with cloud/KMS evidence.** `pq-doctor attest` now emits `pq-doctor-attestation/4` (ruleset `pq-doctor-readiness/4`) and accepts `--cloud aws|gcp|azure --cloud-json FILE|DIR` to include cloud/KMS data-at-rest rows from saved cloud CLI JSON as signed `cloud-evidence.json`. The `symmetric-and-data-at-rest` claim now combines code source/config rows (`data-evidence.json`) and cloud rows (`cloud-evidence.json`) with combined counts/coverage/status; `verify` validates v4 cloud evidence and claims and still accepts legacy v3/v2/v1 packs. `--redact` redacts cloud evidence rows. Docs, CLI/MCP scope, bundle README and tests updated.

## 0.37.0 - 2026-12-22

### Added

- **Keystore metadata inspection in `pq-doctor keys`.** JKS/JCEKS keystores and truststores are detected by magic; JKS trusted certificate entries and private-key certificate chains are parsed without a password (`x509-cert` rows and `keystore-private-key` rows graded by the leaf certificate public key), while encrypted private-key bytes are skipped and never decrypted or printed. PKCS#12 (`.p12`/`.pfx`), JCEKS, BCFKS and unparsed Java `.keystore`/`.truststore` files are recognized by magic/extension and reported as metadata-only `keystore` info rows. Adds docs, glossary/JSON/MCP updates and unit/integration tests (including a no-key-material check).

## 0.36.0 - 2026-12-22

### Added

- **GCP and Azure data-at-rest / Key Vault parity in `cloud`.** `pq-doctor cloud gcp` now lists Cloud Storage buckets (`gcp-bucket-encryption`) and Compute Engine disks (`gcp-disk-encryption`), reporting AES-256 defaults and CMEK key references as `pq` inferred rows. `pq-doctor cloud azure` now inventories Key Vault keys (`azure-keyvault-key`: ML-DSA/ML-KEM/SLH `pq`; RSA/EC types `not_pq`; `oct`/missing/unknown `info`; metadata only, no private material) and Storage account encryption (`azure-storage-encryption`: platform-managed AES-256 `pq`, customer-managed Key Vault key `info`, disabled services `not_pq`). Adds CLI calls, `--from-json` fixtures, `--plan` entries/permissions, fixes for Azure keys/storage, docs, glossary/JSON entries and tests.

## 0.35.0 - 2026-12-22

### Added

- **AWS data-at-rest and KMS verification in `pq-doctor cloud aws`.** The AWS cloud audit now also inventories KMS keys (`aws-kms-key`: symmetric AES-256 and ML-DSA/ML-KEM/SLH-DSA key specs `pq`; AES-128/HMAC-224 `partial`; RSA/ECC/SM2 `not_pq`; missing/unknown specs `info`; rotation/state in detail), S3 bucket encryption (`aws-s3-encryption`: explicit `AES256`/`aws:kms` `pq`, no explicit config `info`), RDS storage encryption (`aws-rds-encryption`: encrypted `pq`, `StorageEncrypted=false` `not_pq`) and EBS default encryption per region (`aws-ebs-default-encryption`). Adds the corresponding read-only CLI calls, `--from-json` fixtures, `--plan` entries/privileges, fix steps, docs and tests. Data-at-rest/KMS rows are inferred from API metadata; deployed encryption and key custody are only as reported.

## 0.34.0 - 2026-12-22

### Added

- **Attestation v3 with data-at-rest/key-custody evidence.** `pq-doctor attest` now emits `pq-doctor-attestation/3` (ruleset `pq-doctor-readiness/3`): it records the source/config data-at-rest and key-custody inventory as `data-evidence.json` and grades the `symmetric-and-data-at-rest` claim from its rows (AES-256/ChaCha20 and PQ/ symmetric key specs `pq`; AES-128/192 and Fernet `partial`; weak ciphers/disabled encryption and classical asymmetric key specs `not_pq`; info-only references leave the claim `not_assessed`). `verify` validates v3 data evidence and claims and still accepts legacy `pq-doctor-attestation/2` and `/1` packs; `allowed_data_at_rest_status` policy gates now match real source/config evidence. Keystore files remain path-only and are never opened; deployed storage encryption and provider key specs are not verified. Docs and tests updated.
- **Data-at-rest and key-custody inventory in `pq-doctor code`.** Two new source/config rows: `code-data-at-rest` inventories symmetric ciphers and storage-encryption settings (AES/ChaCha20/Fernet APIs, Laravel `config/app.php` `cipher`, Kubernetes encryption providers, Terraform/CloudFormation/JSON storage flags, InnoDB/Rails/Django field encryption): AES-256/ChaCha20 are `pq`, AES-128/192 and Fernet `partial`, ECB/3DES/RC4/Blowfish and explicitly disabled storage encryption `not_pq`, runtime key lengths/provider flags `info`. `code-key-custody` inventories KMS/HSM/Vault/PKCS#11/keystore/secret-store references and key specs (ML-DSA/ML-KEM/SLH-DSA/SYMMETRIC_DEFAULT/AES-256 `pq`; AES-128 `partial`; RSA/EC/Ed25519 `not_pq`; generic references and disabled key rotation `info`) and lists keystore/truststore files (`.p12`, `.pfx`, `.jks`, `.jceks`, `.bcfks`, `*.keystore`, `*.truststore`) by path only without opening them. Docs, MCP scope text and tests updated.

## 0.33.0 - 2026-12-22

### Added

- **Homebrew tap updates on release.** The tap now polls pq-doctor releases every 15 minutes and skips its install matrix when the formula is unchanged; the release workflow can dispatch it immediately when `HOMEBREW_TAP_TOKEN` is configured.
- **Attestation v2 and signature/data-at-rest policy gates.** `pq-doctor attest` now emits `pq-doctor-attestation/2` (ruleset `pq-doctor-readiness/2`): it probes each `--target` for authentication signature readiness and scans the audited path for certificate/SSH public-key files, recording both in `auth-evidence.json` and grading the `authentication-signatures` claim from their statuses, counts and coverage (instead of always `not_assessed`). `pq-doctor verify` validates v2 claims and evidence and still accepts legacy `pq-doctor-attestation/1` packs with their original rules. Policies (`pq-doctor-policy/1`) gain `allowed_attestation_formats`, `allowed_signature_status` and `allowed_data_at_rest_status`; `symmetric-and-data-at-rest` remains `not_assessed` with no data-at-rest evidence yet. Docs, findings and tests updated.

## 0.32.1 - 2026-12-22

### Changed

- **Deployment runtime list.** `code-deploy-runtime` now renders its Dockerfile stages and Compose services as an inline list under the row (final runtime stage first, then build stages, then Compose services) with a short summary line above, instead of one long semicolon-separated paragraph; `--brief` keeps the compact summary.

## 0.32.0 - 2026-12-22

### Added

- **Deeper source-code inference.** `pq-doctor code` now reads active Dockerfile `FROM` stages and Compose service images: final runtime stages get inferred verdicts from known bases (`php:8.3-fpm-bookworm`/Ubuntu 24.04/PostgreSQL <18 -> `not PQ ready`; trixie/Ubuntu 26.04/OpenSSL 3.5+ -> `pq`; unpinned tags -> `info` with concrete pin/verify guidance). Legacy Sail `docker/8.x` and `scripts/`/`docs/` Dockerfiles are ignored. Browser/frontend JS and tooling scripts are excluded from `code-node-runtime`/`code-python-runtime`/`code-bash-runtime`, and Dockerfile `pdo_pgsql`/`pdo_mysql` installs are cross-checked against Laravel's `default` connection fallback. The crypto inventory now skips block comments/docstrings/description strings and detects curve-to-algorithm maps (`P-256` -> `ES256`, `Ed25519` -> `EdDSA`).

## 0.31.2 - 2026-12-22

### Changed

- **Code output polish and no more `unknown` rows.** `pq-doctor code` now reports source-only runtime and deployment TLS rows as `info` notes (pointing to `pq-doctor scan`/`probe`), not `unknown` verdicts; `code-laravel-db` marks `sslmode=disable`/`allow`/`prefer` as `not PQ ready` and `require`/`verify-*` as `info`. Findings in the plain table are separated by blank lines for readability, and `--brief` stays compact. `pq-doctor code --diff` prints the pq-doctor logo banner first on the terminal, colors removed lines red, added lines green, hunk headers cyan and file headers bold, and wraps explanations with hanging indents; piped or `-o` stdout remains a plain context unified diff. `code --write` prints the same logo-first header and notes before applying, then emits the table without duplicating the header.

## 0.31.1 - 2026-12-22

### Changed

- **`pq-doctor code --diff` and `--write` explain safe fixes.** `--diff` now prints a standard unified diff with three lines of context on stdout (accepted directly by `git apply`/`patch`, or saveable with `-o`) and human notes on stderr for each fix: what changes, why it matters (for example `sslmode=prefer` falling back to plaintext without certificate verification) and what to prepare before applying (for example trusting the PostgreSQL CA/`sslrootcert` for `verify-full`, and checking Laravel's `default` connection/`DB_CONNECTION` when the edited `pgsql` block may not be the active driver). `--write` prints the same notes before applying, and both include how-to-apply steps and point to `--fix` for non-mechanical rows.

## 0.31.0 - 2026-12-22

### Added

- **`pq-doctor signatures`.** Grades live endpoint authentication/signature readiness for TLS and SSH targets: certificate public key, certificate signature and TLS handshake signature scheme, plus SSH host-key algorithms offered in `KEXINIT` (`pq`, `partial`, `not_pq`, `unknown`). Reuses the read-only probe handshakes without `probe`'s appliance `HEAD /` request or any application data, supports `--strict`/`--min-coverage`/`--cbom`/`--plan`/`--redact` and the normal report formats, and never validates the certificate chain or host identity. Exposed through MCP as `pq_doctor_signatures`.
- **Application crypto inventory in `pq-doctor code`.** New `code-crypto-inventory` row finds classical public-key key generation, signing and verification APIs across PHP, Node/TypeScript/WebCrypto, Go, Java/Kotlin, Python, Ruby, Rust, Bash, C, Swift/Objective-C, Terraform `tls_private_key` resources and classical JWT/JOSE signing algorithms (`RS*`, `PS*`, `ES*`, `EdDSA`), with file/line items and a migration fix plan. It is `not_pq` when no PQ use is present and `partial` when PQ calls/packages coexist; source evidence only, with no runtime keys, keystores or HSM/KMS inspection.

## 0.30.0 - 2026-12-22

### Added

- **`pq-doctor mcp`.** A read-only stdio Model Context Protocol server for AI agents with `pq_doctor_info`, `pq_doctor_scan`, `pq_doctor_probe`, `pq_doctor_code`, `pq_doctor_keys`, `pq_doctor_verify` and `pq_doctor_verify_report` tools. Each tool runs the same binary with JSON output and the normal network gate, air-gap, redaction and report limits; no signing keys or write operations are exposed.
- **`pq-doctor keys`.** Audits PEM/DER certificate files and SSH public keys for post-quantum signature readiness, grading certificate public-key/signature algorithms and SSH key types (`pq`, `partial`, `not_pq`, `unknown`), with `--cbom` export and the normal strict/coverage gates.
- **Starter verification policy templates.** `examples/policies/` now includes `basic-attestation.json`, `supplier-assurance.json` and `fintech-cnsa2-live.json` for common operator, assessor, transparency and CNSA 2.0 gates.

## 0.29.1 - 2026-12-21

### Fixed

- **32-bit Android manifest parsing.** `axml()` now checks the chunk end with `checked_add`, so a corrupt or adversarial manifest with a huge chunk size cannot overflow `usize` (and panic in debug builds) on 32-bit platforms such as Alpine `armhf`.

## 0.29.0 - 2026-12-21

### Added

- **Attestation upload client.** `pq-doctor push-attestation <URL> --file <pack.zip> [--transparency <statement.json>] [--ca <FILE>]` uploads a signed attestation pack (and optional detached transparency/revocation statement) as `multipart/form-data` to a control plane such as Hammer Control, with the same `PQ_DOCTOR_TOKEN`, certificate, network-gate and retry rules as `push`. `--plan` lists the upload without reading or sending. Added a CI contract test and documentation for the `verify --json` fields consumed by control planes.

## 0.28.1 - 2026-12-21

### Changed

- **Documentation release.** Added the [version matrix](https://fakiolinho.github.io/pq-doctor/reference/version-matrix/) for languages, runtimes, TLS libraries and platforms; documented attestations, assessor countersignatures, transparency/revocation statements, verification policies and live re-verification; added FAQ and CI examples; clarified offline vs opt-in live verification; polished the homepage and navigation.

## 0.28.0 - 2026-12-21

### Added

- **Post-quantum readiness attestations.** `pq-doctor attest [PATH] [--target TARGET]... [--no-host] -o FILE.zip --sign-key KEY --sign-pq-key PQKEY [--valid-days 90] [--nonce NONCE]` builds the same evidence pack as `bundle` plus `attestation.json` in the `pq-doctor-attestation/1` format: subject and labels bound to `report.json`, explicit claims (`transport-key-exchange` with exact report counts/coverage, `authentication-signatures`, `symmetric-and-data-at-rest`, `cryptographic-inventory`), hashes covering every evidence file, ruleset id and SHA-256 digest, validity window, optional challenge nonce and limitations. ML-DSA-65 is required and verifies on the report and manifest. `pq-doctor verify` validates the attestation semantics, subject, claims, evidence coverage, ruleset, expiry and required PQ co-signature; `--json` includes an `attestation` object. See the [attestation guide](https://fakiolinho.github.io/pq-doctor/guides/attestation/).
- **Verification policies and live re-verification.** `pq-doctor verify --policy FILE` enforces a local `pq-doctor-policy/1` JSON gate: required attestation/PQ signature, pinned or allow-listed operator, assessor and transparency keys, required assessor/transparency statements, maximum attestation and transparency ages, allowed profiles and `transport-key-exchange` statuses, and `require_live`. `pq-doctor verify --live --online` re-probes the endpoints recorded in `attestation.subject.targets` (from `attest --target ...`) and fails if a live verdict differs from the attested status; `--plan` lists the policy read and live probes. `--json` adds `live` and `policy` objects.
- **Independent trust anchors: assessor countersignatures and transparency/revocation statements.** `pq-doctor countersign <PACK> -o FILE.zip --sign-key ASSESSOR_KEY --sign-pq-key ASSESSOR_PQKEY [--key OPERATOR_KEY] [--assessor NAME] [--statement TEXT]` adds `ASSESSOR.json` (`pq-doctor-assessor-endorsement/1`) to a verified attestation pack without changing the operator's manifest; `verify --assessor-key` validates and pins the independent assessor's Ed25519 + ML-DSA-65 endorsement. `pq-doctor transparency <PACK> -o FILE.json --sign-key LOG_KEY --sign-pq-key LOG_PQKEY [--status logged|revoked] [--log NAME] [--reason TEXT]` issues a detached signed `pq-doctor-transparency/1` statement over the exact manifest and attestation hashes; `verify --transparency FILE [--transparency-key KEY]` validates it offline and fails on revoked or mismatched statements.

## 0.27.0 - 2026-12-20

### Added

- **Vendor evidence bundles.** `pq-doctor bundle [PATH] [--target TARGET]... [--no-host] -o FILE.zip --sign-key KEY` runs the same audit as `audit` and writes a signed handoff zip in the `jackline-control-evidence-pack/1` format: signed `report.json` (scope `audit`), self-contained `report.html`, `report.md`, CycloneDX 1.6 `cbom.json`, a methodology/scope `README.txt` and the signed manifest. Ed25519 is required, with an optional ML-DSA-65 co-signature via `--sign-pq-key`. Check the whole bundle offline with `pq-doctor verify FILE.zip --key FINGERPRINT`; check the extracted report with `verify-report`. Supports `--asset`, labels, `--strict`, `--min-coverage`, `--profile`, `--redact`, `--timeout` and `--plan`.
- **Ownership and supplier labels.** `--supplier NAME`, `--owner NAME` and `--environment NAME` on any report command are shortcuts for the `supplier`, `owner` and `environment` labels (`--asset-label` of the same key still wins). They appear in JSON, HTML, Markdown and fleet reports, and in a bundle's `README.txt` and CBOM metadata properties (`pq-doctor:label:<key>`).

## 0.26.0 - 2026-12-20

### Added

- **Deployment and server config scanning.** `pq-doctor code` now scans Dockerfiles/Containerfiles, Compose files, Kubernetes manifests/Ingress annotations, Helm values and nginx/Apache/HAProxy config files for TLS pins in env vars, commands, annotations and embedded configs (`NODE_OPTIONS` `--tls-max`/`--tlsv1.x`, `GODEBUG=tlsmlkem=0`, `JAVA_TOOL_OPTIONS` `-Djdk.tls.*`, `ssl_protocols`/`sslProtocols`/`ssl-protocols`/`ssl_groups`/`sslEcdhCurve`/`ssl-ecdh-curve`/`maxProtocolVersion`, Apache `SSLProtocol`/`SSLOpenSSLConfCmd Curves`, HAProxy `ssl-max-ver`/`force-tlsv12`, legacy `ssl_policy`, curl/wget/openssl flags). Adds `code-deploy-tls` / `code-deploy-runtime` and recognizes Dockerfile/Compose/Chart.yaml roots.

## 0.25.0 - 2026-12-20

### Added

- **Source and IaC scanning for Node.js/JavaScript/TypeScript, Go, Java, Bash, C, Swift, Kotlin, Objective-C, Terraform and CloudFormation.** `pq-doctor code` now audits PHP/Laravel and all listed stacks: detects language TLS pins (Node `maxVersion`/`secureProtocol`/`ecdhCurve`, Go `MaxVersion`/`CurvePreferences`/`tlsmlkem=0`, Java/Kotlin `jdk.tls.*`/`SSLContext`/`setProtocols`/OkHttp `tlsVersions`, Python `maximum_version`/`PROTOCOL_TLSv1_2`/`OP_NO_TLSv1_3`, Ruby `max_version`/`ssl_version`/`OP_NO_TLSv1_3`, Rust `with_protocol_versions`/`max_protocol_version`/`NO_TLSV1_3`, Bash curl/wget/openssl flags, C `CURLOPT_SSLVERSION`/`SSL_CTX_set*` pins, Swift/Objective-C maximum protocol pins, Terraform/CloudFormation legacy `ssl_policy`/`ssl_protocols`/`ssl_groups` pins), reports runtime versions and outbound call sites, and detects post-quantum crypto calls and packages across all supported stacks. `audit` picks up all stacks automatically and root detection recognizes the corresponding source/IaC manifests.
- **Docker Desktop extension.** Added a local Docker Desktop extension under `docker-extension/`: scan this host, audit a source repository (all supported stacks), probe an endpoint and view fix plans from a Docker Desktop tab. Ships signed `pq-doctor` release binaries as host executables for macOS/Linux/Windows on amd64/arm64; offline and read-only by default.

## 0.24.0 - 2026-12-19

### Added

- **End-to-end project audit:** `pq-doctor audit [PATH]` combines the Laravel/PHP source scan, the host audit (unless `--no-host`) and `--target` probes in one report and fix plan.
- **Repo-root auto-detection:** `pq-doctor code` walks up from the given path to `composer.json` or `.git`, so it works from any subdirectory.
- **Safe source fixes:** `pq-doctor code --diff` prints a unified diff of mechanical fixes (PostgreSQL `sslmode` default to `verify-full`, OpenSSL group lists); `--write` applies them after checking the line still matches, then re-scans.
- **Inline SARIF locations:** `pq-doctor code --format sarif` now points at the real PHP/Composer/config file and line from each row, instead of a placeholder URI. Added the GitHub Action snippet for code scanning in the action guide.

## 0.23.0 - 2026-12-19

### Added

- **Laravel/PHP source scanning (`pq-doctor code [PATH]`).** Starts the `code` command with a read-only, offline audit of Laravel/PHP repositories: detects PHP TLS protocol and group pins (`STREAM_CRYPTO_METHOD_*`, `CURLOPT_SSLVERSION`, `CURLOPT_SSL_EC_CURVES`), OpenSSL configs that leave ML-KEM out, Laravel PostgreSQL `sslmode` defaults, PHP/Laravel outbound HTTP call sites and post-quantum crypto use (ML-DSA-65 via `paragonie/pqcrypto_compat`). Adds `code-*` checks with fixes and glossary entries; the report schema accepts `scope: code`. See the [source-code guide](https://fakiolinho.github.io/pq-doctor/guides/code/).

## 0.22.0 - 2026-12-19

### Added

- **Launch post: the 2027 PQC target.** Added a blog post on Microsoft's accelerated end-of-2027 target, why runtime evidence matters, crypto-agility, and how pq-doctor complements enterprise exposure-management inventories.
- **Docs: 2027 acceleration, hybrid cryptography and crypto-agility.** Added the Microsoft end-of-2027 industry target, PQCA crypto-agility context and a [hybrid cryptography and crypto-agility guide](https://fakiolinho.github.io/pq-doctor/concepts/crypto-agility/), plus freshness updates to the deadlines and inventory guidance.
- **OTLP/HTTP JSON metrics export.** `--otel-endpoint <URL>` (or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT`) pushes coverage, row counts, per-row gauges and `diff` change metrics to an OTLP/HTTP collector, sharing the Prometheus metric model with resource attributes (`service.name`, `service.version`, `pq_doctor.asset`, `pq_doctor.scope`, `pq_doctor.profile`). Headers and bearer token come from environment variables only and are never printed; HTTPS only except localhost; respects `--airgapped`, `--redact` and `--plan`; no OpenTelemetry SDK. See the [OTLP guide](https://fakiolinho.github.io/pq-doctor/guides/otlp/).
- **Active QUIC / HTTP/3 probe.** `probe quic://host[:port]` sends QUIC v1/v2 Initial packets with a TLS 1.3 ClientHello (PQ-only then mixed groups), decrypts the ServerHello and reports the selected key-exchange group and PQ verdict; the host audit also probes a local UDP/443 QUIC listener. Certificate remains hidden in the encrypted handshake; unreachable endpoints are unknown. See the [QUIC findings entry](https://fakiolinho.github.io/pq-doctor/reference/findings/#quic).
- **Kubernetes Gateway API discovery.** `pq-doctor k8s` now lists `gateway.networking.k8s.io/v1` Gateways, HTTPRoutes, GRPCRoutes and TLSRoutes (when the CRDs are installed; silently skipped when absent), probes each HTTPS/TLS/GRPC listener on its listener hostname, attached route hostnames or Gateway addresses, and skips plaintext/wildcard-only listeners with notes. Saved JSON works with `--gateways-json` and `--gateway-routes-json`; RBAC manifests, the Helm chart, `kubectl pq-doctor`'s in-cluster Job and e2e fixtures are updated read-only (`list` only). See [Kubernetes](https://fakiolinho.github.io/pq-doctor/guides/kubernetes/).
- **Fedora COPR and openSUSE OBS repositories.** `sudo dnf copr enable fakiolinho/pq-doctor && sudo dnf install pq-doctor` installs on Fedora 43/44 (x86_64 and aarch64), and `zypper addrepo` installs from the openSUSE Build Service repository on Tumbleweed and Leap 16.0 (x86_64 and aarch64).
- **Signed reports.** `--sign-key <FILE>` signs JSON report output (and `push`) with an Ed25519 PKCS#8 key, with an optional ML-DSA-65 co-signature via `--sign-pq-key <FILE>`; the signature is stored in a backwards-compatible top-level `signature` field over canonical JSON. `pq-doctor verify-report <FILE> [--key <KEY>]` verifies offline (exit 2 on an unsigned, changed or wrongly signed report), and `merge` accepts signed and unsigned reports and reports each asset's signature status. Schema bumped to 1.2. See the [signed reports guide](https://fakiolinho.github.io/pq-doctor/guides/verify/#signed-reports).
- **Prometheus / OpenMetrics output.** `--format prometheus` prints coverage percent, counts by status and one sample per finding row for reports, \`merge\` fleet reports and \`diff\` (change counts and per-change samples), suitable for a node_exporter textfile collector. Fixed, bounded and escaped labels; no listener or extra network access. See the [Prometheus guide](https://fakiolinho.github.io/pq-doctor/guides/prometheus/).
- **LDAP and LDAPS probes.** `probe ldap://host[:389]` sends the LDAP StartTLS ExtendedRequest and `probe ldaps://host[:636]` starts TLS directly; no bind or credentials. Ports 389 and 636 are recognised by the host audit, Kubernetes port names and bare `host:port` targets, with TLS evidence in JSON and the CBOM. Connection and StartTLS failures are **unknown**, not not-PQ. See [LDAP and LDAPS](https://fakiolinho.github.io/pq-doctor/reference/findings/#ldap).
- **`pq-doctor diff <BEFORE> <AFTER>`.** Compares two saved `--json` reports (single-host or fleet) and reports new, regressed, fixed, improved, changed and removed rows (with fix hints), as a table, JSON or Markdown. `--fail-on-new` exits 2 when a new row is not PQ ready or any row regressed. Reads only local files; `--plan` lists the files it reads. See the [CLI reference](https://fakiolinho.github.io/pq-doctor/reference/cli/#diff) and [JSON output](https://fakiolinho.github.io/pq-doctor/reference/json/#diff-reports-diff).

## 0.20.1 - 2026-12-18

### Added

- **Signed apt and dnf repositories.** `apt-get install pq-doctor` and `dnf install pq-doctor` now work from the public Cloudsmith repository, with package-manager upgrades. The release workflow publishes each version and smoke-tests both repositories in clean Debian and Fedora containers.

### Fixed

- **Install documentation now matches the published channels.** winget is marked as awaiting Microsoft review, and the Kubernetes guide uses `pq-doctor cluster` until the krew plugin is published.

### Changed

- **krew manifest text.** The plugin description and caveats no longer contain command usage strings, following the krew review; the usage stays in the linked documentation.

## 0.20.0 - 2026-12-10

### Security

- **Dependency advisories cleared.** `ruzstd` 0.9.1, `zip` 9.9.0, `serde_json` 1.0.157 and the grouped actions update remove all 12 RUSTSEC advisories. The minimum Rust is now 1.89 for `zip` 9.9.

### Added

- **Java: find bundled runtimes in more layouts** ([#147](https://github.com/fakiolinho/pq-doctor/issues/147)). The host audit now finds JDKs under `/usr/lib/<triplet>/jvm`, `/usr/lib` application directories, Snap, Flatpak, `/var/lib/<app>`, the Nix store, Homebrew Cellar kegs and macOS `JavaVirtualMachines`, with bounded scans and deduplication. `PQ_DOCTOR_JAVA_HOMES` adds vendor layouts.

- **Java: inspect jars for TLS providers** ([#145](https://github.com/fakiolinho/pq-doctor/issues/145)). `-jar` applications and classpath jars are opened read-only: the manifest `Class-Path`, nested `BOOT-INF/lib`/`WEB-INF/lib` jars and wildcard directories are checked for Bouncy Castle, Conscrypt, wolfJSSE and OpenJSSE. A provider, or an unreadable jar, keeps the row unknown; a jar with no provider is judged by its runtime.

- **Java: read JVM environment on macOS** ([#146](https://github.com/fakiolinho/pq-doctor/issues/146)). macOS listening JVMs now get `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS` and `CLASSPATH` from `ps -E`, in the same precedence as Linux. Windows remains unknown and documented.

## 0.19.0 - 2026-12-10

### Security

- **Signed release files.** Every release asset now has a keyless cosign Sigstore bundle (`.sigstore.json`), alongside the existing GitHub build provenance, so downloads can be verified against this repository's release workflow and tag. [Verify a download](https://fakiolinho.github.io/pq-doctor/getting-started/verify/#release-files-cosign-signatures).

### Added

- **Post-quantum README badge.** A reusable `pq-badge.yml` workflow probes your endpoints, gates them with `--strict`/`--min-coverage`, and publishes a shields.io JSON badge (`passing · 94%`, `failing · 62%`, `no data`) to a `badges` branch; `post-quantum.yml` runs it for the project's own docs site. The [CI guide](https://fakiolinho.github.io/pq-doctor/guides/ci/#a-post-quantum-badge) has the workflow and badge snippet.

- **A GitHub Action.** `fakiolinho/pq-doctor@v0.19.0` is a composite action that installs a pinned pq-doctor and runs one command, on Linux, macOS and Windows: `probe` with `--format sarif` for code scanning, `scan` with `--min-coverage`, or `--cbom` for a crypto inventory. `install-only` leaves the binary on `PATH` for a later shell step, such as `docker save | pq-doctor image -`. The [guide](https://fakiolinho.github.io/pq-doctor/guides/github-action/) has the workflows.

- **Repo posture checks.** OpenSSF Scorecard, zizmor and CodeQL (Rust) run in CI, every action is pinned by commit SHA, Dependabot has a 7-day cooldown, and the README shows the Scorecard badge. See the [repo posture guide](https://fakiolinho.github.io/pq-doctor/guides/repo-posture/).

### Fixed

- **OpenSSL config can no longer hide ML-KEM** ([#144](https://github.com/fakiolinho/pq-doctor/issues/144)). The System and Homebrew OpenSSL rows, and every listening service that loads OpenSSL, now read the config they would load (`openssl.cnf`/`OPENSSL_CONF`, with includes) and its system-default section, following `ssl_conf`/`system_default` when the config names it indirectly. A `Groups` line without `X25519MLKEM768`, or `MaxProtocol` below TLS 1.3, makes the row not PQ ready; an unreadable config, a process environment pq-doctor cannot read (always on macOS and Windows, or another user's process on Linux), or a linked library with no config pq-doctor can find makes it unknown, never a PQ default. `heal` names the line and the per-service override, and the fleet groups these under **OpenSSL config that removes ML-KEM**.

- **Java images: judge bundled runtimes by their settings, not the release file alone** ([#141](https://github.com/fakiolinho/pq-doctor/issues/141)). `pq-doctor image` and `docker --no-exec` now keep and read each Java runtime's `conf/security/java.security` (or JDK 8's `lib/security`), follow its includes, and apply `jdk.tls.namedGroups`, `jdk.tls.disabledAlgorithms`, protocol pins and third-party providers. An unreadable settings file makes the runtime unknown, never a PQ default.

- **Java: TLS limits and `include` files** ([#142](https://github.com/fakiolinho/pq-doctor/issues/142), [#143](https://github.com/fakiolinho/pq-doctor/issues/143)). `jdk.tls.disabledAlgorithms` (X25519MLKEM768/MLKEM or TLS 1.3) and `jdk.tls.server.protocols`/`jdk.tls.client.protocols` without TLS 1.3 now make a runtime not PQ ready, whether they come from `java.security`, a `-D` system property, an `@argfile` or the JVM environment. `java.security` `include` directives are followed, with relative paths, a depth cap and cycle detection; an unreadable or cyclic include makes the runtime unknown.

## 0.18.0 - 2026-12-09

### Added

- **Java: judge the runtime each service actually runs on** ([#133](https://github.com/fakiolinho/pq-doctor/issues/133)). `scan` now discovers Java runtimes beyond the one on `PATH`, including `jre`/`jbr` directories bundled under `/opt`, `/usr/share` and `/usr/local`, and reports them as one **Java runtimes installed** row with each runtime's version and implementor. For every listening JVM it reads the runtime from `/proc/<pid>/exe`, its `release` file, and the process's `-Djdk.tls.namedGroups`/`-Djava.security.properties`, `@argfiles` and `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS`, merged in the JVM's own precedence order, and names a third-party provider (Bouncy Castle bctls, Conscrypt, wolfJSSE) ahead of SunJSSE. A `jdk.tls.namedGroups` that leaves ML-KEM out is not PQ ready; a provider row, a `-jar` application and a wildcard classpath are unknown until their ML-KEM support is checked. The fleet report groups these under **Java runtimes without ML-KEM**, and `heal` names the runtime and the setting to change.

- **VPNs and appliances: IKEv2 probe, strongSwan/Libreswan/WireGuard** ([#114](https://github.com/fakiolinho/pq-doctor/issues/114)). `pq-doctor probe ike://host[:500]` (also `ipsec://`, `ikev2://`, a bare `host:500` or `:4500`) sends one IKE_SA_INIT over UDP and reports what the gateway selects: POST-QUANTUM when it picks an ML-KEM additional key exchange (RFC 9370; ML-KEM-768/1024), not PQ when it picks a classical group only or answers in IKEv1. It follows one COOKIE and one INVALID_KE_PAYLOAD and never sends IKE_AUTH: no SA is set up. `scan` reads strongSwan (swanctl/ipsec.conf proposals and version), Libreswan (ipsec.conf, `addke1=ml_kem_768`) and WireGuard (Curve25519; peers with a PresharedKey/Rosenpass) configs. A FortiGate or NetScaler default certificate on a classical TLS row says "likely <vendor>" with the vendor's PQC documentation. New guide: [VPNs and appliances](https://fakiolinho.github.io/pq-doctor/guides/vpn/); new checks `ike`, `strongswan`, `libreswan`, `wireguard`.

- **One hop out: name the appliance that terminates TLS, and who owns the fix** ([#134](https://github.com/fakiolinho/pq-doctor/issues/134)). When `scan --domain` sees a different handshake outside, or `probe https://` reaches an endpoint, pq-doctor now identifies F5 BIG-IP and Citrix NetScaler from their documented `BIGipServer…`/`NSC_…` cookies and `Server`/`X-F5`/`X-Citrix` headers, next to the FortiGate/NetScaler default certificates it already knew. It sends one `HEAD /` after the mixed TLS handshake on 443, keeps only the vendor evidence, and says "likely <vendor>" with what matched. These rows state **fix owned by: appliance firmware or configuration (network team / vendor)**, link the vendor's post-quantum documentation without recommending an unverified version, and get their own fleet cause so they don't sit in the server team's queue. The [VPN guide](https://fakiolinho.github.io/pq-doctor/guides/vpn/#one-hop-out-appliances) covers `scan --domain`, probing from outside, and what to ask the vendor.


- **`kubectl pq-doctor` (`pq-doctor cluster`): audit a cluster from your laptop** ([#127](https://github.com/fakiolinho/pq-doctor/issues/127)). It runs `k8s` in the current kubectl context's cluster as a short-lived Job (image of the same version, read-only ClusterRole, non-root), shows the Job's report here in any format, with `--profile`, `--strict` and exit codes as usual, and removes everything it created. `--plan` shows what it would create; `--cleanup` removes what an interrupted run left; `--image` takes an internal registry; `--context` and `--kubeconfig` pick the cluster. Named `kubectl-pq_doctor`, as krew installs it, the binary runs `cluster`. Each release attaches a krew manifest, `pq-doctor.krew.yaml`.

- **The Helm chart is on [Artifact Hub](https://artifacthub.io/packages/helm/pq-doctor/pq-doctor)** ([#125](https://github.com/fakiolinho/pq-doctor/issues/125)). A workflow pushes the repository metadata (`charts/artifacthub-repo.yml`) next to the chart, for the verified-publisher badge.
- An Artifact Hub badge in the README ([#128](https://github.com/fakiolinho/pq-doctor/issues/128)).

### Changed

- **The fleet report leads with what to fix first, grouped by cause** ([#130](https://github.com/fakiolinho/pq-doctor/issues/130)). Rows that aren't ready are grouped by why, so one fix shows once with every row and asset it covers: a TLS library too old for ML-KEM, named with its version and what to upgrade to ("LibreSSL 3.3.6 has no ML-KEM: needs LibreSSL 4.3+ or OpenSSL 3.5+"), services with no TLS, classical-only servers, old runtime versions. The HTML opens with how many assets need action and how much the first fixes cover; each cause opens to its rows and steps. The assets table lists the worst first, and clicking an asset filters the rows to it. The rows start filtered to those that need action (**Show all rows** brings back the rest). The command line shows file names, with the full one on hover. The table and Markdown list the same causes, and the JSON adds `summary.causes` (`fix_first` is unchanged).

### Fixed

- **Windows:** the binary reserves 8 MiB for the main thread, the same as Linux and macOS. Windows' 1 MiB default overflowed while building the command line once `cluster` was added, so every command, including `--help`, crashed before it ran.

## 0.17.0 - 2026-12-07

### Added

- **Helm chart** ([#115](https://github.com/fakiolinho/pq-doctor/issues/115)): `helm install pq-doctor oci://ghcr.io/fakiolinho/charts/pq-doctor`.
    - **Modes.** Every manifest in `deploy/k8s`, with the same RBAC and securityContext: the cluster CronJob (default), `mode: namespaced`, `openshift: true`, `mesh.enabled` and the node DaemonSet (`mode: daemonset`).
    - **Push.** `push.enabled` sends every report to a fleet server. The token comes only from a Secret.
    - **Values.** Schedule, image tag or digest, `--format`, `--rate`, asset and asset labels, extra arguments, resources and scheduling. `values.schema.json` checks them.
    - **Checks.** `helm test` runs the command with `--plan`. CI lints the chart, renders every mode, validates it with kubeconform and checks parity with the manifests (`scripts/helm_check.sh`).
    - **Release.** Every release pushes the chart to ghcr.io with the release's version and signs it with cosign. The chart carries Artifact Hub metadata (`charts/artifacthub-repo.yml`).
- **`--profile cnsa2`: judge key establishment against CNSA 2.0, strictly** ([#112](https://github.com/fakiolinho/pq-doctor/issues/112)). A row is PQ ready only when it meets the rule NSA's protocol profiles state. Every other row is not PQ ready, with the reason, so `--strict` fails it. Nothing is "partly ready" under `cnsa2`, and hybrids don't count. The default, `--profile pq`, keeps today's verdicts.
    - **TLS** (draft-becker-cnsa2-tls-profile-07, 7.2.1): the server accepts pure MLKEM1024 on TLS 1.3 and selects it when a client offers it first among other groups. Probes make up to two more handshakes: one offering only MLKEM1024 (if refused, one offering only the hybrid SecP384r1MLKEM1024 says how close the server is), then one offering MLKEM1024 first among others. The evidence adds `mlkem1024_key_exchange`, `mlkem1024_refused` and `mlkem1024_preferred`. A server that takes only ML-KEM-1024, such as an AWS CNSA2 policy, is PQ ready. rustls ships no SecP384r1MLKEM1024, so pq-doctor builds it from rustls's P-384 and ML-KEM-1024; it was checked against OpenSSL 3.6.
    - **SSH** (draft-becker-cnsa2-ssh-profile-08, 5.2): `mlkem1024-sha384` first in the server's key exchange list. OpenSSH doesn't have it yet, and the fix says so.
    - **IKEv2:** ECP-384 with an ML-KEM-1024 additional key exchange (RFC 9370).
    - **Inferred and policy rows:** rows inferred from versions are never ready under `cnsa2`. AWS's CNSA2 ELB policies are ready; the `…-PQ-2025-09` ones (hybrids only), CloudFront, GCP, Azure and the meshes aren't. Rows with nothing to go by are unknown.
    - **Output:** `profile` in the JSON envelope, fleet assets and schema. It is also in the table title, the verdict line, the HTML header and Markdown. Under `cnsa2` the CNSA 2.0 fix replaces the default one: `MLKEM1024:secp384r1` and TLS 1.3 only for OpenSSL, nginx and Apache (on a listener for CNSA 2.0 clients), AWS's CNSA2 policies, strongSwan proposals, and where OpenSSH and Go stand.
    - **CI and signatures:** `--profile cnsa2 --strict` is the CNSA 2.0 gate. Signatures are listed against ML-DSA-87 for information, not judged.
    - **Docs:** the new [CNSA 2.0 guide](https://fakiolinho.github.io/pq-doctor/guides/cnsa2/) gives each rule with the section of the profile it comes from, and what pq-doctor doesn't check (it is not a certification).
    - `merge` keeps each report's verdicts. A fleet of mixed profiles is `mixed`.
- **Classical public-key exposure summary** ([#113](https://github.com/fakiolinho/pq-doctor/issues/113)). Every report now ends with where classical public-key cryptography is still in use, built from the evidence the rows already carry:
    - **What it lists:** classical-only key exchange (ECDH, X25519, X448, finite-field DH, for TLS and SSH); certificate keys and signatures, handshake signatures and SSH host keys (RSA, ECDSA, EdDSA, DSA); and certificates with key and expiry. Each algorithm has a count and the ids of the rows that use it.
    - **Where:** in the table after the rows, the HTML report, Markdown, `merge` (aggregated across the fleet), and JSON as the top-level `exposure` object (schema 1.1).
    - **Wording:** it is neutral. It lists what is in use, makes no claim about which algorithms are weakened, and links to the 2 December 2026 ONCD/NSA/CISA joint statement.
    - **Agreement with the CBOM:** it is built from the same evidence, and a test keeps the two in agreement.
    - **Docs:** a new "AI disclosures and your inventory" section on the concepts page.

### Changed

- JSON `schema_version` is `1.1`. All the changes are additive: `profile`, `exposure`, the `mlkem1024_*` evidence fields and `assets[].profile`.
- The CBOM also lists the ML-KEM-1024 group a server accepted under `--profile cnsa2`.

### Fixed

- **`--profile cnsa2` keeps the "turn TLS on" fix on plaintext rows** ([#122](https://github.com/fakiolinho/pq-doctor/issues/122)), such as a Redis that answers in plaintext, instead of giving them the TLS group fix. The in-cluster e2e (`e2e/k8s.sh`) now runs `--profile cnsa2` too, against an nginx listener set up as the CNSA 2.0 fix says (TLS 1.3, `MLKEM1024:secp384r1`), and checks the verdicts under both profiles.
- **`--profile cnsa2`, from a live AWS run** ([#120](https://github.com/fakiolinho/pq-doctor/issues/120)): an AWS CNSA2 ELB policy row is now PQ ready (policy rows judged by name were taken for version inferences). A server that takes ML-KEM-1024 but refuses ML-KEM-768 is no longer described as "classical only". The fallback check for the hybrid SecP384r1MLKEM1024 says "refuses" only when the server refused, not when it timed out. A server that chooses TLS 1.2 when offered 1.3 is not CNSA 2.0 ready, even if the extra handshake timed out. A read timeout on macOS reads "timed out" instead of "Resource temporarily unavailable (os error 35)".
- `k8s` on plain Kubernetes no longer prints "skipping OpenShift routes: HTTP 403". It checks API discovery for the Route API first, since some API servers (k3s) answer a list of a group that isn't installed with 403 ([#117](https://github.com/fakiolinho/pq-doctor/issues/117)).

## 0.16.1 - 2026-12-06

Docs and contract fixes: link previews for the docs site, and the documented, tested asset contract for fleet reports.

### Added

- **Link previews for the docs** ([#109](https://github.com/fakiolinho/pq-doctor/issues/109)): every page has Open Graph and Twitter card tags (title, description, canonical URL) and a 1200×630 social card image, so shared links show a title, a description and the pq-doctor card. `scripts/social_card.sh` re-renders the card from `docs/assets/social-card.svg`.

### Changed

- Fleet reports: the JSON reference documents the contract for splitting a `merge` report per asset. Every finding's `asset` names an entry of `assets[]`, also with `--redact`, and each (asset, scope) appears once without `--all`. A test enforces it ([#107](https://github.com/fakiolinho/pq-doctor/issues/107)).

## 0.16.0 - 2026-12-06

**Cloud-wide and fleet.**
- **`pq-doctor cloud aws|gcp|azure`:** reads whole cloud accounts through each cloud's CLI, read-only. It judges load balancers', CDNs' and API front ends' TLS policies and inventories certificates.
- **`pq-doctor merge`:** turns many reports into one fleet view.
- **Fleet recipes:** for AWS Systems Manager, GCP OS Config, Azure Run Command and a Kubernetes DaemonSet.

### Added

- **`pq-doctor merge`: one fleet view from many reports** (part of [#57](https://github.com/fakiolinho/pq-doctor/issues/57)).
    - **Input.** Saved `--json` reports from any command: files, directories (every `*.json` and `*.ndjson`, recursively) or stdin. A file can hold one report or several (NDJSON, `kubectl logs` output). Documents that aren't pq-doctor 1.x reports are skipped with a warning naming the file and the reason.
    - **Merging.** The newest report per asset and scope is kept (`--all` keeps every one). Assets are grouped by `--group-by asset|os|scope|label:<key>`.
    - **Table.** A line per asset (coverage, not PQ ready / partly ready / unknown, worst), then the checks that are not PQ ready on the most assets ("fix first across the fleet"), then the totals.
    - **JSON.** `--json` prints a fleet report: `scope` `fleet`, an `assets` list, and every row tagged with its `asset`, its id prefixed `<asset>/`. The JSON Schema has the new fields.
    - **Other formats.** HTML (a searchable assets table and the rows by group), Markdown, SARIF (each result under its own asset) and `--cbom` (every report's components).
    - **Exit status and redaction.** `--strict` and `--min-coverage` judge the fleet totals. `--redact` pseudonymises every asset.
    - **Network.** `merge` reads only local files and contacts nothing; `--plan` lists them.
- **Scan a fleet** (part of [#57](https://github.com/fakiolinho/pq-doctor/issues/57)). A new guide and example files to run `scan --json` on every machine and collect the reports in a bucket, each install of a pinned release checked against `SHA256SUMS`, with minimal IAM:
    - **AWS:** a Systems Manager Run Command document, uploading to S3 (`deploy/aws/`).
    - **GCP:** a VM Manager OS policy assignment, uploading to Cloud Storage (`deploy/gcp/`).
    - **Azure:** a Run Command script, uploading to Blob Storage with the VM's managed identity (`deploy/azure/`).
    - **Kubernetes:** a least-privilege node DaemonSet (`deploy/k8s/pq-doctor-daemonset.yaml`), with what it can and can't see from a pod.

    The recipes are checked against the vendors' documentation but not yet tested end to end.
- **`pq-doctor cloud aws|gcp|azure`** ([#57](https://github.com/fakiolinho/pq-doctor/issues/57)): every TLS-terminating resource in an AWS account, Google Cloud project or Azure subscription, judged from its TLS settings and the provider's documentation, with no connection. AWS: every ALB/NLB listener (as `ecs` judges them), CloudFront (PQ under every security policy since September 2025; partly ready when plain HTTP is allowed), API Gateway custom domains (PQ with a `…_PQ_2025_09` security policy; edge-optimized unknown). Google Cloud: target HTTPS and SSL proxies by their SSL policy's `postQuantumKeyExchange` (`ENABLED`, or `DEFAULT`/no policy since Google turned it on in October 2026, PQ; `DEFERRED` not). Azure: Front Door default and custom domains by their TLS key exchange policy, App Service and Function apps (PQ in public Azure; unknown for App Service Environments, Functions on Container Apps and sovereign clouds), Application Gateway (not PQ without TLS 1.3, unknown with it: no PQ documented). Managed certificates (ACM, Certificate Manager and Compute SSL certificates, Key Vault) are info rows (check `cloud-cert`) and certificates in `--cbom`: metadata only, never a private key. No SDKs: it runs the aws, gcloud or az CLI (read-only list/describe calls, your credentials), which needs `--online` and is refused air-gapped, with the API hosts recorded as contacted; or reads saved CLI JSON with `--from-json` (files or directories). `--region`/`--all-regions`, `--project`, `--subscription`; `--probe` also handshakes the public endpoints. `scope` `cloud-aws`, `cloud-gcp` or `cloud-azure`, `asset` the account, project or subscription id, `labels` `cloud` (and `regions`). Fixes with sources for every non-PQ row; `--redact` also hides account ids and resource names. Guide with minimal IAM policies and roles: [Cloud accounts](https://fakiolinho.github.io/pq-doctor/guides/cloud/). The JSON Schema adds the three scopes and `evidence.cloud_cert`; the findings glossary adds `aws-cloudfront`, `aws-apigw-policy`, `gcp-ssl-policy`, `azure-afd-tls`, `azure-appgw-policy`, `azure-appservice-tls` and `cloud-cert`.

### Changed

- Commands, in `--help`, the docs, the README and llms.txt: scan, heal, probe, docker, image, k8s, **swarm, nomad, ecs, mesh, cloud**, pcap, app, logs, verify, push, trace-server, completions, man.

## 0.15.0 - 2026-12-06

**More runtimes and orchestrators** ([#56](https://github.com/fakiolinho/pq-doctor/issues/56)): Podman, containerd and Incus in `docker`; new `swarm`, `nomad`, `ecs` and `mesh` commands; OpenShift Routes in `k8s`. See [Other runtimes and orchestrators](https://fakiolinho.github.io/pq-doctor/guides/orchestrators/).

### Added

- **`docker --engine docker|podman|nerdctl|incus`**: the same audit through Podman (rootless too), containerd via nerdctl, or Incus. Without `--engine`, the first of `docker`, `podman`, `nerdctl` on `PATH`. Podman and nerdctl take Docker's commands (`ps`, `inspect`, `create --pull never`, `cp`, `exec`, `export`), so `--no-exec`, `--binary` and `--image` work as before. Incus copies the binary with `incus file push` and runs it with `incus exec --user 0`; it needs `--binary` (no OCI image to take it from), skips virtual machines with a note, and has no `--no-exec`. Air-gapped, a remote Podman service (`CONTAINER_HOST`) or Incus remote is refused like a remote Docker daemon. Bare containerd: `ctr images export` and `pq-doctor image`.
- **`pq-doctor swarm [SERVICES]`**: Docker Swarm services' published TCP ports (`docker service inspect`, on a manager), probed on `--swarm-host`, the remote daemon's host or the node's advertised address (the ingress routing mesh answers on every node; host-mode ports are labelled). Services with no published port are listed under the table. `--services-json` reads saved `docker service inspect` output. `scope` `swarm`, `asset` the swarm's cluster ID.
- **`pq-doctor nomad`**: Nomad's service catalog through its HTTP API (`/v1/services`, `/v1/service/<name>`, read-only), with the nomad CLI's environment (`NOMAD_ADDR`, `NOMAD_TOKEN`, `NOMAD_CACERT`, client certificates, `NOMAD_NAMESPACE`, `NOMAD_REGION`); each registration is probed. The API is a named target through the network gate; its certificate is always verified (`NOMAD_SKIP_VERIFY` is ignored). `--services-json` reads `nomad service info -json` output. `scope` `nomad`, `asset` the region or API address.
- **`pq-doctor ecs`**: Amazon ECS and Fargate services → target groups → ALB/NLB listeners. Each HTTPS or TLS listener gets a row for its SSL policy, judged by name with no connection (check `aws-elb-policy`): AWS's PQ policies (`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` and the other `…-PQ-2025-09`, FIPS and CNSA 2.0 ones) offer X25519MLKEM768 on TLS 1.3; others, including the CLI and CloudFormation default `ELBSecurityPolicy-2016-08`, are classical. `--fix` names the closest PQ policy and the `aws elbv2 modify-listener` command. The listeners are then probed (`--no-probe` skips that). No AWS SDK: it runs the aws CLI (read-only calls, the CLI's own credentials), which needs `--online` and is refused air-gapped, or reads saved aws CLI JSON with `--from-json`. `scope` `ecs`, `asset` the cluster ARN.
- **`pq-doctor mesh`**: the service mesh's own mTLS between services, which probes never see, judged from the control plane (every verdict inferred): Istio 1.27+ with `COMPLIANCE_POLICY=pqc` on istiod (and ztunnel in ambient mode); Linkerd 2.19+ (`edge-25.10.7`, Buoyant Enterprise 2.19), where ML-KEM-768 is the default; Consul 2.1+ with `X25519MLKEM768` in the mesh's `ECDHCurves`. A supported version without the setting is unknown, not PQ ready. In a pod it lists Deployments, DaemonSets, StatefulSets and Consul `meshes` in `istio-system`, `linkerd` and `consul` (or `--namespace`), with an opt-in `pq-doctor-mesh` ClusterRole bound per namespace in `deploy/k8s/pq-doctor-mesh.yaml` (the default ClusterRole isn't widened); or reads kubectl and `consul config read` JSON with `--from-json`. `scope` `mesh`.
- **OpenShift**: `k8s` lists Routes (`route.openshift.io/v1`) when the API serves them and probes each host with TLS on 443; plain Kubernetes (no Route API) is silent. `--routes-json` reads `oc get routes -A -o json`. `deploy/k8s/pq-doctor-openshift.yaml` runs under the default `restricted-v2` SCC (no fixed UID, `runAsNonRoot`, capabilities dropped, seccomp `RuntimeDefault`, read-only root filesystem) and adds `list routes`.
- Every new command has `--plan`, goes through the network gate, and has heal remedies with sources. The JSON Schema's `scope` adds `swarm`, `nomad`, `ecs` and `mesh`; the findings glossary adds `aws-elb-policy` and `mesh`.

### Changed

- Commands, in `--help`, the docs, the README and llms.txt: scan, heal, probe, docker, image, k8s, **swarm, nomad, ecs, mesh**, pcap, app, logs, verify, push, trace-server, completions, man.
- The coverage guide's service mesh rows now cite Istio's `COMPLIANCE_POLICY=pqc` (1.27), Linkerd 2.19's ML-KEM default and Consul 2.1's `ECDHCurves`, and point to `pq-doctor mesh`.

## 0.14.0 - 2026-12-06

**More operating systems.**
- **Linux:** Amazon Linux 2 and 2023, SLES and openSUSE (Leap 15/16, Tumbleweed), Arch, Oracle Linux and Wolfi/Chainguard are recognised, each with fix plans that use its own package manager.
- **Container OSes:** Bottlerocket, Flatcar and Talos get advice to scan the workloads instead.
- **FreeBSD:** a binary now ships (x86_64, FreeBSD 14+).
- **OpenBSD:** build from source.
- **LibreSSL:** 4.3 and newer count as PQ ready.

### Added

- **More OSes** ([#55](https://github.com/fakiolinho/pq-doctor/issues/55)). The host audit recognizes them from `/etc/os-release`, and `heal` gives each one its own commands and says plainly where a release has no path to ML-KEM:
    - **Amazon Linux 2** (OpenSSL 1.0.2/1.1.1, end of support 2026-06-30): no in-place path, move to Amazon Linux 2023. Before, it was taken for an EL2 box. **Amazon Linux 2023**: `dnf upgrade --releasever=latest` (OpenSSL 3.5 since 2023.10.20260330), then `update-crypto-policies --set DEFAULT:PQ`, since its DEFAULT policy leaves ML-KEM out.
    - **SUSE**: SLES 15 and openSUSE Leap 15 (OpenSSL 3.1) migrate to 16 (`opensuse-migration-tool` on Leap); SLES/Leap 16 (OpenSSL 3.5, OpenSSH 10, ML-KEM in DEFAULT) and Tumbleweed get `zypper` commands.
    - **Arch** and Arch-based distros: `pacman -Syu`. **Wolfi and Chainguard images**: pull the latest image and rebuild (`apk upgrade` on a long-lived box).
    - **Oracle Linux 8/9/10**, with RHEL: EL9 now gets `dnf upgrade` to 9.7+ (which rebased OpenSSL to 3.5) and the crypto policy's PQ module, instead of only "move to EL10"; EL8 gets Leapp/ELevate to EL10.
    - **Bottlerocket, Flatcar and Talos**: the host isn't where TLS terminates, so the plan has no package commands and points at `pq-doctor docker` and `pq-doctor k8s`.
    - **FreeBSD** (from os-release, or `uname -r` where it's missing): FreeBSD 14's base OpenSSL is 3.0, so `freebsd-update` to 15 (base OpenSSL 3.5); services restart with `service`. **OpenBSD**: `sysupgrade`, `rcctl`, and `doas` instead of `sudo`.
    - Inside containers on these bases, the rebuild advice names the right base image (`amazonlinux:2023`, `opensuse/leap:16.0`, `archlinux:latest`, the latest Chainguard tag).
- **A FreeBSD binary**: `pq-doctor-x86_64-unknown-freebsd.tar.gz` in every release, for FreeBSD 14 and newer on amd64, cross-compiled against a FreeBSD 14 sysroot (`scripts/build_freebsd.sh`) and smoke-tested on FreeBSD 14.4 and 15.1 in a VM before the release. `install.sh` picks it on FreeBSD. CI cross-compiles it on every pull request. There's no OpenBSD binary (Rust's OpenBSD targets are tier 3): build it there with `cargo install pq-doctor`. See [FreeBSD and OpenBSD](https://fakiolinho.github.io/pq-doctor/platforms/bsd/).
- **End-to-end images in CI for Amazon Linux 2023, openSUSE Leap 16.0, Arch and Wolfi**, each with nginx and sshd, checking the verdicts each one should give.

### Changed

- **LibreSSL 4.3 and newer count as PQ ready.** LibreSSL 4.3.0 added the X25519MLKEM768 key share to TLS, and its libssl offers it first by default (OpenBSD 8.0 ships 4.4). LibreSSL 4.0 to 4.2 are now "not PQ ready" instead of "unknown": they have ML-KEM inside libcrypto at most, never in TLS. Rows that infer from a LibreSSL version say "needs LibreSSL 4.3+ or OpenSSL 3.5+".

## 0.13.0 - 2026-12-06

**Non-intrusive operation.** This release is for teams whose change control forbids running things inside containers or probing without limits:
- **`pq-doctor image`:** audits an image without running it.
- **`docker --no-exec`:** audits running containers without executing anything inside them.
- **`--rate`:** paces probes. pq-doctor's ClientHello and JA4 fingerprints are published so scans can be allow-listed.
- **`--redact`:** for sharing reports outside the team.
- **A namespace-scoped Kubernetes manifest.**

Building from source now needs Rust 1.88. That was already true, but Cargo.toml said 1.85.

### Fixed

- **`rust-version` is 1.88**, which the build has needed since comfy-table 8, rcgen 0.14 and time 0.3.55 ([#98](https://github.com/fakiolinho/pq-doctor/issues/98)). CI now builds with exactly that version, so it can't drift again.

### Added

- **`pq-doctor image <REF|FILE|->`** ([#54](https://github.com/fakiolinho/pq-doctor/issues/54)): audit a container image without running it. It reads a `docker save` archive (Docker or OCI layout, plain or gzip-compressed), an OCI layout directory, an archive on stdin (`docker save myimg | pq-doctor image - --strict`), or an image the local Docker daemon has (`docker image save`, streamed; pulled only with `--online`, through the network gate; air-gapped, a daemon on another machine is refused). Layers (tar, gzip or zstd) are read in memory as a stream and never extracted; whiteouts and opaque directories are applied. It judges the OS (`/etc/os-release`), the system OpenSSL (the version string inside `libcrypto`, else the dpkg or apk database; RPM databases aren't read), Node.js (its own OpenSSL or the system one), Python, Ruby, PHP, curl, Java (the JDK `release` file), Go binaries (their build info) and other executables with OpenSSL linked in, with the same version thresholds as the host audit; every verdict is marked inferred. Limits against archive bombs: 32 GiB decompressed, 4,000,000 entries, 64 KiB names, 64 MiB per kept file; entries with `..` are skipped and symlinks never leave the image. `scope` is `image` (added to the JSON Schema), and `asset` is the reference or the archive's tag or config digest. `--plan` lists what it reads and runs. See [Container images](https://fakiolinho.github.io/pq-doctor/guides/images/). New dependency: `ruzstd` (pure-Rust zstd decoder, no dependencies of its own).
- **`docker --no-exec`** ([#54](https://github.com/fakiolinho/pq-doctor/issues/54)): audit running containers without exec'ing into them. Each container's filesystem is streamed from `docker export` through the same reader as `image`, so nothing is copied in or run inside, and no pq-doctor image is needed. The trade-off: rows are inferred from versions, with no handshakes inside, and listening services aren't checked.
- **Probe etiquette** ([#54](https://github.com/fakiolinho/pq-doctor/issues/54)): `--rate <N>` on `probe` and `k8s` allows at most N new connections per second (`10`, `10/s`, `0.5`), evenly spaced across all probes; `probe` takes `--parallel <N>` like `k8s` (default 16, now 1 to 1024 for both). The [probing guide](https://fakiolinho.github.io/pq-doctor/guides/probing/#probing-etiquette) documents pq-doctor's ClientHellos (groups and cipher suites in order, extensions, SNI, no ALPN, no GREASE, extensions shuffled by rustls) and publishes their JA4 fingerprints for allow-lists, e.g. `t13d090900_f91f431d341e_76ad8fd2bde2` (PQ-only) and `t13d101000_61a7ad8aa9b6_0d308c48d2a3` (mixed); a test computes them with `pcap`'s JA4 code from pq-doctor's own ClientHello and fails if the page is out of date.
- **`--redact` and `--redact-key <KEY>`** ([#54](https://github.com/fakiolinho/pq-doctor/issues/54)): for reports shared outside the team, in every format (table, JSON, HTML, Markdown, SARIF, CBOM, `heal`). Host names, IP addresses, file paths, user names, Kubernetes namespace and Service names, container names and certificate fingerprints become stable pseudonyms (`host-1a2b3c4d`: HMAC-SHA256 under a random key per run, or `--redact-key` / `PQ_DOCTOR_REDACT_KEY` for the same pseudonyms across runs); `machine_id` is left out and the HTML report's command line withheld. Statuses, checks, versions, groups and counts stay, and row ids come from the redacted labels. See [Redacted reports](https://fakiolinho.github.io/pq-doctor/reference/security/#redacted-reports).
- **Kubernetes, one namespace** ([#54](https://github.com/fakiolinho/pq-doctor/issues/54)): `deploy/k8s/pq-doctor-namespaced.yaml`, with a Role and RoleBinding (`list` on Services and Ingresses in one namespace, nothing cluster-scoped). When the cluster-wide list is refused (403), `pq-doctor k8s` lists its own namespace (from the service account), or each `--namespace`, says so on stderr and under the table, and names the report after the API server address. See [Kubernetes](https://fakiolinho.github.io/pq-doctor/guides/kubernetes/#one-namespace-no-cluster-wide-access).

### Changed

- Docs: the JSON Schema and JSON reference say that `machine_id` identifies the machine pq-doctor ran on, so it is the asset only for `scan`. Fleet tools should key other scopes by `asset` ([#95](https://github.com/fakiolinho/pq-doctor/issues/95)).
- The security page lists `image`, `docker --no-exec`, `--rate`, `--redact` and the namespace-scoped manifest in its per-command table and network audit.
- Commands, in `--help`, the docs, the README and llms.txt: scan, heal, probe, docker, **image**, k8s, pcap, app, logs, verify, push, trace-server, completions, man.

## 0.12.0 - 2026-12-06

**Upgrading from 0.11:**
- **Labels:** the table and the HTML report say "PQ ready", "not PQ ready" and "partly ready". JSON values are unchanged, so scripts should read `--json`, not table text.
- **`logs --json`** now uses the same envelope as every other command; its counts are under `summary`.
- **`--privileged` is gone.** Run as root, or grant the two Linux capabilities, to include root-only reads.
- **Kubernetes:** re-apply `deploy/k8s/pq-doctor.yaml`, which adds a read-only `get` on the `kube-system` namespace so reports name the cluster.
- **New, for fleets and regulated networks:**
  - a stable JSON envelope with a published schema and machine identity;
  - `--format sarif` and `--format markdown`;
  - `pq-doctor verify` for signed evidence packs;
  - `pq-doctor push`;
  - an enforced air-gapped mode with a contact log, and `pq-doctor trace-server`.

### Removed

- **`--privileged`** ([#92](https://github.com/fakiolinho/pq-doctor/issues/92)): it was hidden and did nothing since 0.11.1. What pq-doctor reads depends only on how it runs (as root, or with `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` on Linux). Passing it is now a usage error (exit 1).

### Added

- **`pq-doctor push <URL> [--file <FILE>] [--ca <FILE>]`** ([#78](https://github.com/fakiolinho/pq-doctor/issues/78)): send a JSON report to a fleet server that accepts pq-doctor JSON (for example Hammer Control). Without `--file` it runs the same audit as `scan` (with `scan`'s options, and `--asset`/`--asset-label` to name it) and sends that report; with `--file` it sends a saved `--json` report as it is (`-` reads stdin). It contacts only the URL you give, like `probe`'s targets: the connection goes through the network gate as `push`, the contact line and `contacted` name it, and air-gapped machines refuse any server not on this machine. The scan inside stays offline; `--online` additionally enables the scan's outbound checks, as for `scan --online`. HTTPS only (plain `http://` only for this machine, for testing), TLS 1.3/1.2 with X25519MLKEM768 offered first, the certificate checked against the Mozilla roots built in plus `--ca` for a private CA, with no option to skip the check. The token comes from `PQ_DOCTOR_TOKEN` only (no flag) and is never printed, not in errors and not in `--plan`. One `POST` with `Authorization: Bearer`, gzip-compressed over 64 KiB; redirects aren't followed. 201 (created) and 200 `{"status":"duplicate"}` (already stored) exit 0; 401, 403, 413 and 422 exit 1 with the reason (422 shows the server's message); 429 waits for `Retry-After` (at most 60 s) and tries once more. It prints `Pushed <asset> to <host> (created)`, or with `--json` `{status, http_status, asset, url_host}`; it reports delivery, not readiness, so its exit status is 0 or 1 and `--strict` stays with `scan`. `--plan` lists the reads, the server's host and port, and whether the token is set. See [Push reports to a fleet server](https://fakiolinho.github.io/pq-doctor/guides/push/). New dependency: `webpki-roots` (Mozilla's root certificates).
- **Docs: [Who it's for](https://fakiolinho.github.io/pq-doctor/getting-started/who-is-it-for/)** ([#79](https://github.com/fakiolinho/pq-doctor/issues/79)). It gives eight paths, each with the commands to run in order and what to expect: Linux server admins, platform teams (containers, Kubernetes, CI), endpoint assessors, migration and security leads, developers on laptops, device and app owners, telephony teams, and locked-down environments. It also has a "What pq-doctor does, and what it doesn't" section that sets expectations: key exchange only, measured vs inferred, read-only, not a vulnerability scanner, and most fixes are upgrades. It is linked from the home page, the quickstart and the README.
- **`pq-doctor verify <pack.zip> [--key <KEY>]`** ([#77](https://github.com/fakiolinho/pq-doctor/issues/77)): check a signed evidence pack offline, in the `jackline-control-evidence-pack/1` format (as exported by Hammer Control). It checks, in order, that the format is known, that the Ed25519 signature over `MANIFEST.json` verifies (and the ML-DSA-65 co-signature, when the pack has one), that the signer is the one `--key` names (its base64 public key or its fingerprint, colons optional), that every listed file is there with its size and SHA-256, and that no file is unlisted. Every problem is named, not only the first. Exits 0 when the pack verifies, 2 when it doesn't, and 1 for a usage error or a file that isn't a readable zip. Table or `--json`. The zip is read in memory only, never extracted, with limits against zip bombs (512 MiB per file, 1 GiB in all, 100,000 entries), and entry names with `..`, absolute paths or repeated names are problems. No network. See [Verify an evidence pack offline](https://fakiolinho.github.io/pq-doctor/guides/verify/).
- **JSON for tooling** ([#46](https://github.com/fakiolinho/pq-doctor/issues/46)): every report has `schema_version` (`"1.0"`), a `counts` object (`pq`, `partial`, `not_pq`, `unknown`, `info`, `total`), and a stable `id` per row, unique within the report: `<check>:<slug>`, with local ports, pids, paths and versions left out of the slug, so "git over HTTPS" and "nvm downloads" are `outbound-curl:git-over-https` and `outbound-curl:nvm-downloads` from run to run, and `probe` rows keep their endpoint (`tls:db.internal-443`). The shape is published as a JSON Schema, [`report.schema.json`](https://fakiolinho.github.io/pq-doctor/reference/report.schema.json), and tests check real output against it and the JSON reference against every check id the code emits.
- **Asset identity in reports** ([#76](https://github.com/fakiolinho/pq-doctor/issues/76)): `asset`, `hostname`, `machine_id`, `os` and `labels` at the top of every JSON report, and in the data the HTML report embeds. `machine_id` is HMAC-SHA256 of the OS machine id (`/etc/machine-id`, the macOS IOPlatformUUID or the Windows MachineGuid) keyed with a fixed pq-doctor string, so the raw id never leaves the machine; it's left out inside containers. New global options: `--asset <NAME>` (default: the hostname) and `--asset-label KEY=VALUE` (repeatable, validated; bad input exits 1). All of it is read locally, and `--plan` lists the reads. The HTML report shows the labels as chips next to the host.
- **`--format markdown`**: a short summary and a table of every row, for issues and PRs; the same document as the HTML report's Markdown export.
- **`--format sarif`**: SARIF 2.1.0 for GitHub code scanning. One rule per check (help links to the findings glossary), an error per row that is not PQ ready and a warning per partly ready or unknown row, fingerprinted with the row's id. The [CI guide](https://fakiolinho.github.io/pq-doctor/guides/ci/#github-code-scanning-sarif) has the upload workflow.
- The HTML report's CSV export starts with an `id` column, and its Markdown export names the asset and the row counts.
- **Air-gapped mode, enforced in code** ([#53](https://github.com/fakiolinho/pq-doctor/issues/53)). Every outbound TCP connection and every program pq-doctor starts to reach the network now goes through one gate (`src/net.rs`). With `network = "off"` in `/etc/pq-doctor/config.toml` (`%ProgramData%\pq-doctor\config.toml` on Windows), `PQ_DOCTOR_NETWORK=off` or `--airgapped`, the gate refuses everything but loopback and this host's own addresses, whatever the flags, and no name is looked up. The config file can't be overridden from the command line. `--online` is then an error, and `probe`, `--domain`, `k8s` and `pcap --probe` with targets elsewhere stop with exit 1 before any connection; `docker` never pulls and runs the in-container scans air-gapped. `--plan` shows the policy and marks what would be refused.
- **What a run contacted**: every audit ends with one line on stderr, `Contacted: nothing outside this machine` or `Contacted: pq.cloudflareresearch.com:443 (outbound checks), ...`, recorded by the gate. `--json` reports carry the same list as `contacted: [{host, port, why}]`, left out when empty.
- **`pq-doctor trace-server` and `--trace-url`**: a small HTTPS endpoint for internal networks that answers `GET /cdn-cgi/trace` like Cloudflare's, with `kex=` set to the group the connection negotiated (X25519MLKEM768 offered first), so the outbound checks work where Cloudflare can't be reached. `--trace-url` (or `trace_url` in the config file) points the checks at it; a trace URL on this machine needs no `--online` and works air-gapped. It listens only on `--listen` (default `127.0.0.1:8443`), with `--cert`/`--key` from your CA or a self-signed certificate generated at start. It is the only part of pq-doctor that listens.
- **[Air-gapped and regulated networks](https://fakiolinho.github.io/pq-doctor/guides/air-gapped/)**: a guide to enforcing no network, what is refused, the contact line, the trace server, and installing offline (mirroring release files, checking `SHA256SUMS` and attestation bundles without network, an internal registry for the image, `docker --binary`). The security page states it plainly: no telemetry, no update checks.

### Changed

- Docs: every row of the post-quantum deadlines table links its primary source: NSA, NIST IR 8547, OMB M-26-15, the EU roadmap and NCSC ([#87](https://github.com/fakiolinho/pq-doctor/issues/87)).
- The CLI reference starts with `scan`, which now has its own section with the host audit options. Commands follow the order people use them, in the docs, `pq-doctor --help`, the README and llms.txt: scan, heal, probe, docker, k8s, pcap, app, logs, verify, push, trace-server, completions, man ([#90](https://github.com/fakiolinho/pq-doctor/issues/90)).
- **Status labels read "PQ ready", "not PQ ready" and "partly ready"** ([#73](https://github.com/fakiolinho/pq-doctor/issues/73)), instead of "post-quantum", "not PQ" and "partial" ("unknown" and "info" stay). The new words fit rows that don't negotiate anything themselves, such as a TLS library, and match how readiness is talked about. They are used everywhere people read a status: the terminal table, tally and verdict ("Verdict: 17 of 31 layers PQ ready (54%); 14 need action (11 not PQ ready, 3 partly ready)."), the `heal` header, the HTML report (verdict headline, coverage line, tiles, filter chips, badges), the Markdown export (summary and the table's status column) and SARIF message text. The inferred marker stays (`PQ ready*`). **JSON is unchanged:** the values `pq`, `partial`, `not_pq`, `unknown` and `info`, every field name, the JSON Schema, the CSV export and SARIF levels stay as they are. If you grep the table output for "post-quantum" or "not PQ", switch to `--json` (`jq '.findings[] | select(.status == "not_pq")'`).
- **`asset` names the cluster for `k8s` and the endpoint for a single-target `probe`** ([#83](https://github.com/fakiolinho/pq-doctor/issues/83)), instead of the machine pq-doctor ran on. In the cluster it's the UID of the `kube-system` namespace, which needs one more read-only RBAC rule: `get` on namespace `kube-system` (added to `deploy/k8s/pq-doctor.yaml`; re-apply it). Without that rule the asset is the API server address, with a note. From `--services-json` / `--ingresses-json` it's the current kubeconfig context (`kubectl config current-context`, local), else the hostname. `probe` with one target uses that `host:port`; with several, the hostname as before. `--asset` still wins, and `--plan` lists the extra read. See [Asset by scope](https://fakiolinho.github.io/pq-doctor/reference/json/#asset-by-scope).
- **Breaking for `logs --json` consumers:** `logs --json` now prints the same envelope as every other command (`scope` `logs`, rows in `findings`). The fields it printed at the top level (`lines`, `with_group`, `pq`, `groups`) are under `summary`; `coverage` stays at the top level and still counts connections.

### Fixed

- **A row could turn unknown with "Interrupted system call (os error 4)"** ([#93](https://github.com/fakiolinho/pq-doctor/issues/93)). Since 0.11.2, checks run in parallel and start child processes, and a signal could interrupt a socket read in a handshake. Every handshake now retries reads and writes that a signal interrupts (EINTR). Seen on the SSH row on Ubuntu 24.04.


## 0.11.2 - 2026-12-06

### Changed

- **`pq-doctor scan` is about 10 times faster** ([#74](https://github.com/fakiolinho/pq-doctor/issues/74)). On a developer Mac it went from 18 s to 1.5 s, with the same rows, order and verdicts. Three changes:
    - **Parallel checks:** independent checks run at the same time (runtime versions, outbound clients, local ports, Go CLIs, listening services), and rows keep their order.
    - **One wait per silent port:** a port that never answers a ClientHello costs one timeout, not two. This affects `probe` too.
    - **Plaintext Redis answers at once:** it's recognised with `PING` instead of waiting out a TLS handshake, in `scan` and in `probe redis://`.

## 0.11.1 - 2026-12-06

### Changed

- **`--privileged` is retired** ([#70](https://github.com/fakiolinho/pq-doctor/issues/70)). What pq-doctor reads depends only on how it runs: as root, or on Linux with `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`, it adds root-only configs and other users' processes; otherwise it reads what your user can and ends with one line naming what it missed. On Linux that line names only the capabilities this process lacks, read from `/proc/self/status`. `--plan` says, for each privileged read, whether this run would include it. `--privileged` is still accepted (hidden, no effect, with a note on a terminal) and will be removed in 0.12.
- **Rows say when sudo would show more** ([#71](https://github.com/fakiolinho/pq-doctor/issues/71)): nginx and Apache rows whose config this user can't read end with "`sudo pq-doctor scan` reads it and may show more", and an Asterisk, FreeSWITCH or Kamailio config that exists but can't be read is now an info row saying so, instead of no row. The security page has a [What sudo adds, per service](https://fakiolinho.github.io/pq-doctor/reference/security/#what-sudo-adds-per-service) table.

## 0.11.0 - 2026-12-06

**Upgrading from 0.10:** pq-doctor is now offline and unprivileged by default.

- **Network:** add `--online` to get the outbound checks that contact pq.cloudflareresearch.com.
- **Root:** `sudo` is no longer needed. Use `--privileged` (or run as root) only for the extra reads it lists.
- **CI exit codes:** usage errors now exit 1, and `--strict` exits 3 when there is nothing to judge.
- **Options:** options are per command, so an option a command doesn't use is an error.

See [Security, network and privileges](https://fakiolinho.github.io/pq-doctor/reference/security/).

### Added

- **Coverage, and a `--min-coverage` gate** ([#61](https://github.com/fakiolinho/pq-doctor/issues/61)): how much of what pq-doctor judged is post-quantum, as a plain count: "17 of 31 layers post-quantum (54%)". Only rows with a verdict count (`pq`, `partial`, `not_pq`, `unknown`); info rows are left out, partial counts as not yet post-quantum, and the percentage is rounded down (99.6% is 99%). It opens the terminal verdict (`scan`, `probe`, `k8s`, `docker`), sits in the tally under the table for `pcap`, `app` and `--brief`, in the header of `heal`, and under the HTML verdict and in the Markdown export. `--json` has it at the top level as `coverage: {pq, partial, not_pq, unknown, total, percent}`, `percent` `null` when nothing was judged; `logs` counts connections. `--min-coverage <PERCENT>` (0 to 100, on every command that takes `--strict`) exits 2 when coverage is below the threshold and 3 when there is nothing to judge, with or without `--strict`, so CI can gate on progress before reaching zero red rows: `pq-doctor scan --min-coverage 80`. No weighting and no grade: see [Why coverage and not a score](https://fakiolinho.github.io/pq-doctor/concepts/how-it-works/#why-coverage-and-not-a-score).
- **`--online`**: opt in to the outbound checks (one HTTPS request per runtime to `pq.cloudflareresearch.com:443`, a TLS handshake with gh's API hosts) and to `docker` pulling its image.
- **`--privileged`**: opt in to root-only reads. Run as root, or with the two Linux capabilities; reads that still fail are reported, with the capability that's missing.
- **`--plan`**: a dry run for every command. It prints what the command would read and run, the local ports and the outbound hosts, ports and protocols it would connect to, and the privileges it needs, then exits 0 without doing any of it. `--plan --json` prints the same as JSON for change-control tickets.
- **[Security, network and privileges](https://fakiolinho.github.io/pq-doctor/reference/security/)**: a docs page with the defaults, every read, egress rule and privilege per command and flag, the audit of every network contact and privileged read in the code, ready-to-paste egress allow-lists for the opt-in modes (AWS security group, Kubernetes NetworkPolicy for `deploy/k8s`, a proxy allow-list) and how the defaults map to the AWS Well-Architected Security pillar (SEC03, SEC04, SEC05, SEC08, SEC09).
- **Shell completions and a man page** ([#47](https://github.com/fakiolinho/pq-doctor/issues/47)): `pq-doctor completions <bash|zsh|fish|powershell|elvish>` and `pq-doctor man`, generated from the CLI definition. Every release archive carries `completions/` and `man/pq-doctor.1`; the `.deb` and `.rpm` packages, Homebrew and `install.sh` install them where bash, zsh, fish and `man` look. PowerShell (install.ps1, winget, Scoop): one line in your profile, see [Shell completions and man page](https://fakiolinho.github.io/pq-doctor/getting-started/installation/#shell-completions-and-man-page).
- **QUIC in `pq-doctor pcap`**: HTTP/3 and other QUIC connections (UDP/443) now get the same verdicts as TLS over TCP, in `quic <name>:443` rows. pq-doctor decrypts QUIC v1 (RFC 9001) and v2 (RFC 9369) Initial packets with the keys anyone can derive from the client's connection ID, reassembles the ClientHello across packets (split, reordered or duplicated CRYPTO frames), reads the ServerHello, and follows Retry. Coalesced Handshake and 0-RTT packets are skipped. The info row now counts only the QUIC connections it couldn't read, and says why. On a 15-minute capture of a Mac, all 37 QUIC connections got a verdict.
- **HTML report**: `--format html` (with `-o report.html`) writes one self-contained file for any command (`scan`, `probe`, `docker`, `k8s`, `pcap`, `app`, `heal`): the verdict, counts per status and a stacked bar, what to fix first, tables grouped by section with status badges and an "inferred" marker, rows that expand into their items, handshake evidence (groups, signature, certificate) and the fix with copyable commands, a fix plan as a to-do list, and links to the findings glossary. Filter by status and search; light and dark mode; prints with every row expanded. **Export** buttons save it as PDF (print dialog, every row expanded), JSON (the full report, embedded as an inert data block), Markdown (a table for tickets, wikis and PRs) or CSV (for spreadsheets, with formula injection neutralised). The stylesheet is compiled ahead of time with Tailwind CSS v4 and embedded, and a strict Content-Security-Policy allows only the embedded style and script, so opening the report makes no network requests. Guide: [Share an HTML report](https://fakiolinho.github.io/pq-doctor/guides/html-report/).
- **`--format <table|json|html>`** and **`-o, --output <FILE>`** for every command. `--json` stays as an alias of `--format json`.
- The terminal logo (the half-block "pq" mark and its gradient) as SVG: at the top of the README, as the docs site's logo and favicon, and on the docs home page, in light and dark variants.
- **`pcap` says who to fix**: a summary above the rows lists the clients holding PQ back (they offered only classical groups), grouped by JA4 fingerprint and named when the stack is recognisable (Chromium/BoringSSL, Apple, Go, JDK, OpenSSL, NSS, rustls), and the servers that refused ML-KEM when it was offered, each with connection counts and server names; local-network servers (RFC 1918, link-local, ULA) are listed on their own. `--json` has it as `summary`.
- **`pcap` names servers and judges connections that started before the capture**: DNS answers in the capture (UDP and TCP port 53, through CNAME chains) and other connections' SNI name servers that had no name in their handshake. A connection that was already open when the capture started joins its server's row with the server-side verdict, marked inferred: not PQ if the same server refused ML-KEM when other connections offered it, info if it accepts it. The rest share one `started before the capture` info row, with how to avoid it.
- **`pcap --probe`** (off by default; it contacts servers): does `probe`'s TLS handshakes with the named servers of connections that started before the capture, and reports whether they accept ML-KEM.
- **`pcap` shows the process behind each connection** in macOS pktap captures (`sudo tcpdump -i pktap,en0 -w capture.pcapng`), read from Apple's pcapng process blocks, and groups the clients to fix by process.

### Changed

- **Secure by default: offline and unprivileged** ([#59](https://github.com/fakiolinho/pq-doctor/issues/59)). This changes behaviour:
    - **Nothing leaves the machine unless you add `--online`.** `pq-doctor scan` connects only to its own ports on `127.0.0.1` and infers the outbound rows (curl, PHP, Node.js, Python, Ruby, HTTPie, wget, Homebrew, git, nvm, PowerShell, gh) from library versions. Before, it made one HTTPS request per runtime to `pq.cloudflareresearch.com` unless `--offline` was given. `--offline` is still accepted and does nothing. `probe`, `k8s`, `docker` and `--domain` still contact the targets you name or the cluster or daemon lists.
    - **`docker` no longer pulls the image without `--online`**: it must be present locally (`docker pull` it once), or use `--binary`. The scans inside containers are offline too.
    - **No sudo needed.** The docs, hints, install script and `heal`'s check steps say `pq-doctor scan` and `pq-doctor heal`, not `sudo pq-doctor`. Without root, the scan does everything it can and, only if something was unreadable (root-only nginx or Apache config, telephony configs, other users' processes), ends with one line naming it and the opt-in: root, or on Linux only `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`. Rows say "not readable as this user" instead of "run as root". Fix commands that really need root (reloading services, editing `/etc`) keep `sudo`.
    - **`pcap --probe` needs `--online`**: without it, `--probe` stops with an error instead of contacting the servers the capture names.
    - **Files written with `-o/--output` are created with mode 0600** on unix (an existing file is truncated and tightened to 0600): reports hold host names, addresses and versions.
    - `heal`'s check steps for outbound rows say `pq-doctor scan --online`, since only a real request shows the negotiated group.
    - **Usage errors exit 1**, not 2: a bad or misspelled flag, a missing argument or an option the command doesn't take used to exit 2, the same as `--strict`'s "not post-quantum". `--help` and `--version` still exit 0.
    - **`--strict` exits 3 when there is nothing to judge**: no row is `pq`, `partial`, `not_pq` or `unknown` (`logs` on a file without `$ssl_curve`, a capture without handshakes, a scan that found nothing). It used to pass with 0. Exit 2 (a row is not PQ) and partial, unknown and info rows are unchanged, and `--plan` still exits 0. A gate that checks for exactly 2 should now fail on any non-zero status.
    - **Options belong to the commands they apply to**, and any other command rejects them (exit 1), naming the commands that take them: `heal --cbom` and `pcap --ssh-port` are errors now instead of being ignored. `--strict` is for every command but `completions` and `man`; `--cbom`, `--fix` and `--brief` for every command that prints rows (not `heal`); `--timeout` for those that connect (`scan`, `heal`, `probe`, `k8s`, `docker`, `pcap`); `--ssh-port`, `--https-port` and `--config-root` for `scan` and `heal`; `--domain` for `scan`. `--format`, `--json`, `-o`, `--color`, `--style`, `-v`, `--online`, `--privileged` and `--plan` stay global. Each command's `--help`, the completions and the man page list only its own options plus the global ones.
    - `pq-doctor` with no command still runs `scan` and takes its options (`pq-doctor --domain example.com --strict`), also before the word `scan` (`pq-doctor --strict scan`). Before another command they are an error, as after it.
- **Exit statuses you can gate on, and options only where they apply** ([#43](https://github.com/fakiolinho/pq-doctor/issues/43)). This changes behaviour for CI:
- **`heal` is a to-do list**: rows that share a fix are one action, printed once with the rows it fixes ("Upgrade Ubuntu 24.04 to 26.04 LTS → fixes System OpenSSL, nginx config, curl outbound, ..."; on a Mac, Homebrew's OpenSSL, curl and git fix curl, git over HTTPS, nvm downloads and System OpenSSL), and each runtime's outbound and installed-versions rows merge. Actions are ranked under **Do first** (network-facing services, the system TLS library, plaintext on the network), **Then** (outbound clients, runtimes, local databases) and **Optional** (developer tools, installed versions, browsers, local-only listeners), after a short summary: how many actions, which fixes the most rows, what needs root. `heal --brief` (and `--fix --brief`) prints one line per action, and `heal --json` adds the plan as a top-level `actions` list; `findings[].fix` is unchanged.
- `heal` uses the OS's own commands: `brew services restart` and `$(brew --prefix)/etc` paths on macOS, `Restart-Service` on Windows, `systemctl` on Linux (PostgreSQL, Redis, nginx, Apache, MySQL, PHP-FPM, sshd). PostgreSQL plans check the server version before suggesting `ssl_groups`, which needs 18+.
- **Docs**: a Platforms section (Linux servers, macOS and developer laptops, Windows, containers and Kubernetes, mobile apps and devices), "Audit a server" becomes "Audit this machine", and stale versions, flags, statuses and JSON values are fixed. The site now deploys with each release instead of on every merge, so it describes the version you can install.
- **`pq-doctor scan` puts the verdict first**: a line or two above the table says how many rows need action and which to fix first (servers before clients). `probe`, `k8s` and `docker` tables get the same verdict line.
- **Scan rows are grouped** into This machine, Outbound, Databases and services, Developer tools and Outside, red rows first in each (`--style plain` and `--style boxed`). `--json` has a new `section` field per finding for `scan` reports; findings stay in scan order. `--brief` keeps the flat list.
- **Local-only services aren't red**: a listening process bound only to loopback is `info` ("local only (loopback), not a verdict: …") in Listening services, with what was found kept in the detail; so are Kafka, RabbitMQ, NATS, etcd and Vault when they listen on loopback only. They no longer fail `--strict`. The box's main services (HTTPS, SSH, RDP, PostgreSQL, MySQL, SQL Server, Oracle, CockroachDB, Redis, SMTP) keep their verdict, with a note that they listen on loopback only.
- **Inferred verdicts are marked**: a `*` after the status (`post-quantum*`) when the verdict comes from a version number rather than a handshake, explained under the table.
- The Listening services summary leaves out zero counts and says what the rest are ("2 listening processes: 1 not PQ, 1 covered above").
- The "Fix plan:" hint says `pq-doctor heal`, without `sudo`, on every OS.
- **`pcap` output is readable at scale**: identical connections in a row are collapsed into one line with a count (`74 connections, 0 post-quantum: client offered only classical groups (...)`), `-v` lists each kind of connection once with its count, and `--json` keeps every connection under `connections`. No row is `unknown` just because a connection started before the capture.
- Every group in the IANA TLS Supported Groups registry is named (sect571r1, brainpoolP512r1, GOST, SM2, FFDHE, standalone ML-KEM) instead of shown in hex; GREASE values are shown as `GREASE` and never count towards a verdict.
- Servers on dynamic ports (49152 and up, e.g. peer-to-peer links between local devices) share one row per address.

## 0.10.0 - 2026-12-06

### Added

- The terminal logo (the half-block "pq" mark and its gradient) as SVG: at the top of the README, as the docs site's logo and favicon, and on the docs home page, in light and dark variants.
- Screenshots of real output (`pq-doctor scan` and `heal` on Ubuntu 24.04) in the README, on the docs home page and in the quickstart, with a text version under each. `scripts/screenshots.py` regenerates images and text from a real run before each release, so they don't drift.
- **More databases, brokers and services**: SQL Server (`mssql://`, 1433: TDS 8.0 strict, else TLS inside TDS 7.x PRELOGIN, never logging in), NATS (`nats://`, 4222: `INFO`, then TLS, or TLS first), CockroachDB (`cockroach://`, 26257) and YugabyteDB (`yugabyte://`) over PostgreSQL's SSLRequest, Oracle TCPS (`oracle://`, 2484), and named rows and fix plans for Kafka, RabbitMQ, MQTT, etcd, Consul, Vault, Cassandra/ScyllaDB, ClickHouse, Neo4j, CouchDB, Memcached, Qdrant, Weaviate, Milvus, Chroma, Meilisearch and Typesense. Shared ports (8000, 8080, 8200, 50051) need a scheme or a Kubernetes port name. `pq-doctor scan` also checks SQL Server, Oracle TCPS, CockroachDB, Kafka, RabbitMQ, NATS, etcd and Vault when their ports are open locally.
- **Listening services** in `pq-doctor scan`: every process listening on a TCP port, judged by the TLS stack in its binary: the Go release it was built with (and a `tlsmlkem=0` GODEBUG), its JDK, the OpenSSL it loads or embeds, rustls and its crypto provider. Go, C/C++, Rust and JVM services (Traefik, Caddy, Vault, HAProxy, Envoy, Kafka, Elasticsearch, ...) are no longer invisible. `-v` lists each process; one that's clearly not PQ and listens beyond loopback gets its own row, and `heal` gives a fix per stack. Reads only local files; needs root on Linux to see other users' processes.
- **`pq-doctor app <packages>`**: reads a mobile app package (APK, AAB, IPA, or an iOS/macOS `.app`) locally and reports the TLS stacks it ships or relies on (Flutter's dart:io, Cronet, OkHttp and Android's platform TLS, Conscrypt, a bundled OpenSSL, Go, Apple's system TLS against the app's minimum OS, Secure Transport), whether each can offer X25519MLKEM768, and what holds it back (old bundled libraries, App Transport Security and cleartext exceptions), with a fix plan per stack. It extracts and runs nothing. Guide: [Check a mobile app](https://fakiolinho.github.io/pq-doctor/guides/apps/).
- **winget**: `winget install fakiolinho.pq-doctor` (Windows x64 and ARM64). Releases open the winget update automatically once `WINGET_PUBLISH` and `WINGET_TOKEN` are set.

## 0.9.0 - 2026-12-06

### Added

- **`pq-doctor pcap <files>`**: per-connection verdicts from a packet capture (tcpdump, Wireshark; pcap and pcapng), for devices that can't run pq-doctor: phones, smart TVs, IoT devices, payment terminals. It reads each TLS ClientHello/ServerHello (including HelloRetryRequest and TLS 1.2 ServerKeyExchange) and SSH KEXINIT, groups connections by server, and says whether the client or the server held a connection back from ML-KEM, with a fix plan for each side. QUIC connections are counted but not analysed yet. Guide: [Check any device from a packet capture](https://fakiolinho.github.io/pq-doctor/guides/pcap/).
- **`pq-doctor scan`**: the host audit has a name. The help and docs use it everywhere (`sudo pq-doctor scan`, `pq-doctor scan -v`, `pq-doctor scan --domain example.com`), and `heal`'s check steps say it too. Plain `pq-doctor` still runs the scan, so scripts and CI gates keep working.

### Fixed

- Safari's verdict follows the macOS version, not Safari's: it uses Apple's system TLS, which offers X25519MLKEM768 from macOS 26. Safari 26 on macOS 15 was wrongly reported post-quantum.
- The Windows binaries link the C runtime statically, so they run without the Visual C++ Redistributable (fresh installs, Server Core, minimal containers). 0.8.0 and earlier need it.

## 0.8.0 - 2026-12-06

### Added

- **Downloads by your tools, tested for real**: `Homebrew (brew)` (its curl and its portable Ruby), `git over HTTPS` (through the libcurl git links; Apple's git uses macOS's LibreSSL curl, so it's classical), `wget outbound` and `nvm downloads` (the first curl on PATH), each with a heal plan.
- **HTTPie outbound**: a real request with HTTPie (`http`), and the OpenSSL of the Python it runs on.
- **gh tested against its servers**: the `gh` row probes the hosts gh is logged in to (api.github.com, or your GitHub Enterprise Server). Today api.github.com refuses PQ groups, so gh's HTTPS calls are reported as classical even though gh offers ML-KEM. `GODEBUG=tlsmlkem=0` now marks every Go CLI not PQ.
- **Apache config** row in the host audit: reads the Debian, RHEL or Homebrew config (following `Include`), and reports `SSLOpenSSLConfCmd Curves`/`Groups` that pin classical groups, an `SSLProtocol` without TLSv1.3, or a library without ML-KEM. `heal` gives the config line and the reload command for the OS.
- **SSH keys drilldown**: with `-v`, the SSH keys row lists each public key in `~/.ssh` with its file name, type, size and comment, weak keys (DSA, RSA under 2048 bits) first. Also in `--json` under `items`. Private keys are never read.
- **MySQL/MariaDB probe**: `mysql://` targets, port 3306 in the host audit and Kubernetes. pq-doctor reads the server greeting, sends an `SSLRequest` (never credentials) and does the TLS handshakes, so the row now shows the negotiated group and server version instead of "not probed yet". A server with TLS off is reported as plaintext, with its own heal plan.

### Changed

- `pq-doctor heal` starts with the same header as the audit: the logo on a color terminal, one plain line otherwise.

### Fixed

- The 0.7.0 release published no container image: the workflow referred to `sigstore/cosign-installer@v4`, a tag that doesn't exist. It's pinned to `v4.1.4` now, so 0.8.0 is the first release with the cosign 3 signatures and the image scans.
- The Alpine image is built on Alpine 3.25 with every package upgraded at build time, clearing the critical and high findings in Alpine 3.22's curl, zlib and BusyBox (0.6.0's Alpine image still has them). Releases now scan both images with Trivy before pushing, and a weekly scan of the published images opens an issue when a fix appears.

## 0.7.0 - 2026-12-06

### Added

- **Scoop**: `scoop bucket add fakiolinho https://github.com/fakiolinho/scoop-bucket`, then `scoop install fakiolinho/pq-doctor` (Windows x64 and ARM64). The bucket follows each release automatically and is install-tested on Windows.
- **Progress spinner** on stderr while a scan, `heal`, `probe`, `k8s`, `docker` or `logs` runs: the current step ("Checking outbound HTTPS from Node.js", "Auditing container web (2 of 5)", "Probing 40 endpoints (16 done)") and the elapsed time. Only on a terminal, only after 300 ms, and erased before the results.

### Changed

- Images are signed with cosign 3, and the release verifies every signature with the same command the docs give users. Images up to 0.6.0 were signed with cosign 2: on GHCR, verify them with `--new-bundle-format=false`.

## 0.6.0 - 2026-12-06

### Added

- **`-v` / `--verbose` drilldown**: summary rows expand into one line per item. Each installed Node.js, Python, Ruby, PHP and Java version gets its own verdict, TLS library, version manager and path (newest first, the one on `PATH` marked), and each running container its image. The items are always in `--json` under `items`.
- **Java versions installed**: every JDK under SDKMAN!, asdf, IntelliJ, Homebrew, `/Library/Java/JavaVirtualMachines` and `/usr/lib/jvm`, with a heal plan.
- **Findings glossary** in the docs: what every check looks at, what its verdicts mean, and the usual fix. `pq-doctor heal` ends each item with a link to its entry, and a test keeps the glossary in step with the code.
- Windows checks: **Windows Schannel** (reads `Get-TlsEccCurve` and the build: supported from Windows 11 24H2/25H2 26100.8514 and Server 2025, disabled by default), PowerShell/.NET outbound through Schannel, IIS, and RDP. It detects a Group Policy curve list (which silently overrides `Enable-TlsEccCurve`) and gives the matching fix. CI audits a Windows Server 2025 runner, applies the suggested fix, and checks that Schannel and PowerShell outbound become post-quantum.
- `rdp://` targets and port 3389: RDP negotiation, then the TLS handshake.

- `--domain <name>`: the host audit also checks this host from the outside, through public DNS and whatever is in front (CDN, load balancer, proxy), for HTTPS and SSH, and adds an "inside vs outside" row when the two differ, with a fix plan.

- Windows: x64 and ARM64 binaries in every release, `install.ps1` (verifies the checksum, adds pq-doctor to your PATH), and Windows in CI. The release workflow installs and runs the new version on Windows.

- RHEL family: a **System crypto policy** row. EL9 (Rocky, Alma, RHEL 9) ships OpenSSL 3.5 but its DEFAULT policy drops ML-KEM, so the System OpenSSL and nginx rows now take the policy into account instead of trusting the version. `heal` suggests `update-crypto-policies --set DEFAULT:PQ`.
- Workstation checks: every installed Node.js, Python, Ruby and PHP version (nvm, fnm, volta, pyenv, uv, rbenv, rvm, asdf, Homebrew, Herd), Go-built CLIs judged by the Go version in their binaries, browsers, macOS system TLS, VPN apps, SSH key types, and a pointer to `pq-doctor docker` when containers are running. Each has a fix plan.
- Optional apt and dnf/yum repositories on Cloudsmith: once configured, every release publishes its `.deb` and `.rpm` there, so `apt-get install pq-doctor` and `dnf install pq-doctor` work and system upgrades pick up new versions.
- End-to-end tests on Rocky 9 and CentOS Stream 10, and an outside probe of each test container from another container next to the inside audit.

- A logo: a gradient "pq" wordmark with "post-QUANTUM readiness" above results, `--help` and `--version` on a color terminal (piped output stays plain). In post-quantum rows, "quantum" is emphasised.
- `--style boxed`: a bordered table (comfy-table) instead of plain rows.
- Image tags: `X.Y` and `X` aliases next to `X.Y.Z` and `latest`, and an `-alpine` flavour (`alpine`, `X.Y.Z-alpine`, ...) with a shell, `openssl`, `curl` and `jq`. Both flavours are signed and carry an SBOM and provenance.

### Changed

- The System OpenSSL row is now tested, not inferred: pq-doctor asks the `openssl` binary to use X25519MLKEM768 (offline, no handshake), so LibreSSL, BoringSSL and patched builds get a definite answer instead of "unknown". A Homebrew OpenSSL, if installed, gets its own row. On macOS, the fix plan says to use Homebrew's OpenSSL and tools rather than the built-in LibreSSL.

### Fixed

- No more avoidable unknowns:
  - LibreSSL before 4.x (macOS's system Python, Ruby and curl) counts as not PQ; it has no ML-KEM.
  - A PostgreSQL server with SSL turned off is not PQ (plaintext), as Redis without TLS already was.
  - A new **info** status for rows that are notes, not verdicts: SSH keys (no PQ keys exist yet) and running Docker containers (checked with `pq-doctor docker`). Info rows aren't in the fix plan and never fail `--strict`.
- A versions row where nothing is PQ (some classical, some unknown) now says not PQ instead of partial.

## 0.5.0 - 2026-12-05

### Added

- Telephony: `sudo pq-doctor` reads Asterisk (`pjsip.conf` with includes), FreeSWITCH (`vars.xml`, SIP profiles) and Kamailio (`kamailio.cfg`, `tls.cfg`) configs. It flags plaintext SIP, TLS pinned below 1.3, TLS on an OpenSSL without ML-KEM, unencrypted RTP, and SDES or DTLS media keys, with exact config fixes in `heal`. `--config-root` reads configs from another directory.
- `probe` understands `wss://` and `turns://`, the ports 5349, 7443 and 8089, and `--file` lists. `examples/endpoints/voice-ai.txt` lists common LLM, speech, CPaaS, messaging and payment APIs.
- Certificate inventory: every TLS row records the server certificate (key algorithm and size, signature, subject, issuer, validity, fingerprint). The table shows the key and warns about expired or expiring certificates.
- `--cbom`: a CycloneDX 1.6 cryptography bill of materials from any command, validated against the official schema in CI.
- `--json` rows carry `evidence` (protocol, version, groups, signature, certificate, SSH algorithms).

### Fixed

- Servers that drop the connection instead of refusing a PQ-only offer are reported as a plain refusal, not "unexpected end of file".
- `--ssh-port`, `--https-port` and `--config-root` work after a subcommand (e.g. `heal`).

### Added

- Optional Docker Hub mirror: once configured, releases push the same signed image to Docker Hub and sync its description.

### Changed

- The release image now contains the exact static binaries the release built and smoke-tested (`Dockerfile.release`), instead of compiling again under emulation. The image job drops from tens of minutes to about one. `Dockerfile` still builds from source for local use.

### Docs

- Safety and security pages describe `docker` mode's temporary copy. RELEASING lists every channel (packages, Homebrew, SBOM, cosign). Troubleshooting covers Homebrew's Command Line Tools error, unsigned rpm and `docker` mode errors. New `llms.txt` for coding agents.

## 0.4.0 - 2026-12-05

### Added

- `pq-doctor docker`: audits running containers from the host. For each one it copies a static pq-doctor in (for that container's architecture), runs the audit inside, reads the result and removes the copy, so images and Compose files are untouched.
- `heal` knows when it runs in a container and says to rebuild on a newer base image instead of upgrading the OS.
- The container image is now a static (musl) binary on `distroless/static`, about 6 MB, so `COPY --from=ghcr.io/fakiolinho/pq-doctor` works in any image, Alpine included.
- Supply chain: the image is signed with cosign (keyless) and carries an SBOM and SLSA provenance. Each release has a CycloneDX 1.6 SBOM of the crate (`pq-doctor.cdx.json`), with build provenance. New page: Verify a download.

### Changed

- `--offline` works on every command.

## 0.3.2 - 2026-12-05

### Added

- More ways to install: `install.sh` (verifies the checksum; also served at `https://fakiolinho.github.io/pq-doctor/install.sh`), Homebrew (`brew install fakiolinho/tap/pq-doctor`), `.deb` and `.rpm` packages for x86_64 and arm64 in every release (test-installed on Ubuntu and Fedora by the release workflow), and `cargo binstall pq-doctor`.

## 0.3.1 - 2026-12-05

### Changed

- New terminal output: aligned rows with a colored dot and a status word (post-quantum, partial, not PQ, unknown), details wrapped to the terminal width, and a summary line. No emoji or box borders, which rendered unevenly across fonts and terminals. Without color the rows are marked `+`, `~`, `x` and `?`.
- `--color auto|always|never`; `NO_COLOR` is respected.
- Shorter details: SSH rows show the server version and one PQ algorithm, and classical TLS rows show only the group and signature.
- The `heal` plan uses the same style and wraps to the terminal width.

## 0.3.0 - 2026-12-05

### Added

- `pq-doctor heal`: a step-by-step fix plan for every row that isn't post-quantum, with exact commands and config lines tailored to the check, what it found and the OS (e.g. Ubuntu 24.04 → 26.04). `--from report.json` heals a saved report. Changes nothing.
- `--fix` on every command prints the plan after the table; `--json` rows carry a `fix` object and a `check` id.
- Releases: static Linux (musl) and macOS binaries with SHA256SUMS and build provenance, the crate on crates.io, and multi-arch container images.
- Documentation site: https://fakiolinho.github.io/pq-doctor/
- Ubuntu 24.04 end-to-end test.

### Fixed

- `logs --json --strict` now exits 2 when any connection was classical.

## 0.2.0 - 2026-12-05

### Added

- `pq-doctor k8s`: discovers Services and Ingresses through the Kubernetes API and probes every port that looks like TLS, SSH or a database. Includes read-only RBAC, a weekly CronJob (`deploy/k8s/pq-doctor.yaml`), a container image and a minikube end-to-end test.
- Probes for SIP over TLS (5061, `sips://`), MongoDB, Elasticsearch, Kibana, Meilisearch, OTLP, Grafana, Kafka, etcd, kubelet, Docker Swarm managers and MQTTS. Services that may run without TLS are reported as plaintext when the handshake fails.
- Ruby outbound check in the host audit.
- Documentation: how each verdict is decided, a coverage guide across languages, protocols, databases, observability, messaging, telephony and containers, and a Kubernetes guide.

### Fixed

- `ssl_ecdh_curve` was missed when it shared a line with other directives, so a pinned nginx server could show as post-quantum.
- TLS probes no longer give up on certificates webpki can't parse (X.509 v1, unusual internal CAs).

## 0.1.0 - 2026-12-05

- First version: host audit (HTTPS, nginx, SSH server and client, curl/PHP/Node/Python outbound, Java, cloudflared, Tailscale, PostgreSQL, Redis, SMTP), `probe` for remote endpoints, `logs` for the PQ share in nginx `$ssl_curve` logs, `--json` and `--strict`.

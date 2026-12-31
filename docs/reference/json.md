# JSON output

Every audit command prints the same shape with `--json` (or `--format json`, the same thing; add `-o report.json` to write it to a file), `logs` and `heal` included. `pq-doctor http --json` is the exception: it prints the request result object described under [HTTP requests](#http-requests-http). The shape is published as a JSON Schema: [`report.schema.json`](report.schema.json) (draft 2020-12), and `schema_version` says which version of it a report follows. `diff --json` prints its own comparison document ([below](#diff-reports-diff)).

```json
{
  "schema_version": "1.16",
  "tool": "pq-doctor",
  "version": "0.65.2",
  "generated_at_unix": 1796489003,
  "scope": "probe",
  "profile": "pq",
  "asset": "web-01",
  "hostname": "web-01.internal",
  "machine_id": "3f0c9a4e5b1d2c7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f",
  "os": "Ubuntu 24.04",
  "labels": { "env": "prod", "team": "payments" },
  "counts": { "pq": 0, "partial": 0, "not_pq": 1, "unknown": 0, "info": 0, "total": 1 },
  "coverage": { "pq": 0, "partial": 0, "not_pq": 1, "unknown": 0, "total": 1, "percent": 0 },
  "findings": [
    {
      "id": "tls:github.com-443",
      "layer": "tls github.com:443",
      "status": "not_pq",
      "detail": "TLS 1.3, classical only: X25519; PQ-only hello: server sent handshake_failure to a hello offering only PQ groups; auth ECDSA_NISTP256_SHA256 (classical)",
      "check": "tls",
      "fix": {
        "summary": "This TLS endpoint only negotiates classical key exchange.",
        "steps": [
          { "text": "The server's TLS stack decides. Upgrade it to one that offers ML-KEM: ..." },
          { "text": "If it's nginx, make sure the groups include a PQ hybrid:", "code": "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;" }
        ],
        "verify": "pq-doctor probe github.com:443"
      }
    }
  ]
}
```

## The envelope

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | The version of this shape, `"1.16"`. Fields are only added within a major version, and each addition bumps the minor; a breaking change would bump the major. 1.16 added `--profile nist` tier fields (`findings[].nist`, top-level `nist` and `nist_catalog`, `gate.nist_disallowed_rows`, `gate.reasons`, exposure NIST context) — migration: older parsers may ignore the additive fields; no existing field changed value; 1.15 added `gate.failed_rows`; 1.14 added the optional `gate` object and `findings[].declared`; 1.13 added the optional `group_probes` array for `--enumerate-groups`; 1.12 added the optional `mlkem768_key_exchange`, `mlkem768_refused`, `tls12_key_exchange` and `tls12_refused` TLS evidence fields; 1.11 added the optional `crl` evidence object for X.509 CRL inventory rows; 1.10 added the optional certificate `policies`, `crl_urls`, `ocsp_urls` and `ca_issuer_urls` evidence fields; 1.9 added the optional certificate `is_ca`, `path_len`, `ski` and `aki` (Basic Constraints, Subject/Authority Key Identifier) evidence fields; 1.8 added the optional certificate `sans` (Subject Alternative Names) and `key_usage` (Key Usage purposes) evidence fields; 1.7 added the optional `public_key` field on PEM public-key evidence; 1.6 added the optional `jwk` public-key metadata field on evidence; 1.5 added the optional client-certificate request fields (`client_auth_requested`, `client_auth_signatures`); 1.4 added the optional `eku` field on certificate evidence; 1.3 added the presented TLS certificate-chain evidence fields (`chain`, `chain_valid`, `chain_issues`, `hostname_matches`); 1.2 added the optional `signature` field and the fleet `assets[].signature`; 1.1 added `profile`, `exposure`, the `mlkem1024_*` evidence fields and the fleet `assets[].profile`. |
| `tool` | string | Always `pq-doctor` |
| `version` | string | pq-doctor version |
| `generated_at_unix` | integer | When the report was made (Unix seconds) |
| `scope` | string | The command that made the report: `host` (`scan`), `probe`, `signatures`, `keys`, `docker`, `image`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `cloud-aws`, `cloud-gcp`, `cloud-azure`, `pcap`, `app`, `code`, `audit`, `logs` or `heal`; `fleet` for [`merge`](#fleet-reports-merge). |
| `profile` | string | What PQ ready means in this report: `pq` (any ML-KEM key exchange, the default), `cnsa2` (CNSA 2.0 key establishment, [CNSA 2.0](../guides/cnsa2.md)), `fips` (final FIPS 203 ML-KEM only) or `nist` (verdicts unchanged; adds the NIST classical-tier fields, [NIST timelines](../guides/nist-timelines.md)); `mixed` for a fleet whose reports differ. Reports from before 1.1 have none: read it as `pq`. |
| `asset` | string | The name to file the report under: `--asset <NAME>`, or by scope when it isn't given ([below](#asset-by-scope)). |
| `hostname` | string | The hostname of the machine pq-doctor ran on. |
| `machine_id` | string, optional | A stable id for the machine, the same across renames and reinstalls of pq-doctor: 64 hex characters (see [Machine identity](#machine-identity)). Left out inside a container, when the OS has no machine id, and with `--redact`. |
| `os` | string | The OS name and version of the machine pq-doctor ran on, e.g. `macOS 27.2`, `Ubuntu 24.04`, `Windows 11`. |
| `labels` | object, optional | `--asset-label KEY=VALUE`, one entry per label (the last value wins for a key given twice). `--supplier`, `--owner` and `--environment` set `supplier`, `owner` and `environment`; an `--asset-label` of the same key wins. Left out when none are given. |
| `counts` | object | Rows by status: `pq`, `partial`, `not_pq`, `unknown`, `info`, and `total` (every row, info included). |
| `coverage` | object | How much of what was judged is post-quantum: `pq`, `partial`, `not_pq` and `unknown` row counts; `total` is `pq + partial + not_pq` (unknown and info rows are outside the denominator); `percent` is `pq` out of `total` rounded down (99.6 is 99), `null` when `total` is 0 (nothing judged). For `logs` it counts connections, not rows. A count, not a weighted score: see [Why coverage and not a score](../concepts/how-it-works.md#why-coverage-and-not-a-score) |
| `summary` | any, optional | A command's own summary: `pcap`'s who-to-fix totals, `logs`' line and group counts ([below](#logs-json)); for `code` and `audit`, the source-scan counts (`scanned_source_files` and `node: {scanned, server, browser_excluded, tooling_excluded}`). |
| `gate` | object, optional | Present whenever `--strict`, `--strict-partial` or `--min-coverage` is used: `flags` (active gate flags from `strict`, `strict-partial`, `min-coverage`), `result` (`pass`, `fail`, `could_not_test` or `nothing_judged`), `exit_code` (`0`, `2` or `3`), `min_coverage` (threshold or `null`), `unreachable` (`[{target, reason, detail}]`, reason one of `dns`, `refused`, `timeout`, `closed`, `reset`, `not_tls`, `tls_alert`, `other`), `allowed_unreachable` (whether `--allow-unreachable` was set), `partly_ready_rows` (count of partly ready rows), `failed_rows` (post-quantum gate rows that made the gate fail with exit 2), `nist_disallowed_rows` (`--profile nist`: finding ids of rows with a component disallowed for new use) and `reasons` (`post_quantum` and/or `nist_disallowed`). The stderr `NIST tier disallowed` line lists only `nist_disallowed_rows`. Also in Markdown, the GitHub job summary as one sentence, and SARIF run properties. |
| `contacted` | array, optional | Every host outside this machine the run contacted, as the network gate recorded it: `host`, `port`, `why` (`probe`, `signatures`, `--domain`, `k8s`, `Kubernetes API`, `swarm`, `nomad`, `Nomad API`, `ecs`, `ecs: AWS API, called by the aws CLI`, `cloud aws: AWS API, called by the aws CLI`, `cloud gcp: Google Cloud API, called by gcloud`, `cloud azure: Azure API, called by the az CLI`, `cloud --probe`, `pcap --probe`, `outbound checks`, `gh API handshake`, `docker pull`). Left out when nothing was contacted. See [the contact line](security.md#the-contact-line) |
| `findings` | array | One entry per row, in scan order |
| `signature` | object, optional | Added by `--sign-key`: the Ed25519 signature over the canonical report JSON, and an optional `pq` ML-DSA-65 co-signature ([Signed reports](../guides/verify.md#signed-reports)) |
| `exposure` | object, optional | The [classical public-key exposure](../concepts/what-is-pq.md#ai-disclosures-and-your-inventory) summary ([below](#classical-public-key-exposure)). Left out when no row shows a classical algorithm. |
| `nist` | object, optional | `--profile nist` only: `as_of` (`YYYY-MM-DD`), the date tiers were judged for (UTC today when `--as-of` is not given). Also echoed in each `findings[].nist.as_of`, the table header, closing line, Markdown, HTML and SARIF. |
| `nist_catalog` | object, optional | `--profile nist` only: the catalog used for the tier fields: `dataset_version`, `schema_version`, `sha256`, `retrieved_at` (from the vendored or sibling `SOURCE.json`, or `null`), `source` (`vendored` or `user_supplied`), `path`, `matches_vendored` (`true` only when `sha256` equals a vendored version's) and `warning` when a user-supplied catalog differs from the shipped NIST dataset. Omitted for other profiles. |

`hostname`, `machine_id`, `os` and `labels` describe the machine pq-doctor ran on, for every command: for `probe`, `signatures`, `k8s` and `docker` that's the machine (or pod) that ran the probes, not the targets, and for `heal --from` the machine that made the plan, not the one the saved report came from. `asset` names what the report is about, which for `k8s` and a single-target `probe`/`signatures` is not that machine.

!!! warning "`machine_id` is the scanner, not the asset"
    Only for `scan` (scope `host`) is `machine_id` the identity of the asset. For `probe`, `signatures`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `cloud-*`, `docker`, `image`, `pcap`, `app`, `code`, `keys`, `audit` and `logs` it identifies the machine that made the report. Two endpoints probed from one laptop carry the same `machine_id`. A fleet tool that keys assets by `machine_id` should do so only for scope `host`, and use `asset` otherwise.

With [`--redact`](security.md#redacted-reports), `asset` and `hostname` are pseudonyms (`host-1a2b3c4d`, `asset-…`), `machine_id` is left out, and host names, addresses, paths and user names in the rows are pseudonyms too; the shape is the same and the report still validates against the schema.

### Asset by scope

`--asset` always wins. Without it:

| Scope | `asset` |
|---|---|
| `k8s`, in the cluster | The UID of the `kube-system` namespace (one `GET /api/v1/namespaces/kube-system`; the [manifest](../guides/kubernetes.md#install-with-kubectl) grants `get` on that one namespace). If it can't be read (403, an older manifest), the API server address `$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT`, with a note on stderr. Never the pod's hostname. |
| `k8s`, from `--services-json` / `--ingresses-json` / `--gateways-json` | The current kubeconfig context, from `kubectl config current-context` (local, no network). Without kubectl or a current context: the hostname. |
| `mesh` | As `k8s`: the `kube-system` namespace UID in the cluster, the kubectl context from `--from-json` files. |
| `swarm` | The swarm's cluster ID (`docker info`); with `--services-json`, the `--swarm-host` address. |
| `nomad` | `NOMAD_REGION` when set, else the API address `host:port`; from `--services-json`, the one datacenter all registrations are in (else the hostname). |
| `ecs` | The ECS cluster ARN, when every service is in one cluster; else the hostname. |
| `cloud-aws` | The account id (`aws sts get-caller-identity`, or the ARNs in `--from-json` files). Labels `cloud=aws` and `regions` (the regions scanned or seen, comma-separated; `N regions` past 256 characters), under any `--asset-label` of the same key. |
| `cloud-gcp` | The project id (`--project`, `gcloud config get-value project`, or the resources' URLs). Label `cloud=gcp`. |
| `cloud-azure` | The subscription id (`az account show`, or the resource ids). Label `cloud=azure`. |
| `probe`, `signatures`, one target | That endpoint as `host:port`, without the scheme or path (`https://shop.example.com/health` is `shop.example.com:443`; IPv6 in brackets, `[2001:db8::1]:443`). |
| `probe`, `signatures`, several targets | The hostname. |
| `image` | The reference you gave (`nginx:1.27`); for an archive, its tag (`RepoTags`, or the OCI `io.containerd.image.name` annotation), else the image's config digest (`sha256:…`), else the file name. |
| `code`, `audit --no-host`, `bundle --no-host` | The repository directory name when `--asset` is not given (for `audit` and `bundle` with host scanning, the hostname). |
| everything else | The hostname. |

The `k8s` lookups only happen when the output carries the asset (`--json`, `--format html`, `markdown` or `sarif`), and `--plan` lists them.

### Machine identity

`machine_id` is HMAC-SHA256, keyed with the fixed string `pq-doctor machine-id v1`, of the OS's own machine id (trimmed and lower-cased), written as hex. The same machine always gets the same value, but the raw id never leaves it and can't be recovered from the report, and the value can't be matched against other tools' ids: the scheme systemd recommends for application-specific machine ids.

| OS | Raw id |
|---|---|
| Linux | `/etc/machine-id`, or `/var/lib/dbus/machine-id` |
| macOS | `IOPlatformUUID` from `ioreg -rd1 -c IOPlatformExpertDevice` |
| Windows | `MachineGuid` from `reg query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid` |

Inside a container (`/.dockerenv`, `/run/.containerenv` or a Kubernetes pod) the field is left out: the id there belongs to the image, not the machine. Everything here is read locally; nothing touches the network, and `--plan` lists these reads when the output is a report.

`--asset` takes 1 to 256 characters without control characters. `--asset-label` keys are 1 to 63 of `A-Z a-z 0-9 _ . -`; values are at most 256 characters without control characters. `--supplier`, `--owner` and `--environment` take 1 to 256 characters (trimmed) without control characters. Anything else is a usage error (exit 1).

## Findings

| Field | Type | Meaning |
|---|---|---|
| `findings[].id` | string | A stable id for the row, unique within the report: `<check>:<slug>` ([below](#finding-ids)), e.g. `outbound-curl:git-over-https`, `tls:db.internal-443` |
| `findings[].layer` | string | Row label, e.g. `nginx config`, `svc shop/db:5432` |
| `findings[].status` | string | `pq`, `partial`, `not_pq`, `unknown` or `info` (a note, not a verdict, including local-only services; never fails `--strict`). The table and the HTML report show these as the labels "PQ ready", "partly ready", "not PQ ready", "unknown" and "info" ([glossary](findings.md#words-youll-see-in-many-rows)); the values here don't change with the wording. |
| `findings[].detail` | string | What was seen; for a DNS failure or refused connection this keeps the raw OS error, while the table/HTML/Markdown show the concise row text. |
| `findings[].declared` | boolean, optional | `true` when the row came from `--target` or a positional probe host (absent otherwise) |
| `findings[].check` | string | Which check made the row. Host audit (`scan`): `system-openssl`, `homebrew-openssl`, `crypto-policy`, `https-local`, `nginx`, `apache`, `ssh-server`, `ssh-client`, `outbound-curl`, `outbound-httpie`, `outbound-wget`, `outbound-brew`, `outbound-php`, `outbound-ruby`, `outbound-node`, `outbound-npm`, `outbound-yarn`, `outbound-pnpm`, `outbound-bun`, `outbound-deno`, `outbound-python`, `java`, `cloudflared`, `tailscale`, `strongswan`, `libreswan`, `wireguard`, `postgres`, `mysql`, `mssql`, `cockroachdb`, `nats`, `redis`, `smtp`, `services`, `asterisk-sip`, `asterisk-media`, `freeswitch-sip`, `freeswitch-media`, `kamailio-sip`, `inside-outside`, and `maybe-tls:<service>` for Oracle TCPS, Kafka, RabbitMQ, etcd and Vault. Developer machines: `versions-node`, `versions-python`, `versions-ruby`, `versions-php`, `versions-java`, `go-cli`, `browser`, `macos-tls`, `vpn`, `ssh-keys`, `docker-hint`. Windows: `schannel`, `rdp`. `probe` and `k8s`: `tls`, `ssh`, `ike` (`probe ike://` only), `postgres`, `mysql`, `mssql`, `cockroachdb`, `yugabytedb`, `nats`, `redis`, `smtp`, `rdp`, `ingress`, and `maybe-tls:<service>` for services that may run without TLS (`maybe-tls:oracle`, `maybe-tls:kafka`, `maybe-tls:mongodb`, ...). `docker`: `docker`, plus the host-audit checks of each container. `image` (and `docker --no-exec`): `image`, plus `system-openssl`, `outbound-node`, `outbound-python`, `outbound-ruby`, `outbound-php`, `outbound-curl`, `java` and `go-cli`. `ecs`: `aws-elb-policy`. `mesh`: `mesh-istio`, `mesh-linkerd`, `mesh-consul`. `cloud aws`: `aws-elb-policy`, `aws-cloudfront`, `aws-apigw-policy`, `aws-kms-key`, `aws-s3-encryption`, `aws-rds-encryption`, `aws-rds-cluster-encryption`, `aws-dynamodb-encryption`, `aws-redshift-encryption`, `aws-elasticache-encryption`, `aws-opensearch-encryption`, `aws-ecr-encryption`, `aws-efs-encryption`, `aws-ebs-volume-encryption`, `aws-ebs-snapshot-encryption`, `aws-ebs-default-encryption`, `aws-sqs-encryption`, `aws-sns-encryption`; `cloud gcp`: `gcp-ssl-policy`, `gcp-bucket-encryption`, `gcp-disk-encryption`, `gcp-kms-key`, `gcp-cloudsql-encryption`, `gcp-bigquery-encryption`, `gcp-spanner-encryption`, `gcp-filestore-encryption`, `gcp-bigtable-encryption`, `gcp-firestore-encryption`, `gcp-snapshot-encryption`, `gcp-alloydb-encryption`; `cloud azure`: `azure-afd-tls`, `azure-appgw-policy`, `azure-appservice-tls`, `azure-keyvault-key`, `azure-storage-encryption`, `azure-disk-encryption`, `azure-sql-encryption`, `azure-cosmosdb-encryption`, `azure-postgres-encryption`, `azure-mysql-encryption`, `azure-acr-encryption`, `azure-redis-encryption`, `azure-servicebus-encryption`; every `cloud`: `cloud-cert` (info rows, one per managed certificate). `pcap`: `pcap`. `app`: `app`. `logs`: `tls`. `keys`: `x509-cert`, `x509-crl`, `pem-key`, `ssh-key`, `ssh-cert`, `jwk-key`, `private-key`, `keystore`, `keystore-private-key`. `signatures`: `tls-signature`, `ssh-host-key` (and `ike` for IKEv2 targets). `code`: `code-crypto-inventory`, `code-data-at-rest`, `code-key-custody`, `code-cloud-tls`, `code-cloud-storage`, `code-signing`, `code-mtls`, `code-ssh`, `code-pq-crypto`, `code-<stack>-tls`, `code-<stack>-runtime`, `code-openssl-conf`, `code-laravel-db` and `code-deploy-*`. The [findings glossary](findings.md) explains each one. |
| `findings[].section` | string, optional | `scan` reports only: the part of the host audit the row is shown in. `machine` (This machine), `outbound`, `services` (Databases and services), `developer-tools`, `outside` (`--domain` rows) or `other`. Findings stay in scan order; the table sorts each section red first. |
| `findings[].asset` | string, optional | Fleet reports (`merge`) only: the asset the row is about ([below](#fleet-reports-merge)) |
| `findings[].fix` | object, optional | Present when the row needs fixing |
| `findings[].items` | array, optional | What a summary row is made of (each installed version, each container, each listening process, each captured connection): `name`, `status` (optional), `detail`. `-v` shows them in the table. |
| `findings[].nist` | object, optional | `--profile nist` only: the classical-tier result for the row, independent of the key-exchange verdict, with `as_of`: `status` (`acceptable`, `deprecated`, `disallowed`, `legacy_use`, `not_in_nist_catalog`, `unknown_identifier` or `not_determined`), `changes_on` / `changes_to` (next catalog transition, or `null`), `record_id` (NIST catalog record or `null`), `catalog_version`, `components` (`[{role, namespace, identifier, tier{...}}]`, where `tier` carries `status`, `changes_on`, `changes_to`, `record_id`, `catalog_version` and when relevant `missing`, `candidates`, `with`, `classical_component` or `note`), optional `classical_component` (hybrid/dual-signature classical half), optional `p256_ca_in_chain: true` and `ssh_mldsa44_ed25519_supported` on the relevant rows. `unknown_identifier` is logged with namespace and value; `not_determined` names missing parameters or ambiguous candidates and never assumes a curve or modulus. Added in schema 1.16: additive, no existing field changed |
| `findings[].evidence` | object, optional | What the handshake showed: `protocol` (`tls`/`ssh`/`ike`; `x509` for `cloud` certificate rows), `endpoint`, `version`, `key_exchange`, `pq_key_exchange`, `mlkem768_key_exchange`/`mlkem768_refused` (pure ML-KEM-768 handshake), `tls12_key_exchange`/`tls12_refused` (TLS 1.2-only handshake), `group_probes` (`--enumerate-groups`: one independent handshake per named group, each `accepted`, `refused` or `unknown`), `mlkem1024_key_exchange`, `mlkem1024_refused` and `mlkem1024_preferred` (`--profile cnsa2` only: the group the server took when offered only pure MLKEM1024, or why that handshake failed; and the group it selected when offered MLKEM1024 first among others), `signature`, `cert`, `chain`, `chain_valid`, `chain_issues`, `hostname_matches`, `client_auth_requested`, `client_auth_signatures`, `ssh_kex`, `ssh_host_keys`, `cloud_cert`, `jwk`, `public_key` |
| `evidence.cert` | object, optional | `subject`, `issuer`, `key_algorithm`, `key_size`, `curve`, `signature_algorithm`, `eku` (Extended Key Usage purposes when present, e.g. `codeSigning`, `serverAuth`), `not_before_unix`, `not_after_unix`, `sha256`, `pq` |
| `evidence.chain` | array, optional | TLS: the presented certificate chain, leaf first; also linked multi-certificate PEM bundles and JKS private-key chains from `keys`. Each entry has all `cert` fields plus `ca` (BasicConstraints), `self_signed`, `issuer_name_matches` and `signature_verified` (whether the next presented certificate's subject/key matches; absent for a last certificate whose issuer was not sent), `expired` and `not_yet_valid`. Checked without a trust-anchor lookup or revocation check |
| `evidence.chain_valid` | boolean, optional | Whether every chain certificate's validity period, issuer link, signature and CA constraint checked out (TLS presented chains and local `keys` bundles/JKS chains). `null`/absent when no chain was presented |
| `evidence.chain_issues` | array, optional | TLS: problems found in the presented chain (expired/not-yet-valid certificate, issuer mismatch, failed or unsupported signature, non-CA issuer, unparsable certificate) |
| `evidence.hostname_matches` | boolean, optional | TLS: whether the checked hostname (`--sni`, else target host) matched the leaf SAN/CN |
| `evidence.client_auth_requested` | boolean, optional | TLS: whether the server sent a `CertificateRequest` (mutual TLS); the probe sends no client certificate |
| `evidence.client_auth_signatures` | array, optional | TLS: signature schemes the server accepts for client certificates, from its `CertificateRequest` |
| `evidence.jwk` | object, optional | `keys` only: public JSON Web Key metadata (`kty`, `kid`, `alg`, `crv`, `use`, `key_ops`). Never key material or private fields |
| `evidence.public_key` | object, optional | `keys` only: PEM public-key metadata (`key_algorithm`, `key_size`, `curve`, `pq`). Never private material |
| `evidence.cloud_cert` | object, optional | `cloud` only: a managed certificate as the cloud lists it, metadata only: `provider` (`aws-acm`, `gcp-compute`, `gcp-certificate-manager`, `azure-key-vault`), `id` (ARN, resource name or URL), `domain`, `sans`, `key_algorithm` (`RSA`, `EC`, or empty when the cloud doesn't say), `key_size`, `curve`, `not_before_unix`, `not_after_unix`, `issuer`, `sha256` (when the public PEM was listed), `state`, `in_use` |
| `fix.summary` | string | Why it matters |
| `fix.steps[]` | array | `text`, and optionally `code` (commands or config) |
| `fix.verify` | string, optional | Command that confirms the fix |

### Finding ids

`id` is `<check>:<slug>`. The slug comes from the row label (`layer`), lower-cased, with anything but letters, digits and `.` turned into `-`, and with what changes between runs on the same machine left out, so the same row on the same machine keeps its id:

- Local ports (`PostgreSQL (:5432)` is `postgres:postgresql`; `phpstorm :9000 (JVM)` is `services:phpstorm-jvm`), process ids (`pid 4242`), paths (`SSH keys (~/.ssh)` is `ssh-keys:ssh-keys`) and versions (`Cronet 120.0.6099.0` is `app:cronet`) are dropped.
- Rows about an endpoint (`probe`, `k8s`, `pcap`) keep host and port, since the endpoint is what the row is about, and drop a leading protocol word that repeats the check: `tls db.internal:443` is `tls:db.internal-443`, `ssh git.example.com:22` is `ssh:git.example.com-22`.
- Rows that share a check get their own slug: `git over HTTPS` and `nvm downloads` are `outbound-curl:git-over-https` and `outbound-curl:nvm-downloads`.

If two rows of one report still get the same id, the later ones get `-2`, `-3`, ... in row order.

## Classical public-key exposure

With `--profile nist`, `certificate_signature` and `chain_signature` are existing signatures: they use the certificate's `notBefore` and the catalog verification timeline (`legacy_use` after signing became disallowed). A signature issued on or after signing became disallowed is `disallowed` with the note `issued after signing with this algorithm was disallowed`. `legacy_use` never fails the strict gate. If a user-supplied `--nist-catalog` does not match the shipped dataset, the same warning sentence appears in `nist_catalog.warning`, stderr, the table, Markdown, HTML and SARIF.

`exposure` lists the classical public-key algorithms the rows' evidence shows in use. It is built from the same evidence as the [CBOM](cbom.md), and a test keeps the two in agreement. It makes no claim about which algorithms are weakened.

| Field | Type | Meaning |
|---|---|---|
| `note` | string | What the summary is and isn't |
| `statement` | string | The ONCD/NSA/CISA joint statement of 2 December 2026 |
| `nist_timelines` | string, optional | `--profile nist`: link to the NIST timelines guide used as context instead of the White House statement. |
| `nist_catalog_version` | string, optional | `--profile nist`: catalog dataset version printed in the exposure section. |
| `key_exchange[]` | array | Rows whose key exchange is classical only, with no ML-KEM accepted: the TLS group negotiated, or every method an SSH server offers. Each entry: `family` (`ECDH`, `X25519`, `X448`, `FFDH`), `algorithm` (the name as the evidence and the CBOM give it), `count` (rows) and `rows` (their ids) |
| `signatures[]` | array | Classical signatures and keys: `family` (`RSA`, `ECDSA`, `EdDSA`, `DSA`), `algorithm`, `role` (`certificate key`, `certificate signature`, `handshake signature`, `SSH host key`, `client certificate signature`, `JWK key`, `public key`), `count`, `rows` |
| `certificates[]` | array | Each certificate behind those, soonest to expire first: `subject`, `issuer`, `role` (`leaf`, `intermediate` or `root` by position and basicConstraints), `key` (`RSA-2048`, `EC P-256`, ...), `family`, `signature_algorithm`, `not_after_unix`, `id` (SHA-256 fingerprint, or `<provider>:<id>` for a cloud certificate without one), `rows` |

```json
"exposure": {
  "note": "An inventory of the classical public-key algorithms these rows show in use. It makes no claim about which algorithms are weakened.",
  "statement": "https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/",
  "key_exchange": [
    { "family": "X25519", "algorithm": "X25519", "count": 1, "rows": ["tls:github.com-443"] }
  ],
  "signatures": [
    { "family": "ECDSA", "algorithm": "EC P-256", "role": "certificate key", "count": 1, "rows": ["tls:github.com-443"] }
  ],
  "certificates": [
    { "subject": "github.com", "key": "EC P-256", "family": "ECDSA", "signature_algorithm": "ecdsa-with-SHA256", "not_after_unix": 1802649599, "id": "…", "rows": ["tls:github.com-443"] }
  ]
}
```

In a fleet report (`merge`) the rows are the fleet's `<asset>/<id>` ids, so each algorithm counts rows across every asset.

## Fleet reports (`merge`)

`pq-doctor merge --json` prints the same envelope with `scope` `fleet`. Its `asset` is `fleet` (or `--asset`), and `hostname`, `os` and `machine_id` are the machine that ran `merge`. On top of the usual fields:

| Field | Type | Meaning |
|---|---|---|
| `assets` | array | One entry per merged report (the newest per `asset` and `scope`, unless `--all`), sorted by group, then asset: `asset`, `scope`, `hostname`, `os`, `labels` (if any), `generated_at_unix`, `version` and `profile` from that report; its own `counts` and `coverage` (rows); `worst` (its worst status: `not_pq`, `partial`, `unknown`, `pq`, or `info` when nothing was judged); and `group`, its `--group-by` group |
| `counts`, `coverage` | object | Over every row of every asset. Coverage counts rows, `logs` reports included |
| `summary` | object | `group_by`, `reports_read`, `reports_skipped`, `duplicates_dropped`, `fix_first`: up to 10 checks that are not PQ ready on the most assets, each with `check`, `assets` and `rows`; and `causes`: the rows not PQ ready or partly ready grouped by cause, most assets first, each with `key` (`lib:<library> <version>`, `plaintext`, `classical-groups`, `versions` or `check:<check>`), `title`, `action`, `assets` (names) and `rows` (`asset`, `id`, `layer`, `status`) |
| `findings[]` | array | Every row of every asset, by group and asset, each with `asset` set and its `id` prefixed: `<asset>/<check>:<slug>`. If two rows still share an id (`--all` with two reports of one asset), the later get `-2`, `-3`, ... |

Each report's `hostname` and `os` describe the machine that made it, which is the asset itself only for `scan`. With `--redact`, each report's asset and host names are pseudonyms (the same ones `--redact` gives that report on its own, with the same key), and so are the names in its rows; ids are made again from the redacted rows.

!!! note "Unpacking a fleet report"
    Every finding's `asset` equals the `asset` of an entry in `assets[]` (and its `scope`, when the finding has one), also with `--redact`, where both get the same pseudonym. A tool can split a fleet report back into one report per asset by matching the two. A test (`every_finding_names_an_entry_of_assets`) keeps this true. Without `--all`, each (`asset`, `scope`) appears once in `assets[]`. With `--all`, one asset can appear once per merged report, and its findings can't be told apart by report, so don't unpack `--all` output per asset.

## Diff reports (`diff`)

`pq-doctor diff BEFORE AFTER --json` prints a comparison document rather than a report envelope:

| Field | Type | Meaning |
|---|---|---|
| `tool`, `version` | string | `pq-doctor` and its version |
| `scope` | string | `diff` |
| `generated_at_unix` | integer | When the diff was made |
| `before`, `after` | object | Each side's `asset`, `scope`, `hostname`, `os`, `version`, `profile` and `generated_at_unix` |
| `summary` | object | Counts: `new`, `regressed`, `fixed`, `improved`, `changed`, `removed`, `unchanged`, and `needs_attention` (new rows that are not PQ ready plus regressions; `--fail-on-new` exits 2 when this is non-zero) |
| `changes[]` | array | One entry per changed row: `kind` (`new`, `regressed`, `fixed`, `improved`, `changed` or `removed`), `asset`, `id`, `layer`, `check`, `before` (or `null`), `after` (or `null`), each side with `status` and `detail`, and `fix` (the remedy summary when the row has one) |

Rows are matched by asset and finding id, falling back to check + layer when an id is missing or changed (for fleet reports, the asset comes from each finding). `unchanged` rows are not listed in `changes[]`.

## HTTP requests (`http`)

`pq-doctor http URL --json` prints this object to stdout instead of the response body, with the same exit code as without `--json`:

```json
{
  "url": "https://postquantumindex.org/",
  "final_url": "https://postquantumindex.org/",
  "method": "GET",
  "hops": [
    { "host": "postquantumindex.org", "method": "GET", "group": "X25519MLKEM768", "tls_version": "TLS 1.3", "cipher": "TLS13_AES_256_GCM_SHA384", "status": 200, "request_body_bytes": 0 }
  ],
  "pq": true,
  "error": null
}
```

On failure `error` is `{ "kind": "pq_refused" | "tls" | "certificate" | "network" | "timeout" | "redirect" | "http_status" | "usage", "detail": string, "bytes_sent": integer, "hop": integer }`, and `pq` says whether the connection negotiated post-quantum key exchange. The object is defined as `$defs.http` (title `http`) in [`report.schema.json`](report.schema.json).

## Signed reports

With the global `--sign-key <FILE>` (and optionally `--sign-pq-key <FILE>`), JSON report output adds a top-level `signature` field:

```json
"signature": {
  "format": "pq-doctor-report-signature/2",
  "algorithm": "Ed25519",
  "public_key": "<base64 32-byte key>",
  "fingerprint": "7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5",
  "value": "<base64 64-byte signature>",
  "pq": {
    "algorithm": "ML-DSA-65",
    "public_key": "<base64 ML-DSA-65 key>",
    "fingerprint": "...",
    "value": "<base64 ML-DSA-65 signature>"
  }
}
```

The signature covers the canonical JSON of the report with the top-level `signature` field removed: object keys sorted, no insignificant whitespace, UTF-8. Formatting or key-order changes keep a report verifiable; any change to a value fails. `pq-doctor verify-report report.json --key <KEY>` verifies offline. In a fleet report from `merge`, each `assets[]` entry carries `signature`: `status` (`verified`, `unsigned` or `invalid`), `signer` (fingerprint when signed), and `pq` (whether a verified ML-DSA-65 co-signature is present).

## `heal --json`

`heal --json` adds one field, `actions`: the plan as `heal` prints it, ranked and grouped.

```json
"actions": [
  {
    "number": 1,
    "priority": "first",
    "title": "Upgrade Ubuntu 24.04 to 26.04 LTS",
    "fixes": ["System OpenSSL", "HTTPS on this box (:443)", "nginx config", "curl outbound", "PHP outbound (curl ext)"],
    "steps": [{ "text": "Upgrade Ubuntu 24.04 to 26.04 LTS. ...", "code": "sudo do-release-upgrade" }],
    "verify": "openssl version   # 3.5.0 or newer\npq-doctor scan",
    "sudo": true
  }
]
```

| Field | Type | Meaning |
|---|---|---|
| `actions[].number` | integer | Its number in the plan, from 1 (the order to work in) |
| `actions[].priority` | string | `first`, `then` or `optional` ([how it's ranked](../guides/heal.md#how-the-plan-is-ordered-and-grouped)) |
| `actions[].title` | string | One line: what to do |
| `actions[].fixes` | array | The `layer` of each row this action fixes; every row with a `fix` is in exactly one action |
| `actions[].steps[]` | array | Every step of those rows, each once: `text`, and optionally `code` |
| `actions[].verify` | string, optional | One check for the whole action |
| `actions[].sudo` | boolean | Some command runs with `sudo` |

`heal --from` accepts any report in this shape, including ones from older versions without `check` or `fix`, and `heal --json` output itself.

## `logs --json`

`logs` uses the same envelope (`scope` is `logs`). Its rows are the post-quantum share and one row per key-exchange group, and its counts are in `summary`:

```json
{
  "schema_version": "1.16",
  "scope": "logs",
  "counts": { "pq": 1, "partial": 1, "not_pq": 2, "unknown": 0, "info": 0, "total": 4 },
  "coverage": { "pq": 166656, "partial": 0, "not_pq": 15674, "unknown": 0, "total": 182330, "percent": 91 },
  "summary": {
    "lines": 182330,
    "with_group": 182330,
    "pq": 166656,
    "groups": { "P-256": 2114, "X25519": 13560, "X25519MLKEM768": 166656 }
  },
  "findings": [
    { "id": "tls:post-quantum-share", "layer": "Post-quantum share", "status": "partial", "detail": "91.4% of 182330 TLS connections", "check": "tls" },
    { "id": "tls:p-256", "layer": "  P-256", "status": "not_pq", "detail": "2114 connections", "check": "tls" }
  ]
}
```

`coverage` here counts connections, not rows: `pq` out of `with_group`, rounded down, `null` when no line had a group. Before 0.12, `logs --json` printed only the `summary` fields and `coverage`, at the top level.

Field names and status values are stable within a `schema_version` major version; new fields can appear in a minor one, so ignore fields you don't know. Changes are listed in the [changelog](https://github.com/fakiolinho/pq-doctor/blob/main/CHANGELOG.md).

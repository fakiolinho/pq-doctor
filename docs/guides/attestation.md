# Post-quantum readiness attestations

`pq-doctor attest [PATH]` produces a signed, scoped, time-bounded readiness attestation for a supplier, bank or auditor handoff. It is **not** a traditional X.509 certificate and **not** an independent certification. It is a machine-verifiable statement with its evidence attached, signed with Ed25519 and a required ML-DSA-65 post-quantum co-signature.

An attestation answers a precise question: *what did this ruleset check, for which subject, against which evidence, by whom, and until when?* It does not claim that an entire organisation is "post-quantum."

## What is in the attestation

`pq-doctor attest` runs the same audit as `audit` and `bundle` and adds `attestation.json` (format `pq-doctor-attestation/4`) to the signed evidence pack. The pack remains a `jackline-control-evidence-pack/1` zip, verified offline by `pq-doctor verify`. Legacy `pq-doctor-attestation/3`, `/2` and `/1` packs still verify; see [Versioning and migration](#versioning-and-migration).

| Part | What it records |
|---|---|
| `subject` | `asset`, `scope` (`audit`), `hostname`, OS, `profile`, `generated_at_unix`, and `labels` (`supplier`, `owner`, `environment` and any `--asset-label` entries). `machine_id` is included when the report has it. `targets[]` records each `--target` endpoint and its status at attestation time (used by `verify --live`). These fields must match `report.json` |
| `claims[]` | Explicit, fixed claims for this format: `transport-key-exchange` (derived from the report's counts and coverage), `authentication-signatures` (graded from `auth-evidence.json`), `symmetric-and-data-at-rest` (graded from `data-evidence.json` plus `cloud-evidence.json`) and `cryptographic-inventory` |
| `evidence[]` | Every other file in the pack with its SHA-256 and byte size, matching the signed manifest. v2 added `auth-evidence.json` (live probes of `--target` endpoints and certificate/SSH public-key files); v3 added `data-evidence.json` (symmetric/at-rest encryption and key-custody source/config references); v4 adds `cloud-evidence.json` (cloud/KMS data-at-rest rows from saved cloud CLI JSON passed with `--cloud`/`--cloud-json`) |
| `ruleset` | `pq-doctor-readiness/4`, the pq-doctor version, profile and a SHA-256 digest of those ruleset fields |
| `created_at`, `valid_until` | RFC 3339 and Unix timestamps; the default validity is 90 days (`--valid-days 1..3650`) |
| `nonce` | Optional verifier challenge (`--nonce`) binding the attestation to a request |
| `limitations[]` | What this attestation does not assert |

### Claim statuses

| Claim | v3 status | v2 / v1 status |
|---|---|---|
| `transport-key-exchange` | `pq` when every judged row is PQ ready; `partial` when verdicts are mixed or partial; `not_pq` when every judged row is not PQ ready; `unknown` when all judged rows are unknown; `not_assessed` when nothing had a verdict. The claim also carries the report's exact `counts` and `coverage` | same |
| `authentication-signatures` | Graded from `auth-evidence.json`: live signature probes of each `--target` (`pq-doctor signatures` checks, presented-chain validation without trust-anchor lookup) and the certificate/SSH public-key/JKS private-key findings under `PATH` (`pq-doctor keys` checks). `pq`/`partial`/`not_pq`/`unknown`/`not_assessed` follow the same aggregation as transport; the claim carries the signature `counts`, `coverage` and `auth-evidence.json` evidence reference | v2 same; v1 `not_assessed` |
| `symmetric-and-data-at-rest` | Graded from `data-evidence.json` plus `cloud-evidence.json`: source/config symmetric encryption and key custody (`code-data-at-rest`/`code-key-custody`) and cloud/KMS data-at-rest rows (`aws-kms-key`, `aws-s3-encryption`, `aws-rds-encryption`, `aws-efs-encryption`, `aws-rds-cluster-encryption`, `aws-dynamodb-encryption`, `aws-redshift-encryption`, `aws-elasticache-encryption`, `aws-opensearch-encryption`, `aws-ecr-encryption`, `aws-ebs-volume-encryption`, `aws-ebs-snapshot-encryption`, `aws-ebs-default-encryption`, `aws-sqs-encryption`, `aws-sns-encryption`, `gcp-bucket-encryption`, `gcp-disk-encryption`, `gcp-kms-key`, `gcp-cloudsql-encryption`, `gcp-bigquery-encryption`, `gcp-spanner-encryption`, `gcp-filestore-encryption`, `gcp-bigtable-encryption`, `gcp-firestore-encryption`, `gcp-snapshot-encryption`, `gcp-alloydb-encryption`, `azure-keyvault-key`, `azure-storage-encryption`, `azure-disk-encryption`, `azure-sql-encryption`, `azure-cosmosdb-encryption`, `azure-postgres-encryption`, `azure-mysql-encryption`, `azure-acr-encryption`, `azure-redis-encryption`, `azure-servicebus-encryption`). `pq` (all judged rows PQ ready), `partial` (mixed or partly ready), `not_pq` (all judged not PQ ready), `unknown` (all judged unknown), `not_assessed` (no judged rows: none or info-only). The claim carries combined `counts` (including info references), `coverage`, and both evidence references | v3 graded from `data-evidence.json` only; v2/v1 `not_assessed` |
| `cryptographic-inventory` | `reported`: the CycloneDX 1.6 CBOM, report findings, `auth-evidence.json`, `data-evidence.json` and `cloud-evidence.json` list the cryptographic assets in scope | v3 includes `data-evidence.json`; v2 includes `auth-evidence.json`; v1 report/CBOM only |

`verify --json` includes `attestation.cloud_evidence` for v4 packs (`format`, `provider`, `rows`, `checks` — the unique check names present — and `check_statuses`, the sorted status values seen for each check), which is also what the policy cloud gates check.

`auth-evidence.json` (`pq-doctor-auth-evidence/1`) records `live_signatures[]` and `key_inventory[]` rows with `label`, `status` (`pq`, `partial`, `not_pq`, `unknown`), `check` (`tls-signature`, `ssh-host-key`, `ike` for live probes; `x509-cert`, `pem-key`, `ssh-key`, `ssh-cert`, `jwk-key`, `keystore-private-key` for files/keystores) and `detail`, plus `key_files_scanned`. `keystore-private-key` rows come from JKS private-key entries graded from their leaf certificate's public-key algorithm; encrypted private-key bytes are skipped and never decrypted or printed. Metadata-only `keystore` info rows (PKCS#12/JCEKS/BCFKS/JKS summaries) are not graded and are not included in `auth-evidence.json`.

`data-evidence.json` (`pq-doctor-data-evidence/1`) records `symmetric_and_data_at_rest[]` and `key_custody[]` rows with `label` (file path or `path:line`), `status` (`pq`, `partial`, `not_pq`, `info`), `check` (`code-data-at-rest` or `code-key-custody`) and `detail`, plus `files_scanned` and `keystore_files`. Keystore/truststore files are recorded by path only and never opened.

`cloud-evidence.json` (`pq-doctor-cloud-evidence/1`) records `provider` (`aws`, `gcp`, `azure` or empty) and `rows[]` with `label` (cloud resource row), `status` (`pq`, `partial`, `not_pq`, `unknown`, `info`), `check` (one of the cloud/KMS data-at-rest checks) and `detail`, copied from saved cloud CLI JSON analysis (`pq-doctor cloud <provider> --from-json`). It is signed and validated with the other evidence files; no cloud API is contacted by `attest`.

Both evidence files are covered by the signed manifest and checked by `verify`; changing a row or a claim's status fails verification.

## Build and verify

ML-DSA-65 is mandatory for an attestation:

```bash
openssl genpkey -algorithm ED25519 -out pq-signing.pem
openssl genpkey -algorithm ML-DSA-65 -out pq-signing-mldsa65.pem

pq-doctor attest . \
  --no-host \
  --supplier "Acme Payments" \
  --owner "Platform Security" \
  --environment production \
  --asset "Acme Payments API" \
  --valid-days 90 \
  --nonce "challenge-from-bank-2026-12" \
  -o acme-attestation.zip \
  --sign-key pq-signing.pem \
  --sign-pq-key pq-signing-mldsa65.pem
```

`attest` takes `--target TARGET` like `audit` and `bundle`, `--no-host`, `--asset`, the label flags, `--strict`, `--min-coverage`, `--profile`, `--redact`, `--timeout` and `--plan`. It needs `-o FILE.zip`, `--sign-key FILE` and `--sign-pq-key FILE`; `--json`, `--format` and `--cbom` are usage errors because it writes the zip itself.

In addition to the audit's key-exchange probes, `attest` probes the same `--target` endpoints for authentication signature readiness and scans `PATH` for certificate and SSH public-key files, writing both as `auth-evidence.json`. It also records the source/config data-at-rest and key-custody inventory from `PATH` as `data-evidence.json`. `--cloud aws|gcp|azure --cloud-json FILE|DIR` (repeatable) adds the cloud/KMS data-at-rest rows from saved cloud CLI JSON as `cloud-evidence.json` without contacting any cloud API; without those flags `cloud-evidence.json` is empty (provider `""`, zero rows). With no targets and no certificate/SSH key files the signature claim is `not_assessed` with zero counts; with no judged data-at-rest/key-custody/cloud rows the data claim is `not_assessed` (info-only references still appear in `counts.info`). `--redact` redacts all three evidence files' rows, attestation targets and cloud account/resource names like report findings.

Verify the whole pack, with the signer's fingerprint received out of band:

```bash
pq-doctor verify acme-attestation.zip --key 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5
```

`verify` now checks everything an evidence pack needs (manifest signatures, file sizes and SHA-256, no added or missing files) **and**, when `attestation.json` is listed:

- the format is `pq-doctor-attestation/4` (or legacy `/3`, `/2` / `/1`);
- the timestamp fields agree with the manifest and `valid_until` is after `created_at`, and the attestation is not expired;
- the ML-DSA-65 co-signature over the manifest is present and verified (an Ed25519-only pack with `attestation.json` does not verify);
- `subject` matches `report.json` (asset, scope, hostname, OS, profile, generation time, labels and machine id);
- `ruleset` matches the format's ruleset (`pq-doctor-readiness/4` for v4, `/3` for v3, `/2` for v2, `/1` for v1), the report's tool version and profile, and its SHA-256 digest;
- every `evidence[]` entry matches the signed manifest, covers every manifest file other than `attestation.json`, and includes `report.json` and `cbom.json` (plus `auth-evidence.json` for v2+, `data-evidence.json` for v3+ and `cloud-evidence.json` for v4);
- the claims are the required set. For v4: `authentication-signatures` must match `auth-evidence.json` and `symmetric-and-data-at-rest` must match the combined rows of `data-evidence.json` and `cloud-evidence.json` (schema, status, `counts`, `coverage` and both evidence references). For v3: `authentication-signatures` matches `auth-evidence.json` and `symmetric-and-data-at-rest` matches `data-evidence.json` only. For v2: `authentication-signatures` matches `auth-evidence.json` and `symmetric-and-data-at-rest` stays `not_assessed`. For v1: both stay `not_assessed`. The transport claim's `counts` and `coverage` match `report.json` and its status follows from them, and every claim's evidence references exist;
- `limitations` is present and non-empty.

Anything wrong — an expired attestation, a changed label, a falsified claim, a missing PQ signature or an uncovered file — is named as a problem and exits 2. `--json` includes an `attestation` object with the subject, labels, validity, nonce, ruleset digest, claims, limitations and evidence.

## Independent assessor endorsement

An independent assessor can countersign a verified attestation pack without touching the operator's signed manifest or evidence:

```bash
openssl genpkey -algorithm ED25519 -out assessor.pem
openssl genpkey -algorithm ML-DSA-65 -out assessor-mldsa65.pem

pq-doctor countersign acme-attestation.zip \
  --key 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5 \
  --assessor "Independent Audit LLP" \
  --statement "Reviewed evidence and live probes." \
  -o acme-assessed.zip \
  --sign-key assessor.pem --sign-pq-key assessor-mldsa65.pem
```

`countersign` first verifies the input pack and requires `attestation.json`. The output zip keeps every original entry byte for byte and adds `ASSESSOR.json` (`pq-doctor-assessor-endorsement/1`): the assessor name, statement, review timestamp, the exact `MANIFEST.json` SHA-256, and an Ed25519 + ML-DSA-65 signature over those fields. The original operator signature and evidence hashes stay valid.

`pq-doctor verify` checks `ASSESSOR.json` when present: format, manifest hash, timestamp, statement and both signatures. Pin the assessor out of band:

```bash
pq-doctor verify acme-assessed.zip \
  --key 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5 \
  --assessor-key 4f2a:8e11:0b4c:7d2e:91aa:55c3:6e80:1fb9
```

Without `--assessor-key` the endorsement is checked but reported unpinned. Giving `--assessor-key` for a pack that has no `ASSESSOR.json`, or signing with another key, exits 2. One endorsement per pack.

## Transparency and revocation statements

A log or registry operator can issue a detached statement that records the exact manifest and attestation hashes and whether the attestation is logged or revoked:

```bash
pq-doctor transparency acme-attestation.zip \
  --log log.example.test --status logged \
  -o acme-logged.json \
  --sign-key log-operator.pem --sign-pq-key log-operator-mldsa65.pem

pq-doctor verify acme-attestation.zip \
  --key 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5 \
  --transparency acme-logged.json \
  --transparency-key 9c14:55aa:7e02:11bd:8f40:2c6e:a731:d0b2
```

The statement has format `pq-doctor-transparency/1` and records `manifest_sha256`, `attestation_sha256`, `status` (`logged` or `revoked`), optional `log` and `reason`, and a `recorded_at` timestamp, signed with Ed25519 + ML-DSA-65. `verify --transparency FILE` checks the statement against the pack's exact hashes, verifies both signatures, pins with `--transparency-key` when given, and fails (exit 2) if the statement is mismatched, tampered, or has status `revoked` (naming the reason). A statement is a point-in-time record; fetch a fresh one to check later revocation status.

## Trust boundary

A self-signed attestation is evidence from its signer. It proves that the holder of the signing key made these claims about these hashed files at this time. Trust comes from pinning the operator key, the assessor key and any transparency signer out of band, keeping signing keys safe, and short validity windows with fresh re-attestation.

It is not:

- independent certification or an audit opinion unless an independent assessor or accreditation scheme is actually behind it;
- proof about clients, third-party services, hidden endpoints, data at rest, key custody, hardware modules or supply chain outside the scanned scope;
- a substitute for live runtime evidence when source findings are in scope; source findings show pins and dependencies, not what a deployed runtime negotiates.

## Verification policies and live re-verification

A verifier can turn the trust anchors into an enforceable local gate with a `pq-doctor-policy/1` JSON file and `pq-doctor verify <PACK> --policy policy.json`. Policy files are verifier-side configuration, not part of the pack:

```json
{
  "format": "pq-doctor-policy/1",
  "require_attestation": true,
  "require_pq_signature": true,
  "require_operator_pin": true,
  "operator_keys": ["7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5"],
  "require_assessor": true,
  "require_assessor_pin": true,
  "assessor_keys": ["4f2a:8e11:0b4c:7d2e:91aa:55c3:6e80:1fb9"],
  "require_transparency": true,
  "require_transparency_pin": true,
  "transparency_keys": ["9c14:55aa:7e02:11bd:8f40:2c6e:a731:d0b2"],
  "max_age_days": 90,
  "max_transparency_age_days": 30,
  "allowed_profiles": ["pq"],
  "allowed_attestation_formats": ["pq-doctor-attestation/4"],
  "allowed_transport_status": ["pq"],
  "allowed_signature_status": ["pq"],
  "allowed_data_at_rest_status": ["pq"],
  "require_cloud_evidence": true,
  "allowed_cloud_providers": ["aws", "gcp", "azure"],
  "required_cloud_checks": ["aws-kms-key", "aws-s3-encryption"],
  "cloud_check_statuses": {
    "aws-opensearch-encryption": ["pq"],
    "aws-ecr-encryption": ["pq"]
  },
  "require_live": true
}
```

| Field | Effect |
|---|---|
| `require_attestation` | Fail unless `attestation.json` is present |
| `require_pq_signature` | Require a verified ML-DSA-65 co-signature |
| `require_operator_pin`, `operator_keys` | Require `--key` and/or an allow-list match for the pack signer |
| `operator_pq_keys` | Allow only listed ML-DSA-65 co-signer keys/fingerprints (base64 public key or its fingerprint); a missing or mismatched PQ co-signature fails closed |
| `assessor_pq_keys` | Allow only listed ML-DSA-65 keys/fingerprints for `ASSESSOR.json`; missing/mismatched PQ signature fails closed |
| `transparency_pq_keys` | Allow only listed ML-DSA-65 keys/fingerprints for transparency statements; missing/mismatched PQ signature fails closed |
| `require_assessor`, `require_assessor_pin`, `assessor_keys` | Require `ASSESSOR.json`, `--assessor-key` and/or an allow-list match |
| `require_transparency`, `require_transparency_pin`, `transparency_keys` | Require `--transparency`, `--transparency-key` and/or an allow-list match; status must be `logged` |
| `max_age_days` | Fail when the attestation is older than this at verification time |
| `max_transparency_age_days` | Fail when the transparency statement is older than this |
| `allowed_profiles` | Allow only listed attestation profiles (`pq`, `cnsa2`) |
| `allowed_attestation_formats` | Allow only listed attestation formats (`pq-doctor-attestation/4`, `/3`, `/2` and/or `/1`); use it to require v4 while migrating |
| `allowed_transport_status` | Allow only listed statuses for the `transport-key-exchange` claim |
| `allowed_signature_status` | Allow only listed statuses for the `authentication-signatures` claim (`pq`, `partial`, `not_pq`, `unknown`, `not_assessed`); e.g. `["pq"]` requires assessed PQ signature readiness |
| `allowed_data_at_rest_status` | Allow only listed statuses for the `symmetric-and-data-at-rest` claim (`pq`, `partial`, `not_pq`, `unknown`, `not_assessed`); in v4 it is graded from `data-evidence.json` + `cloud-evidence.json`, in v3 from `data-evidence.json` only; v2/v1 packs report `not_assessed`, so `["pq"]` fails closed on older formats |
| `require_cloud_evidence` | Require v4 `cloud-evidence.json` with at least one cloud/KMS row from a provider (`aws`, `gcp` or `azure`); v1-v3 packs fail closed |
| `allowed_cloud_providers` | Allow only listed cloud-evidence providers (`aws`, `gcp`, `azure`); requires v4 cloud evidence with a matching non-empty provider |
| `required_cloud_checks` | Require each listed cloud check (for example `aws-kms-key`, `aws-ebs-volume-encryption`, `gcp-kms-key`, `azure-keyvault-key`) to be present in v4 `cloud-evidence.json`; this is a coverage gate; v1-v3 packs fail closed, unknown names fail policy loading |
| `cloud_check_statuses` | Per-check status allow-lists for v4 `cloud-evidence.json`, e.g. `{"aws-opensearch-encryption": ["pq"], "azure-sql-encryption": ["pq"]}`. Each named check must have at least one row and **every** row for that check must be in its allowed list (`pq`, `partial`, `not_pq`, `unknown`, `info`); unknown check names, empty lists and unknown statuses fail policy loading; missing checks, old packs and packs without v4 cloud evidence fail closed. Combine with `required_cloud_checks`/`allowed_data_at_rest_status` as needed |
| `require_live` | Require live re-verification to run and pass |

Starter policy templates are in [`examples/policies/`](https://github.com/fakiolinho/pq-doctor/tree/main/examples/policies):

- `basic-attestation.json`: signed v4 attestation, PQ co-signature, pinned operator key, 90-day freshness, `pq` profile.
- `supplier-assurance.json`: adds assessor and transparency allow-lists; replace the placeholder fingerprints before use.
- `fintech-cnsa2-live.json`: strict CNSA 2.0 profile, transparency, 30-day attestation / 14-day statement freshness, and live re-verification.

All three starter policies include `allowed_attestation_formats: ["pq-doctor-attestation/4"]` so legacy packs fail closed; add `allowed_signature_status` / `allowed_data_at_rest_status` gates as your evidence policy requires.

### Versioning and migration

- `pq-doctor attest` emits `pq-doctor-attestation/4` with ruleset `pq-doctor-readiness/4`: authentication signatures are graded from `auth-evidence.json` (v2), `symmetric-and-data-at-rest` is graded from `data-evidence.json` (source/config symmetric encryption and key custody, v3) plus `cloud-evidence.json` (cloud/KMS data-at-rest rows from `--cloud`/`--cloud-json`, v4). All three evidence files are part of the signed manifest and evidence coverage.
- `pq-doctor-attestation/3` packs remain accepted with ruleset `pq-doctor-readiness/3` (signature claim from `auth-evidence.json`, data claim from `data-evidence.json` only). `pq-doctor-attestation/2` packs remain accepted with `pq-doctor-readiness/2` (`authentication-signatures` checked, `symmetric-and-data-at-rest` `not_assessed`). `pq-doctor-attestation/1` packs remain accepted with `pq-doctor-readiness/1` and both claims `not_assessed`. `countersign`, `transparency`, `verify --policy` and `push-attestation` work with all four formats.
- Metadata is versioned by the `format` field and the ruleset digest, not by the tool version, so newer pq-doctor releases may still verify old packs. A verifier that must require v4 sets `allowed_attestation_formats` to `["pq-doctor-attestation/4"]` (the three starter templates already do); legacy `/3`, `/2` and `/1` packs remain verifiable with a policy that allows them.
- `symmetric-and-data-at-rest` is source/config and saved cloud API metadata evidence: v4 does not verify deployed database/disk/object-storage encryption, Cloud KMS/Key Vault/HSM private key custody, keystore contents, code-signing configuration/keys (inventoried by `pq-doctor code`'s `code-signing` row, not included in `data-evidence.json`) or hardware modules beyond what the included cloud evidence reports. A policy requiring `allowed_data_at_rest_status: ["pq"]` fails closed on older formats and on packs whose only data-at-rest references are info-only or not PQ ready.

`--live --online` re-probes every endpoint recorded in `subject.targets` (from `attest --target ...`) and compares each live verdict with the status attested at signing time. A mismatch fails verification (exit 2). `--live` requires `--online`, so it is refused air-gapped and records its contacts like any other probe; `--plan` lists the policy read and the live-probe step. Pass `--json` to see `live` (`passed`, `checked`, `matched`, `targets[]`) and `policy` (`format`, `passed`) objects.

## Uploading to a control plane

`pq-doctor push-attestation` uploads a signed pack to a server that accepts pq-doctor attestations, such as Hammer Control. It sends `multipart/form-data` with `pack` and optional `transparency`, uses `PQ_DOCTOR_TOKEN`, and follows the same network gate, CA and TLS rules as `push`:

```bash
export PQ_DOCTOR_TOKEN=...
pq-doctor push-attestation https://api.hammercontrol.com/v1/attestations \
  --file acme-attestation.zip \
  --transparency acme-logged.json \
  --ca internal-ca.pem
```

The pack and statement are sent as they are; set `--asset`, labels and `--redact` when creating the pack. The server should verify with `pq-doctor verify --json --policy policy.json` (see the [machine-readable contract](verify.md#machine-readable-verification-contract)) and return `202` with the stored `attestation.public_id`/`status` (`200` with `duplicate: true` on replay). `--plan` shows what would be uploaded and contacted without reading or sending.

Continuous renewal and a hosted assessor/accreditation and transparency service build on these offline primitives in later steps. See [Verify an evidence pack offline](verify.md) and [Vendor evidence bundles](verify.md#vendor-evidence-bundles).

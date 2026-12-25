# Verify an evidence pack offline

An evidence pack is a zip of audit evidence (reports, findings, coverage, certificates) with a signed manifest. `pq-doctor verify` checks that a pack is complete and unchanged since it was signed, and who signed it. By default it runs on your own machine, fully offline: no account, no server, no network. The only opt-in network check is `--live --online`, which re-probes the endpoints recorded in an attestation and is refused when air-gapped.

It reads evidence packs in the `jackline-control-evidence-pack/1` format (as exported by Hammer Control, or built by `pq-doctor bundle` and `pq-doctor attest`). The format name predates the product's current name. A pack may also carry a `pq-doctor-attestation/4` readiness attestation (legacy `/3`, `/2` and `/1` packs are still accepted); `verify` checks its subject, claims, evidence coverage (including `auth-evidence.json`, `data-evidence.json` and `cloud-evidence.json`), ruleset digest, validity and required ML-DSA-65 co-signature too. Optional independent trust anchors and verifier policy gates are described in [Post-quantum readiness attestations](attestation.md#verification-policies-and-live-re-verification).

```bash
pq-doctor verify evidence-2026-12.zip --key 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5
```

```
pq-doctor · verify · evidence-2026-12.zip

  Verified: signed by 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5, 4 files intact

  Signer           Ed25519 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5 (pinned with --key)
  PQ co-signature  ML-DSA-65, verified
  Format           jackline-control-evidence-pack/1
  Created          2026-12-06T10:00:00Z
  Window           2026-11-06T21:20:00Z to 2026-12-06T10:00:00Z
  Files            4 listed, 4 intact

  pq-doctor read the pack locally: it extracted nothing and contacted nothing.
```

A pack that was changed after signing names every problem, not only the first:

```
pq-doctor · verify · evidence-2026-12.zip

  NOT verified: 3 problems

    - findings.csv: SHA-256 does not match the manifest: the file was changed
    - README.txt: listed in the manifest but missing from the pack
    - extra.json: not in the manifest: the file was added after signing
  ...
```

## What's in a pack

| Entry | What it is |
|---|---|
| `MANIFEST.json` | `format` (`jackline-control-evidence-pack/1`), `created_at` and `created_at_unix`, `window` (`since_unix`, `until_unix`), `signing` (`algorithm` `Ed25519`, `public_key` in base64, `fingerprint`), and `files[]`: the `path`, `sha256` (hex) and `bytes` of every other file |
| `MANIFEST.json.sig` | A base64 Ed25519 signature over the exact bytes of `MANIFEST.json` |
| `MANIFEST.json.mldsa65.sig` | Optional: a base64 ML-DSA-65 (FIPS 204) co-signature over the same bytes, with its key in `signing.pq` (`algorithm` `ML-DSA-65`, `public_key` in base64) |
| `attestation.json` | Optional: a signed `pq-doctor-attestation/4` (or legacy `/3`/`/2`/`/1`) readiness attestation from `pq-doctor attest` ([Post-quantum readiness attestations](attestation.md)) |
| `auth-evidence.json` | Optional: v2+ live signature probes and certificate/SSH public-key inventory behind `authentication-signatures` |
| `data-evidence.json` | Optional: v3+ source/config symmetric encryption and key-custody inventory behind `symmetric-and-data-at-rest` |
| `cloud-evidence.json` | Optional: v4 cloud/KMS data-at-rest rows included from saved cloud CLI JSON behind `symmetric-and-data-at-rest` |
| `ASSESSOR.json` | Optional sidecar: an independent assessor's `pq-doctor-assessor-endorsement/1` countersignature over the exact manifest hash, from `pq-doctor countersign` |
| Everything else | The evidence files the manifest lists |

The signer's **fingerprint** is the first 32 hex digits of the SHA-256 of the Ed25519 public key, in groups of 4 separated by `:`, e.g. `7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5`.

## What's checked

In this order, and every problem is reported:

1. **The format** is `jackline-control-evidence-pack/1`, and the manifest is valid JSON with the fields above.
2. **The signature** over the manifest verifies with the key the manifest names, and that key's fingerprint is the one the manifest states. If the pack has a post-quantum co-signature (`signing.pq` in the manifest, or `MANIFEST.json.mldsa65.sig` in the zip), both must be there and the ML-DSA-65 signature must verify too. A pack without one is fine.
3. **The signer** is the one you expect, when you give `--key`.
4. **Every listed file** is in the pack, with the size and SHA-256 the manifest gives.
5. **No unlisted file** is in the pack (directory entries are ignored), except the optional `ASSESSOR.json` sidecar.
6. **Attestation semantics**, when `attestation.json` is present: required ML-DSA-65 co-signature, timestamps and validity, subject and labels against `report.json`, ruleset digest, claims against the report's counts/coverage, v2+ signature claims against `auth-evidence.json`, v3+ data-at-rest/key-custody claims against `data-evidence.json` and v4 cloud/KMS rows against `cloud-evidence.json`, evidence coverage and limitations.
7. **Independent assessor**, when `ASSESSOR.json` is present: manifest SHA-256, review timestamp, statement, Ed25519 + ML-DSA-65 signatures and `--assessor-key` when given.
8. **Transparency/revocation**, when `--transparency FILE` is given: statement signatures, exact manifest and attestation hashes, timestamp, status (`revoked` fails) and `--transparency-key` when given.
9. **Policy and live checks**, when `--policy FILE` / `--live --online` are given: policy requirements (pins, allowed keys, profiles, attestation formats, transport/signature/data-at-rest statuses, ages, live requirement) and live re-probing of the `subject.targets` endpoints against the attested statuses.

Since the manifest lists every file's hash and the signature covers the manifest, changing, adding or removing any file, or editing the manifest, makes verification fail and names what changed.

## Pin the signer with `--key`

Without `--key`, pq-doctor checks the pack against the public key inside it, and says so ("not pinned"). That proves the pack is intact and self-consistent, but anyone can make a self-consistent pack with their own key. To prove *who* signed it, get the signer's fingerprint or public key from its operator out of band (not from the pack), and pass it:

```bash
pq-doctor verify pack.zip --key 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5   # fingerprint
pq-doctor verify pack.zip --key 7b9ebe78122e18e603b488fe37ddfda5          # colons optional, any case
pq-doctor verify pack.zip --key XC4zFuPR+V+oTWEIza9ybovS7d8hSQsRYzvvvQzYLLY=  # base64 public key
```

A pack signed by any other key fails with "signer: the pack was signed by key …, not the expected key …". A `--key` that is neither a 32-byte base64 key nor 32 hex digits is a usage error.

## Output and exit status

| Exit | Meaning |
|---|---|
| 0 | Verified |
| 2 | Not verified: the pack was changed, is incomplete, has an extra or unsafe entry, or was signed by another key |
| 1 | Usage error, or the file can't be read or isn't a zip at all |

`--json` (or `--format json`) prints `verified`, `signer` (`algorithm`, `fingerprint`, `public_key`, `signature_verified`, `pinned`), `pq_cosignature` (`null`, or `algorithm`, `fingerprint`, `public_key` and `verified`), `attestation` when the pack has one (`asset`, `scope`, `labels`, `created_at`, `valid_until`, `expired`, `nonce`, `ruleset`, `ruleset_sha256`, `claims[]`, `limitations[]`, `evidence[]`, `targets[]`, and for v4 `cloud_evidence` with `format`, `provider`, `rows`, `checks` and `check_statuses` (sorted statuses seen per check)), `assessor` when it has an endorsement (`assessor`, `statement`, `reviewed_at`, `manifest_sha256`, `fingerprint`, `signature_verified`, `pq_fingerprint`, `pq_signature_verified`, `pinned`), `transparency` when `--transparency` was given (`status`, `log`, `reason`, `manifest_sha256`, `attestation_sha256`, `recorded_at`, `fingerprint`, `signature_verified`, `pq_fingerprint`, `pq_signature_verified`, `pinned`), `live` when `--live --online` ran (`passed`, `checked`, `matched`, `targets[]`), `policy` when `--policy` was applied (`format`, `passed`), `format`, `created_at`, `window` (Unix seconds and RFC 3339), `files[]` (`path`, `bytes`, `sha256`, `status`: `intact`, `changed`, `missing` or `not_checked`) and `problems[]`. `-v` lists every file with its status under the table. `--format html` isn't available for `verify`.

```bash
pq-doctor verify pack.zip --key "$EXPECTED_FP" --json -o verify.json || echo "pack did not verify"
```

### Machine-readable verification contract

`verify --json` is the contract servers such as Hammer Control consume. It always prints:

| Field | What it is |
|---|---|
| `tool`, `version`, `pack` | `pq-doctor`, its version and the pack path |
| `verified` | Overall boolean (signatures, files, attestation/assessor/transparency checks, policy and live checks) |
| `signer` | `algorithm`, `fingerprint`, `public_key`, `signature_verified`, `pinned` |
| `pq_cosignature` | `null` or `{algorithm, verified}` |
| `attestation` | Present when `attestation.json` exists: subject, labels, profile, timestamps, validity, ruleset/digest, claims, limitations, evidence, optional `targets` and for v4 a `cloud_evidence` summary (`format`, `provider`, `rows`, `checks`, `check_statuses`) |
| `assessor` | Present with `ASSESSOR.json`: name, statement, reviewed time, manifest hash, Ed25519/ML-DSA-65 fingerprint and verification flags, `pinned` |
| `transparency` | Present with `--transparency`: status, log, reason, manifest/attestation hashes, recorded time, signer fingerprint/verification flags, `pinned` |
| `live` | Present with `--live --online`: `passed`, `checked`, `matched`, `targets[]` |
| `policy` | Present with `--policy`: `format`, `passed` |
| `format`, `created_at`, `created_at_unix`, `window`, `files[]`, `problems[]` | Pack format, manifest timestamps/window, per-file status and every problem |

Optional objects (`assessor`, `transparency`, `live`, `policy`) are omitted when not applicable; `problems` is always an array (empty on success). Exit codes are `0` verified, `2` not verified, `1` usage/unreadable input/bad policy. Fields are additive within `jackline-control-evidence-pack/1` and guarded by the contract test `verify_json_contract_is_stable_for_control_planes`; parse this JSON, not the table.

## Safe with untrusted zips

A pack may come from anywhere, so `verify` treats it as hostile:

- **Nothing is extracted.** Entries are decompressed in memory and hashed as they stream; no file is written, and entry names are compared, never used as paths.
- **Zip bombs:** at most 512 MiB per file, 1 GiB decompressed in all, and 100,000 entries. A size declared over the limit is refused before reading; a pack over the limits doesn't verify.
- **Path tricks:** an entry name with a `..` component, a leading `/` or `\`, a backslash or a drive letter is reported as a problem and not read.
- **Repeated names:** a zip with two entries of the same name doesn't verify, since an extractor could show a different copy than the one checked.
- Only stored and deflate entries are read; encrypted entries or other compression methods are problems.

`pq-doctor --plan verify pack.zip` prints exactly this and touches nothing.

## Vendor evidence bundles

`pq-doctor bundle [PATH]` builds a signed vendor evidence bundle for supplier, bank or auditor handoffs: one `.zip` that packages the evidence and the method behind it.

```bash
pq-doctor bundle . \
  --no-host \
  --target https://api.example.com \
  --asset "Acme Payments API" \
  --supplier "Acme Payments" \
  --owner "Platform Security" \
  --environment production \
  -o acme-pq-evidence.zip \
  --sign-key pq-signing.pem
```

It audits the source and deployment configs in `PATH`, this host (unless `--no-host`) and any `--target` probes, then writes one zip containing:

| Entry | What it is |
|---|---|
| `report.json` | The `audit` report, signed as a [signed report](#signed-reports) (Ed25519, plus ML-DSA-65 with `--sign-pq-key`) |
| `report.html` | The self-contained HTML report |
| `report.md` | Markdown summary and table |
| `cbom.json` | CycloneDX 1.6 CBOM, including the report's labels under `metadata.properties` as `pq-doctor:label:<key>` |
| `README.txt` | Scope, profile, labels, counts, what was scanned and the method: what each check means and what is not claimed |
| `MANIFEST.json`, `MANIFEST.json.sig` | The signed manifest in the `jackline-control-evidence-pack/1` format, with optional `MANIFEST.json.mldsa65.sig` |

The zip is a standard evidence pack, so the same command checks the whole bundle offline, with nothing extracted:

```bash
pq-doctor verify acme-pq-evidence.zip --key 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5
```

`--supplier`, `--owner` and `--environment` are shortcuts for `--asset-label supplier=...`, `owner=...` and `environment=...`; the labels appear in `report.json`, in the HTML and Markdown reports, in `README.txt` and in the CBOM. `--asset` names the report, and `--profile cnsa2` judges the rows against CNSA 2.0. `bundle` takes `--no-host`, repeatable `--target`, `--strict` and `--min-coverage` (same exit status as `audit`), `--redact` and `--plan`. It needs `-o FILE.zip` and `--sign-key FILE`; `--sign-pq-key FILE` adds the ML-DSA-65 co-signature. `--json`, `--format` and `--cbom` are not accepted because the command writes the zip itself. `--redact` leaves the labels alone so ownership stays usable, while pseudonymising the scan output.

Verification is complete only when the verifier pins the signer with `--key` using a fingerprint or public key received out of band, not from the bundle.

## Signed reports

A saved `--json` report can be signed at the source, sent or stored anywhere, and verified offline later. That covers single-host reports (`scan`, `probe`, `logs`, `pcap`, ...) and `merge` fleet reports; `push` signs the JSON it sends when `--sign-key` is given.

```bash
# Keys are PKCS#8 private keys, PEM or DER (Ed25519 is required).
openssl genpkey -algorithm ED25519 -out pq-signing.pem
# Optional post-quantum co-signature key (OpenSSL 3.5+ supports ML-DSA-65):
openssl genpkey -algorithm ML-DSA-65 -out pq-signing-mldsa65.pem

pq-doctor scan --json --sign-key pq-signing.pem -o report.json
# or co-sign it with ML-DSA-65 as well:
pq-doctor scan --json --sign-key pq-signing.pem --sign-pq-key pq-signing-mldsa65.pem -o report.json

pq-doctor verify-report report.json --key 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5
```

```
pq-doctor · verify-report · report.json

  Verified: signed by Ed25519 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5, ML-DSA-65 co-signature verified

  Signer           Ed25519 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5 (pinned with --key)
  PQ co-signature  ML-DSA-65 ..., verified
  Asset            web-01
  Scope            host
```

The signature is a top-level `signature` field, which older pq-doctor readers and other JSON tools ignore:

| Field | What it is |
|---|---|
| `signature.format` | `pq-doctor-report-signature/2` |
| `signature.algorithm` | `Ed25519` |
| `signature.public_key`, `signature.fingerprint` | The base64 public key (32 bytes) and its fingerprint (first 32 hex digits of its SHA-256, grouped in 4s) |
| `signature.value` | Base64 Ed25519 signature over the canonical report JSON plus the canonical signature metadata (format, key and optional PQ key metadata, excluding signature values) |
| `signature.pq` | Optional ML-DSA-65 (FIPS 204) co-signature over the same bytes, with its own `algorithm`, `public_key`, `fingerprint` and `value` |

**Canonical JSON:** remove the top-level `signature` field, then serialize the report recursively with object keys sorted and no whitespace (UTF-8, standard JSON escapes). Formatting and key order don't matter; changing any value does. The signature field itself is not part of the signed bytes. Reports, policies, attestations, evidence files and assessor/transparency statements with duplicate object keys are rejected as invalid JSON rather than silently resolved last-wins.

**Verification** checks the format, that each fingerprint matches its public key, that the Ed25519 signature verifies over the canonical bytes, that the ML-DSA-65 co-signature verifies when `signature.pq` is present, and that the signer matches `--key` when given (same key syntax as `verify`: base64 public key or 32-hex-digit fingerprint). Without `--key`, the key inside the report is used and the output says it is not pinned; pin the signer out of band to prove who signed it. Exit status is 0 when verified, 2 when not (unsigned, changed, wrong key or bad co-signature), 1 when the file is not readable JSON, is not a pq-doctor report, or on a usage error. `--json` prints `verified`, `signed`, `asset`, `scope`, `signer`, `pq_cosignature` and `problems`; `--format html` is not available.

**In a fleet:** `pq-doctor merge` accepts signed and unsigned reports, and reports each asset's signature status in the table, Markdown and JSON (`verified`, `verified+pq` when a co-signature verified, `unsigned`, or `invalid`). An invalid signature is flagged but does not stop the merge; run `verify-report` on the source report to see why. Sign the merged fleet report with `merge ... --json --sign-key pq-signing.pem`.

A signed report is integrity and provenance for the report file itself; it is not a substitute for [building provenance](../getting-started/verify.md) of the binary that made it.

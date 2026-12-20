# Post-quantum readiness attestations

`pq-doctor attest [PATH]` produces a signed, scoped, time-bounded readiness attestation for a supplier, bank or auditor handoff. It is **not** a traditional X.509 certificate and **not** an independent certification. It is a machine-verifiable statement with its evidence attached, signed with Ed25519 and a required ML-DSA-65 post-quantum co-signature.

An attestation answers a precise question: *what did this ruleset check, for which subject, against which evidence, by whom, and until when?* It does not claim that an entire organisation is "post-quantum."

## What is in the attestation

`pq-doctor attest` runs the same audit as `audit` and `bundle` and adds `attestation.json` (format `pq-doctor-attestation/1`) to the signed evidence pack. The pack remains a `jackline-control-evidence-pack/1` zip, verified offline by `pq-doctor verify`.

| Part | What it records |
|---|---|
| `subject` | `asset`, `scope` (`audit`), `hostname`, OS, `profile`, `generated_at_unix`, and `labels` (`supplier`, `owner`, `environment` and any `--asset-label` entries). `machine_id` is included when the report has it. These fields must match `report.json` |
| `claims[]` | Explicit, fixed claims for this format: `transport-key-exchange` (derived from the report's counts and coverage), `authentication-signatures`, `symmetric-and-data-at-rest` and `cryptographic-inventory` |
| `evidence[]` | Every other file in the pack with its SHA-256 and byte size, matching the signed manifest |
| `ruleset` | `pq-doctor-readiness/1`, the pq-doctor version, profile and a SHA-256 digest of those ruleset fields |
| `created_at`, `valid_until` | RFC 3339 and Unix timestamps; the default validity is 90 days (`--valid-days 1..3650`) |
| `nonce` | Optional verifier challenge (`--nonce`) binding the attestation to a request |
| `limitations[]` | What this attestation does not assert |

### Claim statuses

| Claim | v1 status |
|---|---|
| `transport-key-exchange` | `pq` when every judged row is PQ ready; `partial` when verdicts are mixed or partial; `not_pq` when every judged row is not PQ ready; `unknown` when all judged rows are unknown; `not_assessed` when nothing had a verdict. The claim also carries the report's exact `counts` and `coverage` |
| `authentication-signatures` | `not_assessed`: certificates, TLS handshake signatures, SSH host keys and code-signing keys are reported as evidence, not graded as PQ ready |
| `symmetric-and-data-at-rest` | `not_assessed`: symmetric ciphers, data at rest, key custody and hardware modules are outside the scan |
| `cryptographic-inventory` | `reported`: the CycloneDX 1.6 CBOM and report findings list the cryptographic assets in scope |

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

Verify the whole pack, with the signer's fingerprint received out of band:

```bash
pq-doctor verify acme-attestation.zip --key 7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5
```

`verify` now checks everything an evidence pack needs (manifest signatures, file sizes and SHA-256, no added or missing files) **and**, when `attestation.json` is listed:

- the format is `pq-doctor-attestation/1`;
- the timestamp fields agree with the manifest and `valid_until` is after `created_at`, and the attestation is not expired;
- the ML-DSA-65 co-signature over the manifest is present and verified (an Ed25519-only pack with `attestation.json` does not verify);
- `subject` matches `report.json` (asset, scope, hostname, OS, profile, generation time, labels and machine id);
- `ruleset` matches `pq-doctor-readiness/1`, the report's tool version and profile, and its SHA-256 digest;
- every `evidence[]` entry matches the signed manifest, covers every manifest file other than `attestation.json`, and includes `report.json` and `cbom.json`;
- the claims are the required set, the transport claim's `counts` and `coverage` match `report.json` and its status follows from them, the other v1 claims keep their `not_assessed`/`reported` statuses, and every claim's evidence references exist;
- `limitations` is present and non-empty.

Anything wrong — an expired attestation, a changed label, a falsified claim, a missing PQ signature or an uncovered file — is named as a problem and exits 2. `--json` includes an `attestation` object with the subject, labels, validity, nonce, ruleset digest, claims, limitations and evidence.

## Trust boundary

A self-signed attestation is evidence from its signer. It proves that the holder of the signing key made these claims about these hashed files at this time. Trust comes from pinning the signer's public key or fingerprint out of band, keeping the signing key safe, and short validity windows with fresh re-attestation.

It is not:

- independent certification or an audit opinion;
- proof about clients, third-party services, hidden endpoints, data at rest, key custody, hardware modules or supply chain outside the scanned scope;
- a substitute for live runtime evidence when source findings are in scope; source findings show pins and dependencies, not what a deployed runtime negotiates.

An independent-assessor countersignature, transparency-log timestamp, revocation lookup and continuous renewal build on this artifact in later steps. See [Verify an evidence pack offline](verify.md) and [Vendor evidence bundles](verify.md#vendor-evidence-bundles).

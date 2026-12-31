# CBOM and certificate inventory

## Certificate inventory

Every TLS row records the server's certificate and, when the server sends intermediates, the presented certificate chain: key algorithm and size, signature algorithm, subject, issuer, validity and SHA-256 fingerprint for each certificate, plus chain validation evidence (links, signatures, expiry, hostname match; no trust-anchor lookup). The table shows the leaf key, and flags certificates that are expired or expire within 30 days:

```
  + tls api.example.com:443   PQ ready      TLS 1.3, negotiates X25519MLKEM768; cert EC P-256 (classical)
  x tls legacy.example.com    not PQ ready  TLS 1.2, classical only: secp256r1; cert RSA-2048 (classical), expires in 8 days
```

NIST IR 8547 deprecates RSA and elliptic-curve keys after 2030 and disallows them after 2035, and industry targets are moving earlier for critical systems (see [Hybrid cryptography and crypto-agility](../concepts/crypto-agility.md)), so this list is the start of the authentication migration. With `--json`, the full details are under each row's `evidence.cert`.

## CBOM

`--cbom` prints a **CycloneDX 1.6** cryptography bill of materials instead of a table, from any command:

```bash
pq-doctor scan --cbom > host.cdx.json
pq-doctor probe --file endpoints.txt --cbom > providers.cdx.json
pq-doctor docker --cbom > containers.cdx.json
```

Every document is validated against the official CycloneDX 1.6 schema in CI. It contains:

| Component | `assetType` | What it is |
|---|---|---|
| One per endpoint | `protocol` (`tls` or `ssh`) | Version, and `cryptoRefArray` pointing at its algorithms. pq-doctor's verdict is in `properties` (`pq-doctor:status`, `pq-doctor:check`, `pq-doctor:detail`), plus the worst NIST tier properties. |
| One per algorithm | `algorithm` | Key exchange groups, signature schemes, SSH algorithms. `primitive` is `kem`, `key-agree` or `signature`, with **`nistQuantumSecurityLevel`**: 0 for classical, 3 for ML-KEM-768, and NIST tier properties. |
| One per presented certificate (leaf and chain) | `certificate` | Subject, issuer, validity, `signatureAlgorithmRef`, `subjectPublicKeyRef` |
| One per certificate key | `related-crypto-material` | `public-key`, its algorithm and size |

Every algorithm, certificate, key and protocol component carries NIST catalog properties from the vendored catalog (`--as-of` selects the date; `--nist-catalog` can replace the catalog): `pq-doctor:nist-status` (`acceptable`, `deprecated`, `disallowed`, `legacy_use`, `not_in_nist_catalog`, `unknown_identifier` or `not_determined`), `pq-doctor:nist-changes-on` (`YYYY-MM-DD` of the next transition, or empty) and `pq-doctor:nist-catalog-version`. Lookups are by `(namespace, identifier)`; missing parameters are reported as `not_determined`, never assumed.

`cloud aws|gcp|azure --cbom` adds the account's managed certificates (ACM, Certificate Manager and Compute SSL certificates, Key Vault) as `certificate` components, from what the cloud lists: subject (the domain), validity, the key's algorithm and size when the cloud says, and `properties` `pq-doctor:provider`, `pq-doctor:resource` (the ARN, resource name or URL), `pq-doctor:san` per alternative name, `pq-doctor:in-use` (ACM) and `pq-doctor:sha256` (when the public PEM was listed). They have no protocol component: nothing was negotiated. Metadata only; no private key or secret is ever read ([Cloud accounts](../guides/cloud.md)).

`dependencies` link each protocol to its algorithms and presented certificates, and each certificate to its key and signature algorithm.

A `pq-doctor bundle` CBOM carries the report's labels (supplier, owner, environment and `--asset-label` entries) in `metadata.properties` as `pq-doctor:label:<key>`, so ownership travels with the inventory. Plain `--cbom` output does not add them.

### Queries auditors ask

Every endpoint that still uses classical key exchange:

```bash
jq -r '.components[] | select(.cryptoProperties.assetType=="protocol")
  | select(any(.properties[]; .name=="pq-doctor:status" and .value!="pq")) | .name' host.cdx.json
```

Every certificate and when it expires:

```bash
jq -r '.components[] | select(.cryptoProperties.assetType=="certificate")
  | "\(.name)\t\(.cryptoProperties.certificateProperties.notValidAfter)"' host.cdx.json
```

Every component disallowed for new use in the NIST catalog (empty until the selected `--as-of` date):

```bash
jq -r '.components[] | select(any(.properties[]?; .name=="pq-doctor:nist-status" and .value=="disallowed")) | .name' host.cdx.json
```

Every algorithm with no quantum security:

```bash
jq -r '.components[] | select(.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel==0) | .name' host.cdx.json
```

### For compliance

- **PCI DSS 4.0, requirement 12.3.3** asks for a documented, annually reviewed inventory of cipher suites and protocols in use. A dated CBOM per environment, from a weekly CronJob or cron, is that inventory.
- **NIST IR 8547** and the **EU 2030 roadmap** ask organisations to know where quantum-vulnerable cryptography is. `nistQuantumSecurityLevel == 0` is that list.
- CycloneDX CBOMs import into dependency and risk tools that understand CycloneDX 1.6.

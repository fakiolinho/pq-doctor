# CBOM and certificate inventory

## Certificate inventory

Every TLS row records the server's certificate: key algorithm and size, signature algorithm, subject, issuer, validity and SHA-256 fingerprint. The table shows the key, and flags certificates that are expired or expire within 30 days:

```
  + tls api.example.com:443   post-quantum  TLS 1.3, negotiates X25519MLKEM768; cert EC P-256 (classical)
  x tls legacy.example.com    not PQ        TLS 1.2, classical only: secp256r1; cert RSA-2048 (classical), expires in 8 days
```

NIST IR 8547 deprecates RSA and elliptic-curve keys after 2030 and disallows them after 2035, so this list is the start of the authentication migration. With `--json`, the full details are under each row's `evidence.cert`.

## CBOM

`--cbom` prints a **CycloneDX 1.6** cryptography bill of materials instead of a table, from any command:

```bash
sudo pq-doctor scan --cbom > host.cdx.json
pq-doctor probe --file endpoints.txt --cbom > providers.cdx.json
pq-doctor docker --cbom > containers.cdx.json
```

Every document is validated against the official CycloneDX 1.6 schema in CI. It contains:

| Component | `assetType` | What it is |
|---|---|---|
| One per endpoint | `protocol` (`tls` or `ssh`) | Version, and `cryptoRefArray` pointing at its algorithms. pq-doctor's verdict is in `properties` (`pq-doctor:status`, `pq-doctor:check`, `pq-doctor:detail`). |
| One per algorithm | `algorithm` | Key exchange groups, signature schemes, SSH algorithms. `primitive` is `kem`, `key-agree` or `signature`, with **`nistQuantumSecurityLevel`**: 0 for classical, 3 for ML-KEM-768. |
| One per certificate | `certificate` | Subject, issuer, validity, `signatureAlgorithmRef`, `subjectPublicKeyRef` |
| One per certificate key | `related-crypto-material` | `public-key`, its algorithm and size |

`dependencies` link each protocol to its algorithms and certificate, and each certificate to its key and signature algorithm.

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

Every algorithm with no quantum security:

```bash
jq -r '.components[] | select(.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel==0) | .name' host.cdx.json
```

### For compliance

- **PCI DSS 4.0, requirement 12.3.3** asks for a documented, annually reviewed inventory of cipher suites and protocols in use. A dated CBOM per environment, from a weekly CronJob or cron, is that inventory.
- **NIST IR 8547** and the **EU 2030 roadmap** ask organisations to know where quantum-vulnerable cryptography is. `nistQuantumSecurityLevel == 0` is that list.
- CycloneDX CBOMs import into dependency and risk tools that understand CycloneDX 1.6.

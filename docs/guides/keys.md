# Audit certificates, SSH keys and keystores

`pq-doctor keys` inventories **certificate files, SSH public keys and
keystore/truststore metadata**, and grades their post-quantum signature
readiness. It is read-only, offline, never decrypts private keys and never
prints key material.

```bash
pq-doctor keys ~/.ssh /etc/ssl/certs
pq-doctor keys ./certs --json
pq-doctor keys ./certs --cbom
```

## What it reads

- **PEM certificates** (`-----BEGIN CERTIFICATE-----` or OpenSSL
  `-----BEGIN TRUSTED CERTIFICATE-----`, one or more per file; trailing trust
  aux data in trusted blocks is ignored).
  A multi-certificate PEM bundle that links into one chain (given leaf-first or
  any order) is ordered leaf-first and checked for issuer/subject links,
  signatures, expiry, CA constraints and hostname-free chain evidence on the
  leaf row (`chain`, `chain_valid`, `chain_issues`; no trust-anchor lookup).
  Bundles with multiple unrelated leaves (for example a CA bundle) stay
  individual certificate rows.
- **DER certificates** (single certificate per file)
- **X.509 CRLs** (PEM `-----BEGIN X509 CRL-----` or DER `.crl` files):
  reported as `x509-crl` rows graded by the CRL signature algorithm, with
  issuer, revoked count, CRL number and update times in evidence; the CRL
  signature, issuer trust and revocation status are not verified (`crl`
  evidence; report schema `1.15`).
- **PKCS#7/CMS certificate bundles** (`.p7b`/`.p7c` DER or PEM
  `-----BEGIN PKCS7-----` / `-----BEGIN CMS-----`): certificates are extracted
  and graded as `x509-cert` rows (with `(PKCS#7)` in the path and chain
  evidence when they link); the CMS signature and encapsulated content are not
  verified.
- **PEM/DER public keys** (`-----BEGIN PUBLIC KEY-----` SubjectPublicKeyInfo,
  `-----BEGIN RSA PUBLIC KEY-----` PKCS#1, or a single DER SPKI/PKCS#1 key):
  graded by key algorithm (`pem-key` rows; public key only, no private
  material, usage or trust verification). EC, RSA and EdDSA are classical;
  ML-DSA/ML-KEM/SLH-DSA are PQ.
- **SSH public keys**: `known_hosts`, `authorized_keys`, `*.pub` lines with
  `ssh-*`, `ecdsa-*`, `sk-ssh-*`, `ml-dsa`/`mldsa` types (OpenSSH 10.6 ships `ssh-mldsa44-ed25519`; other PQ names are recognised only when an implementation reports them).
  OpenSSH certificates (`*-cert-v01@openssh.com`) are parsed for the leaf key
  type, user/host type, key id, principals, validity, signing CA public-key
  algorithm and CA signature (`ssh-cert` rows; Ed25519, RSA and ECDSA CA
  signatures are verified; CA trust and certificate use are not verified).
- **JKS keystores/truststores** (magic `0xFEEDFEED`): trusted certificate
  entries and the certificate chains of private-key entries are parsed without
  a password; private-key entries are graded from their leaf certificate's
  public-key algorithm (a PQ leaf with a non-PQ chain becomes `partial`), and
  multi-certificate chains also carry link/signature/expiry chain evidence,
  while the encrypted private-key bytes are skipped and never decrypted or
  printed. Certificates found in a JKS are reported as
  `x509-cert` rows (with the keystore path and alias) and feed `--cbom`.
- **JSON Web Key sets** (`*.json`, `*.jwks`, `*.jwk`): objects with `kty`
  (top-level JWK or `keys` array) become `jwk-key` rows with `kid`, `kty`,
  `alg`, `crv`, `use` and `key_ops` metadata. RSA/EC/OKP are `not_pq`, AKP
  `ML-DSA*`/`ML-KEM*`/`SLH-DSA` are `pq`, symmetric `oct` is `info`, and
  unknown types are `unknown`. Key material (`n`, `e`, `x`, `y`, `k`, `d`, ...)
  is never serialized or printed; JWK trust/use is not verified.
- **Private-key PEM headers** (`ENCRYPTED PRIVATE KEY`, `PRIVATE KEY`,
  `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `DSA PRIVATE KEY`,
  `OPENSSH PRIVATE KEY`): reported as `private-key` `info` rows by header only
  (metadata-only, never decoded, decrypted, parsed or printed); unencrypted
  private keys are flagged for encrypted/HSM storage and rotation.
- **Other keystores by header/extension**: PKCS#12 (`.p12`, `.pfx`), JCEKS,
  BCFKS (`.bcfks`) and Java `.keystore`/`.truststore` files are recognized and
  reported as `keystore` `info` rows; their encrypted contents are not
  decrypted. Inspect them with `keytool -list -v` or
  `openssl pkcs12 -info -nokeys` without exposing passwords.

It skips symlinks, known large directories (`.git`, `node_modules`, `target`,
`vendor`, `dist`, `build`, virtual environments), files over 1 MiB, files after
5,000 visited, and more than 64 MiB in total. It never decrypts private keys,
PKCS#12/JCEKS/BCFKS contents, code-signing trust stores or data at rest.
X.509 Extended Key Usage is parsed for certificate rows; a certificate with
`codeSigning` EKU is labelled `code-signing EKU codeSigning` in the detail and
`eku` in the JSON evidence.

## NIST classical tier

`--profile nist` adds the NIST catalog tier and change date for each
certificate key, certificate signature, PEM public key, CRL signature and SSH
key type without changing the PQ verdict. `--as-of YYYY-MM-DD` selects the
date (for example `2028-01-01` turns P-256 and Ed25519 keys disallowed), and
`--strict --profile nist` exits 2 when any component is disallowed for new use.
`--profile cnsa2`/`fips` remains a usage error. See
[NIST timelines](nist-timelines.md).

## Verdicts

| Asset | `pq` | `partial` | `not_pq` | `unknown` |
|---|---|---|---|---|
| Certificate | Public key and certificate signature both ML-DSA/SLH-DSA | One of key or signature is PQ | Both classical (RSA, ECDSA, Ed25519, ...) | Unrecognised OID/algorithm |
| SSH public key | PQ key type (`ssh-mldsa44-ed25519`, the only PQ key type OpenSSH 10.6 lists) | n/a | Classical key type (`ssh-rsa`, `ssh-ed25519`, `ecdsa-*`, ...) | Unrecognised type |
| PEM public key (`pem-key`) | ML-DSA/ML-KEM/SLH-DSA key | n/a | RSA, EC, Ed25519/Ed448 key | Unrecognised SPKI algorithm |
| X.509 CRL (`x509-crl`) | CRL signed with ML-DSA/SLH-DSA | n/a | CRL signed with RSA/ECDSA/Ed25519/... | Unrecognised CRL signature algorithm |
| SSH certificate (`ssh-cert`) | Leaf key and signing CA key are PQ | One of leaf key or CA key is PQ | Leaf and CA keys are classical | Leaf or CA key algorithm unrecognised |

SSH certificate rows also show `CA signature verified` / `CA signature does not verify` / `CA signature not verified (algorithm unsupported)` and expired or not-yet-valid dates; validity/signature findings are informational and do not change the algorithm verdict.
| JKS private-key entry (`keystore-private-key`) | Leaf certificate public key is ML-DSA/SLH-DSA | n/a | Leaf certificate public key is classical | Leaf certificate algorithm unknown; no chain present is `info` |
| Keystore/truststore metadata (`keystore`) | n/a | n/a | n/a | Always `info` (never a verdict): JKS entry counts, or format-only notice for PKCS#12/JCEKS/BCFKS/unparsed files |
| Private-key header (`private-key`) | n/a | n/a | n/a | Always `info`: PEM/OpenSSH private-key block detected by header only; body never decoded, decrypted, parsed or printed |
| JWK key (`jwk-key`) | AKP `ML-DSA*`/`ML-KEM*`/`SLH-DSA` | `partial` is not produced (v1) | RSA, EC, OKP (Ed25519/Ed448/X25519/X448), DSA | Unknown `kty`/algorithm; `oct` symmetric is `info` |

Each row carries its evidence: certificates (including those inside JKS files)
include the parsed key label, signature algorithm, Extended Key Usage,
Subject Alternative Names, Key Usage, Basic Constraints, Subject/Authority Key
Identifier, Certificate Policies, CRL distribution points, OCSP/AIA URLs
(reported metadata only; not fetched or queried), issuer and expiry (detail
notes expired/not-yet-valid/near-expiry and non-code-signing EKU purposes); linked bundle/JKS chains also include `chain`, `chain_valid`,
`chain_issues` and a chain note in the detail; SSH rows include the key type,
and SSH certificate rows include the leaf and CA key types in
`ssh_host_keys`; JWK rows carry public metadata in `evidence.jwk` only
(never key material), PEM public-key rows carry `evidence.public_key`, and
CRL rows carry CRL metadata in `evidence.crl`. Certificate evidence feeds the CycloneDX 1.6 CBOM with
`--cbom`, so the same inventory can be exported to a security register.

## Use it as a gate

```bash
pq-doctor keys ./certs --strict
pq-doctor keys ./certs --min-coverage 80
```

Exit codes follow the normal rules: `0` ready/gate passed, `2` at least one
classical asset (or coverage below threshold), `3` nothing to judge. `--report`
formats (table, JSON, HTML, Markdown, SARIF) and `--redact` work as with other
report commands. `--profile cnsa2` is not applicable to this command; CNSA 2.0
is about protocol key establishment, not signature-algorithm key inventory.

## Scope

This grades certificates, SSH public keys and JKS metadata **as files**. It
does not prove what TLS or SSH endpoints negotiate or present (use
`pq-doctor signatures` for live certificate/signature algorithms and
`probe`/`scan` for key exchange), does not inspect application code (use
`code`), does not decrypt private keys or PKCS#12/JCEKS/BCFKS contents, and
does not validate local chains against a system trust anchor or revocation
list (presented bundle/JKS/PKCS#7 links, signatures, validity and CA
constraints are checked), does not verify PKCS#7/CMS signatures or encapsulated
content, does not verify SSH certificate CA trust or certificate use (supported
Ed25519/RSA/ECDSA CA signatures are verified), does not cover code-signing
signature/trust-store verification,
HSM/key custody, KMS keys, or data at rest. Code-signing certificate files are
still graded by their key/signature algorithms and labelled by EKU;
source/config signing commands are inventoried by `pq-doctor code`'s
`code-signing` row. (Live TLS presented chains are checked by
`pq-doctor signatures` and recorded by `probe`.) Those remain explicit
limitations.

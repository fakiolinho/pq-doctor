# Audit certificates and SSH keys

`pq-doctor keys` inventories **certificate and SSH public-key files** and grades
their post-quantum signature readiness. It is read-only, offline, and never
prints key material.

```bash
pq-doctor keys ~/.ssh /etc/ssl/certs
pq-doctor keys ./certs --json
pq-doctor keys ./certs --cbom
```

## What it reads

- **PEM certificates** (`-----BEGIN CERTIFICATE-----`, one or more per file)
- **DER certificates** (single certificate per file)
- **SSH public keys**: `known_hosts`, `authorized_keys`, `*.pub` lines with
  `ssh-*`, `ecdsa-*`, `sk-ssh-*`, `ml-dsa`/`mldsa`, `slh-dsa`/`slhdsa` types

It skips symlinks, known large directories (`.git`, `node_modules`, `target`,
`vendor`, `dist`, `build`, virtual environments), files over 1 MiB, files after
5,000 visited, and more than 64 MiB in total. It does not parse private keys,
Java keystores, PKCS#12 files, code-signing trust stores, or data at rest.

## Verdicts

| Asset | `pq` | `partial` | `not_pq` | `unknown` |
|---|---|---|---|---|
| Certificate | Public key and certificate signature both ML-DSA/SLH-DSA | One of key or signature is PQ | Both classical (RSA, ECDSA, Ed25519, ...) | Unrecognised OID/algorithm |
| SSH public key | PQ key type (`ssh-mldsa65`, `slh-dsa`, ...) | — | Classical key type (`ssh-rsa`, `ssh-ed25519`, `ecdsa-*`, ...) | Unrecognised type |

Each row carries its evidence: certificates include the parsed key label,
signature algorithm, issuer and expiry; SSH rows include the key type. The
certificate evidence feeds the CycloneDX 1.6 CBOM with `--cbom`, so the same
inventory can be exported to a security register.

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

This grades certificates and SSH public keys **as files**. It does not prove
what TLS or SSH endpoints negotiate or present (use `pq-doctor signatures` for
live certificate/signature algorithms and `probe`/`scan` for key exchange),
does not inspect application code (use `code`), and does not cover certificate
chains/trust validation, code signing, HSM/key custody, KMS keys, or data at
rest. Those remain explicit limitations.

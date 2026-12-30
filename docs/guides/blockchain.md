# Grade blockchain signatures

`pq-doctor blockchain` inventories **blockchain public keys and signatures** in
JSON signing reports and text files and grades their post-quantum signature
readiness. It is read-only and offline, never signs anything, and never reads or
prints private keys.

```bash
pq-doctor blockchain index/results/raw/2026-12-29/
pq-doctor blockchain wallet-report.json --json
pq-doctor blockchain keys.txt --strict
pq-doctor blockchain --probe bitcoin
pq-doctor blockchain --probe ethereum --json
pq-doctor blockchain --probe solana --json
```

`--probe bitcoin|ethereum|solana` runs the installed product's own CLI with a
throwaway key in a temporary directory: `bitcoind`/`bitcoin-cli` in regtest,
`ethkey` from Geth alltools, or `solana-keygen`/`solana`. It signs a fixed test
message, verifies it where the product supports verification, and grades the
observed signature algorithm. It needs the product CLI on `PATH`, contacts
nothing, and cleans up the temporary key directory.

## What it reads

- **JSON signing reports**, including pq-doctor index reports: fields such as
  `public_key_hex`, `public_key_base58`, `signature_hex`, `signature_base64`,
  `signature_base58`, `scheme`, or an index report's `evidence.signing_test`
  object with its `signature` scheme.
- **Plain-text key and signature files**: one value per line, comments starting
  with `#` ignored.

It recognises:

- secp256k1 public keys in 33-byte compressed or 65-byte uncompressed hex form.
- Ed25519 public keys in 32-byte Base58 or hex form.
- Ed25519 signatures in 64-byte Base64, Base58 or hex form.
- secp256k1 compact signatures in 65-byte Base64 or hex form (Bitcoin/Ethereum
  style).
- DER ECDSA signatures in Base64 or hex form.
- Explicit scheme names, including post-quantum names such as ML-DSA, SLH-DSA,
  XMSS, Falcon and SPHINCS+.

It ignores files with no recognised blockchain signing evidence and skips
symlinks, large files and common large directories.

## Verdicts

| `pq` | `partial` | `not_pq` | `unknown` |
|---|---|---|---|
| Explicit post-quantum signature scheme (ML-DSA, SLH-DSA, XMSS, Falcon, SPHINCS+, ...) | A scheme string names both post-quantum and classical algorithms | secp256k1 ECDSA, Schnorr, Ed25519, EdDSA, BLS12-381, RSA or DER ECDSA | Scheme name not recognised or no algorithm can be inferred |

Rows use the checks `blockchain-key` and `blockchain-signature` and include the
file path (and line for text files) plus the scheme and key/signature form.
Private key material is outside scope; this command does not audit wallet key
custody, consensus rules or live transaction security.

## Use it as a gate

```bash
pq-doctor blockchain signing-report.json --strict
pq-doctor blockchain signing-report.json --min-coverage 80
```

Exit codes follow the normal rules: `0` ready/gate passed, `2` at least one
classical scheme (or coverage below threshold), `3` nothing to judge. `--json`,
`--format`, `--redact`, `-o/--output` and `--plan` work as with other commands.
`--profile cnsa2` and `--profile fips` are not applicable to signature-algorithm
inventory.

# Verify an evidence pack offline

An evidence pack is a zip of audit evidence (reports, findings, coverage, certificates) with a signed manifest. `pq-doctor verify` checks that a pack is complete and unchanged since it was signed, and who signed it. It runs on your own machine, fully offline: no account, no server, no network.

It reads evidence packs in the `jackline-control-evidence-pack/1` format (as exported by Jackline Control).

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
| Everything else | The evidence files the manifest lists |

The signer's **fingerprint** is the first 32 hex digits of the SHA-256 of the Ed25519 public key, in groups of 4 separated by `:`, e.g. `7b9e:be78:122e:18e6:03b4:88fe:37dd:fda5`.

## What's checked

In this order, and every problem is reported:

1. **The format** is `jackline-control-evidence-pack/1`, and the manifest is valid JSON with the fields above.
2. **The signature** over the manifest verifies with the key the manifest names, and that key's fingerprint is the one the manifest states. If the pack has a post-quantum co-signature (`signing.pq` in the manifest, or `MANIFEST.json.mldsa65.sig` in the zip), both must be there and the ML-DSA-65 signature must verify too. A pack without one is fine.
3. **The signer** is the one you expect, when you give `--key`.
4. **Every listed file** is in the pack, with the size and SHA-256 the manifest gives.
5. **No unlisted file** is in the pack (directory entries are ignored).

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

`--json` (or `--format json`) prints `verified`, `signer` (`algorithm`, `fingerprint`, `public_key`, `signature_verified`, `pinned`), `pq_cosignature` (`null`, or `algorithm` and `verified`), `format`, `created_at`, `window` (Unix seconds and RFC 3339), `files[]` (`path`, `bytes`, `sha256`, `status`: `intact`, `changed`, `missing` or `not_checked`) and `problems[]`. `-v` lists every file with its status under the table. `--format html` isn't available for `verify`.

```bash
pq-doctor verify pack.zip --key "$EXPECTED_FP" --json -o verify.json || echo "pack did not verify"
```

## Safe with untrusted zips

A pack may come from anywhere, so `verify` treats it as hostile:

- **Nothing is extracted.** Entries are decompressed in memory and hashed as they stream; no file is written, and entry names are compared, never used as paths.
- **Zip bombs:** at most 512 MiB per file, 1 GiB decompressed in all, and 100,000 entries. A size declared over the limit is refused before reading; a pack over the limits doesn't verify.
- **Path tricks:** an entry name with a `..` component, a leading `/` or `\`, a backslash or a drive letter is reported as a problem and not read.
- **Repeated names:** a zip with two entries of the same name doesn't verify, since an extractor could show a different copy than the one checked.
- Only stored and deflate entries are read; encrypted entries or other compression methods are problems.

`pq-doctor --plan verify pack.zip` prints exactly this and touches nothing.

# NIST timelines and the classical tier

`--profile nist` adds a second axis to every row: the NIST cryptographic status
and the date it changes. It does **not** change any key-exchange verdict,
coverage percentage, or `pq`/`partial`/`not_pq` status. Verdicts still answer the
post-quantum key-exchange question; the NIST tier reports what NIST says about
the algorithms on that row.

## What the profile does

- Adds `as_of` to every finding's `nist` object (`status`, `changes_on`,
  `changes_to`, `record_id`, `catalog_version`, `as_of`, and `components`) and a
  top-level `nist: {as_of}` object.
- Adds a `NIST status (changes)` column to the terminal table (plain and
  boxed) and a `nist` column/property to Markdown and SARIF output.
- Adds the two-axis closing line to the terminal verdict and Markdown:
  `Post-quantum axis: N of M judged rows are PQ ready. Classical tier: ...
  across M judged rows.`
- Adds `pq-doctor:nist-status`, `pq-doctor:nist-changes-on` and
  `pq-doctor:nist-catalog-version` properties to every CBOM component.
- Adds the top-level `nist_catalog` object:
  `{dataset_version, schema_version, sha256, retrieved_at, source, path,
  matches_vendored}` (plus `warning` when a user-supplied file differs).
- `--as-of YYYY-MM-DD` judges status on that date (default: today UTC).
  `--as-of` and `--nist-catalog` require `--profile nist`.
- `--strict --profile nist` exits 2 when any component is `disallowed` for new
  use on that date, even if the key-exchange verdict is still ready.
  `gate.reasons` carries `post_quantum` and/or `nist_disallowed`;
  `gate.nist_disallowed_rows` lists only the disallowed rows by finding id.
- `--nist-catalog FILE` loads a newer catalog JSON. It is validated against the
  vendored catalog schema and refused if invalid. `retrieved_at` comes from a
  `SOURCE.json` next to the file (or is `null`), never the load time. When the
  SHA-256 does not match a vendored version, a warning is printed to stderr and
  repeated in every output format.
- An identifier in neither `mapping.yaml` nor its `unmapped` section is
  `unknown_identifier` and is logged with its namespace and value so the map
  can be extended. `not_in_nist_catalog` is returned only for an explicit
  entry or an entry in `unmapped` (with its reason).

## Where the catalog comes from and how to update it

The catalog is vendored unchanged from
<https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/>:

- `data/nist/0.1.0/crypto-status.json`
- `data/nist/0.1.0/crypto-status.schema.json`
- `data/nist/0.1.0/crypto-status.csv`
- `data/nist/0.1.0/crypto-status-transitions.csv`
- `data/nist/0.1.0/SOURCE.json` (URLs, SHA-256, schema/dataset version, UTC
  retrieval time)

The identifier mapping is `data/nist/mapping.yaml`. To update, run by hand:

```sh
python scripts/update_nist_catalog.py
```

It fetches the current files into a new `data/nist/<dataset_version>/`
directory, writes `SOURCE.json`, refuses to overwrite an existing version, and
prints the timeline diff against the previous version. CI never updates the
catalog.

## Status values and dates

- `acceptable`, `deprecated`, `disallowed`, `legacy_use`,
  `not_in_nist_catalog`, `unknown_identifier`, and `not_determined` (a required
  input such as `curve` or `modulus_bits` was not supplied; the missing name is
  listed, never assumed).
- `changes_on` and `changes_to` name the next catalog transition. For example,
  P-256 and Ed25519 signing are deprecated now, with `changes_on` `2028-01-01`
  and `changes_to` `disallowed`; P-384 and RSA-2048 signing move on
  `2029-01-01` and `2033-01-01`.
- `legacy_use` is reported for verification after new signing is disallowed.
- **Existing signatures:** `certificate_key`, `chain_key` and
  `handshake_signature` use the sign timeline at `as_of`. `certificate_signature`
  and `chain_signature` are existing signatures: they use the certificate's
  `notBefore`; a signature made while signing was acceptable or deprecated is
  judged on the verification timeline (`legacy_use` after signing is
  disallowed), while a signature issued on or after signing became disallowed
  is `disallowed` with the note `issued after signing with this algorithm was
  disallowed`. `legacy_use` never fails the strict gate.

## Special rules

- **Hybrid key exchange:** the tier comes from the ML-KEM component, and the
  classical component is recorded separately in `classical_component`.
  - `X25519MLKEM768`: catalog record `ml-kem`, parameter `ML-KEM-768`;
    classical component `X25519` has no catalog record (`not_in_nist_catalog`).
  - `SecP256r1MLKEM768`: record `ml-kem`, `ML-KEM-768`; classical component
    `ecdh` curve `P-256`.
  - `SecP384r1MLKEM1024`: record `ml-kem`, `ML-KEM-1024`; classical component
    `ecdh` curve `P-384`.
  - The catalog notes that after a classical scheme is disallowed for new
    initiation it can still be one input to an approved composite key
    establishment technique, as long as another input is approved.
- **Dual signatures:** `ssh-mldsa44-ed25519` takes its tier from the ML-DSA
  component (`ml-dsa`, `ML-DSA-44`); the classical `eddsa` / `edwards25519`
  component is recorded separately. The catalog notes that a disallowed
  algorithm can still be one component of a dual signature when the other
  component is approved.
- **Hash plus algorithm:** entries with `with` combine the algorithm status
  and the catalog hash status for the same use, taking the worse status
  (`disallowed` > `legacy_use` > `deprecated` > `acceptable`).
- **Unknown identifiers:** never inferred; they return `unknown_identifier`
  and are logged with namespace and value.

## Sources

- NIST SP 800-131A Rev. 3 and the NIST cryptographic transitions catalog
  (vendored `0.1.0`, schema `0.3.0`).
- NIST IR 8547 final (October 2026).
- The individual records and parameter values are in
  `data/nist/0.1.0/crypto-status.json`; each mapping entry in
  `data/nist/mapping.yaml` cites its catalog source or the IANA/OpenSSH/IETF
  identifier source.

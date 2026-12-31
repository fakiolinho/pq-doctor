# Post-Quantum Index dataset

The Post-Quantum Index dataset publishes measured post-quantum readiness
verdicts for software versions. The full method is on the
[Post-Quantum Index methodology page](https://postquantumindex.org/methodology/);
this page describes the deposited data files and their limits.

## Bundle contents

- `results/latest.json`: every test case's newest result.
- `endpoints/latest.json`: the newest nightly public-endpoint run.
- `schemas/`: JSON Schemas for the compact v1 dataset, products and results.
- `signed/snapshot.json`: the deterministic manifest of every published data file.
- `signed/snapshot.sig.json`: Ed25519 and ML-DSA-65 signatures over the exact snapshot bytes.
- `signed/ed25519.sig` and `signed/mldsa65.sig`: the two detached signatures.
- `signed/public-ed25519.pem` and `signed/public-mldsa65.pem`: the public keys.
- `signed/verify_index_snapshot.py`: the verifier for the published snapshot.
- `DATASET.md`, `CITATION.cff` and `LICENSE-DATA`: this description, citation metadata and the CC BY 4.0 license.
- `SHA256SUMS`: SHA-256 checksums for every other file in the bundle.

The bundle is uncompressed (`ZIP_STORED`) with fixed timestamps, modes and
sorted entry order, so that anyone can rebuild it byte for byte.

## Citation

Use the concept DOI when citing the dataset in general, or the version DOI to
point to this frozen snapshot (`1.1.7`):

- Concept DOI (all versions): https://doi.org/10.5281/zenodo.25835401
- Version DOI (snapshot 1.1.7): https://doi.org/10.5281/zenodo.25835402
- Zenodo record: https://zenodo.org/records/25835402
- Archived file: `postquantumindex-data-1.1.7.zip`
  - SHA-256: `0acad30adf3cd4c9f6e2e5c1f803e793bda6f2882a21b27bbfc727c3a10d4df0`
  - MD5: `3fb5f40d5de6909baaf42e428f1c9a08`

## What a case is

A case is one measurement of one product, version line, role, configuration
and image variant. Its key is `<product>/<version>/<role>/<config>/<variant>`.
Each result records the exact tested version (`version_exact`), platform and
digest, `verdict`, evidence level, negotiated key exchange, signature results,
ClientHello fields, finding data, pq-doctor version, test time, CI run URL and
the raw pq-doctor report path.

## Evidence levels

- `negotiated`: a real handshake or signing probe completed.
- `configured`: the verdict comes from inspected configuration or a version
  declaration, not an observed negotiation.
- `documented` / `protocol-defined`: rows tied to a specification or upstream
  documentation rather than a handshake.
- Mobile rows are `emulator` or `simulator` evidence until a physical-device
  check completes.

## Fields

`results/latest.json` has `schema_version`, `generated_at`,
`pq_doctor_version`, `run_url` and `results[]`. Schemas are under `schemas/`.
The signed snapshot, both signatures and public keys are under `signed/`.
`SHA256SUMS` covers every other file in the bundle.

## Exclusions from totals

Protocol-defined rows and unpublished mobile rows are excluded from transport
totals. Mobile products marked `published: false` are not part of the public
dataset totals.

## Signing and verification

The snapshot manifest is hashed deterministically and signed with Ed25519 and
the post-quantum ML-DSA-65 algorithm. Verify the published snapshot with the
bundled verifier and OpenSSL 3.5+:

```sh
python3 signed/verify_index_snapshot.py --url https://postquantumindex.org/data/ \
  --openssl /path/to/openssl-3.5-or-newer
```

The private keys stay with the operator; only public keys and signatures are
published. The signature files cover `signed/snapshot.json`, not this smaller
deposit bundle; full verification checks every file in the published `/data/`
snapshot.

## Known limits

Verdicts describe the exact pinned artifacts tested, not every build or
deployment. A configuration, base image or runtime can change the result.
Key-exchange verdicts are separate from certificate and handshake signature
results. The dataset is not a certification or security score.

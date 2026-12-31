# Classical tier overlay for snapshot 1.1.7 and the endpoint run

_Generated from `index/results/latest.json` and `index/endpoints/latest.json` with NIST catalog `0.1.0` as of `2026-12-31`. Frozen snapshot 1.1.7 files were not modified._

Rows: **296** total, **292** transport rows, **4** protocol-defined rows excluded from transport totals, **40** endpoints.

All tiers come from pq-doctor's single tier implementation (`src/nist.rs`, `pq-doctor __nist_tier`). The overlays are written under `index/results/overlays/classical-tier/<as-of>/` (`cases.json` keyed by case id, `endpoints.json` keyed by endpoint id).

Generated overlay dates: `2026-12-31`, `2028-01-01`, `2029-01-01`, `2033-01-01`.

## Expected-count comparison

### Key exchange over 292 transport rows

| Category | Actual | Expected | Difference | Row ids explaining difference |
|---|---|---|---|---|
| post-quantum | 201 | 201 | 0 | — |
| classical P-384 | 33 | 33 | 0 | — |
| classical 256-bit curve | 46 | 46 | 0 | — |
| nothing recorded | 12 | 12 | 0 | — |

Differences: none.

### Key exchange by tier over 292 transport rows

| Category | Actual | Expected | Difference | Row ids explaining difference |
|---|---|---|---|---|
| ML-KEM hybrid or pure ML-KEM: acceptable | 195 | 195 | 0 | — |
| sntrup761 with X25519: not in NIST catalog, post-quantum | 6 | 6 | 0 | — |
| P-384 classical: acceptable, deprecated from 2029-01-01 | 33 | 33 | 0 | — |
| P-256 classical: deprecated, disallowed from 2028-01-01 | 10 | 10 | 0 | — |
| X25519 classical: not in NIST catalog | 36 | 36 | 0 | — |
| nothing recorded | 12 | 12 | 0 | — |

Differences: none.

### 126 client rows by offered signature schemes

| Category | Actual | Expected | Difference | Row ids explaining difference |
|---|---|---|---|---|
| ML-DSA with classical | 75 | 75 | 0 | — |
| no ML-DSA but P-384, P-521 or RSA | 47 | 47 | 0 | — |
| only P-256 or only Ed25519 | 2 | 2 | 0 | — |
| not captured | 2 | 2 | 0 | — |

Differences: none.

### 40 endpoints: key exchange

| Category | Actual | Expected | Difference | Row ids explaining difference |
|---|---|---|---|---|
| hybrid | 35 | 35 | 0 | — |
| classical X25519 | 5 | 5 | 0 | — |

Differences: none.

### 40 endpoints: leaf keys

| Category | Actual | Expected | Difference | Row ids explaining difference |
|---|---|---|---|---|
| RSA-2048 | 22 | 22 | 0 | — |
| EC P-256 | 14 | 14 | 0 | — |
| EC P-384 | 3 | 3 | 0 | — |
| RSA-4096 | 1 | 1 | 0 | — |

Differences: none.

### Endpoints: P-256 CA key in the served chain

Actual: **3 of 40**; expected: **3 of 40**; difference: **+0**. Status counts: false=37, true=3.

| Endpoint | CA subject | Run date |
|---|---|---|
| openai | WE1 | 2026-12-31 |
| anthropic | WE1 | 2026-12-31 |
| nodejs | WE1 | 2026-12-31 |

Differences: none.

## Chain CA keys

Endpoint overlay chains were read from the raw endpoint reports: **40** of **40** endpoints have a captured chain.

Index rows whose raw reports hold a chain: **156** (of 296 rows; 140 have no captured chain).

| p256_ca_in_chain | Index rows with served chain |
|---|---|
| true | 0 |
| false | 153 |
| not_determined | 3 |

Index rows with a served chain and `p256_ca_in_chain = not_determined`: `cassandra/4.0/server/default/debian`, `cassandra/4.1/server/default/debian`, `cassandra/5.0/server/default/debian`.

## Tier tables

### Transport rows: key exchange tier

| Status | Changes on | Rows |
|---|---|---|
| acceptable | 2029-01-01 | 33 |
| acceptable | — | 195 |
| deprecated | 2028-01-01 | 10 |
| not_in_nist_catalog | — | 42 |

### Transport rows: handshake signature tier (where recorded)

| Status | Changes on | Rows |
|---|---|---|
| acceptable | — | 169 |

### Transport rows: leaf key tier (where recorded)

| Status | Changes on | Rows |
|---|---|---|
| acceptable | — | 169 |

### Client rows: offered signature scheme tiers

| Identifier | Status | Missing | Changes on | Offered by rows |
|---|---|---|---|---|
| ML-DSA-44 | acceptable | — | — | 75 |
| ML-DSA-65 | acceptable | — | — | 75 |
| ML-DSA-87 | acceptable | — | — | 75 |
| UNKNOWN | not_in_nist_catalog | — | — | 4 |
| dsa_sha1 | disallowed | — | — | 1 |
| dsa_sha224 | disallowed | — | — | 83 |
| dsa_sha256 | disallowed | — | — | 83 |
| dsa_sha384 | disallowed | — | — | 78 |
| dsa_sha512 | disallowed | — | — | 78 |
| ecdsa_brainpoolP256r1tls13_sha256 | not_in_nist_catalog | — | — | 74 |
| ecdsa_brainpoolP384r1tls13_sha384 | not_in_nist_catalog | — | — | 74 |
| ecdsa_brainpoolP512r1tls13_sha512 | not_in_nist_catalog | — | — | 74 |
| ecdsa_secp256r1_sha256 | deprecated | — | 2028-01-01 | 120 |
| ecdsa_secp384r1_sha384 | acceptable | — | 2029-01-01 | 121 |
| ecdsa_secp521r1_sha512 | acceptable | — | 2029-01-01 | 115 |
| ecdsa_sha1 | not_determined | ['curve'] | — | 5 |
| ecdsa_sha224 | not_determined | ['curve'] | — | 83 |
| ed25519 | deprecated | — | 2028-01-01 | 115 |
| ed448 | acceptable | — | 2029-01-01 | 94 |
| rsa_pkcs1_sha1 | not_determined | ['modulus_bits'] | — | 11 |
| rsa_pkcs1_sha224 | not_determined | ['modulus_bits'] | — | 84 |
| rsa_pkcs1_sha256 | not_determined | ['modulus_bits'] | — | 116 |
| rsa_pkcs1_sha384 | not_determined | ['modulus_bits'] | — | 117 |
| rsa_pkcs1_sha512 | not_determined | ['modulus_bits'] | — | 117 |
| rsa_pss_pss_sha256 | not_determined | ['modulus_bits'] | — | 93 |
| rsa_pss_pss_sha384 | not_determined | ['modulus_bits'] | — | 93 |
| rsa_pss_pss_sha512 | not_determined | ['modulus_bits'] | — | 94 |
| rsa_pss_rsae_sha256 | not_determined | ['modulus_bits'] | — | 117 |
| rsa_pss_rsae_sha384 | not_determined | ['modulus_bits'] | — | 117 |
| rsa_pss_rsae_sha512 | not_determined | ['modulus_bits'] | — | 118 |

### SSH rows: host key type tiers

| Identifier | Status | Changes on | Rows |
|---|---|---|---|
| ecdsa-sha2-nistp256 | deprecated | 2028-01-01 | 8 |
| rsa-sha2-256 | not_determined | — | 8 |
| rsa-sha2-512 | not_determined | — | 8 |
| ssh-ed25519 | deprecated | 2028-01-01 | 8 |
| ssh-mldsa44-ed25519 | acceptable | — | 1 |

### Endpoints: key exchange tiers

| Identifier | Status | Changes on | Endpoints |
|---|---|---|---|
| X25519 | not_in_nist_catalog | — | 5 |
| X25519MLKEM768 | acceptable | — | 35 |

### Endpoints: handshake signature tiers

| Identifier | Status | Changes on | Endpoints |
|---|---|---|---|
| ECDSA_NISTP256_SHA256 | deprecated | 2028-01-01 | 14 |
| ECDSA_NISTP384_SHA384 | acceptable | 2029-01-01 | 3 |
| RSA_PSS_SHA256 | acceptable | 2029-01-01 | 22 |
| RSA_PSS_SHA512 | acceptable | 2029-01-01 | 1 |

### Endpoints: leaf key tiers

| Identifier | Status | Changes on | Endpoints |
|---|---|---|---|
| EC P-256 | deprecated | 2028-01-01 | 14 |
| EC P-384 | acceptable | 2029-01-01 | 3 |
| RSA-2048 | acceptable | 2029-01-01 | 22 |
| RSA-4096 | acceptable | 2029-01-01 | 1 |

### Endpoints: certificate signature tiers

| Identifier | Status | Changes on | Endpoints |
|---|---|---|---|
| ecdsa-with-SHA256 | deprecated | 2028-01-01 | 3 |
| ecdsa-with-SHA384 | acceptable | 2029-01-01 | 13 |
| sha256WithRSAEncryption | acceptable | 2029-01-01 | 23 |
| sha384WithRSAEncryption | acceptable | 2029-01-01 | 1 |

## Overlay date comparison

| As of | acceptable | deprecated | disallowed | not_in_nist_catalog | unknown_identifier | nothing recorded |
|---|---|---|---|---|---|---|
| 2026-12-31 | 228 | 10 | 0 | 42 | 0 | 12 |
| 2028-01-01 | 228 | 0 | 10 | 42 | 0 | 12 |
| 2029-01-01 | 195 | 33 | 10 | 42 | 0 | 12 |
| 2033-01-01 | 195 | 0 | 43 | 42 | 0 | 12 |

# What post-quantum means

## The threat: harvest now, decrypt later

Almost every encrypted connection today (HTTPS, SSH, database TLS, VPNs) starts by agreeing on a session key with elliptic-curve Diffie-Hellman (X25519, P-256) or RSA. A large enough quantum computer running Shor's algorithm breaks both.

None exists yet. But anyone who records your encrypted traffic today can store it and decrypt it once one does. So data that must stay secret for years is already exposed: health and financial records, credentials, contracts, source code. That's why migration deadlines arrive well before any quantum computer.

## The fix: hybrid ML-KEM

In 2024 NIST standardised **ML-KEM** (FIPS 203, formerly Kyber), a key-encapsulation mechanism that quantum computers aren't known to break. In practice it's deployed as a **hybrid**: the classical exchange and ML-KEM run together, and both secrets feed the session key. An attacker has to break both, so hybrid is never weaker than what you have today.

| Protocol | Hybrid name | Standard |
|---|---|---|
| TLS 1.3 | `X25519MLKEM768` (also `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) | RFC 10024 (Aug 2026) |
| SSH | `mlkem768x25519-sha256` (and the older `sntrup761x25519-sha512`) | RFC 10042 (Aug 2026) |

## Key exchange vs authentication

There are two separate migrations, and pq-doctor grades the first:

| | Key exchange | Authentication |
|---|---|---|
| What it protects | The *secrecy* of the session | That you're talking to the right server |
| Quantum risk | **Now**: recorded traffic can be decrypted later | **Later**: an attacker needs a quantum computer *at connection time* |
| PQ algorithm | ML-KEM | ML-DSA, SLH-DSA (FIPS 204/205) |
| Status, late 2026 | On by default in browsers, OpenSSL 3.5, OpenSSH 10, Go, Cloudflare | No PQ certificates in browsers yet. Chrome plans Merkle Tree Certificates for 2027. |

pq-doctor shows the signature scheme on every TLS row (`auth ECDSA_NISTP256_SHA256 (classical)`) so you can see the second migration coming, but its verdict is about the first.

## Deadlines

| Who | What | When | Source |
|---|---|---|---|
| US NSA, CNSA 2.0 | New National Security System purchases must support it | 1 Jan 2027 | [NSA: CNSA 2.0 announcement](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/) |
| US NIST IR 8547 (final, Oct 2026) | RSA and elliptic curves *deprecated* | After 2030 | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) |
| | ... and *disallowed* | After 2035 | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) |
| US federal (OMB M-26-15) | High-value systems: PQ key establishment | 31 Dec 2030 | [OMB M-26-15 (PDF)](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) |
| EU coordinated roadmap | High-risk systems migrated; no stand-alone classical public-key crypto | End of 2030 | [EU PQC roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) |
| | Everything else | End of 2035 | [EU PQC roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) |
| UK NCSC | Discovery and plan | 2028 | [NCSC: migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) |
| | Highest-priority migrations | 2031 | [NCSC: migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) |
| | Complete | 2035 | [NCSC: migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) |

For most organisations the near-term ask is **inventory and evidence**: know what's classical, have a plan, and show progress. A pq-doctor run with `--json` is a dated, per-layer record of exactly that.

## Further reading

- [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [OpenSSH and post-quantum](https://www.openssh.com/pq.html)
- [Cloudflare: the state of post-quantum](https://blog.cloudflare.com/tag/post-quantum/)
- [UK NCSC migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)

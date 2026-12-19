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

**Hybrid** means keeping the classical exchange alongside ML-KEM, so a new problem in either one doesn't break the session. **Crypto-agility** is the operational side: keeping algorithm choices in configuration and up-to-date libraries instead of hard-coding a group list, so the stack can move again when standards or risks change. See [Hybrid and crypto-agility](crypto-agility.md).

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
| US NSA, CNSA 2.0 | New National Security System purchases must support it (check with [`--profile cnsa2`](../guides/cnsa2.md)) | 1 Jan 2027 | [NSA: CNSA 2.0 announcement](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/) |
| US NIST IR 8547 (final, Oct 2026) | RSA and elliptic curves *deprecated* | After 2030 | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) |
| | ... and *disallowed* | After 2035 | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) |
| US federal (OMB M-26-15) | High-value systems: PQ key establishment | 31 Dec 2030 | [OMB M-26-15 (PDF)](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) |
| EU coordinated roadmap | High-risk systems migrated; no stand-alone classical public-key crypto | End of 2030 | [EU PQC roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) |
| | Everything else | End of 2035 | [EU PQC roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) |
| UK NCSC | Discovery and plan | 2028 | [NCSC: migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) |
| | Highest-priority migrations | 2031 | [NCSC: migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) |
| | Complete | 2035 | [NCSC: migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) |
| Microsoft (industry target) | Critical products and services to hybrid PQC, accelerated from 2029; cites AI-accelerated cryptographic risk and crypto-agility work in the Linux Foundation PQCA | End of 2027 | [Microsoft Security blog](https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/) |

For most organisations the near-term ask is **inventory and evidence**: know what's classical, have a plan, and show progress. A pq-doctor run with `--json` is a dated, per-layer record of exactly that.

## AI disclosures and your inventory

On 2 December 2026 the White House Office of the National Cyber Director (ONCD), NSA and CISA issued a [joint statement on recent advances in cryptographic and cybersecurity capabilities](https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/). It says American companies building advanced AI ("SI", super intelligence, in the statement's words) have disclosed discoveries that affect the security of some cryptography in use today. It doesn't name the algorithms, and it says the advances don't present an immediate and widespread threat. ([PDF of the statement](https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf).)

The practical question it raises: where do we still depend on classical public-key cryptography? pq-doctor answers it from evidence it already collects. Every report (table, JSON, HTML, Markdown, and `merge` across a fleet) ends with a **Classical public-key exposure** summary:

- **Key exchange, classical only:** the TLS groups (X25519, secp256r1, ffdhe2048, ...) and SSH methods (curve25519-sha256, diffie-hellman-group14-sha256, ...) of rows with no ML-KEM.
- **Signatures and keys:** certificate keys (RSA-2048, EC P-256, Ed25519) and certificate signatures, handshake signature schemes, and SSH host keys (ssh-ed25519, rsa-sha2-512, ecdsa-sha2-nistp256, ssh-dss).
- **Certificates:** each one, with its key and expiry.

The summary gives a count per algorithm and the ids of the rows that use each, so you can go from an algorithm to its endpoints. It only lists what is in use. It makes no claim about which algorithms the statement concerns, and pq-doctor doesn't guess. It is built from the same evidence as the [CBOM](../reference/cbom.md), and a test keeps the two in agreement. In JSON it is the top-level `exposure` object ([JSON output](../reference/json.md#the-envelope)).

## The 2027 industry target and crypto-agility

On 18 December 2026 Microsoft moved its target for critical products and services to hybrid PQC from 2029 to the **end of 2027**, citing AI-accelerated discoveries of weaknesses in classical cryptography as well as future quantum risk ([Microsoft Security blog](https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/)). Microsoft joined the Linux Foundation's [Post-Quantum Cryptography Alliance (PQCA)](https://pqca.org/) to work on an industry standard for **cryptographic agility** — changing algorithms through configuration rather than rewriting applications — and joined Amazon, Anthropic, Apple, Cloudflare, Google, Meta, OpenAI and Oracle in a joint statement supporting accelerated PQC adoption.

For an organisation, that changes the emphasis in three ways:

1. **Inventory now, not later.** Build a living record of where classical key exchange and certificates remain: hosts, containers, Kubernetes, endpoints, cloud policies, applications and packets. pq-doctor's `--json`, `--cbom`, signed reports, `merge` and `diff` are built for that.
2. **Prefer hybrid and config-driven defaults.** Avoid pinned group lists and protocol pins; let the TLS library and runtime defaults negotiate hybrid ML-KEM, and keep them current.
3. **Treat migration as continuous.** Use `pq-doctor diff` or baseline reports to see what regressed or got fixed between runs, and keep evidence to show progress.

## Further reading

- [Microsoft: Accelerating the transition to stronger cryptography](https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/)
- [Joint industry statement on accelerating post-quantum cryptography](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)
- [Post-Quantum Cryptography Alliance (PQCA)](https://pqca.org/)
- [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [OpenSSH and post-quantum](https://www.openssh.com/pq.html)
- [Cloudflare: the state of post-quantum](https://blog.cloudflare.com/tag/post-quantum/)
- [UK NCSC migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)

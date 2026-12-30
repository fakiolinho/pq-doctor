# Blockchain node transport protocol check (2026-12-29)

These rows are protocol-defined from primary sources and are excluded from the transport
summary totals. They are not handshake measurements.

| Product | Transport | Scheme | Proposal and status | Source fetched | Checked |
|---|---|---|---|---|---|
| Agave | QUIC (TPU) | TLS 1.3 over QUIC | No post-quantum QUIC transport proposal found; status not specified in Agave docs | `https://docs.anza.xyz/operations/requirements` (HTTP 200; P2P ports 8000 to 8030) | 2026-12-29 |
| Ethereum (Geth) | devp2p (RLPx) | secp256k1 ECDH + AES-128-CTR | No post-quantum RLPx transport proposal found; status not defined | `https://raw.githubusercontent.com/ethereum/devp2p/master/transport/rlpx.md` (HTTP 200; specifies secp256k1 ECDH and AES-128-CTR) | 2026-12-29 |
| Bitcoin Core | v2 P2P (BIP-324) | secp256k1 ElligatorSwift X-only ECDH + ChaCha20-Poly1305 | BIP-324: Version 2 P2P Encrypted Transport Protocol; status Deployed | `https://raw.githubusercontent.com/bitcoin/bips/master/bip-0324.mediawiki` (HTTP 200; Status: Deployed; notes post-quantum handshake upgrades as a possible future version feature) | 2026-12-29 |

## Agave QUIC observation

A fresh Ubuntu 24.04 VM (instance `i-0cd58fd4a9ca4f230`) ran the official Agave 4.5.2 x86_64
release. `solana-test-validator` bound QUIC TPU UDP ports 8002, 8003 and 8004. `pq-doctor 0.64.0`
probing `quic://127.0.0.1:8002` timed out waiting for a QUIC ServerHello, so the Agave row remains
protocol-defined and does not claim a handshake verdict.

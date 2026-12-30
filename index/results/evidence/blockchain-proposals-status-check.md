# Blockchain proposal status check (2026-12-29)

Each source was fetched on 2026-12-29 and checked for the proposal's status field before the
product pages were updated.

| Product | Proposal | Status field | Other fields checked | Source fetched |
|---|---|---|---|---|
| Bitcoin Core | BIP-360, Pay-to-Merkle-Root (P2MR) | Draft | Type: Specification; Layer: Consensus (soft fork); Version: 0.13.0 | `https://raw.githubusercontent.com/bitcoin/bips/master/bip-0360.mediawiki` |
| Bitcoin Core | BIP-361, Post Quantum Migration and Legacy Signature Sunset | Draft | Type: Informational; Layer: Consensus (soft fork); Assigned: 2026-02-11 | `https://raw.githubusercontent.com/bitcoin/bips/master/bip-0361.mediawiki` |
| Ethereum (Geth) | EIP-7932, Secondary Signature Algorithms | Draft | Type: Standards Track; Category: Core; Created: 2025-04-12 | `https://raw.githubusercontent.com/ethereum/EIPs/master/EIPS/eip-7932.md` |
| Agave (Solana CLI) | SIMD-0759, Typed Transaction Signers | Idea | Category: Standard; Type: Core; Created: 2026-12-08 | `https://raw.githubusercontent.com/solana-foundation/solana-improvement-documents/main/proposals/0759-typed-transaction-signers.md` |

The product pages link the public document URLs:

- `https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki`
- `https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki`
- `https://eips.ethereum.org/EIPS/eip-7932`
- `https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0759-typed-transaction-signers.md`

SIMD-0759 is the proposal that changes transaction signing to support typed signers and ML-DSA-44.
SIMD-0772 (Post-Quantum Consensus Safety, status Draft) depends on SIMD-0759 and covers finality
voting, not the signing scheme measured by the off-chain signing probe.

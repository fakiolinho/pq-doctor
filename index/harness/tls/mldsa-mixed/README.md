# Mixed-chain ML-DSA test certificates

A second test chain for the client ML-DSA measurements: an ML-DSA-65 leaf certificate signed by a classical ECDSA P-256 test CA. The existing all-ML-DSA chain remains in `../mldsa/`. Both chains use the same leaf subject and SANs so the client sees the same identity and key type, with only the issuer signature algorithm changing.

The private keys are test-only, stored in seed-only PKCS#8 form where supported, and are never used outside local test containers.

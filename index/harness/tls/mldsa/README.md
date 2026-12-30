# ML-DSA test certificates

Test-only ML-DSA-65 CA and leaf certificate used by the client, server and host TLS harnesses to measure post-quantum certificate and signature support. The private keys are stored in seed-only PKCS#8 form so TLS stacks that reject keys carrying both seed and expanded key, such as Go crypto/x509, can load them. `server.p12` is the leaf certificate and key packaged as PKCS12 with password `changeit` for the Cassandra test keystore. These files are not secrets and are never used outside the local test containers.

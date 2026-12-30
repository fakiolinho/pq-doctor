# Check source code

`pq-doctor code` audits a repository's source code, infrastructure-as-code and deployment configs for post-quantum gaps that live in code rather than on a running host. It supports **PHP/Laravel**, **Node.js/JavaScript/TypeScript**, **Go**, **Java**, **Python**, **Ruby**, **Rust**, **Bash**, **C**, **Swift**, **Kotlin**, **Objective-C**, **Terraform**, **CloudFormation**, **Dockerfiles**, **Compose**, **Kubernetes manifests** (including Ingress annotations), **Helm values**, **nginx/Apache/HAProxy configs**, and **OpenSSH `sshd_config`/`ssh_config` files**.

It also inventories **application-level public-key cryptography**: concrete
RSA, ECDSA/EC, EdDSA, DSA and ECDH key generation, signing and verification
API calls across the supported stacks, `tls_private_key` algorithms in
Terraform, and classical JWT/JOSE signing algorithms (`RS*`, `PS*`, `ES*`,
`EdDSA`) pinned in code. It additionally inventories **data-at-rest symmetric
encryption** (AES/ChaCha20/Fernet/Salsa20 APIs, Laravel `config/app.php`
`cipher`, Kubernetes encryption providers, IaC storage-encryption settings)
and **key-custody references** (KMS/HSM/Vault/PKCS#11/keystore usage and key
specs, plus keystore/truststore files found by path). Keystore files are
listed by extension and never opened; these are source/config references, not
proof of deployed encryption. It also inventories **code-signing and
notarization references** (Apple codesign/notarization, Windows Authenticode
`signtool`/`osslsigncode`, Android `apksigner`/Gradle signing configs, Java
`jarsigner`, GPG/OpenPGP, `cosign`/`notation`, OpenSSL detached signing,
`ssh-keygen -Y sign`, package signing, Electron Builder/Tauri/Xcode signing
settings) and explicit signing-key/signature algorithms in those configs. It
also inventories **mTLS / client-certificate configuration** (`code-mtls`):
server directives and application settings that request or require client
certificates, with a pointer to inspect the referenced CA/client certificates
with `pq-doctor keys`. It also inventories **OpenSSH algorithm configuration**
(`code-ssh`): explicit `KexAlgorithms`, `HostKeyAlgorithms`,
`PubkeyAcceptedAlgorithms`/`PubkeyAcceptedKeyTypes` and `HostKey` directives in
`sshd_config`/`ssh_config` (including `.d` drop-ins), grading hybrid ML-KEM/
sntrup key exchange and ML-DSA/SLH-DSA signatures as source/config evidence.

Every table result, including a non-interactive CI log, prints the pq-doctor wordmark and spells out the upgrade target in the row itself (for example `Node 24.x LTS or Node 22.20+ LTS`, `Go 1.24+`, `JDK 25.0.5+ or 27+`, `Python 3.14.6+` or `OpenSSL 3.5+`). `--fix` expands those into an ordered plan with commands.

It is read-only and offline by default: it reads source files, manifests (`composer.json`/`composer.lock`, `package.json`, `.nvmrc`/`.node-version`, `go.mod`, `pom.xml`, `build.gradle`, `Package.swift`, `.swift-version`, `Podfile`, `pyproject.toml`, `.python-version`, `Gemfile`, `.ruby-version`, `Cargo.toml`), Java `.properties`/`java.security`, Terraform `.tf`, CloudFormation YAML/JSON templates, Dockerfiles/Containerfiles, Compose files, Kubernetes manifests, Helm values, nginx/Apache/HAProxy configs and `openssl*.cnf` files. It never runs the scanned code, changes nothing, and contacts no network by default. With `--online`, Dockerfile and Compose images are also matched against the Post-Quantum Index v1 dataset (`https://postquantumindex.org/data/v1/index.json`) so measured verdicts are shown when available; that index host is the only network contact and appears in the contact line. Dependencies, build output, virtualenvs, `Pods`, `Carthage`, `target/`, test directories, `_test`/`_spec` test files and Go `_test.go` files are skipped; `.env` and `.tfvars` files are never read.

```bash
pq-doctor code .                  # table
pq-doctor code . --fix            # with fix steps
pq-doctor code . --diff           # unified diff of safe fixes (does not write)
pq-doctor code . --write          # apply safe fixes, then re-scan
pq-doctor code . --json           # report (scope: code)
pq-doctor code . --format sarif   # for code scanning, with real file/line locations
pq-doctor code . --strict         # CI gate: exit 2 on a code-level blocker
pq-doctor code . --online         # also consult the Post-Quantum Index for container images
```

`code` walks up from the path to the repository root (a manifest such as `composer.json`, `package.json`, `go.mod`, `pom.xml`, `Package.swift`, `pyproject.toml`, `Gemfile`, `Cargo.toml`, `.tf`, `template.yaml`, `Dockerfile`, `compose.yaml`, `Chart.yaml` or `.git`), so it works from a subdirectory such as `app/Http`, `src/`, `cmd/`, `terraform/` or `deploy/`.

### Safe fixes

`--diff` prints a standard unified diff with three lines of context on
**stdout** and an explanation plus prerequisites on **stderr**, so
`pq-doctor code --diff | git apply` or `patch -p1` (or `-o fix.patch`) works
directly. `--write` prints the same notes before applying
the changes, checking each line still matches the scan:

- `config/database.php`: change the PostgreSQL `sslmode` default from `disable` / `allow` / `prefer` to `verify-full`.
- `openssl*.cnf`: put `X25519MLKEM768` first in a `Groups` or `Curves` line that omits ML-KEM.

TLS pins across all supported stacks and runtime upgrades are left as printed fix steps; they need human judgment. `--write` changes only files under the scanned repository, never `.env`, and refuses if a line changed since the scan. `--diff` cannot be combined with `--json` or `--cbom`.

For example, a Laravel PostgreSQL fix explains why `sslmode=prefer` falls back
to plaintext, what to prepare before changing it to `verify-full`, and checks
the file's `default` connection (`env('DB_CONNECTION', 'mysql')` here) so it can
warn when the active driver may not be `pgsql`:

```text
Safe fix (1):
  config/database.php:78: set PostgreSQL sslmode default from prefer to verify-full
    Why: sslmode=prefer tries TLS but silently falls back to plaintext ...
    Before applying: The PostgreSQL server must have TLS enabled and the app must trust its CA certificate (sslrootcert or the system trust store) ...
How to apply:
  - In place, checking each line still matches first: pq-doctor code --write
  - Or apply the diff from the repository root: pq-doctor code --diff | git apply
  The diff on stdout is a plain unified diff; these notes are on stderr ...
```

In GitHub Actions:

```yaml
      - uses: fakiolinho/pq-doctor@v0.65.3
        with:
          command: code
          args: . --strict --format sarif -o pq-code.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: pq-code.sarif
          category: pq-doctor-code
```

`PATH` defaults to `.`; pass a repository directory to scan elsewhere. `--asset <name>` names the report, e.g. `pq-doctor code ~/src/control-plane --asset control-plane`.

## What it checks

| Check | Status | What it looks at |
|---|---|---|
| `code-crypto-inventory` | not PQ ready / partly ready | Classical public-key crypto call sites in application code: PHP `openssl_pkey_new`/`openssl_sign`/`openssl_verify`/`openssl_public_encrypt`/`sodium_crypto_sign`; Node/WebCrypto `generateKeyPair(Sync)`/`createSign`/`createVerify`/`subtle.generateKey`; Go `rsa`/`ecdsa`/`ed25519`/`dsa`/`ecdh` key generation and signing; Java/Kotlin `KeyPairGenerator`/`Signature`/`Cipher`/`KeyAgreement`; Python `cryptography`/`python-rsa`/`pycryptodome`/`python-ecdsa`/`PyNaCl`; Ruby `OpenSSL::PKey::RSA`/`EC`/`DSA`/`Sign`; Rust `rsa`/`p256`/`p384`/`ed25519_dalek`/`x25519_dalek`/`ring`/`openssl`; Bash `openssl genrsa`/`genpkey`/`ecparam -genkey`/`req -newkey`/`dgst -sign`/`ssh-keygen`; C `EVP_PKEY_RSA`/`EC`/`ED25519`/`X25519`/`RSA_generate_key`/`ECDSA_*`/mbedTLS; Swift/Objective-C `kSecAttrKeyType*`/CryptoKit `.Signing`/`.KeyAgreement`; Terraform `tls_private_key` algorithms; and JWT/JOSE algorithms (`RS256`, `PS256`, `ES256`, `EdDSA`, ...). **not PQ ready** when no PQ calls/packages exist, **partly ready** when PQ calls/packages coexist with classical uses. Source inventory only: it does not prove which keys or algorithms the deployed service uses. |
| `code-data-at-rest` | pq / partly ready / not PQ ready / info | Symmetric encryption and storage-encryption references: PHP `openssl_encrypt`/sodium, Node `createCipheriv`, Java/Kotlin `Cipher.getInstance("AES/...")`, Python `cryptography`/`Fernet`/`AES.new`, Ruby `OpenSSL::Cipher`, Go/Rust/Swift/Objective-C/C AES/ChaCha20 APIs, `config/app.php` `cipher`, Kubernetes `EncryptionConfiguration` providers (`aesgcm`/`secretbox` 256-bit = `pq`; `aescbc` = info; `identity` = not PQ ready), Terraform/CloudFormation/JSON storage flags (`storage_encrypted`, `encrypted`, `at_rest_encryption_enabled`, `sse_algorithm`, `kms_key_id`), and InnoDB/Rails/Django field-encryption settings. AES-256/ChaCha20 (256-bit keys) are `pq`; AES-128/192 and Fernet are `partly ready`; ECB/3DES/RC4/Blowfish or explicitly disabled storage encryption are `not PQ ready`; runtime key-length or provider-managed settings are `info`. Static source/config evidence only: key generation, rotation, custody and deployed storage encryption are not verified. |
| `code-key-custody` | pq / partly ready / not PQ ready / info | KMS/HSM/Vault/PKCS#11/keystore and secret-store references. Explicit key specs are graded: ML-DSA/ML-KEM/SLH-DSA, `SYMMETRIC_DEFAULT` and AES-256 = `pq`; AES-128 = `partly ready`; classical RSA/EC/Ed25519 = `not PQ ready`; generic KMS/HSM/Vault/PKCS#11/keystore/secret-store usage, disabled key rotation and keystore/truststore files (`.p12`, `.pfx`, `.jks`, `.jceks`, `.bcfks`, `*.keystore`, `*.truststore`) = `info`. Keystore/truststore files are inventoried by path only and never opened; provider key specs, custody, rotation and contents are not verified; code-signing/notarization references are inventoried separately by `code-signing`. |
| `code-cloud-tls` | not PQ ready / partly ready / info | Block-aware cloud deployment-config checks for Terraform HCL `.tf`, CloudFormation YAML/JSON templates, Kubernetes manifests and Helm values: CloudFront `viewer_protocol_policy`/`ViewerProtocolPolicy` (`allow-all` = partly ready, `http-only` = not PQ ready), `origin_protocol_policy`/`OriginProtocolPolicy` `http-only`, legacy CloudFront minimum protocol versions (`SSLv3`/`TLSv1`/`TLSv1_2016`/`TLSv1.1_2016` = not PQ ready; older TLS 1.2 policies = partly ready), ALB/NLB HTTPS/TLS listeners without `ssl_policy`/`SslPolicy` (inferred default `ELBSecurityPolicy-2016-08`), plaintext `HTTP` listeners, Kubernetes ingress annotations disabling `ssl-redirect` or allowing HTTP, Gateway HTTP listeners, Ingress without `spec.tls` (info), and Helm values disabling ingress TLS/redirect. Explicit ELB `ssl_policy`/`SslPolicy` values are judged by `code-terraform-tls`/`code-cloudformation-tls` (including classical TLS 1.3 non-PQ policies). All verdicts are `(inferred)` from config; deployed settings are not verified; confirm with `pq-doctor cloud aws --online`, `pq-doctor k8s` or `pq-doctor probe`. |
| `code-cloud-storage` | not PQ ready / info | Block-aware cloud deployment-config defaults: Terraform/CloudFormation RDS instances/clusters without `storage_encrypted`/`StorageEncrypted`, EBS volumes and EC2 block devices without `encrypted`/`Encrypted`, `aws_ebs_encryption_by_default.enabled = false` (or omitted), and S3 buckets with no explicit encryption configuration (info: AWS applies SSE-S3 AES-256 by default to new objects since January 2023, inferred). Explicit `storage_encrypted = false`/`encrypted = false` remain in `code-data-at-rest`; KMS key specs remain in `code-key-custody`. Source/config evidence only: deployed storage encryption and key custody are not verified. |
| `code-signing` | pq / partly ready / not PQ ready / info | Code-signing and notarization commands/config: Apple `codesign`/`notarytool`/`stapler`/Xcode settings, Windows `signtool`/`osslsigncode`/`pesign`, Android `apksigner`/Gradle `signingConfigs`, Java `jarsigner`, GPG/OpenPGP, `ssh-keygen -Y sign`, `cosign`/`notation`, OpenSSL detached signing, package signing (`rpmsign`/`debsign`/`minisign`/`signify`), Electron Builder/Tauri configs, and explicit signing-key/signature algorithms (`keyAlgorithm`, `sigalg`, `--default-new-key-algo`/`Key-Type`, `key-type`). Explicit ML-DSA/SLH-DSA signing algorithms are `pq`; explicit RSA/EC/ECDSA/EdDSA/Ed25519/DSA signing algorithms are `not PQ ready`; mixed config is `partly ready`; tooling/config with no visible key algorithm is `info` with verification guidance. Static source/config evidence only: signing keys, certificates, HSM/KMS custody, notarization services and signed artifacts are not verified; `keys` reports certificates with the code-signing EKU. |
| `code-mtls` | info | Server-side mTLS/client-certificate configuration: nginx `ssl_verify_client` (on/optional) and `ssl_client_certificate`/`ssl_trusted_certificate`, Apache `SSLVerifyClient`, HAProxy `verify required|optional`, Kubernetes ingress-nginx `auth-tls-verify-client`, Envoy/Istio `require_client_certificate: true`, Node `requestCert: true`, Python `CERT_REQUIRED`/`CERT_OPTIONAL`, Go `RequireAndVerifyClientCert`/`VerifyClientCertIfGiven`/`RequireAnyClientCert`/`RequestClientCert`, Java `setNeedClientAuth`/`setWantClientAuth`, rustls `with_client_cert_verifier`/`WebPkiClientVerifier`, and OpenSSL `SSL_VERIFY_PEER`/`SSL_VERIFY_FAIL_IF_NO_PEER_CERT`. Always `info`: CA/client-certificate files and their algorithms, trust stores and runtime enforcement are not verified; inspect certificates with `keys` and observe the live `CertificateRequest` with `signatures`/`probe`. |
| `code-ssh` | pq / partly ready / not PQ ready / unknown / info | OpenSSH `sshd_config`/`ssh_config` (including `sshd_config.d`/`ssh_config.d` drop-ins): explicit `KexAlgorithms` (`mlkem768x25519-sha256`, `sntrup761x25519-sha512` hybrids = PQ; classical curves/DH = not PQ; mixed = partly ready), `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms` (ML-DSA/SLH-DSA = PQ; RSA/ECDSA/Ed25519 = not PQ; mixed = partly ready), and `HostKey` file paths (info/inferred class; inspect with `keys`). No explicit directives = info (OpenSSH defaults depend on runtime version). OpenSSH `+`/`-`/`^` list modifiers are reported as `info` because they modify runtime defaults rather than defining the full list; `Match` blocks and `Include` targets are recorded as written/not resolved, and `Ciphers`/`MACs` are out of PQ scope. Static source/config evidence only: deployed sshd/ssh defaults, host keys and negotiated algorithms are not verified; confirm with `scan`/`probe`. |
| `code-pq-crypto` | info | Post-quantum crypto use in code: PHP `ML-DSA-65` (`mldsa65_sign`, `mldsa65_verify`, `mldsa65_seed_keypair`), ML-KEM calls and `paragonie/pqcrypto_compat`; Node.js/JavaScript/TypeScript `ml-kem-768`/`ml-kem-1024`/`ml-dsa-65`, `@noble/post-quantum`, `crystals-kyber`; Go `crypto/mlkem`, `crypto/mldsa`, `crypto/hpke` and Cloudflare CIRCL; Java/Kotlin `ml-kem`/`ml_kem`, `ml-dsa`/`ml_dsa`, Kyber, Dilithium, SPHINCS, Bouncy Castle PQC, `liboqs`/`pqcrypto`; Python `pqcrypto`, `oqs`/`liboqs`, `kyber_py`, `dilithium_py`, `ml_kem`/`ml_dsa`; Ruby `oqs`/`liboqs`, `pqcrypto`, `ml_kem`/`ml_dsa`; Rust `ml-kem`/`ml_kem`, `ml-dsa`/`ml_dsa`, `pqcrypto`, `oqs`, `fips203`/`fips204`, CIRCL; Bash/C/Swift/Kotlin/Objective-C/Terraform/CloudFormation `ml-kem`/`ml_kem`, `ml-dsa`/`ml_dsa`, Kyber, Dilithium, SPHINCS, liboqs, pqcrypto. This is a note, not a key-exchange verdict. |
| `code-php-tls` | not PQ ready | Hard-coded PHP TLS pins that prevent TLS 1.3 or hybrid ML-KEM: `STREAM_CRYPTO_METHOD_TLSv1_2_*` / TLS 1.1 / 1.0 / SSLv3, `CURLOPT_SSLVERSION` pinned below TLS 1.3, or `CURLOPT_SSL_EC_CURVES` without `X25519MLKEM768`. |
| `code-node-tls` | not PQ ready | Node.js/JavaScript/TypeScript TLS pins that prevent TLS 1.3 or hybrid ML-KEM: `maxVersion` / `DEFAULT_MAX_VERSION` below TLS 1.3, `secureProtocol` forced to a legacy TLS method, or `ecdhCurve` / `DEFAULT_ECDH_CURVE` set to classical curves without `X25519MLKEM768`. |
| `code-go-tls` | not PQ ready | Go TLS pins that prevent TLS 1.3 or hybrid ML-KEM: `MaxVersion` below `tls.VersionTLS13`, `CurvePreferences` without `tls.X25519MLKEM768`, or `tlsmlkem=0` / `tlskyber=0` (including `//go:debug`). `CipherSuites` does not disable TLS 1.3 suites and is not flagged. |
| `code-java-tls` | not PQ ready | Java TLS pins that prevent TLS 1.3 or hybrid ML-KEM: `jdk.tls.client.protocols` / `jdk.tls.server.protocols` / `https.protocols` below TLS 1.3, `jdk.tls.namedGroups` without `X25519MLKEM768`, `jdk.tls.disabledAlgorithms` disabling TLS 1.3 or ML-KEM, or `SSLContext.getInstance` / `setProtocols` below TLS 1.3. |
| `code-python-tls` | not PQ ready | Python TLS pins that prevent TLS 1.3 or hybrid ML-KEM: `maximum_version` / `TLSVersion` below TLS 1.3, `ssl.PROTOCOL_TLSv1_2` or older, or `OP_NO_TLSv1_3`. |
| `code-ruby-tls` | not PQ ready | Ruby TLS pins that prevent TLS 1.3 or hybrid ML-KEM: `max_version` / `ssl_version` below TLS 1.3 or `OP_NO_TLSv1_3`. |
| `code-rust-tls` | not PQ ready | Rust TLS pins that prevent TLS 1.3 or hybrid ML-KEM: rustls `with_protocol_versions` restricted below TLS 1.3, `max_protocol_version` / `max_proto_version` below TLS 1.3, or `NO_TLSV1_3`. |
| `code-openssl-conf` | not PQ ready | An `openssl*.cnf` in the source tree whose `Groups`/`Curves` override leaves ML-KEM out. |
| `code-laravel-db` | not PQ ready / info | Laravel's PostgreSQL `sslmode` in `config/database.php`. `disable` is not PQ ready (plaintext); `prefer`/`allow` is not PQ ready because it permits plaintext fallback and skips certificate/hostname verification; `require`/`verify-*` is info because TLS is required but the negotiated group still depends on the runtime; probe the real endpoint. Also cross-checks the Dockerfile's `pdo_pgsql`/`pdo_mysql` extensions against the config fallback (for example warning that a `mysql` fallback + `pdo_pgsql` build points to PostgreSQL). |
| `code-php-runtime` | info | PHP/Laravel version constraints and outbound HTTP call sites (`Http::`, Guzzle, `curl_init`). PHP's OpenSSL decides outbound HTTPS, mail and database TLS, so source code alone cannot prove ML-KEM; upgrade the runtime (OpenSSL 3.5+) and confirm with `pq-doctor scan` or `pq-doctor probe`. |
| `code-node-runtime` | info | Server-side Node/TypeScript version constraints (or `.nvmrc`/`.node-version`) and outbound HTTP call sites (`fetch()`, `axios`, `http(s).request/get`), with the first call site's file and line in the row. When the runtime is not declared, the row says so and names the target: **Node 24.x LTS** (bundles OpenSSL 3.5+) or **Node 22.20+ LTS**, pinned in `package.json` `engines.node` (`>=24.0.0` or `>=22.20.0`) or `.nvmrc`. Browser/frontend files (`resources/`, `public/`, `.tsx/.jsx`, React/Vue/Svelte, `document`/`window`) and build-tooling files (`vite.config.*`, `eslint.config.*`, `scripts/`, `docs/`, etc.) are not counted as Node runtime; browser TLS depends on the visitor/CDN. Confirm with `pq-doctor scan` or `pq-doctor probe`. |
| `code-go-runtime` | info | The `go.mod` Go/toolchain version and outbound HTTP/gRPC/TLS call sites (`net/http`, gRPC, `crypto/tls`). Go's `crypto/tls` decides outbound TLS (Go 1.24+ enables X25519MLKEM768 by default), but the deployed build and runtime still need confirming with `pq-doctor scan` and `pq-doctor probe`. |
| `code-java-runtime` | info | The `pom.xml` / Gradle Java version and outbound HTTP call sites (`java.net.http`, `HttpURLConnection`, RestTemplate, WebClient, OkHttp, Apache HttpClient, Feign). JSSE decides outbound TLS; JDK 25.0.5+ or 27+ enables X25519MLKEM768 by default (JEP 527), but the deployed JVM/JRE and provider still need confirming with `pq-doctor scan` and `pq-doctor probe`. |
| `code-bash-tls` | not PQ ready | Bash TLS pins that prevent TLS 1.3 or hybrid ML-KEM: curl `--tlsv1.x` / `--tls-max` below 1.3 / `--curves` without ML-KEM, wget `--secure-protocol` below 1.3, `openssl s_client -tls1_x` below 1.3, or `GODEBUG=tlsmlkem=0` / `tlskyber=0`. |
| `code-bash-runtime` | info | Bash scripts that invoke external TLS clients (`curl`, `wget`, `openssl s_client`); their linked OpenSSL/libcurl decides ML-KEM. Tooling scripts under `scripts/`, `docker/`, `tools/` and `ci/` are excluded from the app runtime row. Confirm with `pq-doctor scan` and `pq-doctor probe`. |
| `code-c-tls` | not PQ ready | C TLS pins that prevent TLS 1.3 or hybrid ML-KEM: `CURLOPT_SSLVERSION` below 1.3, `CURLOPT_SSL_EC_CURVES` without `X25519MLKEM768`, `set_max_proto_version` below 1.3, `set1_groups` / `set1_curves` without ML-KEM, or `SSL_OP_NO_TLSv1_3`. |
| `code-c-runtime` | info | C source outbound TLS call sites (`libcurl`, OpenSSL, GnuTLS, mbedTLS); the linked library and its version decide ML-KEM. Confirm with `pq-doctor scan` and `pq-doctor probe`. |
| `code-swift-tls` | not PQ ready | Swift TLS pins that prevent TLS 1.3: `TLSMaximumSupportedProtocol` / `tlsMaximumSupportedProtocolVersion` / `maximumTLSVersion` below 1.3, or `sec_protocol_options_set_max_tls_protocol_version` below 1.3. |
| `code-swift-runtime` | info | Swift version (`Package.swift`, `.swift-version`, `Podfile`) and outbound HTTP/TLS call sites (`URLSession`, Alamofire, Moya, Network.framework). Apple system TLS on Apple platforms or SwiftNIO/OpenSSL on Linux/server decides ML-KEM; confirm with `pq-doctor scan` and `pq-doctor probe`. |
| `code-kotlin-tls` | not PQ ready | Kotlin/JVM TLS pins: JSSE property pins, `SSLContext.getInstance` / `setProtocols` below 1.3, or OkHttp `tlsVersions` below 1.3. |
| `code-kotlin-runtime` | info | Kotlin version from Gradle build files and outbound HTTP call sites (`java.net.http`, OkHttp, Retrofit, Ktor, RestTemplate, WebClient, Apache HttpClient, Feign). JSSE decides outbound TLS (JDK 25.0.5+ or 27+ / JEP 527); confirm with `pq-doctor scan` and `pq-doctor probe`. |
| `code-objc-tls` | not PQ ready | Objective-C TLS pins that prevent TLS 1.3: `TLSMaximumSupportedProtocol`, `sec_protocol_options_set_max_tls_protocol_version`, `SSLSetProtocolVersionMax`, or CFStream TLS level below 1.3. |
| `code-objc-runtime` | info | Objective-C source outbound HTTP/TLS call sites (`NSURLSession`, `NSURLConnection`, AFNetworking). Apple system TLS or a bundled OpenSSL/BoringSSL/native-tls library decides ML-KEM; confirm with `pq-doctor scan` and `pq-doctor probe`. |
| `code-terraform-tls` | not PQ ready | Terraform config that pins legacy ELB `ssl_policy` values without TLS 1.3, classical TLS 1.3 `ssl_policy` values without a `PQ` part, max protocol versions below 1.3, `ssl_protocols` without TLS 1.3, SSL group lists without `X25519MLKEM768`, or embedded curl/wget/openssl pins/`GODEBUG=tlsmlkem=0`. |
| `code-terraform-runtime` | info | Terraform `.tf` files: Terraform's own provider/state traffic uses Go TLS; configured resources are judged by their cloud service policy or deployed workload. Verify with `pq-doctor cloud aws` or `pq-doctor probe`. |
| `code-cloudformation-tls` | not PQ ready | CloudFormation templates with the same IaC pins: legacy or classical (non-PQ) ELB `SslPolicy` values, max protocol below 1.3, `ssl_protocols` without TLS 1.3, SSL group lists without `X25519MLKEM768`, or embedded curl/wget/openssl pins. |
| `code-cloudformation-runtime` | info | CloudFormation templates: TLS is enforced by each AWS resource's service policy or the deployed workload. Verify with `pq-doctor cloud aws` or `pq-doctor probe`. |
| `code-deploy-tls` | not PQ ready | Dockerfile, Compose, Kubernetes manifest, Helm values or nginx/Apache/HAProxy config pin TLS below 1.3 or groups without ML-KEM via env vars/commands/embedded configs: `NODE_OPTIONS` `--tls-max`/`--tlsv1.x`, `GODEBUG=tlsmlkem=0`, `JAVA_TOOL_OPTIONS` `-Djdk.tls.*`, `ssl_protocols`/`sslProtocols`/`ssl-protocols`/`ssl_groups`/`sslEcdhCurve`/`ssl-ecdh-curve`/`maxProtocolVersion`, Apache `SSLProtocol`/`SSLOpenSSLConfCmd Curves`, HAProxy `ssl-max-ver`/`force-tlsv12`, legacy `ssl_policy`, or curl/wget/openssl flags. |
| `code-deploy-runtime` | info / not PQ ready | Reads `FROM` stages in the active Dockerfile(s) and `image:` entries in Compose: the final runtime stage and services are assessed from their image tags (PHP/Debian/Ubuntu/Node/PostgreSQL), build stages are listed separately, and legacy Sail `docker/8.x/Dockerfile` or `scripts/`/`docs/` scaffolding is ignored and counted. The row renders its assessments as an inline list (final runtime stage first, then build stages, then Compose services) even without `-v`. Inferred verdicts are labelled `(inferred)`: e.g. `php:8.3-fpm-trixie`/Debian 13 (OpenSSL 3.5+) is `pq`, `bookworm` (OpenSSL 3.0) is `not PQ ready`, unpinned `php:8.3-fpm` is `info` (current official default is trixie but can move), and PostgreSQL before 18 (`pg16`) is `not PQ ready` because only PG18 adds multi-group `ssl_groups`. With `--online`, images that match a measured Post-Quantum Index product and version line use the index verdict, key exchange, test date and evidence URL (still inferred for the tag; verify the built image). Verify the built image with `pq-doctor image` and the runtime with `pq-doctor scan`/`probe`. |
| `code-python-runtime` | info | The `pyproject.toml` `requires-python` / `.python-version` constraint and outbound HTTP call sites (`requests`, `httpx`, `urllib`, `aiohttp`, `pycurl`). Tooling scripts under `scripts/`, `tools/`, `docker/` and `ci/` are excluded from the app runtime row. Python's `ssl`/OpenSSL decides outbound TLS, so source code alone cannot prove ML-KEM; upgrade the runtime (OpenSSL 3.5+) and confirm with `pq-doctor scan` or `pq-doctor probe`. |
| `code-ruby-runtime` | info | The Gemfile/`.ruby-version` Ruby version and outbound HTTP call sites (`Net::HTTP`, Faraday, HTTParty, RestClient, Excon). Ruby's OpenSSL decides outbound TLS, so source code alone cannot prove ML-KEM; upgrade the runtime (OpenSSL 3.5+) and confirm with `pq-doctor scan` or `pq-doctor probe`. |
| `code-rust-runtime` | info | The Cargo `rust-version`/toolchain file and outbound HTTP call sites (`reqwest`, `hyper`, `ureq`, `surf`, `isahc`, `curl`). Rust TLS comes from crates such as rustls, native-tls or openssl, so source code alone cannot prove ML-KEM; check `Cargo.lock`/the deployed binary (rustls 0.23+ with aws-lc-rs, or OpenSSL 3.5+) and confirm with `pq-doctor scan` and `pq-doctor probe`. |

### Deeper inference (base images, browser vs server, tooling)

The source scan deliberately separates **production runtime code** from
frontend assets and developer tooling:

- Browser/frontend JS/TS (for example `resources/**`, `.tsx/.jsx`, React/Vue/
  Svelte imports, `window`/`document`) is not counted as Node server TLS; its
  network calls use the visitor's browser or CDN.
- Scripts under `scripts/`, `tools/`, `docker/`, `docs/` and `ci/` are
  tooling, not the deployed runtime, so they do not create `python`/`bash`
  runtime rows (unless the app itself lives there).
- Active deployment images are read from Dockerfiles and Compose; legacy Sail
  `docker/8.x/Dockerfile` scaffolding and Playwright Dockerfiles are ignored.
  Known base tags get an inferred verdict: `php:8.3-fpm-trixie` / Debian 13 /
  Ubuntu 26.04 (OpenSSL 3.5+), `php:8.3-fpm-bookworm` / Ubuntu 24.04 (OpenSSL
  3.0, no ML-KEM), PostgreSQL 18+ vs older `<18` (no multi-group `ssl_groups`),
  and Node patch-level caveats. Unpinned tags stay `info` with a concrete
  warning to pin a digest and verify with `pq-doctor image`.
- A Dockerfile's installed PDO extension (e.g. `pdo_pgsql`) is cross-checked
  against Laravel's `default` connection fallback, so a `mysql` fallback with
  a `pdo_pgsql` image warns that PostgreSQL is actually expected.
- The crypto inventory ignores block comments/docblocks and description
  strings, and detects algorithm maps such as `'P-256' => 'ES256'` and
  `'Ed25519' => 'EdDSA'` in code (not just JWT configuration lines).

## Examples

PHP/Laravel:

```text
pq-doctor · code · 3 rows checked

  i Post-quantum crypto use           info          Uses ML-DSA-65 in 10 PHP location(s) via
                                                    paragonie/pqcrypto_compat v0.4.0. ...
  x Database TLS config (PostgreSQL)  not PQ ready  PostgreSQL sslmode defaults to prefer ...
  i PHP runtime TLS                   info          Laravel v13.46.0 (PHP ^8.3); 12 outbound
                                                    HTTP call site(s) use Laravel Http::/Guzzle/curl ...

  1 not PQ ready · 2 info · 0 of 1 judged rows PQ ready (0%)
```

Node/TypeScript:

```text
pq-doctor · code · 3 rows checked

  i Post-quantum crypto use  info          Uses ML-KEM in 1 location(s) (1 Node/TypeScript); Node
                                           packages: @noble/post-quantum. ...
  x Node TLS configuration   not PQ ready  1 TLS pin(s) in Node/TypeScript code prevent TLS 1.3 or
                                           hybrid ML-KEM (first: maxVersion pins TLS below 1.3 at
                                           src/client.ts:2); ...
  i Node runtime TLS         info          Node >=22; 1 outbound HTTP call site(s) use
                                           fetch()/axios/http(s). ...
```

Go:

```text
pq-doctor · code · 2 rows checked

  x Go TLS configuration  not PQ ready  1 TLS pin(s) in Go code prevent TLS 1.3 or hybrid ML-KEM
                                        (first: MaxVersion caps TLS below 1.3 at main.go:10); ...
  i Go runtime TLS        info          Go 1.24.0; 1 outbound HTTP/gRPC/TLS call site(s) use
                                        net/http/gRPC/crypto/tls. ...

  1 not PQ ready · 1 info · 0 of 1 judged rows PQ ready (0%)
```

Java, Python, Ruby, Rust, Bash, C, Swift, Kotlin, Objective-C, Terraform and CloudFormation produce the same row shapes (`code-<stack>-tls` / `code-<stack>-runtime`) with the same `info` PQ-use row.

A code report is **source evidence**: it finds pins, defaults and dependencies, not what a running server negotiates. Pair it with `pq-doctor scan` in the runtime/container and `pq-doctor probe` against the real endpoints.

## What it does not do

- It does not execute the scanned stacks or containers, load dependencies, or read `.env` / `.tfvars` secrets.
- It does not inspect vendor, `node_modules`, virtualenv or `target` code or generated caches; upgrade/scan the runtime for those.
- The `code-crypto-inventory` row is static public-key source evidence: it does not resolve which keys are used at runtime and does not grade HMAC (`HS*`) algorithms. Symmetric encryption and key custody are inventoried separately by `code-data-at-rest` and `code-key-custody`, code-signing/notarization commands/config by `code-signing`, server-side client-certificate configuration by `code-mtls`, and OpenSSH algorithm configuration by `code-ssh`, as source/config references only; keystores/PKCS#12/JKS files and signing private keys are never opened, and deployed KMS/HSM key specs, key rotation enforcement, storage encryption, notarization and signed artifact signatures are not verified. For certificate and SSH key files (including code-signing certificates with the code-signing EKU) use `pq-doctor keys`; for live endpoint signatures use `pq-doctor signatures`.
- It covers Laravel's `config/app.php` `cipher` only as a symmetric data-at-rest reference; changing that cipher requires a planned re-encryption/key-rotation migration, not a TLS fix.
- `pq-doctor attest` includes the `code-data-at-rest` and `code-key-custody` inventory as `data-evidence.json` and grades the `symmetric-and-data-at-rest` claim of `pq-doctor-attestation/4` from it; like this command, that evidence is source/config-only and does not verify deployed storage encryption or key custody. `code-signing`, `code-cloud-tls` and `code-cloud-storage` references are not part of `data-evidence.json`.
- `code-cloud-tls` and `code-cloud-storage` are static block-aware config checks for Terraform HCL `.tf`, CloudFormation YAML/JSON templates, Kubernetes YAML and Helm values. Variables and unknown values are ignored; Terraform `.tf.json`, Helm templates (as opposed to `values*.yaml`), Kubernetes JSON manifests and classic ELB listener blocks are not parsed by these block checks, and provider defaults/effects are marked `(inferred)`. They complement, not replace, the runtime cloud inventory and `code-data-at-rest`/`code-key-custody`.
- It does not yet cover Scala or generic proxy/application configs beyond `openssl*.cnf`; more parsers can be added behind the same `code` command.

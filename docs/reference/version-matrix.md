# Version matrix: languages, runtimes and common platforms

!!! info "Measured versions live in the Post-Quantum Index"
    This page is the curated version reference. For measured, dated verdicts with container digests, raw reports and configuration files, see the **[Post-Quantum Index](../pq-index/index.md)**. This page will be generated from the index once its product coverage is complete.

**What “PQ ready” means here:** the transport key exchange offers hybrid ML-KEM by default, for example `X25519MLKEM768` in TLS 1.3, or `mlkem768x25519-sha256` / `sntrup761x25519` in SSH, and the configuration does not remove it. Certificates and signatures are still mostly classical; `pq-doctor code` inventories data-at-rest and key-custody references as source/config evidence, but deployed storage encryption and key custody are not verified. Verify the deployment with `pq-doctor scan`, `pq-doctor probe` or `pq-doctor code`, and grade live certificate/handshake signatures separately with `pq-doctor signatures`; a version number is only a starting point.

!!! warning "There is no blanket “from LTS onward, everything is PQ ready” rule"
    A clean version cutoff would be easy to publish and easy to get wrong:

    - **The first PQ-ready release is often not an LTS or a major version.** It can be a minor/patch (`OpenSSL 3.5`, `Node 22.20+`, `Python 3.14.6+` official builds, `rustls 0.23.27+`) or a non-LTS JDK (`JDK 25.0.5+` or `JDK 27+`; `JDK 26` is not ready).
    - **Many languages do not own their TLS stack.** Python, Ruby, PHP, JavaScript/TypeScript and .NET inherit OpenSSL, Schannel, SecureTransport or BoringSSL from the OS, runtime or browser. The same language version can be PQ ready on one platform and not on another.
    - **Configuration can disable it.** Crypto policies, `Groups`/`ssl_ecdh_curve`/`jdk.tls.namedGroups`, `GODEBUG=tlsmlkem=0`, protocol pins and old cipher lists override version defaults.
    - **“PQ ready” on `scan`/`probe` is about key exchange; signatures and the application are separate checks.** Classical certificates/signatures (read `pq-doctor signatures`, `pq-doctor keys` and `pq-doctor code`), plaintext internal hops, unverified data at rest/key custody and an endpoint that does not offer ML-KEM still leave gaps.

    This page therefore gives an **exact first version plus conditions**, not an open-ended promise about every later release. Status reviewed December 2026; see the [Coverage guide](../concepts/coverage.md) for the per-system reasoning and sources.

## Languages and runtimes

These rows mostly decide **outbound** TLS (calling APIs, databases, queues). Inbound HTTPS is usually terminated by nginx, a load balancer, a CDN or a gateway; check that layer too.

| Technology | What actually decides | First PQ-ready default | Why a major/LTS cutoff is not enough | Check it |
|---|---|---|---|---|
| **JavaScript** | The runtime's TLS stack: Node.js/Electron use bundled OpenSSL; browsers use the browser/OS stack; Deno/Bun vary by build. | Node.js **22.20+ LTS** and **24.x** bundle OpenSSL 3.5+ (current Node lines; check the exact patch). Browser versions depend on browser and OS, not the language. | JavaScript has no TLS version of its own. `node 22.0` is not automatically ready; `process.versions.openssl` and the process flags decide. Electron uses BoringSSL, not Node's OpenSSL. | `node -p process.versions.openssl`; `pq-doctor scan`; `pq-doctor probe` |
| **TypeScript** | What the compiled JavaScript runs on: Node.js, Deno, Bun or a browser. | None of its own. Use the runtime's row. | TypeScript/ECMAScript versions never decide TLS. The same `.ts` code is PQ ready on Node 24 with OpenSSL 3.5 and not on a runtime linked to OpenSSL 3.0. | Check the deployed runtime as JavaScript |
| **Python** | The `ssl` module's OpenSSL (or a library bundling its own TLS, such as `grpcio`'s BoringSSL). | Official **Python 3.14.6+** builds bundle OpenSSL 3.5+ (verify on your build). On Linux, the **system** OpenSSL and distro crypto policy usually decide instead. | Python has no “LTS = PQ” line. pyenv/conda/distro builds can link any OpenSSL; the same 3.12/3.14 can be PQ on one OS and classical on another. `requests`/`httpx`/`aiohttp` inherit this stack but code can still pin protocols/groups. | `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"`; `pq-doctor scan` |
| **Java / Kotlin / Scala** | The JVM's JSSE (or Netty/`tcnative`'s BoringSSL/OpenSSL when used). | **JDK 25.0.5+ or 27+** enables `X25519MLKEM768` (JEP 527; JDK 25 via backport, JDK 27+ by default). | JDK 17, 21 and 26 are **not** PQ ready; JDK 25 is ready from 25.0.5, and JDK 27+ is ready by default. `jdk.tls.namedGroups`, `jdk.tls.disabledAlgorithms`, protocol overrides or a third-party provider ahead of SunJSSE can still remove it. An app bundling its own JRE is judged by that JRE. | `java -version`; `pq-doctor scan` (every JDK and listening JVM); `pq-doctor probe` |
| **Ruby / Rails** | The OpenSSL that `ruby/openssl` was compiled against. | No Ruby-language threshold: needs **OpenSSL 3.5+** (or **LibreSSL 4.3+**) linked by Ruby. | macOS system Ruby uses LibreSSL 3.3, which is not PQ. rbenv/ruby-build/RVM installs can each link a different OpenSSL. Native gems may keep the old library until rebuilt after upgrade. | `ruby -ropenssl -e 'puts OpenSSL::OPENSSL_VERSION'`; `pq-doctor scan` |
| **PHP / Laravel** | The OpenSSL linked by PHP's `curl` and `openssl` extensions. | No PHP-language threshold: needs **OpenSSL 3.5+** (or LibreSSL 4.3+) in the PHP build. | PHP has no group setting of its own. Distro packages, official images and SAPI builds can differ; PHP 8.x on an old base image is classical while the same PHP on Debian 13 is PQ ready. Laravel HTTP/Guzzle inherit PHP's stack, subject to code pins. | `php -r 'echo OPENSSL_VERSION_TEXT;'`; `pq-doctor code .`; `pq-doctor scan` |
| **Go** | Go's own `crypto/tls`. | **Go 1.24+**, when built with Go 1.24+ and the module's `go` directive is 1.24+ (older `go.mod` directives keep old defaults). | `GODEBUG=tlsmlkem=0` turns ML-KEM off; explicit `CurvePreferences`/`MinVersion`/`MaxVersion` can remove it. A Go 1.24+ toolchain building a `go 1.23` module keeps the old default. Binaries carry their own stack, so toolchain at build time matters, not the Go installed on the server. | `go version -m ./binary`; `pq-doctor scan`; `pq-doctor probe` |
| **Rust** | The TLS crate: `rustls` provider, `native-tls` (OS) or `openssl`. | **rustls 0.23.27+ with the `aws-lc-rs` provider** prefers `X25519MLKEM768` by default. `0.23.22-0.23.26` support it at low priority. | The Rust compiler version does not decide. `rustls` with the **ring** provider has no ML-KEM. `native-tls` inherits OpenSSL on Linux, SecureTransport (not PQ) on macOS and Schannel on Windows. Crate features can drop `prefer-post-quantum`. | `cargo tree -e features -i rustls`; `pq-doctor scan`; `pq-doctor probe` |
| **C / C++** | Whichever TLS library you link (`libcurl` inherits its backend). | **OpenSSL 3.5+** or **LibreSSL 4.3+**; BoringSSL/AWS-LC support exists but the application decides whether it is offered. | No compiler or C/C++ standard version decides. Static builds and vendored libraries keep their own old OpenSSL; GnuTLS/wolfSSL support depends on build options and application configuration. | `ldd`/`otool -L`; `pq-doctor scan`; `pq-doctor probe` |
| **.NET / C# / F#** | The OS TLS stack: OpenSSL on Linux, Schannel on Windows, Apple TLS on macOS. | No .NET version threshold. Linux needs **OpenSSL 3.5+**; Windows needs a supported Schannel build with ML-KEM policy enabled. | Same .NET version behaves differently per OS. Windows Schannel has ML-KEM from Windows 11 24H2/25H2 (build 26100.8514) and Server 2025, but it is **off by default**. Apple's stack is not treated as PQ ready. | `pq-doctor scan`; `pq-doctor probe` |
| **Erlang / OTP** | OTP's `ssl` application and its TLS library/options. | OTP **28.3+** supports the hybrid groups; OTP **29** makes `x25519mlkem768` the most preferred default group in `ssl` (verify your app's options). | Applications can pass their own `versions`/`eccs`/group options and remove it; some products (RabbitMQ) add their own `supported_groups` setting. | Application TLS config; `pq-doctor probe` |
| **Swift / Objective-C** | Apple's system TLS (OS version) on Apple platforms; SwiftNIO/OpenSSL on Linux/server. | No Swift/Objective-C version threshold. Linux/server needs **OpenSSL 3.5+** or a current TLS provider; Apple system TLS is not documented as PQ ready. | The same app behaves differently on macOS, iOS and Linux. Framework dependencies can bring their own BoringSSL/OpenSSL. | `pq-doctor scan`; `pq-doctor probe` |
| **Bash / curl / wget** | The TLS library linked by the CLI binary. | **OpenSSL 3.5+** or **LibreSSL 4.3+** linked to that binary. | macOS's system curl links LibreSSL 3.3 (not PQ); Homebrew curl can use its own OpenSSL. Shell script code can also pin TLS versions or groups in curl/wget flags. | `curl -V`; `pq-doctor scan`; `pq-doctor code .` |

## TLS libraries

| Library | First PQ-ready default | Conditions and pitfalls |
|---|---|---|
| **OpenSSL** | **3.5+** | Remove/avoid `Groups` that omit ML-KEM, `MaxProtocol` below TLS 1.3, old `OPENSSL_CONF` and `CipherString` pins. On RHEL 9.7+/Alma/Rocky/Oracle 9.7+ and Amazon Linux 2023, OpenSSL 3.5 is present but the **DEFAULT crypto policy removes ML-KEM**: `update-crypto-policies --set DEFAULT:PQ` |
| **LibreSSL** | **4.3+** | macOS ships LibreSSL 3.3 (not PQ); OpenBSD 8.0 ships 4.4 |
| **BoringSSL / AWS-LC** | Implements `X25519MLKEM768` | The application decides whether it is enabled/offered; Chrome and Envoy builds do. A dependency using BoringSSL is not automatically PQ ready. |
| **rustls** | **0.23.27+ with `aws-lc-rs`** | The `ring` provider has no ML-KEM; `0.23.22-0.23.26` offer it at low priority; feature disabling can remove `prefer-post-quantum` |
| **Schannel (Windows)** | Windows 11 24H2/25H2 (build 26100.8514) and Server 2025 | ML-KEM is off by default and requires the curve policy/enablement; see [Windows Schannel](findings.md#schannel) |
| **Apple SecureTransport / mbedTLS** | Not PQ ready | Treat as classical unless you have tested a specific build that offers ML-KEM |
| **GnuTLS / wolfSSL** | Recent builds can support ML-KEM | Not on by default everywhere and often require build flags or explicit priority/group configuration |

## Platforms and common services

| Technology | First PQ-ready default | Conditions and pitfalls |
|---|---|---|
| **Ubuntu** | **26.04+** | 24.04 and earlier ship OpenSSL 3.0, not PQ |
| **Debian** | **13 (trixie)+** | Debian 12 ships OpenSSL 3.0 |
| **RHEL / AlmaLinux / Rocky / Oracle Linux** | **10+** (and 9.7+ only after `DEFAULT:PQ`) | EL9 ships OpenSSL 3.5 but its default crypto policy removes ML-KEM; EL8 and earlier have no ML-KEM |
| **SLES / openSUSE Leap** | **16+ / Leap 16+** | Leap/SLES 15 and earlier ship OpenSSL 3.1 |
| **Amazon Linux** | **2023** after the OpenSSL 3.5 update, **with** `DEFAULT:PQ` | AL2 is end-of-support and has no ML-KEM; AL2023's default crypto policy removes it |
| **FreeBSD / OpenBSD** | FreeBSD **15+**; OpenBSD **8.0+** (LibreSSL 4.4) | FreeBSD 14's base OpenSSL 3.0 has no ML-KEM |
| **Kubernetes** | **1.33+** (built with Go 1.24+) | Ingress/ingress-nginx TLS depends on its linked OpenSSL; cloud load balancer policies still need checking |
| **Istio** | **1.27+ with `COMPLIANCE_POLICY=pqc`** | Gateways/egress also need `ecdhCurves`; sidecar mTLS is not visible to an external probe |
| **Linkerd** | **2.19+ (edge-25.10.7+)** | Earlier 2.x uses classical groups |
| **Consul** | **2.1+** with `X25519MLKEM768` in mesh `ECDHCurves` | Built-in HTTPS/gRPC use Go defaults unless configured separately |
| **NATS** | **2.12+** | 2.11 and earlier set a classical curve list even when built with Go 1.24+ |
| **RabbitMQ** | OTP **29** default, with RabbitMQ **4.3.7+** able to restrict groups | Older OTP/app options can keep it classical; check Erlang/OTP below |
| **OpenSSH** | **8.9** offers `sntrup761x25519` after its ECDH methods, so its server uses it with a newer client and its client does not ([release notes](https://www.openssh.com/txt/release-8.9)); **9.0+** offers it first (counted PQ ready by pq-doctor); **9.9+** offers ML-KEM; **10.0+** makes ML-KEM default | Check `KexAlgorithms` in `sshd_config`/client config: an explicit list can remove PQ algorithms |
| **PostgreSQL** | **18+** with `ssl_groups` including `X25519MLKEM768` on OpenSSL 3.5+ | PostgreSQL 17 on OpenSSL 3.5 was tested classical: it only sets one curve; PG 18's default list may not include ML-KEM, so configure it |
| **MySQL** | **26.7+** on OpenSSL 3.5+ | MySQL 8.4 on OpenSSL 3.5 is still classical and has no group setting; use `tls_kex`/`force_pqc` |
| **MariaDB** | Linked **OpenSSL 3.5+** | Official Docker images use OpenSSL 3.0 unless changed |
| **Redis / Valkey** | Linked **OpenSSL 3.5+** and TLS enabled (`tls-port`) | Most deployments are plaintext on 6379; managed Redis must be probed |
| **MongoDB** | `mongod` on **OpenSSL 3.5+**; drivers follow their runtime's stack | Atlas endpoints must be probed; Java/Python/Node driver readiness follows the runtime rows above |
| **SQL Server** | **2025+** with TLS 1.3 and an OS library that offers ML-KEM | SQL Server 2022 on Linux was tested classical (OpenSSL 3.0, TLS 1.2 via TDS 7.x); TDS 8.0 strict encryption is required for TLS 1.3 |
| **Elasticsearch / OpenSearch, Kafka, Cassandra, Neo4j** | The **JDK** they run on: **JDK 25.0.5+ or 27+** | A bundled JRE decides; Kafka clients also depend on librdkafka/OpenSSL or their Go/Java runtime |
| **ClickHouse, Qdrant, Meilisearch, Typesense** | Not PQ ready on their own in current versions | They pin classical groups or bundle ring/OpenSSL 3.0; put a PQ reverse proxy in front or verify a newer build |

## Verify your deployment

```bash
pq-doctor probe https://api.example.com postgres://db.internal:5432
pq-doctor scan                       # this host, listening services and outbound clients
pq-doctor code .                     # source/deployment config pins (Dockerfile, Compose, K8s, nginx, ...)
pq-doctor image app:tag              # a container image's runtimes and libraries
pq-doctor app app.apk|ipa            # a mobile app's shipped TLS stacks
```

`pq-doctor code` reports the language/runtime versions a project asks for, but cannot prove what the deployed process negotiates. Pair it with `probe` or `scan` evidence. For deeper reasoning, sources and the full list of database, broker, telephony, Kubernetes and container behaviours, see the [Coverage guide](../concepts/coverage.md).

## Sources and maintenance

Primary references: [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes), [JEP 527](https://openjdk.org/jeps/527), [Go `crypto/tls` defaults](https://go.dev/src/crypto/tls/common.go), [rustls defaults](https://docs.rs/crate/rustls/latest/source/src/manual/defaults.rs), [OpenSSH PQ](https://www.openssh.com/pq.html), [LibreSSL 4.3 notes](https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-4.3.0-relnotes.txt), [Kubernetes and PQC](https://kubernetes.io/blog/2025/07/18/pqc-in-k8s/), [Erlang/OTP 28.3](https://www.erlang.org/news/182). Reviewed December 2026. If a version line changes its bundled TLS library or defaults, update this page with a source link and the date.

# Coverage guide: is *this* post-quantum?

**The short version:** almost every question here comes down to one thing. *Which TLS (or SSH, or VPN) library does this component use, which version, and does its configuration pin classical groups?* Application code, frameworks and HTTP versions rarely matter. The library underneath does. For the quick per-language and per-platform thresholds, see the [Version matrix](../reference/version-matrix.md).

| If it uses... | It's PQ by default when... |
|---|---|
| OpenSSL | **3.5 or newer**, and nothing pins `groups`/`curves` (`openssl.cnf` `Groups`/`MaxProtocol`, `OPENSSL_CONF`). Ubuntu 26.04, Debian 13, RHEL 10, SLES/openSUSE Leap 16, FreeBSD 15, and the rolling Tumbleweed, Arch and Wolfi ship it; Ubuntu 24.04, Debian 12, Amazon Linux 2, SLES/Leap 15 and FreeBSD 14 don't. **EL9 (Rocky, Alma, RHEL, Oracle 9.7+) and Amazon Linux 2023 ([3.5 since 2023.10.20260330](https://docs.aws.amazon.com/linux/al2023/release-notes/relnotes-2023.10.20260330.html)) ship 3.5 but their DEFAULT crypto policy removes ML-KEM:** run `update-crypto-policies --set DEFAULT:PQ`. Per-distro table: [Linux servers](../platforms/linux.md#your-distro-decides-most-of-it). |
| Go `crypto/tls` | Built with **Go 1.24+** |
| Java JSSE | **JDK 25.0.5+ or 27+** (JEP 527), and nothing removes the group: no `jdk.tls.namedGroups`, `jdk.tls.disabledAlgorithms` or protocol override, and no third-party provider ahead of SunJSSE |
| Rust rustls | Uses the **aws-lc-rs** provider, **0.23.27+** (it prefers `X25519MLKEM768`; 0.23.22 to 0.23.26 support it at low priority). The `ring` provider has no ML-KEM. |
| BoringSSL / AWS-LC | Both implement `X25519MLKEM768`. Whether it's offered depends on the application (Chrome and Envoy builds do). |
| Erlang/OTP `ssl` | **OTP 28.3+** supports the hybrid groups. Whether they're on by default depends on the application's `ssl` options (verify). |
| GnuTLS, wolfSSL | Support exists in recent versions (GnuTLS 3.8.8-3.8.10+, depending on the build; wolfSSL built with `--enable-mlkem`), but not by default everywhere |
| LibreSSL | **4.3 or newer** ([4.3.0 release notes](https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-4.3.0-relnotes.txt); libssl offers `X25519MLKEM768` first by default). OpenBSD 8.0 ships 4.4; macOS ships 3.3, which has none. See [FreeBSD and OpenBSD](../platforms/bsd.md#openbsd). |
| macOS SecureTransport, mbedTLS | Treat as **not PQ ready** unless proven otherwise |
| OpenSSH | **8.9** offers sntrup761 after its ECDH methods ([release notes](https://www.openssh.com/txt/release-8.9)), **9.0+** offers it first, **9.9+** offers ML-KEM, and 10.0 makes ML-KEM the default |
| WireGuard (incl. Tailscale, Cilium/Calico encryption) | **Not PQ**, unless a pre-shared key is distributed over a PQ channel |

So the method is the same everywhere: **find the library, check the version and config, then probe to confirm.** Status notes below are as of December 2026. "(verify)" marks things I couldn't confirm from a primary source.

**Legend for the "pq-doctor" column:** **host** means the host audit checks it automatically, **probe** means `pq-doctor probe` can test it, **k8s** means `pq-doctor k8s` discovers it, and **n/a** means not checked yet.

---

## Languages and runtimes

These matter mostly for **outbound** calls: your app talking to payment gateways, APIs, databases and queues. Inbound HTTPS is usually terminated by nginx, a CDN or a load balancer, so check that layer instead.

| Runtime | What decides PQ | Notes | pq-doctor |
|---|---|---|---|
| **PHP / Laravel** | The OpenSSL that PHP's `curl` and `openssl` extensions link. Guzzle, the Laravel HTTP client and `file_get_contents('https://…')` all inherit it. | PHP has no group setting of its own. Upgrade the OS (or the PHP build) to OpenSSL 3.5. | host (live), probe |
| **Ruby / Rails** | The OpenSSL `ruby/openssl` was compiled against. `Net::HTTP`, Faraday, HTTParty, ActionMailer SMTP and Puma's TLS all inherit it. | macOS system Ruby uses LibreSSL, which is not PQ. Rebuild Ruby (rbenv, ruby-build) after upgrading OpenSSL: gems with C extensions keep the old library until rebuilt. ruby/openssl has added ML-KEM/ML-DSA APIs ([ruby#22068](https://redmine.ruby-lang.org/issues/22068)). | host (live), probe |
| **Python** | The `ssl` module's OpenSSL. Official 3.14.6+ builds bundle OpenSSL 3.5. On Linux it's the system libssl **and** the system crypto policy. | `requests`, `httpx` and `aiohttp` all use `ssl`. `grpcio` bundles its own BoringSSL. | host (live), probe |
| **Node.js** | The bundled OpenSSL. Node 22.20+ LTS and 24.x bundle 3.5, so they're PQ by default. | Check `process.versions.openssl`. Electron apps use BoringSSL. | host (live), probe |
| **Go** | Go 1.24+: `X25519MLKEM768` is the first default curve preference. | Binaries carry their own TLS stack, so the Go *version a binary was built with* is what matters. `GODEBUG=tlsmlkem=0` turns it off, and so does a `go.mod` that says `go 1.23` or older (Go keeps that release's defaults). | host (Go CLIs, listening services), probe |
| **Rust** | rustls + aws-lc-rs: PQ, and preferred by default from 0.23.27. rustls + ring: not PQ. `native-tls`: whatever the OS library is (OpenSSL on Linux; SecureTransport on macOS, which is not PQ; Schannel on Windows). | Check `cargo tree -e features -i rustls`: a crate that sets `default-features = false` on rustls can drop `prefer-post-quantum` before 0.23.48. | host (listening services, *inferred* from the binary), probe |
| **Java / Kotlin / Scala** | JDK 25.0.5+ or 27+ (JDK 26 is not ready). JDK 17, 21 and 26 aren't PQ in JSSE by default; JDK 25 is ready from 25.0.5. Bouncy Castle JSSE can add it. | Netty with `netty-tcnative` uses BoringSSL/OpenSSL, not JSSE. Kafka, Elasticsearch, Tomcat and any Spring, Scala or Kotlin service run on the JDK they're started with; an app that bundles a JRE is judged by that runtime, not the `java` on PATH. | host (every runtime, including bundled `jre`/`jbr`; listening services read the JVM's own JDK, `release`/`java.security`, command line and environment), probe |
| **C / C++** | Whichever library you link: see the table above. libcurl inherits its backend. | Static builds and vendored copies keep their own old OpenSSL. Check with `ldd` and `strings`. | host (listening services: the OpenSSL a process loaded, or the version text of an embedded one), probe |
| **.NET** | Uses the OS library: OpenSSL on Linux, Schannel on Windows, Apple's stack on macOS. | On Linux, same rule as OpenSSL. On Windows, Schannel has ML-KEM from Windows 11 24H2/25H2 (build 26100.8514) and Server 2025, but it's off by default: see [Windows Schannel](../reference/findings.md#schannel). | probe |

## Web protocols

| Protocol | What decides PQ | pq-doctor |
|---|---|---|
| **HTTP/1.1, HTTP/2** | Neither: both ride on TLS. HTTP/2 over TLS (`h2`) is exactly as PQ as the TLS handshake. **`h2c`** (cleartext HTTP/2, common inside clusters and for gRPC) has no encryption at all. | probe, k8s |
| **HTTP/3 / QUIC** | QUIC carries a TLS 1.3 handshake, so the same groups apply. Chrome and Cloudflare negotiate `X25519MLKEM768` over QUIC; quic-go inherits Go's defaults. | `probe quic://host` (active Initial handshake), `pcap` (captured Initial handshakes) |
| **gRPC** | grpc-go: Go 1.24+ is PQ. grpc-java: JSSE or netty-tcnative. grpc C-core (Python, Ruby, C++): bundled BoringSSL (verify the default groups). Plaintext gRPC (`insecure`) is common internally. | probe, k8s (`grpcs`) |
| **WebSockets** | `wss://` is TLS, so it's exactly as PQ as HTTPS on that endpoint. `ws://` is plaintext. | probe (as `https://`) |
| **SMTP** | STARTTLS on 25/587, implicit TLS on 465, both using the MTA's library (Postfix and Exim use OpenSSL). Between MTAs, TLS is opportunistic and both sides must support PQ. | host, probe (`smtp://`) |

## Databases and search

| System | What decides PQ | Status / notes | pq-doctor |
|---|---|---|---|
| **PostgreSQL** | Server needs **18+** with `ssl_groups` including `X25519MLKEM768`, on OpenSSL 3.5+. Before 18, only one curve can be set (`ssl_ecdh_curve`). | **PG 17 on OpenSSL 3.5 is still classical**: verified in our e2e test. Some distros backport multi-group support (e.g. AlmaLinux PG16). PG 18's default `ssl_groups` may not include ML-KEM, so set it. Clients (libpq) need OpenSSL 3.5. | host, probe (`postgres://`), k8s |
| **MySQL** | 26.7+ built on OpenSSL 3.5. `force_pqc` rejects non-PQ sessions. `tls_kex` sets the groups. Applies to the client channel, admin interface and replication. | **MySQL 8.4 on OpenSSL 3.5 is still classical** (8.4.13 picks secp256r1); it has no group setting. [MySQL docs](https://dev.mysql.com/doc/refman/en/post-quantum-crytpography-ssl.html) | host, probe (`mysql://`), k8s |
| **MariaDB** | Negotiates ML-KEM automatically when linked against OpenSSL 3.5+. | [MariaDB docs](https://mariadb.com/docs/server/security/encryption/data-in-transit-encryption/post-quantum-cryptography-in-mariadb-tls). The official Docker images use OpenSSL 3.0, so they're classical. | host, probe (`mysql://`), k8s |
| **Redis / Valkey** | TLS is opt-in (`tls-port`) and uses the OpenSSL it was built with. Most deployments are plaintext on 6379. | Managed Redis: probe the endpoint. | host, probe (`redis://`), k8s |
| **MongoDB** | `mongod` uses the system OpenSSL on Linux. Drivers use their runtime's stack: the Go driver is PQ on Go 1.24+, Node and Python follow their OpenSSL, Java needs JDK 25.0.5+ or 27+. | Atlas: probe your cluster host. | probe (`mongodb://`), k8s |
| **Elasticsearch / OpenSearch** | Java: the **bundled JDK** decides. JDK 25.0.5+ or 27+ is needed for PQ by default. | Check `GET /` for the JDK version, or configure `ssl.supported_groups` (verify). | probe, k8s |
| **Meilisearch** | Built-in TLS uses rustls with the **ring** provider, which has no ML-KEM. It's usually run behind a reverse proxy, which then decides. | | probe (`meilisearch://`), k8s |
| **SQL Server** | TLS 1.3 is needed for PQ, and SQL Server only does it with **TDS 8.0 strict encryption** (2022+). Classic TDS 7.x encryption (TLS inside `PRELOGIN`) stops at TLS 1.2. Then the OS library: Schannel on Windows, the system OpenSSL (3.5+) on Linux. | **SQL Server 2022 on Linux is classical**: tested 2022 CU27 (OpenSSL 3.0.2) gives X25519 over TLS 1.2, and `mssql-conf` rejects TLS 1.3. Microsoft documents TLS 1.3 on by default from SQL Server 2025. [TDS 8.0](https://learn.microsoft.com/en-us/sql/relational-databases/security/networking/tds-8) | host, probe (`mssql://`), k8s |
| **Oracle** | TCPS (TLS, conventionally 2484): Oracle's own TLS stack for your release (verify ML-KEM support with Oracle). **Native network encryption on 1521 is not TLS** and uses classical Diffie-Hellman. | pq-doctor checks TCPS only. [Oracle NNE](https://docs.oracle.com/en/database/oracle/oracle-database/19/dbseg/configuring-network-data-encryption-and-integrity.html) | host, probe (`oracle://`), k8s |
| **CockroachDB** | Go, no curve list of its own: Go 1.24+ builds are PQ. PostgreSQL protocol on 26257. | Tested: v26.4.2 (Go 1.26) negotiates X25519MLKEM768; `--insecure` is plaintext. | host, probe (`cockroach://`), k8s |
| **YugabyteDB (YSQL)** | PostgreSQL fork on OpenSSL, port 5433. Same group-setting limits as the PostgreSQL version it's based on (verify). | 5433 is also a second Debian PostgreSQL cluster and Vertica: a bare `:5433` is probed as PostgreSQL. | probe (`yugabyte://`), k8s |
| **Cassandra / ScyllaDB** | Cassandra: JSSE, so JDK 25.0.5+ or 27+. ScyllaDB is C++ (check its TLS library). | Port 9142 is deprecated in Cassandra 5.0 and removed in 6.0; TLS then shares 9042, which pq-doctor doesn't map by number. | probe (`cassandra://`), k8s |
| **ClickHouse** | OpenSSL (a fork, 3.5 on master), but its Poco TLS layer sets a single ECDH curve, prime256v1 by default. | So it's classical even on OpenSSL 3.5 (from source; not tested). HTTPS on 8443 is a shared port: use a scheme or port name. | probe (`clickhouse://`), k8s |
| **Neo4j** | JSSE by default (netty-tcnative is opt-in): JDK 25.0.5+ or 27+. | | probe (`neo4j://`), k8s |
| **CouchDB** | Erlang/OTP `ssl` (see RabbitMQ). | | probe (`couchdb://`), k8s |
| **Memcached** | OpenSSL, when built with TLS (`-Z`). Same port as plaintext. | | probe (`memcached://`), k8s |
| **Qdrant** | rustls with the **ring** provider, which has no ML-KEM. | Tested: classical (X25519). Use a PQ reverse proxy. | probe (`qdrant://`), k8s |
| **Weaviate** | gRPC TLS: Go defaults (1.24+). Its built-in REST TLS pins P-256 (from source); the docs use a reverse proxy. | 8080 and 50051 are shared ports: scheme or port name only. | probe (`weaviate://`), k8s (name) |
| **Milvus** | Go (1.24+ builds), `tlsMode` in milvus.yaml. | | probe (`milvus://`), k8s |
| **Chroma** | No built-in TLS in 1.x: a reverse proxy decides. | 8000 is shared: scheme or port name only. | probe (`chroma://`), k8s (name) |
| **Typesense** | Bundles OpenSSL 3.0 (no ML-KEM). | Use a PQ reverse proxy. | probe (`typesense://`), k8s |

## Secrets and coordination

| System | What decides PQ | pq-doctor |
|---|---|---|
| **HashiCorp Vault** | Go. Vault 1.19.4+/1.20+ uses X25519MLKEM768 for TLS 1.3 when the client offers it ([Vault tcp listener](https://developer.hashicorp.com/vault/docs/configuration/listener/tcp)). Tested: Vault 2.2.2, PQ. | host, probe (`vault://`), k8s (name: 8200 is shared with Elastic APM Server) |
| **etcd** | Go, no curve list of its own: Go 1.24+ builds are PQ. Tested: v3.6.0 (built with Go 1.23) is classical. | host, probe (`etcd://`), k8s (2379/2380) |

## Observability

| System | What decides PQ | pq-doctor |
|---|---|---|
| **Grafana** | Go: PQ when built with Go 1.24+, both for the UI (if it terminates TLS) and for its data-source connections. | probe, k8s |
| **Kibana** | Node.js: PQ on Node 22.20+/24. | probe, k8s |
| **Logstash / Elasticsearch** | Bundled JDK (see above) | probe, k8s |
| **Beats, Elastic Agent, Fluent Bit, Vector** | Beats and Agent are Go (Go 1.24+). Fluent Bit uses OpenSSL. Vector is Rust (check its TLS provider). | probe |
| **OpenTelemetry** | The Collector is Go (Go 1.24+). SDK exporters use their language's stack (Java needs JDK 25.0.5+ or 27+; Python gRPC uses BoringSSL). OTLP on 4317/4318 is often plaintext inside clusters. | probe, k8s |
| **Datadog, Observe, other SaaS** | Two legs: the **agent** (Datadog's Agent is Go) and the vendor's **intake endpoint**, which you can't change but can probe. | `pq-doctor probe <intake host>` |

## Messaging and pub/sub

| System | What decides PQ | pq-doctor |
|---|---|---|
| **Kafka** | Brokers use JSSE (JDK 25.0.5+ or 27+) or OpenSSL via a provider. librdkafka clients (Python, Go-confluent, PHP) use OpenSSL. The franz-go and sarama clients use Go crypto/tls. | host, probe (`kafka://`), k8s (9093) |
| **RabbitMQ** | Erlang/OTP `ssl`: OTP 28.3+ supports the hybrid groups ([OTP 28.3](https://www.erlang.org/news/182)), and OTP 29 makes x25519mlkem768 the most preferred default group ([ssl notes](https://github.com/erlang/otp/blob/master/lib/ssl/doc/notes.md)). RabbitMQ 4.3.7+ can restrict them with `ssl_options.supported_groups`. Tested: RabbitMQ 4.4.1 on OTP 29 negotiates X25519MLKEM768. | host, probe (`amqps://`), k8s (5671) |
| **NATS** | nats-server sets its own curve list: up to 2.11 it's classical only, even on Go 1.24+ (tested: 2.10.29, X25519); 2.12+ puts X25519MLKEM768 first (tested: 2.15.3). TLS starts after a plaintext `INFO` line, or first with `handshake_first`. Go clients: Go 1.24+. | host, probe (`nats://`), k8s |
| **MQTT** | Broker's library: Mosquitto uses OpenSSL, EMQX uses Erlang/OTP. | probe (`mqtts://`), k8s (8883) |
| **Cloud pub/sub** (SNS/SQS, Google Pub/Sub, Azure Service Bus) | The provider's endpoint, and the SDK's TLS stack (e.g. the AWS SDKs follow the OS or runtime library). | `pq-doctor probe <endpoint>` |
| **WebSockets / SSE** | See web protocols | probe |

## Telephony: SIP, PBX, CCaaS

Telephony has **two separate channels**, and both matter:

| Channel | What decides PQ | Status / notes | pq-doctor |
|---|---|---|---|
| **SIP signalling over TLS** (SIPS, port 5061) | The PBX or proxy's TLS library: Asterisk, FreeSWITCH and Kamailio link OpenSSL; check its version and the `tls` cipher/group settings. | Every **hop** needs it: phone → PBX → SBC → trunk provider. Plain SIP on 5060 (UDP/TCP) has no encryption. | host (Asterisk, FreeSWITCH, Kamailio configs), probe (`sips://`), k8s (5061) |
| **Media with SDES-SRTP** | SRTP keys are sent **inside the SIP message (SDP)**. Media is only as PQ as the SIP-TLS hops that carried the keys. | So PQ SIP-TLS end to end is what protects the audio. | host (`media_encryption`, `rtp_secure_media`) |
| **Media with DTLS-SRTP** (WebRTC, softphones) | A DTLS handshake between endpoints. Hybrid ML-KEM needs DTLS 1.3 (the IETF groups are marked DTLS-OK). | Browser and SBC support for PQ DTLS is not established yet (verify): treat WebRTC media as classical. | host (reported as classical); signalling via `wss://`, TURN via `turns://` |
| **ZRTP** | Classical Diffie-Hellman | Not PQ | n/a |
| **STIR/SHAKEN** | ES256 signatures (authentication) | Classical, and out of scope for harvest-now-decrypt-later | n/a |
| **CCaaS integrations** (Twilio, Vonage, Genesys, Five9, Amazon Connect, …) | Three legs: **your outbound API calls** (your runtime + their edge), **their webhooks into you** (your edge), and **media streams** (often `wss://` to your server, so your edge). | Probe their API hosts, and audit your own edge. | probe, host |

## Consumer messaging platforms

There are two unrelated questions:

1. **Your integration's transport.** The WhatsApp Business / Cloud API, the Telegram Bot API, Viber's and Messenger's APIs are ordinary HTTPS. Their PQ status is the TLS on their edge, plus your outbound runtime: `pq-doctor probe graph.facebook.com api.telegram.org`, and the host audit for your side.
2. **End-to-end encryption between users**, which you don't control:
   - **Signal:** PQXDH since 2023, plus a post-quantum ratchet.
   - **Apple iMessage:** PQ3 since 2024.
   - **WhatsApp:** PQ work has been reported as in progress, but I found no primary confirmation (verify).
   - **Telegram (MTProto), Viber, Messenger:** I found no announced PQ key exchange (verify).

   For your compliance purposes, business messages through these platforms are typically **decrypted at the platform's API edge** anyway, so leg 1 is the one you own.

## Kubernetes

| Path | What decides PQ | pq-doctor |
|---|---|---|
| API server, kubelet, etcd, controller traffic | Go. Kubernetes 1.33+ is built with Go 1.24+, so it's PQ by default ([Kubernetes blog](https://kubernetes.io/blog/2025/07/18/pqc-in-k8s/)). OpenShift 4.20 documents hybrid ML-KEM for internal TLS. | k8s |
| Pod to pod, plaintext | Nothing encrypts it unless a mesh or CNI does | k8s footer ("skipped") |
| **Istio** | Mesh mTLS: `COMPLIANCE_POLICY=pqc` on istiod (and ztunnel), Istio 1.27+ ([change notes](https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/)). Gateways and egress: also `meshConfig.tlsDefaults.ecdhCurves` ([Red Hat OSSM 3.3](https://docs.redhat.com/en/documentation/red_hat_openshift_service_mesh/3.3/html/installing/ossm-pqc-install)), which mesh-internal mTLS doesn't follow. | mesh (sidecar traffic isn't visible to a probe) |
| **Consul** | Mesh TLS: Consul 2.1+ with `X25519MLKEM768` in the mesh's `ECDHCurves`, and an Envoy build that has it ([HashiCorp](https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum)). Its own HTTPS (8501, off by default) and gRPC TLS (8503) use Go defaults unless a curve list is configured. | mesh; probe (`consul://`), k8s (8501/8503) |
| **Linkerd** | ML-KEM-768 by default between meshed pods from 2.19 (edge-25.10.7), when the proxy moved to aws-lc ([Linkerd 2.19](https://linkerd.io/2025/10/31/announcing-linkerd-2.19/)) | mesh |
| **CNI encryption** | Cilium/Calico WireGuard is not PQ. IPsec depends on the IKE configuration. | n/a |
| **Ingress** | ingress-nginx: its OpenSSL version and the `ssl-ecdh-curve` ConfigMap key. Traefik: Go. Envoy Gateway: BoringSSL. Cloud LBs: the TLS policy you choose. | k8s (Ingress hosts), probe |

## Docker and Swarm

| Path | What decides PQ | pq-doctor |
|---|---|---|
| Docker Engine API over TCP (2376) | Go (Go 1.24+ builds) | probe |
| Registry pulls and pushes | The registry's edge, and the Docker or containerd client (Go) | probe the registry host |
| Container to container on a bridge network | Plaintext: there's no encryption | `docker run --network <net> ghcr.io/fakiolinho/pq-doctor probe ...` shows which services offer TLS |
| **Swarm control plane** (2377, mTLS) | Go: PQ with Go 1.24+ builds of dockerd | probe, k8s port list |
| Swarm services' published ports | The service's own TLS stack, reached through the routing mesh | swarm |
| **Swarm overlay data** | **Plaintext by default.** With `--opt encrypted`, IPsec ESP is used with AES-GCM keys distributed by the managers over the control plane, so it's as PQ as 2377. | n/a |
| Swarm gossip (7946) | Symmetric-key encryption (memberlist), which is not a key exchange | n/a |
| Inside each container | Each image's own OpenSSL, PHP, Node, ... | `pq-doctor docker` from the host (see [Docker](../guides/docker.md)) |

## VPNs and tunnels

| Tunnel | What decides PQ | pq-doctor |
|---|---|---|
| **Tailscale** | WireGuard data plane: not PQ (no PSK yet, per [Tailscale](https://tailscale.com/docs/concepts/post-quantum-cryptography)). Control plane: TLS. | host (partly ready) |
| **WireGuard** | Not PQ, unless you distribute a pre-shared key over a PQ channel (e.g. Rosenpass) | host (`wg`, `/etc/wireguard`) |
| **Cloudflare Tunnel** | PQ key agreement to Cloudflare by default; authentication is classical | host |
| **OpenVPN** | OpenVPN 2.6+ on OpenSSL 3.5 can use hybrid groups (`tls-groups`); Access Server documents it | probe (TLS port) |
| **IPsec / IKEv2** | RFC 9370 additional key exchanges plus ML-KEM: depends on the vendor (strongSwan 6.0+, Libreswan 5.4+) | `probe ike://`; host (strongSwan, Libreswan configs) |

---

## Sources

- OpenSSL 3.5 release notes: <https://openssl-library.org/news/openssl-3.5-notes>
- OpenSSH post-quantum: <https://www.openssh.com/pq.html>
- JEP 527 (JDK 27): <https://openjdk.org/jeps/527>
- Go `crypto/tls` defaults: <https://go.dev/src/crypto/tls/common.go>
- rustls defaults: <https://docs.rs/crate/rustls/latest/source/src/manual/defaults.rs>
- Cloudflare PQ support matrix: <https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/>
- AWS SDK PQ-TLS details (Node, Python, PHP): <https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html>
- RFC 10024, hybrid ML-KEM for TLS 1.3: <https://www.rfc-editor.org/rfc/rfc10024>
- RFC 10042, PQ SSH: <https://www.rfc-editor.org/rfc/rfc10042.html>
- Kubernetes and PQC: <https://kubernetes.io/blog/2025/07/18/pqc-in-k8s/>
- Erlang/OTP 28.3: <https://www.erlang.org/news/182>

Found something wrong or out of date? This page changes as the ecosystem moves. Please [open an issue](https://github.com/fakiolinho/pq-doctor/issues) with a link.

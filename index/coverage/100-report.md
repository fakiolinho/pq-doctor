# Coverage of the 100 products

Source workbook: `Post-Quantum Index the 100 products.xlsx` (sheet `The 100`).
List status: **working**; not frozen while source verification is open.

Counts: measured **54**, defined not measured **8**, new **38**. New-product definitions started: **9** of **38** (unpublished, no results yet).

Evidence rule: measured rows are the existing 30 Dec 2026 snapshot rows (methodology v1, mapped to profile checks); defined mobile rows have no published result yet; new products have **no verdict** and are marked `not_tested` until measured with the v2 B1-B12 evidence and all eleven profile checks.

Rows whose workbook popularity evidence is marked `To verify`: **37**.

| # | Product | Category | List status | Product id | Definition | Expected / measured TLS stack | Measured cases | Source check |
|---:|---|---|---|---|---|---|---:|---|
| 1 | Python | Language runtime | measured | `python` | measured | OpenSSL, from the base image | 16 | checked |
| 2 | Node.js | Language runtime | measured | `node` | measured | OpenSSL, bundled with the runtime | 12 | checked |
| 3 | Java (OpenJDK) | Language runtime | measured | `java` | measured | SunJSSE | 5 | checked |
| 4 | Go | Language runtime | measured | `go` | measured | Go crypto/tls | 10 | checked |
| 5 | PHP | Language runtime | measured | `php` | measured | OpenSSL, from the base image | 14 | checked |
| 6 | Ruby | Language runtime | measured | `ruby` | measured | OpenSSL, from the base image | 10 | checked |
| 7 | .NET | Language runtime | measured | `dotnet` | measured | OpenSSL on Linux | 4 | checked |
| 8 | Perl | Language runtime | measured | `perl` | measured | OpenSSL | 5 | checked |
| 9 | Elixir | Language runtime | measured | `elixir` | measured | Erlang ssl on OpenSSL | 5 | checked |
| 10 | Erlang/OTP | Language runtime | measured | `erlang` | measured | Erlang ssl on OpenSSL | 4 | checked |
| 11 | Dart | Language runtime | measured | `dart` | measured | Dart SDK TLS (BoringSSL) | 3 | checked |
| 12 | Deno | Language runtime | measured | `deno` | measured | rustls | 7 | checked |
| 13 | Bun | Language runtime | measured | `bun` | measured | BoringSSL | 3 | checked |
| 14 | curl | HTTP client | measured | `curl` | measured | OpenSSL (12 builds measured) | 12 | open |
| 15 | nginx | Web server or proxy | measured | `nginx` | measured | OpenSSL | 10 | checked |
| 16 | Apache httpd | Web server or proxy | measured | `apache-httpd` | measured | OpenSSL | 6 | checked |
| 17 | HAProxy | Web server or proxy | measured | `haproxy` | measured | OpenSSL | 18 | checked |
| 18 | Caddy | Web server or proxy | measured | `caddy` | measured | Go crypto/tls | 3 | checked |
| 19 | Envoy | Web server or proxy | measured | `envoy` | measured | BoringSSL | 4 | checked |
| 20 | Traefik | Web server or proxy | measured | `traefik` | measured | Go crypto/tls | 6 | checked |
| 21 | PostgreSQL | Database | measured | `postgresql` | measured | OpenSSL | 14 | checked |
| 22 | MySQL | Database | measured | `mysql` | measured | OpenSSL | 4 | checked |
| 23 | MariaDB | Database | measured | `mariadb` | measured | OpenSSL | 7 | checked |
| 24 | MongoDB | Database | measured | `mongodb` | measured | OpenSSL | 5 | checked |
| 25 | Redis | Database | measured | `redis` | measured | OpenSSL | 9 | checked |
| 26 | Valkey | Database | measured | `valkey` | measured | OpenSSL | 6 | checked |
| 27 | Apache Cassandra | Database | measured | `cassandra` | measured | SunJSSE | 3 | checked |
| 28 | ClickHouse | Database | measured | `clickhouse` | measured | OpenSSL | 3 | checked |
| 29 | Kafka | Messaging | measured | `kafka` | measured | SunJSSE | 3 | open |
| 30 | RabbitMQ | Messaging | measured | `rabbitmq` | measured | Erlang ssl on OpenSSL | 2 | checked |
| 31 | NATS | Messaging | measured | `nats` | measured | Go crypto/tls | 4 | checked |
| 32 | etcd | Infrastructure | measured | `etcd` | measured | Go crypto/tls | 3 | checked |
| 33 | HashiCorp Consul | Infrastructure | measured | `consul` | measured | Go crypto/tls | 3 | checked |
| 34 | HashiCorp Vault | Infrastructure | measured | `vault` | measured | Go crypto/tls | 4 | checked |
| 35 | OpenSSH | SSH and VPN | measured | `openssh` | measured | OpenSSH | 8 | open |
| 36 | strongSwan | SSH and VPN | measured | `strongswan` | measured | strongSwan (IKEv2) | 1 | open |
| 37 | WireGuard | SSH and VPN | measured | `wireguard` | measured | Noise protocol | 1 | open |
| 38 | OpenSSL | Crypto library | measured | `openssl` | measured | OpenSSL | 18 | open |
| 39 | BoringSSL | Crypto library | measured | `boringssl` | measured | BoringSSL | 1 | open |
| 40 | AWS-LC | Crypto library | measured | `aws-lc` | measured | AWS-LC | 1 | open |
| 41 | GnuTLS | Crypto library | measured | `gnutls` | measured | GnuTLS | 1 | open |
| 42 | LibreSSL | Crypto library | measured | `libressl` | measured | LibreSSL | 1 | open |
| 43 | wolfSSL | Crypto library | measured | `wolfssl` | measured | wolfSSL | 2 | open |
| 44 | rustls | Crypto library | measured | `rust` | measured | rustls | 2 | checked |
| 45 | Ubuntu | Operating system | measured | `ubuntu` | measured | OpenSSL | 4 | checked |
| 46 | Debian | Operating system | measured | `debian` | measured | OpenSSL | 2 | checked |
| 47 | Alpine Linux | Operating system | measured | `alpine` | measured | OpenSSL | 5 | checked |
| 48 | Fedora | Operating system | measured | `fedora` | measured | OpenSSL | 4 | checked |
| 49 | CentOS Stream | Operating system | measured | `centos-stream` | measured | OpenSSL with crypto policy | 3 | open |
| 50 | Rocky Linux | Operating system | measured | `rocky-linux` | measured | OpenSSL with crypto policy | 4 | checked |
| 51 | Amazon Linux | Operating system | measured | `amazon-linux` | measured | OpenSSL with crypto policy | 2 | checked |
| 52 | openSUSE Leap | Operating system | measured | `opensuse-leap` | measured | OpenSSL | 3 | open |
| 53 | Arch Linux | Operating system | measured | `arch-linux` | measured | OpenSSL | 1 | checked |
| 54 | Wolfi | Operating system | measured | `wolfi` | measured | OpenSSL | 1 | open |
| 55 | Android platform | Mobile | defined_not_measured | `android-platform` | defined | Conscrypt (BoringSSL) | 0 | open |
| 56 | Android WebView | Mobile | defined_not_measured | `android-webview` | defined | Chromium network stack | 0 | open |
| 57 | OkHttp | Mobile | defined_not_measured | `okhttp` | defined | Platform TLS via Conscrypt | 0 | open |
| 58 | Cronet | Mobile | defined_not_measured | `cronet` | defined | Chromium network stack | 0 | open |
| 59 | Flutter on Android | Mobile | defined_not_measured | `flutter-android` | defined | Dart TLS (BoringSSL) | 0 | checked |
| 60 | iOS platform (URLSession) | Mobile | defined_not_measured | `ios-platform` | defined | Apple TLS | 0 | open |
| 61 | iOS Network.framework | Mobile | defined_not_measured | `ios-network-fw` | defined | Apple TLS | 0 | open |
| 62 | Flutter on iOS | Mobile | defined_not_measured | `flutter-ios` | defined | Dart TLS (BoringSSL) | 0 | checked |
| 63 | Chromium | Browser | new | `chromium` | not_defined | BoringSSL | 0 | checked |
| 64 | Firefox | Browser | new | `firefox` | not_defined | NSS | 0 | checked |
| 65 | Swift | Language runtime | new | `swift` | not_defined | swift-nio-ssl (BoringSSL); FoundationNetworking via libcurl | 0 | checked |
| 66 | Netty | Network library | new | `netty` | not_defined | netty-tcnative (BoringSSL) or JSSE | 0 | open |
| 67 | gRPC | Network library | new | `grpc` | not_defined | BoringSSL in the C core | 0 | checked |
| 68 | wget | HTTP client | new | `wget` | defined | GnuTLS on Debian and Ubuntu | 0 | open |
| 69 | OpenLiteSpeed | Web server or proxy | new | `openlitespeed` | not_defined | BoringSSL based | 0 | checked |
| 70 | Apache Tomcat | Web server or proxy | new | `tomcat` | defined | JSSE, or OpenSSL via tomcat-native | 0 | checked |
| 71 | Microsoft IIS | Web server or proxy | new | `iis` | not_defined | SChannel | 0 | checked |
| 72 | Linkerd proxy | Web server or proxy | new | `linkerd` | not_defined | rustls | 0 | checked |
| 73 | Microsoft SQL Server | Database | new | `sqlserver` | not_defined | OpenSSL on Linux | 0 | checked |
| 74 | Oracle Database Free | Database | new | `oracle-db` | not_defined | Oracle's own TLS stack | 0 | checked |
| 75 | Elasticsearch | Database | new | `elasticsearch` | not_defined | JSSE with Netty | 0 | checked |
| 76 | Neo4j | Database | new | `neo4j` | not_defined | JSSE with Netty | 0 | checked |
| 77 | OpenSearch | Database | new | `opensearch` | not_defined | JSSE | 0 | checked |
| 78 | Memcached | Database | new | `memcached` | defined | OpenSSL | 0 | checked |
| 79 | InfluxDB | Database | new | `influxdb` | not_defined | Go crypto/tls (v2); Rust in v3 | 0 | checked |
| 80 | Eclipse Mosquitto | Messaging | new | `mosquitto` | defined | OpenSSL | 0 | checked |
| 81 | Docker Registry (distribution) | Infrastructure | new | `docker-registry` | defined | Go crypto/tls | 0 | checked |
| 82 | Kubernetes API server | Infrastructure | new | `kubernetes-apiserver` | not_defined | Go crypto/tls | 0 | checked |
| 83 | Keycloak | Infrastructure | new | `keycloak` | defined | JSSE (Quarkus) | 0 | checked |
| 84 | Prometheus | Infrastructure | new | `prometheus` | defined | Go crypto/tls | 0 | checked |
| 85 | Grafana | Infrastructure | new | `grafana` | defined | Go crypto/tls | 0 | open |
| 86 | MinIO | Infrastructure | new | `minio` | not_defined | Go crypto/tls | 0 | open |
| 87 | Apache ZooKeeper | Infrastructure | new | `zookeeper` | not_defined | JSSE with Netty | 0 | checked |
| 88 | OpenLDAP | Infrastructure | new | `openldap` | not_defined | OpenSSL or GnuTLS, by distro | 0 | open |
| 89 | Postfix | Mail | new | `postfix` | not_defined | OpenSSL | 0 | open |
| 90 | Exim | Mail | new | `exim` | not_defined | GnuTLS on Debian | 0 | open |
| 91 | OpenVPN | SSH and VPN | new | `openvpn` | not_defined | OpenSSL | 0 | open |
| 92 | Dropbear | SSH and VPN | new | `dropbear` | defined | Own implementation | 0 | open |
| 93 | Paramiko | SSH and VPN | new | `paramiko` | not_defined | Pure Python on the cryptography package | 0 | open |
| 94 | NSS | Crypto library | new | `nss` | not_defined | NSS | 0 | open |
| 95 | Bouncy Castle | Crypto library | new | `bouncy-castle` | not_defined | BCJSSE | 0 | open |
| 96 | Mbed TLS | Crypto library | new | `mbedtls` | not_defined | Mbed TLS | 0 | open |
| 97 | s2n-tls | Crypto library | new | `s2n-tls` | not_defined | s2n-tls | 0 | open |
| 98 | Red Hat UBI | Operating system | new | `red-hat-ubi` | not_defined | OpenSSL with crypto policy | 0 | open |
| 99 | Windows Server | Operating system | new | `windows-server` | not_defined | SChannel | 0 | open |
| 100 | macOS | Operating system | new | `macos` | not_defined | Apple TLS; LibreSSL for system curl | 0 | open |

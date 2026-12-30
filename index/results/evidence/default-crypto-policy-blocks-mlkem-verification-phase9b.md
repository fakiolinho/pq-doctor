# Phase 9b manual rerun of Steps 10-23 (2026-12-29)

- Date: 2026-12-29
- Executed by: DeepSeek V4.1 Flash 1214 (OpenCode assistant)
- Environment: fresh Ubuntu 24.04.5 AWS EC2 `i-096e19ec8201d219b`, Docker 29.1.3, isolated network `pq9b`
- Method: direct manual command rerun of the CentOS Stream 9 default-policy and `DEFAULT:PQ` steps, without the Phase 9 agent replay script
- Result: fresh `debian:13` (`sha256:db311a...`) and `quay.io/centos/centos:stream9` (`sha256:b33c020...`), both OpenSSL 3.5.10; `DEFAULT` negotiated X25519, hybrid-only client got TLS alert 40, combined offer chose X25519, `DEFAULT:PQ` negotiated X25519MLKEM768 for default and restricted clients, and reverting to `DEFAULT` restored X25519.

```text
Script started on 2026-12-29 12:34:57+00:00 [COMMAND="bash /home/ubuntu/phase9b.sh" <not executed on terminal>]
[2026-12-29T12:34:57Z] Phase 9b: manual rerun of steps 10-23 by DeepSeek V4.1 Flash 1214 (OpenCode assistant) on 2026-12-29

[2026-12-29T12:34:57Z] $ docker pull debian:13
13: Pulling from library/debian

Digest: sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
Status: Downloaded newer image for debian:13
docker.io/library/debian:13
[2026-12-29T12:35:00Z] exit=0

[2026-12-29T12:35:00Z] $ docker pull quay.io/centos/centos:stream9
stream9: Pulling from centos/centos

Digest: sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9
Status: Downloaded newer image for quay.io/centos/centos:stream9
quay.io/centos/centos:stream9
[2026-12-29T12:35:05Z] exit=0

[2026-12-29T12:35:05Z] $ docker image inspect debian:13 --format {{index .RepoDigests 0}}
debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
[2026-12-29T12:35:05Z] exit=0

[2026-12-29T12:35:05Z] $ docker image inspect quay.io/centos/centos:stream9 --format {{index .RepoDigests 0}}
quay.io/centos/centos@sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9
[2026-12-29T12:35:05Z] exit=0

[2026-12-29T12:35:05Z] $ docker network create pq9b
669ae8819c4304882b87028a54f85f63c576788a2a3959c8bd3f993869f889d3
[2026-12-29T12:35:05Z] exit=0

[2026-12-29T12:35:05Z] $ docker run -d --name client9b --network pq9b debian:13 sleep infinity
468ab71b20630c744f69ed3b122de9a7db809d21413df6b5dc3019e8e29d54a2
[2026-12-29T12:35:05Z] exit=0

[2026-12-29T12:35:05Z] $ docker run -d --name el9-9b --network pq9b quay.io/centos/centos:stream9 sleep infinity
523eb50d192d6159f49524938b65d8855bb9aa0239df92d9befdb5d31fca5c79
[2026-12-29T12:35:06Z] exit=0

[2026-12-29T12:35:06Z] $ docker exec client9b sh -c apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y openssl
Hit:1 http://deb.debian.org/debian trixie InRelease
Get:2 http://deb.debian.org/debian trixie-updates InRelease [47.3 kB]
Get:3 http://deb.debian.org/debian-security trixie-security InRelease [43.4 kB]
Get:4 http://deb.debian.org/debian trixie/main amd64 Packages [9679 kB]
Get:5 http://deb.debian.org/debian trixie-updates/main amd64 Packages [1108 B]
Get:6 http://deb.debian.org/debian-security trixie-security/main amd64 Packages [328 kB]
Fetched 10.1 MB in 1s (8789 kB/s)
Reading package lists...
Reading package lists...
Building dependency tree...
Reading state information...
Suggested packages:
  ca-certificates
The following NEW packages will be installed:
  openssl
0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
Need to get 1524 kB of archives.
After this operation, 2588 kB of additional disk space will be used.
Get:1 http://deb.debian.org/debian-security trixie-security/main amd64 openssl amd64 3.5.10-1~deb13u1 [1524 kB]
Fetched 1524 kB in 0s (51.1 MB/s)
Selecting previously unselected package openssl.
Preparing to unpack .../openssl_3.5.10-1~deb13u1_amd64.deb ...
Unpacking openssl (3.5.10-1~deb13u1) ...
Setting up openssl (3.5.10-1~deb13u1) ...
[2026-12-29T12:35:10Z] exit=0

[2026-12-29T12:35:10Z] $ docker exec client9b openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T12:35:10Z] exit=0

[2026-12-29T12:35:10Z] $ docker exec el9-9b cat /etc/os-release
NAME="CentOS Stream"
VERSION="9"
ID="centos"
ID_LIKE="rhel fedora"
VERSION_ID="9"
PLATFORM_ID="platform:el9"
PRETTY_NAME="CentOS Stream 9"
ANSI_COLOR="0;31"
LOGO="fedora-logo-icon"
CPE_NAME="cpe:/o:centos:centos:9"
HOME_URL="https://centos.org/"
BUG_REPORT_URL="https://issues.redhat.com/"
REDHAT_SUPPORT_PRODUCT="Red Hat Enterprise Linux 9"
REDHAT_SUPPORT_PRODUCT_VERSION="CentOS Stream"
[2026-12-29T12:35:11Z] exit=0

[2026-12-29T12:35:11Z] $ docker exec el9-9b openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T12:35:11Z] exit=0

[2026-12-29T12:35:11Z] $ docker exec el9-9b update-crypto-policies --show
DEFAULT
[2026-12-29T12:35:11Z] exit=0

[2026-12-29T12:35:11Z] $ docker exec el9-9b sh -c grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T12:35:11Z] exit=0

[2026-12-29T12:35:11Z] $ docker exec el9-9b sh -c openssl list -kem-algorithms | grep -i mlkem
  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
  X25519MLKEM768 @ default
  X448MLKEM1024 @ default
  SecP256r1MLKEM768 @ default
  SecP384r1MLKEM1024 @ default
[2026-12-29T12:35:11Z] exit=0

[2026-12-29T12:35:11Z] $ docker exec el9-9b sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=el9-9b -keyout /tmp/el9-9b.key -out /tmp/el9-9b.crt
.+.......+............+...+..+....+......+...+...+++++++++++++++++++++++++++++++++++++++*..+.....+...+....+.....................+...+......+++++++++++++++++++++++++++++++++++++++*..+....+..+....+...+......+.....+....+.....+.+.....+.......+.................+.......+...+..+.+.....+...+....+......+..............+...+.......+.......................+....+......+..+......+...............+......+.+.....+...+.......+...+...............+...........+...+.+.........+........+....+...+..+...+.+......+.....+......+....+...+...........+....+...+...+.....+......+....+.........+..+................+..+......................+......+..+.+.....+......+.+..+.......+...+........+...+................+.....+.........+....+.....+...+...++++++
..+...+++++++++++++++++++++++++++++++++++++++*....+........+......................+.....+++++++++++++++++++++++++++++++++++++++*..+.+..+....+...........+...+....+...........+.+...+...+........+.......+..+.............+.....+...+.......+...+.........+.....+............+....+..+....+.........+..+....+.....+.+.........+.........+..+..........+..+............+.+............+...+.........+.....+...+.+.....+.......+............+..+.+..+.+.....+......++++++
-----
[2026-12-29T12:35:11Z] exit=0

[2026-12-29T12:35:11Z] $ docker exec -d el9-9b sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9-9b.crt -key /tmp/el9-9b.key >/tmp/s_server.log 2>&1
[2026-12-29T12:35:11Z] exit=0

[2026-12-29T12:35:13Z] $ docker exec el9-9b sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T12:35:13Z] exit=0

[2026-12-29T12:35:13Z] $ docker exec client9b sh -c openssl s_client -connect el9-9b:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9-9b
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9-9b
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9-9b
   i:CN=el9-9b
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 12:35:11 2026 GMT; NotAfter: Dec 30 12:35:11 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIDAzCCAeugAwIBAgIUe5SOpa+ltK3cgpG8kOwK0OdiQLAwDQYJKoZIhvcNAQEL
BQAwETEPMA0GA1UEAwwGZWw5LTliMB4XDTI2MTIyOTEyMzUxMVoXDTI2MTIzMDEy
MzUxMVowETEPMA0GA1UEAwwGZWw5LTliMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
MIIBCgKCAQEAolaJe3TFqGgngLUewULkmNhwsfLs6l0HgQqS6MwXtvdtooxxfBXj
aBwl2pLwLYYVpXTlqbhKdpAf/KbmsmTgIgSV4ZZNCGli/s1HaL6P84gf0GppR205
Vf7M6dTTbDDGoc9bkNZK9n55Y9Q4WFbYbvVuO8oCYIbVOiXArfbgDlaJAnpHGUzW
HaUdHC9ojohxLr1HNMFBHZ/K6MJ5tRSMoofT31jxqwhkxZBDBz1Hh3dvEc2JOHEC
mxVaPq9XoGrPiuUJ+zEylnaNRSLzcBWmKEM2hyKxfjXtND2oLLqNVghVHykVssnQ
p0vGsq42iXKfXcSpQu1Ld6qKRkJt7GO4VQIDAQABo1MwUTAdBgNVHQ4EFgQU+mnL
qyKEOOPwoe0es9y67y6kKGowHwYDVR0jBBgwFoAU+mnLqyKEOOPwoe0es9y67y6k
KGowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnDfc/PVS2DHX
G2U1y93IObUO8b/Rgrzfw3Utc+9FMlOS0Jq7ABJpc4C1ou86Tz96BvxnULeVeD+t
iUW9aBs1yQPnMbtxcgjX5/YZXoC9jAn6y6OqbW9vOsCgn3G6LfDMoVU5oeHgdVhK
GN5SZ/2F/2RV3jvsr4bUwneM4F531/2itxRfLRlzWUPv70VyRWSayjnWaJiYWewd
GWXvAZCC4Ub8AFUbctyZZUxChysfgvAifgwNJ3ZnsJu5Nd2A3ezgt+IiC3fBk+8E
7bg5Qc64UKeUYQ/TJPbgL0YQk8FeiNtem7mPTWCBlTA8wazbbNsJKPWRzcGnvtyT
49x7KJOeYw==
-----END CERTIFICATE-----
subject=CN=el9-9b
issuer=CN=el9-9b
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1331 bytes and written 1540 bytes
Verification error: self-signed certificate
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 2048 bit
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 18 (self-signed certificate)
---
[2026-12-29T12:35:13Z] exit=0

[2026-12-29T12:35:13Z] $ docker exec client9b sh -c openssl s_client -connect el9-9b:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.3
8027B5A1AF7A0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:918:SSL alert number 40
CONNECTED(00000003)
---
no peer certificate available
---
No client certificate CA names sent
Negotiated TLS1.3 group: <NULL>
---
SSL handshake has read 7 bytes and written 1402 bytes
Verification: OK
---
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 0 (ok)
---
[2026-12-29T12:35:14Z] exit=0

[2026-12-29T12:35:14Z] $ docker exec client9b sh -c openssl s_client -connect el9-9b:8443 -tls1_3 -groups X25519MLKEM768:X25519 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9-9b
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9-9b
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9-9b
   i:CN=el9-9b
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 12:35:11 2026 GMT; NotAfter: Dec 30 12:35:11 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIDAzCCAeugAwIBAgIUe5SOpa+ltK3cgpG8kOwK0OdiQLAwDQYJKoZIhvcNAQEL
BQAwETEPMA0GA1UEAwwGZWw5LTliMB4XDTI2MTIyOTEyMzUxMVoXDTI2MTIzMDEy
MzUxMVowETEPMA0GA1UEAwwGZWw5LTliMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
MIIBCgKCAQEAolaJe3TFqGgngLUewULkmNhwsfLs6l0HgQqS6MwXtvdtooxxfBXj
aBwl2pLwLYYVpXTlqbhKdpAf/KbmsmTgIgSV4ZZNCGli/s1HaL6P84gf0GppR205
Vf7M6dTTbDDGoc9bkNZK9n55Y9Q4WFbYbvVuO8oCYIbVOiXArfbgDlaJAnpHGUzW
HaUdHC9ojohxLr1HNMFBHZ/K6MJ5tRSMoofT31jxqwhkxZBDBz1Hh3dvEc2JOHEC
mxVaPq9XoGrPiuUJ+zEylnaNRSLzcBWmKEM2hyKxfjXtND2oLLqNVghVHykVssnQ
p0vGsq42iXKfXcSpQu1Ld6qKRkJt7GO4VQIDAQABo1MwUTAdBgNVHQ4EFgQU+mnL
qyKEOOPwoe0es9y67y6kKGowHwYDVR0jBBgwFoAU+mnLqyKEOOPwoe0es9y67y6k
KGowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnDfc/PVS2DHX
G2U1y93IObUO8b/Rgrzfw3Utc+9FMlOS0Jq7ABJpc4C1ou86Tz96BvxnULeVeD+t
iUW9aBs1yQPnMbtxcgjX5/YZXoC9jAn6y6OqbW9vOsCgn3G6LfDMoVU5oeHgdVhK
GN5SZ/2F/2RV3jvsr4bUwneM4F531/2itxRfLRlzWUPv70VyRWSayjnWaJiYWewd
GWXvAZCC4Ub8AFUbctyZZUxChysfgvAifgwNJ3ZnsJu5Nd2A3ezgt+IiC3fBk+8E
7bg5Qc64UKeUYQ/TJPbgL0YQk8FeiNtem7mPTWCBlTA8wazbbNsJKPWRzcGnvtyT
49x7KJOeYw==
-----END CERTIFICATE-----
subject=CN=el9-9b
issuer=CN=el9-9b
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1424 bytes and written 1720 bytes
Verification error: self-signed certificate
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 2048 bit
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 18 (self-signed certificate)
---
DONE
[2026-12-29T12:35:14Z] exit=0

[2026-12-29T12:35:14Z] $ docker exec el9-9b update-crypto-policies --set DEFAULT:PQ
Setting system policy to DEFAULT:PQ
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T12:35:14Z] exit=0

[2026-12-29T12:35:14Z] $ docker exec el9-9b update-crypto-policies --show
DEFAULT:PQ
[2026-12-29T12:35:14Z] exit=0

[2026-12-29T12:35:14Z] $ docker exec el9-9b sh -c grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T12:35:14Z] exit=0

[2026-12-29T12:35:14Z] stop old s_server via /proc
killing 53 openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9-9b.crt -key /tmp/el9-9b.key
[2026-12-29T12:35:15Z] exit=0

[2026-12-29T12:35:15Z] $ docker exec -d el9-9b sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9-9b.crt -key /tmp/el9-9b.key >/tmp/s_server.log 2>&1
[2026-12-29T12:35:15Z] exit=0

[2026-12-29T12:35:17Z] $ docker exec el9-9b sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T12:35:17Z] exit=0

[2026-12-29T12:35:17Z] $ docker exec client9b sh -c openssl s_client -connect el9-9b:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9-9b
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9-9b
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9-9b
   i:CN=el9-9b
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 12:35:11 2026 GMT; NotAfter: Dec 30 12:35:11 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIDAzCCAeugAwIBAgIUe5SOpa+ltK3cgpG8kOwK0OdiQLAwDQYJKoZIhvcNAQEL
BQAwETEPMA0GA1UEAwwGZWw5LTliMB4XDTI2MTIyOTEyMzUxMVoXDTI2MTIzMDEy
MzUxMVowETEPMA0GA1UEAwwGZWw5LTliMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
MIIBCgKCAQEAolaJe3TFqGgngLUewULkmNhwsfLs6l0HgQqS6MwXtvdtooxxfBXj
aBwl2pLwLYYVpXTlqbhKdpAf/KbmsmTgIgSV4ZZNCGli/s1HaL6P84gf0GppR205
Vf7M6dTTbDDGoc9bkNZK9n55Y9Q4WFbYbvVuO8oCYIbVOiXArfbgDlaJAnpHGUzW
HaUdHC9ojohxLr1HNMFBHZ/K6MJ5tRSMoofT31jxqwhkxZBDBz1Hh3dvEc2JOHEC
mxVaPq9XoGrPiuUJ+zEylnaNRSLzcBWmKEM2hyKxfjXtND2oLLqNVghVHykVssnQ
p0vGsq42iXKfXcSpQu1Ld6qKRkJt7GO4VQIDAQABo1MwUTAdBgNVHQ4EFgQU+mnL
qyKEOOPwoe0es9y67y6kKGowHwYDVR0jBBgwFoAU+mnLqyKEOOPwoe0es9y67y6k
KGowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnDfc/PVS2DHX
G2U1y93IObUO8b/Rgrzfw3Utc+9FMlOS0Jq7ABJpc4C1ou86Tz96BvxnULeVeD+t
iUW9aBs1yQPnMbtxcgjX5/YZXoC9jAn6y6OqbW9vOsCgn3G6LfDMoVU5oeHgdVhK
GN5SZ/2F/2RV3jvsr4bUwneM4F531/2itxRfLRlzWUPv70VyRWSayjnWaJiYWewd
GWXvAZCC4Ub8AFUbctyZZUxChysfgvAifgwNJ3ZnsJu5Nd2A3ezgt+IiC3fBk+8E
7bg5Qc64UKeUYQ/TJPbgL0YQk8FeiNtem7mPTWCBlTA8wazbbNsJKPWRzcGnvtyT
49x7KJOeYw==
-----END CERTIFICATE-----
subject=CN=el9-9b
issuer=CN=el9-9b
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2419 bytes and written 1540 bytes
Verification error: self-signed certificate
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 2048 bit
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 18 (self-signed certificate)
---
[2026-12-29T12:35:17Z] exit=0

[2026-12-29T12:35:17Z] $ docker exec client9b sh -c openssl s_client -connect el9-9b:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9-9b
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9-9b
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9-9b
   i:CN=el9-9b
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 12:35:11 2026 GMT; NotAfter: Dec 30 12:35:11 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIDAzCCAeugAwIBAgIUe5SOpa+ltK3cgpG8kOwK0OdiQLAwDQYJKoZIhvcNAQEL
BQAwETEPMA0GA1UEAwwGZWw5LTliMB4XDTI2MTIyOTEyMzUxMVoXDTI2MTIzMDEy
MzUxMVowETEPMA0GA1UEAwwGZWw5LTliMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
MIIBCgKCAQEAolaJe3TFqGgngLUewULkmNhwsfLs6l0HgQqS6MwXtvdtooxxfBXj
aBwl2pLwLYYVpXTlqbhKdpAf/KbmsmTgIgSV4ZZNCGli/s1HaL6P84gf0GppR205
Vf7M6dTTbDDGoc9bkNZK9n55Y9Q4WFbYbvVuO8oCYIbVOiXArfbgDlaJAnpHGUzW
HaUdHC9ojohxLr1HNMFBHZ/K6MJ5tRSMoofT31jxqwhkxZBDBz1Hh3dvEc2JOHEC
mxVaPq9XoGrPiuUJ+zEylnaNRSLzcBWmKEM2hyKxfjXtND2oLLqNVghVHykVssnQ
p0vGsq42iXKfXcSpQu1Ld6qKRkJt7GO4VQIDAQABo1MwUTAdBgNVHQ4EFgQU+mnL
qyKEOOPwoe0es9y67y6kKGowHwYDVR0jBBgwFoAU+mnLqyKEOOPwoe0es9y67y6k
KGowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnDfc/PVS2DHX
G2U1y93IObUO8b/Rgrzfw3Utc+9FMlOS0Jq7ABJpc4C1ou86Tz96BvxnULeVeD+t
iUW9aBs1yQPnMbtxcgjX5/YZXoC9jAn6y6OqbW9vOsCgn3G6LfDMoVU5oeHgdVhK
GN5SZ/2F/2RV3jvsr4bUwneM4F531/2itxRfLRlzWUPv70VyRWSayjnWaJiYWewd
GWXvAZCC4Ub8AFUbctyZZUxChysfgvAifgwNJ3ZnsJu5Nd2A3ezgt+IiC3fBk+8E
7bg5Qc64UKeUYQ/TJPbgL0YQk8FeiNtem7mPTWCBlTA8wazbbNsJKPWRzcGnvtyT
49x7KJOeYw==
-----END CERTIFICATE-----
subject=CN=el9-9b
issuer=CN=el9-9b
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2419 bytes and written 1482 bytes
Verification error: self-signed certificate
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 2048 bit
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 18 (self-signed certificate)
---
DONE
---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
    Session-ID: 0A45F09C37869748F542122AF94E6022F172991B62B140A01960AD297D368851
    Session-ID-ctx:
    Resumption PSK: 162B1C511C77535F95D4DABAD2E435944F271DE3C8383313ACD682EEBE2E55F00AE05F8E20BB54A83C6D4F287DF4CCB4
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 5e 9c 7f e3 c3 26 7a 0d-13 82 09 f5 4a c7 f1 c6   ^....&z.....J...
    0010 - 5c 54 72 e1 45 67 c4 dc-87 cc ad 8a 77 b2 78 9e   \Tr.Eg......w.x.
    0020 - 3c d3 54 d7 1a 76 50 c5-2a 57 c6 13 12 be a0 9d   <.T..vP.*W......
    0030 - 96 df f0 05 a5 62 95 5c-8c 48 76 1a 68 b9 db 4b   .....b.\.Hv.h..K
    0040 - e5 c8 6a ff 11 d3 94 cd-23 43 94 e1 c9 fe 1f 13   ..j.....#C......
    0050 - fc 75 f9 09 61 2a 5f af-79 c4 83 53 4a 46 ec 80   .u..a*_.y..SJF..
    0060 - 02 6c ff 1e 94 96 e5 16-51 42 46 e2 cb 26 4b 90   .l......QBF..&K.
    0070 - 18 96 73 23 ab ec e8 67-e6 4e fe b3 19 b9 59 28   ..s#...g.N....Y(
    0080 - 14 1e ea e4 67 99 89 bd-56 66 fa 7f fd 38 91 6f   ....g...Vf...8.o
    0090 - 9c 94 0c cc 97 15 00 2e-46 35 07 a8 4b 62 79 80   ........F5..Kby.
    00a0 - 95 0f 8f 68 ae 9f a7 9e-48 fa 14 01 f0 b9 af 9b   ...h....H.......
    00b0 - 09 ee e9 75 47 00 c1 8d-ca 7c 82 76 92 0e 08 63   ...uG....|.v...c
    00c0 - fc 4c 84 20 16 ca f0 81-2a 9d 50 0c 6f 44 24 70   .L. ....*.P.oD$p

    Start Time: 1798547717
    Timeout   : 7200 (sec)
    Verify return code: 18 (self-signed certificate)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
    Session-ID: C132ED2620D583177D48CB656E72E3F4D72E04E015A163E5B2ACB6ACC2D8768F
    Session-ID-ctx:
    Resumption PSK: C4F67660D9E833234E12D9F84BF566D20DF46A40103137C5F4E78EF7140201AEE1B9FCB5BDCCAF0EFB0BE28F94A3F4BA
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 5e 9c 7f e3 c3 26 7a 0d-13 82 09 f5 4a c7 f1 c6   ^....&z.....J...
    0010 - 31 21 87 fd 3e 50 3b 07-e8 29 09 34 b6 8f e8 e4   1!..>P;..).4....
    0020 - 2c 61 f7 dc 84 3e f0 9d-cd 25 5d b5 93 46 77 8c   ,a...>...%]..Fw.
    0030 - 96 38 4b 4a bd 66 d4 52-8d b8 a9 38 0a 11 ac 51   .8KJ.f.R...8...Q
    0040 - 0d a3 6d 89 8b 29 09 97-91 17 a3 31 d2 48 05 38   ..m..).....1.H.8
    0050 - 65 cf 79 fb ed f8 0b 58-02 88 0a 89 da 7b 90 e4   e.y....X.....{..
    0060 - 0c 1f 48 8b 50 da 11 80-11 a9 f0 55 d7 42 b3 0c   ..H.P......U.B..
    0070 - cf 23 e3 db 07 86 b6 44-0c bd 30 d9 d1 9e 47 89   .#.....D..0...G.
    0080 - a6 9b d1 e4 76 45 40 7c-d3 74 57 1a b2 23 d4 aa   ....vE@|.tW..#..
    0090 - b2 bf 11 78 16 ad 50 89-74 04 c5 b6 0a db ae 1e   ...x..P.t.......
    00a0 - e0 23 3d c5 82 22 d9 a9-8d 12 4a d0 93 01 4a 2c   .#=.."....J...J,
    00b0 - 62 d1 00 73 2b f8 0f 96-57 f0 ed 10 ae ce f9 cc   b..s+...W.......
    00c0 - 66 45 07 50 08 c8 d2 6b-61 1b 89 52 d1 8a 01 62   fE.P...ka..R...b

    Start Time: 1798547717
    Timeout   : 7200 (sec)
    Verify return code: 18 (self-signed certificate)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
[2026-12-29T12:35:17Z] exit=0

[2026-12-29T12:35:17Z] $ docker exec el9-9b update-crypto-policies --set DEFAULT
Setting system policy to DEFAULT
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T12:35:18Z] exit=0

[2026-12-29T12:35:18Z] $ docker exec el9-9b update-crypto-policies --show
DEFAULT
[2026-12-29T12:35:18Z] exit=0

[2026-12-29T12:35:18Z] $ docker exec el9-9b sh -c grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T12:35:18Z] exit=0

[2026-12-29T12:35:18Z] stop s_server via /proc
killing 107 openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9-9b.crt -key /tmp/el9-9b.key
[2026-12-29T12:35:19Z] exit=0

[2026-12-29T12:35:19Z] $ docker exec -d el9-9b sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9-9b.crt -key /tmp/el9-9b.key >/tmp/s_server.log 2>&1
[2026-12-29T12:35:19Z] exit=0

[2026-12-29T12:35:21Z] $ docker exec el9-9b sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T12:35:21Z] exit=0

[2026-12-29T12:35:21Z] $ docker exec client9b sh -c openssl s_client -connect el9-9b:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9-9b
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9-9b
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9-9b
   i:CN=el9-9b
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 12:35:11 2026 GMT; NotAfter: Dec 30 12:35:11 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIDAzCCAeugAwIBAgIUe5SOpa+ltK3cgpG8kOwK0OdiQLAwDQYJKoZIhvcNAQEL
BQAwETEPMA0GA1UEAwwGZWw5LTliMB4XDTI2MTIyOTEyMzUxMVoXDTI2MTIzMDEy
MzUxMVowETEPMA0GA1UEAwwGZWw5LTliMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
MIIBCgKCAQEAolaJe3TFqGgngLUewULkmNhwsfLs6l0HgQqS6MwXtvdtooxxfBXj
aBwl2pLwLYYVpXTlqbhKdpAf/KbmsmTgIgSV4ZZNCGli/s1HaL6P84gf0GppR205
Vf7M6dTTbDDGoc9bkNZK9n55Y9Q4WFbYbvVuO8oCYIbVOiXArfbgDlaJAnpHGUzW
HaUdHC9ojohxLr1HNMFBHZ/K6MJ5tRSMoofT31jxqwhkxZBDBz1Hh3dvEc2JOHEC
mxVaPq9XoGrPiuUJ+zEylnaNRSLzcBWmKEM2hyKxfjXtND2oLLqNVghVHykVssnQ
p0vGsq42iXKfXcSpQu1Ld6qKRkJt7GO4VQIDAQABo1MwUTAdBgNVHQ4EFgQU+mnL
qyKEOOPwoe0es9y67y6kKGowHwYDVR0jBBgwFoAU+mnLqyKEOOPwoe0es9y67y6k
KGowDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnDfc/PVS2DHX
G2U1y93IObUO8b/Rgrzfw3Utc+9FMlOS0Jq7ABJpc4C1ou86Tz96BvxnULeVeD+t
iUW9aBs1yQPnMbtxcgjX5/YZXoC9jAn6y6OqbW9vOsCgn3G6LfDMoVU5oeHgdVhK
GN5SZ/2F/2RV3jvsr4bUwneM4F531/2itxRfLRlzWUPv70VyRWSayjnWaJiYWewd
GWXvAZCC4Ub8AFUbctyZZUxChysfgvAifgwNJ3ZnsJu5Nd2A3ezgt+IiC3fBk+8E
7bg5Qc64UKeUYQ/TJPbgL0YQk8FeiNtem7mPTWCBlTA8wazbbNsJKPWRzcGnvtyT
49x7KJOeYw==
-----END CERTIFICATE-----
subject=CN=el9-9b
issuer=CN=el9-9b
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1331 bytes and written 1540 bytes
Verification error: self-signed certificate
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 2048 bit
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 18 (self-signed certificate)
---
DONE
[2026-12-29T12:35:21Z] exit=0

[2026-12-29T12:35:21Z] $ docker exec el9-9b openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T12:35:21Z] exit=0

[2026-12-29T12:35:21Z] $ docker exec client9b openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T12:35:21Z] exit=0

[2026-12-29T12:35:21Z] $ docker rm -f client9b el9-9b
client9b
el9-9b
[2026-12-29T12:35:21Z] exit=0

[2026-12-29T12:35:21Z] $ docker network rm pq9b
pq9b
[2026-12-29T12:35:22Z] exit=0
[2026-12-29T12:35:22Z] Phase 9b manual rerun complete by DeepSeek V4.1 Flash 1214 (OpenCode assistant) on 2026-12-29

Script done on 2026-12-29 12:35:22+00:00 [COMMAND_EXIT_CODE="0"]
```

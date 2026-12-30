# Fresh-VM verification transcript (2026-12-29)

Shell transcript from the fresh Ubuntu 24.04.5 AWS EC2 VM `i-014b78c8d4c5a3b49` (us-east-1), captured with `script` while running Phases 1-8 and the Phase 0 source re-read. Terminal control sequences, carriage-return progress lines and Docker/Git progress bars were removed for readability; commands, outputs, errors and correction notes are preserved in order.

The companion sentence map, phase sign-off lines and digest notes are in `default-crypto-policy-blocks-mlkem-verification.md`. The second agent Steps 10-23 reread and rerun on a second VM is in `default-crypto-policy-blocks-mlkem-verification-rerun.md`; the Phase 9b manual rerun is in `default-crypto-policy-blocks-mlkem-verification-phase9b.md`.

```text
Script started on 2026-12-29 10:20:56+00:00 [COMMAND="bash /home/ubuntu/phase1.sh" <not executed on terminal>]
=== PQ verification transcript ===
[2026-12-29T10:20:56Z] Step 5: fresh cloud VM instance:  in
[2026-12-29T10:20:56Z] Step 6: record OS and Docker version

[2026-12-29T10:20:56Z] $ cat /etc/os-release
PRETTY_NAME="Ubuntu 24.04.5 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.5 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=noble
LOGO=ubuntu-logo
[2026-12-29T10:20:56Z] exit=0

[2026-12-29T10:20:56Z] $ uname -a
Linux ip-172-31-31-3 7.0.0-1021-aws #22~24.04.1-Ubuntu SMP PREEMPT Wed Dec  2 14:32:18 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux
[2026-12-29T10:20:56Z] exit=0

[2026-12-29T10:20:56Z] $ docker version
Client:
 Version:           29.1.3
 API version:       1.52
 Go version:        go1.24.4
 Git commit:        29.1.3-0ubuntu3~24.04.2
 Built:             Wed Apr 29 16:41:06 2026
 OS/Arch:           linux/amd64
 Context:           default

Server:
 Engine:
  Version:          29.1.3
  API version:      1.52 (minimum version 1.44)
  Go version:       go1.24.4
  Git commit:       29.1.3-0ubuntu3~24.04.2
  Built:            Wed Apr 29 16:41:06 2026
  OS/Arch:          linux/amd64
  Experimental:     false
 containerd:
  Version:          2.2.1
  GitCommit:
 runc:
  Version:          1.3.4-0ubuntu1~24.04.1
  GitCommit:
 docker-init:
  Version:          0.19.0
  GitCommit:
[2026-12-29T10:20:56Z] exit=0
[2026-12-29T10:20:56Z] Step 7: create isolated network pqtest

[2026-12-29T10:20:56Z] $ docker network create pqtest
5590c795823afa87f05c539823b1b7ecace762ab8b649f86e7924e596c5ccf45
[2026-12-29T10:20:56Z] exit=0
[2026-12-29T10:20:56Z] Step 8: client image debian:13, not pq-doctor and not the system under test

[2026-12-29T10:20:56Z] $ docker pull debian:13
13: Pulling from library/debian

Digest: sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
Status: Downloaded newer image for debian:13
docker.io/library/debian:13
[2026-12-29T10:20:59Z] exit=0

[2026-12-29T10:20:59Z] $ docker inspect --format {{index .RepoDigests 0}} debian:13
debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
[2026-12-29T10:20:59Z] exit=0

[2026-12-29T10:20:59Z] $ docker run --rm debian:13 openssl version
docker: Error response from daemon: failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: exec: "openssl": executable file not found in $PATH

Run 'docker run --help' for more information
[2026-12-29T10:21:00Z] exit=0
[2026-12-29T10:21:00Z] Phase 1 complete

Script done on 2026-12-29 10:21:00+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:21:23+00:00 [COMMAND="bash /home/ubuntu/phase1b.sh" <not executed on terminal>]
[2026-12-29T10:21:23Z] Step 5: AWS EC2 instance i-014b78c8d4c5a3b49 (us-east-1, Ubuntu 24.04, launched fresh for this verification; metadata endpoint required IMDSv2 token, instance id recorded from AWS CLI)
[2026-12-29T10:21:23Z] Step 8 correction: debian:13 base image does not include the openssl CLI; create a client container on pqtest and install Debian 13's openssl package.

[2026-12-29T10:21:23Z] $ docker run -d --name client --network pqtest debian:13 sleep infinity
e2c1bca641b548436994d7c0da361728fa2055195564bf26bd68decea3e79178
[2026-12-29T10:21:23Z] exit=0

[2026-12-29T10:21:23Z] $ docker inspect --format {{index .RepoDigests 0}} client

template parsing error: template: :1:8: executing "" at <.RepoDigests>: map has no entry for key "RepoDigests"
[2026-12-29T10:21:23Z] exit=0

[2026-12-29T10:21:23Z] $ docker exec client sh -c apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y openssl
Hit:1 http://deb.debian.org/debian trixie InRelease
Get:2 http://deb.debian.org/debian trixie-updates InRelease [47.3 kB]
Get:3 http://deb.debian.org/debian-security trixie-security InRelease [43.4 kB]
Get:4 http://deb.debian.org/debian trixie/main amd64 Packages [9679 kB]
Get:5 http://deb.debian.org/debian trixie-updates/main amd64 Packages [1108 B]
Get:6 http://deb.debian.org/debian-security trixie-security/main amd64 Packages [328 kB]
Fetched 10.1 MB in 1s (9215 kB/s)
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
Fetched 1524 kB in 0s (55.3 MB/s)
Selecting previously unselected package openssl.
Preparing to unpack .../openssl_3.5.10-1~deb13u1_amd64.deb ...
Unpacking openssl (3.5.10-1~deb13u1) ...
Setting up openssl (3.5.10-1~deb13u1) ...
[2026-12-29T10:21:28Z] exit=0

[2026-12-29T10:21:28Z] $ docker exec client openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T10:21:28Z] exit=0

[2026-12-29T10:21:28Z] $ docker exec client sh -c dpkg-query -W -f="${Package} ${Version}\n" openssl

[2026-12-29T10:21:28Z] exit=0
[2026-12-29T10:21:28Z] Phase 1 complete (client container ready on pqtest)

Script done on 2026-12-29 10:21:28+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:21:44+00:00 [COMMAND="bash /home/ubuntu/phase2.sh" <not executed on terminal>]
[2026-12-29T10:21:44Z] Phase 2: Claim on CentOS Stream 9
[2026-12-29T10:21:44Z] Step 8 digest re-record: debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c

[2026-12-29T10:21:44Z] $ docker pull quay.io/centos/centos:stream9
stream9: Pulling from centos/centos

Digest: sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9
Status: Downloaded newer image for quay.io/centos/centos:stream9
quay.io/centos/centos:stream9
[2026-12-29T10:21:48Z] exit=0

[2026-12-29T10:21:48Z] $ docker inspect --format {{index .RepoDigests 0}} quay.io/centos/centos:stream9
quay.io/centos/centos@sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9
[2026-12-29T10:21:48Z] exit=0

[2026-12-29T10:21:48Z] $ docker run -d --name el9 --network pqtest quay.io/centos/centos:stream9 sleep infinity
72fc9b7f4581c15ac660ccc03a12925b1dd44351d60cc1a1fc6e668e2e1ce891
[2026-12-29T10:21:48Z] exit=0

[2026-12-29T10:21:48Z] $ docker exec el9 cat /etc/os-release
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
[2026-12-29T10:21:48Z] exit=0

[2026-12-29T10:21:48Z] $ docker exec el9 openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T10:21:49Z] exit=0

[2026-12-29T10:21:49Z] $ docker exec el9 rpm -q openssl crypto-policies
openssl-3.5.10-1.el9.x86_64
crypto-policies-20260714-1.git65b74f7.el9.noarch
[2026-12-29T10:21:49Z] exit=0

[2026-12-29T10:21:49Z] $ docker exec el9 update-crypto-policies --show
DEFAULT
[2026-12-29T10:21:49Z] exit=0

[2026-12-29T10:21:49Z] $ docker exec el9 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:21:49Z] exit=0

[2026-12-29T10:21:49Z] $ docker exec el9 sh -c openssl list -kem-algorithms | grep -i mlkem
  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
  X25519MLKEM768 @ default
  X448MLKEM1024 @ default
  SecP256r1MLKEM768 @ default
  SecP384r1MLKEM1024 @ default
[2026-12-29T10:21:49Z] exit=0

[2026-12-29T10:21:49Z] $ docker exec el9 sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=el9 -keyout /tmp/el9.key -out /tmp/el9.crt
..........+...+.+......+.....+...+.+.....+.+......+..+...+....+...+......+..+...+++++++++++++++++++++++++++++++++++++++*.........+.......+......+.........+..+++++++++++++++++++++++++++++++++++++++*............+.......+..+.+..............+.+..............+.+..+...............+..........+...+..+......................+.........+...........+.+........+.+......+...+...........+...+.+.........+............+...+...+...+..+.......+..+...+.+............+........+.+........+...+.......+......+.....+......+...+.+...........+...+...+....+...+........+....+.........+............+..+...+...+.+.....+......+.......+...+.....+.......+......+.........+..+......+......................+..+...+......+......+...+...+............+......+....+..+.........+.......+.....+.........+..........+.........+...........+...+............+.+...+......+...+..+...+..................+...............+.......+......+.....+....+...+..+...+............+......+.........+.+..+..........+..+......+....+...+.....+...+....+...+..+.+..............+.+.....+.+..............+......+................+........+.+...+..+...+.......+.....+.+.....++++++
.+...+.........+...+..+......+.........+++++++++++++++++++++++++++++++++++++++*..+....+...+..+.........+.+++++++++++++++++++++++++++++++++++++++*..+.....+.........+......+.+...+...+........+....+...............+...+.....+............+.+.....+.........+.......+...+...+..+.............+..+...............+...+...+.+.........+..+...+......+..........+...+............+...........+.........+.+..+.+............+........+.+.....+......+.............+.....+.......+...+..+....+........+...+....+.........+..............+.......+.........+.........+..+.+.....+....+..............+.......+..+.+..+....+..................+......+..+.........+.+...+...........+...+...+...+......+......+.......+......+..+............+.+..+....+........+...+.......+.....+...+...+.+....................+......+....+...+..+..........+...+..+......+...+......+...+..........+..+....+..+...................+...+..+.+..+......+.+.........+..+....+...+...+........+.......+........+....+...+...+.................+.............+............+...+.....+.........+.+.....+............+.........+....+.........+........++++++
-----
[2026-12-29T10:21:49Z] exit=0

[2026-12-29T10:21:49Z] $ docker exec -d el9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9.crt -key /tmp/el9.key >/tmp/s_server.log 2>&1
[2026-12-29T10:21:49Z] exit=0

[2026-12-29T10:21:51Z] $ docker exec el9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:21:51Z] exit=0

[2026-12-29T10:21:51Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9
   i:CN=el9
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:21:49 2026 GMT; NotAfter: Dec 30 10:21:49 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIUCXhxXJFS61TAOjW+WnizL3PS+wIwDQYJKoZIhvcNAQEL
BQAwDjEMMAoGA1UEAwwDZWw5MB4XDTI2MTIyOTEwMjE0OVoXDTI2MTIzMDEwMjE0
OVowDjEMMAoGA1UEAwwDZWw5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEA6SCyqzahviH66q/b4Z57UdqKC9p98pQdE8vr+MmHCUtWMx6qpzJjMSL/iZuu
nqB/kEKTP/3x7vv85rHN0Hx4IJUFz1p343Fl0lWnSXo6+wAh+q5vU27zSCIQFq9n
9lFWBgOZs0bnQlqkgMqXxk+r1d6JOgdUZn5P79AeXGvGrQ5kIjSGRruOp0iXk5cD
NiDZvszRqAt86Q0crQUiVESaSmH4npcU/UacQhDm5nAZyKWOyavP1DBVR4uqtffB
X91fKFBexKlz1FyRVtx7+k0P9aR2niyKPmGpvAs46AE2047VA47anm3u+KrZwq4b
Etln6B744pzurh5vN6/cZ3pW9wIDAQABo1MwUTAdBgNVHQ4EFgQUGbC4AhzJlUZx
cFb6NLL8Zm8q5eYwHwYDVR0jBBgwFoAUGbC4AhzJlUZxcFb6NLL8Zm8q5eYwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAuMnDa6rletecc390KIJa
OYJCE29KLW031esxg2yehcne41PzATvATH9EgocX6Gz1pB6BFNDyIa4m0qvpOigd
C0+xbZOTJ7Qq9QD3qI1hzR7FlC+hn+brp74InIbkKkMGy0suUrwcuDg63asltrvw
dfJKQ6Ymt3WViO5q3r+IyUW3o0My21Pi/wEgewSGUceAiIJGQzHjq0ZgBADdu2Qr
Yhm8hoZupffBd5z5P/WvHsJK4N0SAgOQhpnmgueAUmv9ocAadWEjS74abLS2CsFo
V0lz5BxJPodjmi/W31xZggVLntP/mQKs9eyHnJHC5Hoa3k0veJJkq6h9TAz0wIUd
QA==
-----END CERTIFICATE-----
subject=CN=el9
issuer=CN=el9
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1325 bytes and written 1540 bytes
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
    Session-ID: 9CE00B89E3EFD29E3531C2C66D4BC2719CAD61384E82F82BB24A07DE7DEBC126
    Session-ID-ctx:
    Resumption PSK: 3876D21C778E70A4E7FE58CE69C943E89C6BD7584FA8F8E068B0E693FF9CB1AB4FFBA39DC072BF4E8EACAA67114ADE45
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - da c7 1f d2 81 61 39 4a-75 7d 73 36 2f 43 55 a5   .....a9Ju}s6/CU.
    0010 - 08 e4 41 97 22 a6 88 8e-53 24 78 86 84 76 de c5   ..A."...S$x..v..
    0020 - cc 72 15 64 d5 b3 f3 f5-50 4c 5e aa 8d 5c 39 76   .r.d....PL^..\9v
    0030 - 78 c1 c7 01 f9 35 e0 6d-6a 7d e7 8b 0d e7 a6 25   x....5.mj}.....%
    0040 - c5 53 3f 78 26 40 23 8c-c4 d3 a9 b9 58 bb 33 02   .S?x&@#.....X.3.
    0050 - 98 50 12 e7 a6 b2 58 50-0b 43 e9 6e 71 09 88 43   .P....XP.C.nq..C
    0060 - d0 19 0b d0 d2 1e fb 1d-d1 65 84 ff 07 c4 d9 e5   .........e......
    0070 - ec 38 21 cd 37 b3 8c a6-28 be 59 8a d5 0e 27 8d   .8!.7...(.Y...'.
    0080 - fd 63 73 5f d0 d7 0d d3-60 b0 1d 13 39 7c 3f 1e   .cs_....`...9|?.
    0090 - 32 15 ce 7a 04 fd 4e a6-2f cf fb 24 78 e2 1d f6   2..z..N./..$x...
    00a0 - c6 94 79 cd aa 4b b4 97-8a be f4 e9 05 f2 be af   ..y..K..........
    00b0 - 6e 10 60 03 f7 ca 8f 2e-2d 45 b9 ca f5 c0 ea a0   n.`.....-E......
    00c0 - ed b3 27 46 a2 46 97 b4-7a 0d be c3 8e eb 93 7b   ..'F.F..z......{

    Start Time: 1798539711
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
    Session-ID: F2E78F03857135C07CCA30AAB83CF7BC9126F63250E61C23654BCF1C80EF9371
    Session-ID-ctx:
    Resumption PSK: 39F4F229CF92278723ECCE36A7009029DF8E6B2384CEE454ED1DFF4E639E70318755B7FA636F994034E556C15E32FDCF
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - da c7 1f d2 81 61 39 4a-75 7d 73 36 2f 43 55 a5   .....a9Ju}s6/CU.
    0010 - 40 eb c6 1e 82 80 d2 00-92 be 9a a6 fa 95 e5 66   @..............f
    0020 - 6f d2 0d be b1 96 00 5e-96 f2 7d 36 1f cb 94 3d   o......^..}6...=
    0030 - 8f 3f e4 44 e9 e9 df 7a-97 a8 5b 36 73 c8 f3 68   .?.D...z..[6s..h
    0040 - 5e f0 9d cb ed 83 db fb-f8 0d 36 d0 27 39 89 65   ^.........6.'9.e
    0050 - 42 0d 62 e3 d7 c6 5d c3-39 d8 ad 0a 91 59 fb 81   B.b...].9....Y..
    0060 - 2d bf 71 76 0d db a5 30-02 f5 50 db 1a b0 ae 37   -.qv...0..P....7
    0070 - 26 6c 84 f3 06 00 65 91-b7 1e b7 6d bc 1b 3d 73   &l....e....m..=s
    0080 - fc 40 3e a2 e8 b7 17 eb-90 24 2c 9f 03 b3 1b ca   .@>......$,.....
    0090 - 72 5c 90 6f 01 42 79 43-dd 0e ce b3 bd ec 0b fe   r\.o.ByC........
    00a0 - 6f e1 ff 51 ea 8e 70 a7-e4 cb 33 ef e0 53 c4 7b   o..Q..p...3..S.{
    00b0 - 07 dd a9 cf 1a 28 cc a7-73 b0 df f6 1b 7d d8 78   .....(..s....}.x
    00c0 - a7 57 be 2e 05 a5 e2 88-9a e6 50 a2 ae 6c cf 01   .W........P..l..

    Start Time: 1798539711
    Timeout   : 7200 (sec)
    Verify return code: 18 (self-signed certificate)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
[2026-12-29T10:21:51Z] exit=0

[2026-12-29T10:21:51Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.3
8087ED2E25770000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:918:SSL alert number 40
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
[2026-12-29T10:21:52Z] exit=0

[2026-12-29T10:21:52Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 -groups X25519MLKEM768:X25519 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9
   i:CN=el9
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:21:49 2026 GMT; NotAfter: Dec 30 10:21:49 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIUCXhxXJFS61TAOjW+WnizL3PS+wIwDQYJKoZIhvcNAQEL
BQAwDjEMMAoGA1UEAwwDZWw5MB4XDTI2MTIyOTEwMjE0OVoXDTI2MTIzMDEwMjE0
OVowDjEMMAoGA1UEAwwDZWw5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEA6SCyqzahviH66q/b4Z57UdqKC9p98pQdE8vr+MmHCUtWMx6qpzJjMSL/iZuu
nqB/kEKTP/3x7vv85rHN0Hx4IJUFz1p343Fl0lWnSXo6+wAh+q5vU27zSCIQFq9n
9lFWBgOZs0bnQlqkgMqXxk+r1d6JOgdUZn5P79AeXGvGrQ5kIjSGRruOp0iXk5cD
NiDZvszRqAt86Q0crQUiVESaSmH4npcU/UacQhDm5nAZyKWOyavP1DBVR4uqtffB
X91fKFBexKlz1FyRVtx7+k0P9aR2niyKPmGpvAs46AE2047VA47anm3u+KrZwq4b
Etln6B744pzurh5vN6/cZ3pW9wIDAQABo1MwUTAdBgNVHQ4EFgQUGbC4AhzJlUZx
cFb6NLL8Zm8q5eYwHwYDVR0jBBgwFoAUGbC4AhzJlUZxcFb6NLL8Zm8q5eYwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAuMnDa6rletecc390KIJa
OYJCE29KLW031esxg2yehcne41PzATvATH9EgocX6Gz1pB6BFNDyIa4m0qvpOigd
C0+xbZOTJ7Qq9QD3qI1hzR7FlC+hn+brp74InIbkKkMGy0suUrwcuDg63asltrvw
dfJKQ6Ymt3WViO5q3r+IyUW3o0My21Pi/wEgewSGUceAiIJGQzHjq0ZgBADdu2Qr
Yhm8hoZupffBd5z5P/WvHsJK4N0SAgOQhpnmgueAUmv9ocAadWEjS74abLS2CsFo
V0lz5BxJPodjmi/W31xZggVLntP/mQKs9eyHnJHC5Hoa3k0veJJkq6h9TAz0wIUd
QA==
-----END CERTIFICATE-----
subject=CN=el9
issuer=CN=el9
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1418 bytes and written 1720 bytes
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
[2026-12-29T10:21:52Z] exit=0
[2026-12-29T10:21:52Z] Phase 2 complete

Script done on 2026-12-29 10:21:52+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:22:09+00:00 [COMMAND="bash /home/ubuntu/phase3.sh" <not executed on terminal>]
[2026-12-29T10:22:09Z] Phase 3: The fix on CentOS Stream 9

[2026-12-29T10:22:09Z] $ docker exec el9 sh -c command -v update-crypto-policies && rpm -qf "$(command -v update-crypto-policies)" && rpm -q crypto-policies crypto-policies-scripts
/usr/bin/update-crypto-policies
crypto-policies-scripts-20260714-1.git65b74f7.el9.noarch
crypto-policies-20260714-1.git65b74f7.el9.noarch
crypto-policies-scripts-20260714-1.git65b74f7.el9.noarch
[2026-12-29T10:22:09Z] exit=0

[2026-12-29T10:22:09Z] $ docker exec el9 update-crypto-policies --set DEFAULT:PQ
Setting system policy to DEFAULT:PQ
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T10:22:09Z] exit=0

[2026-12-29T10:22:09Z] $ docker exec el9 update-crypto-policies --show
DEFAULT:PQ
[2026-12-29T10:22:10Z] exit=0

[2026-12-29T10:22:10Z] $ docker exec el9 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:22:10Z] exit=0

[2026-12-29T10:22:10Z] $ docker exec el9 sh -c pkill -f "openssl s_server" || true
sh: line 1: pkill: command not found
[2026-12-29T10:22:10Z] exit=0

[2026-12-29T10:22:11Z] $ docker exec -d el9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9.crt -key /tmp/el9.key >/tmp/s_server.log 2>&1
[2026-12-29T10:22:11Z] exit=0

[2026-12-29T10:22:13Z] $ docker exec el9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
40474414B7790000:error:80000062:system library:BIO_bind:Address already in use:crypto/bio/bio_sock2.c:237:calling bind()
40474414B7790000:error:10000075:BIO routines:BIO_bind:unable to bind socket:crypto/bio/bio_sock2.c:239:
   0 items in the session cache
   0 client connects (SSL_connect())
   0 client renegotiates (SSL_connect())
   0 client connects that finished
   0 server accepts (SSL_accept())
   0 server renegotiates (SSL_accept())
   0 server accepts that finished
   0 session cache hits
   0 session cache misses
   0 session cache timeouts
   0 callback cache hits
   0 cache full overflows (128 allowed)
[2026-12-29T10:22:13Z] exit=0

[2026-12-29T10:22:13Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9
   i:CN=el9
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:21:49 2026 GMT; NotAfter: Dec 30 10:21:49 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIUCXhxXJFS61TAOjW+WnizL3PS+wIwDQYJKoZIhvcNAQEL
BQAwDjEMMAoGA1UEAwwDZWw5MB4XDTI2MTIyOTEwMjE0OVoXDTI2MTIzMDEwMjE0
OVowDjEMMAoGA1UEAwwDZWw5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEA6SCyqzahviH66q/b4Z57UdqKC9p98pQdE8vr+MmHCUtWMx6qpzJjMSL/iZuu
nqB/kEKTP/3x7vv85rHN0Hx4IJUFz1p343Fl0lWnSXo6+wAh+q5vU27zSCIQFq9n
9lFWBgOZs0bnQlqkgMqXxk+r1d6JOgdUZn5P79AeXGvGrQ5kIjSGRruOp0iXk5cD
NiDZvszRqAt86Q0crQUiVESaSmH4npcU/UacQhDm5nAZyKWOyavP1DBVR4uqtffB
X91fKFBexKlz1FyRVtx7+k0P9aR2niyKPmGpvAs46AE2047VA47anm3u+KrZwq4b
Etln6B744pzurh5vN6/cZ3pW9wIDAQABo1MwUTAdBgNVHQ4EFgQUGbC4AhzJlUZx
cFb6NLL8Zm8q5eYwHwYDVR0jBBgwFoAUGbC4AhzJlUZxcFb6NLL8Zm8q5eYwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAuMnDa6rletecc390KIJa
OYJCE29KLW031esxg2yehcne41PzATvATH9EgocX6Gz1pB6BFNDyIa4m0qvpOigd
C0+xbZOTJ7Qq9QD3qI1hzR7FlC+hn+brp74InIbkKkMGy0suUrwcuDg63asltrvw
dfJKQ6Ymt3WViO5q3r+IyUW3o0My21Pi/wEgewSGUceAiIJGQzHjq0ZgBADdu2Qr
Yhm8hoZupffBd5z5P/WvHsJK4N0SAgOQhpnmgueAUmv9ocAadWEjS74abLS2CsFo
V0lz5BxJPodjmi/W31xZggVLntP/mQKs9eyHnJHC5Hoa3k0veJJkq6h9TAz0wIUd
QA==
-----END CERTIFICATE-----
subject=CN=el9
issuer=CN=el9
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1325 bytes and written 1540 bytes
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
[2026-12-29T10:22:13Z] exit=0

[2026-12-29T10:22:13Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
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
Connecting to 172.18.0.3
80077C88B9740000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:918:SSL alert number 40
[2026-12-29T10:22:13Z] exit=0

[2026-12-29T10:22:13Z] $ docker exec el9 update-crypto-policies --set DEFAULT
Setting system policy to DEFAULT
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T10:22:13Z] exit=0

[2026-12-29T10:22:13Z] $ docker exec el9 update-crypto-policies --show
DEFAULT
[2026-12-29T10:22:13Z] exit=0

[2026-12-29T10:22:13Z] $ docker exec el9 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:22:13Z] exit=0

[2026-12-29T10:22:13Z] $ docker exec el9 sh -c pkill -f "openssl s_server" || true
sh: line 1: pkill: command not found
[2026-12-29T10:22:13Z] exit=0

[2026-12-29T10:22:14Z] $ docker exec -d el9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9.crt -key /tmp/el9.key >/tmp/s_server.log 2>&1
[2026-12-29T10:22:14Z] exit=0

[2026-12-29T10:22:16Z] $ docker exec el9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
4067CB91337D0000:error:80000062:system library:BIO_bind:Address already in use:crypto/bio/bio_sock2.c:237:calling bind()
4067CB91337D0000:error:10000075:BIO routines:BIO_bind:unable to bind socket:crypto/bio/bio_sock2.c:239:
   0 items in the session cache
   0 client connects (SSL_connect())
   0 client renegotiates (SSL_connect())
   0 client connects that finished
   0 server accepts (SSL_accept())
   0 server renegotiates (SSL_accept())
   0 server accepts that finished
   0 session cache hits
   0 session cache misses
   0 session cache timeouts
   0 callback cache hits
   0 cache full overflows (128 allowed)
[2026-12-29T10:22:17Z] exit=0

[2026-12-29T10:22:17Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9
   i:CN=el9
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:21:49 2026 GMT; NotAfter: Dec 30 10:21:49 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIUCXhxXJFS61TAOjW+WnizL3PS+wIwDQYJKoZIhvcNAQEL
BQAwDjEMMAoGA1UEAwwDZWw5MB4XDTI2MTIyOTEwMjE0OVoXDTI2MTIzMDEwMjE0
OVowDjEMMAoGA1UEAwwDZWw5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEA6SCyqzahviH66q/b4Z57UdqKC9p98pQdE8vr+MmHCUtWMx6qpzJjMSL/iZuu
nqB/kEKTP/3x7vv85rHN0Hx4IJUFz1p343Fl0lWnSXo6+wAh+q5vU27zSCIQFq9n
9lFWBgOZs0bnQlqkgMqXxk+r1d6JOgdUZn5P79AeXGvGrQ5kIjSGRruOp0iXk5cD
NiDZvszRqAt86Q0crQUiVESaSmH4npcU/UacQhDm5nAZyKWOyavP1DBVR4uqtffB
X91fKFBexKlz1FyRVtx7+k0P9aR2niyKPmGpvAs46AE2047VA47anm3u+KrZwq4b
Etln6B744pzurh5vN6/cZ3pW9wIDAQABo1MwUTAdBgNVHQ4EFgQUGbC4AhzJlUZx
cFb6NLL8Zm8q5eYwHwYDVR0jBBgwFoAUGbC4AhzJlUZxcFb6NLL8Zm8q5eYwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAuMnDa6rletecc390KIJa
OYJCE29KLW031esxg2yehcne41PzATvATH9EgocX6Gz1pB6BFNDyIa4m0qvpOigd
C0+xbZOTJ7Qq9QD3qI1hzR7FlC+hn+brp74InIbkKkMGy0suUrwcuDg63asltrvw
dfJKQ6Ymt3WViO5q3r+IyUW3o0My21Pi/wEgewSGUceAiIJGQzHjq0ZgBADdu2Qr
Yhm8hoZupffBd5z5P/WvHsJK4N0SAgOQhpnmgueAUmv9ocAadWEjS74abLS2CsFo
V0lz5BxJPodjmi/W31xZggVLntP/mQKs9eyHnJHC5Hoa3k0veJJkq6h9TAz0wIUd
QA==
-----END CERTIFICATE-----
subject=CN=el9
issuer=CN=el9
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1325 bytes and written 1540 bytes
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
[2026-12-29T10:22:17Z] exit=0
[2026-12-29T10:22:17Z] Phase 3 complete

Script done on 2026-12-29 10:22:17+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:22:34+00:00 [COMMAND="bash /home/ubuntu/phase3b.sh" <not executed on terminal>]
[2026-12-29T10:22:34Z] Phase 3 correction: previous restart failed because pkill is absent and the old s_server kept port 8443. Stop the old s_server via /proc and repeat the restart tests.

[2026-12-29T10:22:34Z] $ docker exec el9 update-crypto-policies --show
DEFAULT
[2026-12-29T10:22:34Z] exit=0

[2026-12-29T10:22:34Z] $ docker exec el9 update-crypto-policies --set DEFAULT:PQ
Setting system policy to DEFAULT:PQ
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T10:22:35Z] exit=0

[2026-12-29T10:22:35Z] $ docker exec el9 update-crypto-policies --show
DEFAULT:PQ
[2026-12-29T10:22:35Z] exit=0

[2026-12-29T10:22:35Z] $ docker exec el9 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:22:35Z] exit=0
killing 191

[2026-12-29T10:22:36Z] $ docker exec -d el9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9.crt -key /tmp/el9.key >/tmp/s_server.log 2>&1
[2026-12-29T10:22:36Z] exit=0

[2026-12-29T10:22:38Z] $ docker exec el9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
40772DCE407E0000:error:80000062:system library:BIO_bind:Address already in use:crypto/bio/bio_sock2.c:237:calling bind()
40772DCE407E0000:error:10000075:BIO routines:BIO_bind:unable to bind socket:crypto/bio/bio_sock2.c:239:
   0 items in the session cache
   0 client connects (SSL_connect())
   0 client renegotiates (SSL_connect())
   0 client connects that finished
   0 server accepts (SSL_accept())
   0 server renegotiates (SSL_accept())
   0 server accepts that finished
   0 session cache hits
   0 session cache misses
   0 session cache timeouts
   0 callback cache hits
   0 cache full overflows (128 allowed)
[2026-12-29T10:22:38Z] exit=0

[2026-12-29T10:22:38Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9
   i:CN=el9
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:21:49 2026 GMT; NotAfter: Dec 30 10:21:49 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIUCXhxXJFS61TAOjW+WnizL3PS+wIwDQYJKoZIhvcNAQEL
BQAwDjEMMAoGA1UEAwwDZWw5MB4XDTI2MTIyOTEwMjE0OVoXDTI2MTIzMDEwMjE0
OVowDjEMMAoGA1UEAwwDZWw5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEA6SCyqzahviH66q/b4Z57UdqKC9p98pQdE8vr+MmHCUtWMx6qpzJjMSL/iZuu
nqB/kEKTP/3x7vv85rHN0Hx4IJUFz1p343Fl0lWnSXo6+wAh+q5vU27zSCIQFq9n
9lFWBgOZs0bnQlqkgMqXxk+r1d6JOgdUZn5P79AeXGvGrQ5kIjSGRruOp0iXk5cD
NiDZvszRqAt86Q0crQUiVESaSmH4npcU/UacQhDm5nAZyKWOyavP1DBVR4uqtffB
X91fKFBexKlz1FyRVtx7+k0P9aR2niyKPmGpvAs46AE2047VA47anm3u+KrZwq4b
Etln6B744pzurh5vN6/cZ3pW9wIDAQABo1MwUTAdBgNVHQ4EFgQUGbC4AhzJlUZx
cFb6NLL8Zm8q5eYwHwYDVR0jBBgwFoAUGbC4AhzJlUZxcFb6NLL8Zm8q5eYwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAuMnDa6rletecc390KIJa
OYJCE29KLW031esxg2yehcne41PzATvATH9EgocX6Gz1pB6BFNDyIa4m0qvpOigd
C0+xbZOTJ7Qq9QD3qI1hzR7FlC+hn+brp74InIbkKkMGy0suUrwcuDg63asltrvw
dfJKQ6Ymt3WViO5q3r+IyUW3o0My21Pi/wEgewSGUceAiIJGQzHjq0ZgBADdu2Qr
Yhm8hoZupffBd5z5P/WvHsJK4N0SAgOQhpnmgueAUmv9ocAadWEjS74abLS2CsFo
V0lz5BxJPodjmi/W31xZggVLntP/mQKs9eyHnJHC5Hoa3k0veJJkq6h9TAz0wIUd
QA==
-----END CERTIFICATE-----
subject=CN=el9
issuer=CN=el9
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1325 bytes and written 1540 bytes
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
[2026-12-29T10:22:38Z] exit=0

[2026-12-29T10:22:38Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.3
8087F47974750000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:918:SSL alert number 40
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
[2026-12-29T10:22:38Z] exit=0

[2026-12-29T10:22:38Z] $ docker exec el9 update-crypto-policies --set DEFAULT
Setting system policy to DEFAULT
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T10:22:38Z] exit=0

[2026-12-29T10:22:38Z] $ docker exec el9 update-crypto-policies --show
DEFAULT
[2026-12-29T10:22:39Z] exit=0

[2026-12-29T10:22:39Z] $ docker exec el9 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:22:39Z] exit=0
killing 239

[2026-12-29T10:22:40Z] $ docker exec -d el9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9.crt -key /tmp/el9.key >/tmp/s_server.log 2>&1
[2026-12-29T10:22:40Z] exit=0

[2026-12-29T10:22:42Z] $ docker exec el9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
40B74DF3F87F0000:error:80000062:system library:BIO_bind:Address already in use:crypto/bio/bio_sock2.c:237:calling bind()
40B74DF3F87F0000:error:10000075:BIO routines:BIO_bind:unable to bind socket:crypto/bio/bio_sock2.c:239:
   0 items in the session cache
   0 client connects (SSL_connect())
   0 client renegotiates (SSL_connect())
   0 client connects that finished
   0 server accepts (SSL_accept())
   0 server renegotiates (SSL_accept())
   0 server accepts that finished
   0 session cache hits
   0 session cache misses
   0 session cache timeouts
   0 callback cache hits
   0 cache full overflows (128 allowed)
[2026-12-29T10:22:42Z] exit=0

[2026-12-29T10:22:42Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9
   i:CN=el9
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:21:49 2026 GMT; NotAfter: Dec 30 10:21:49 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIUCXhxXJFS61TAOjW+WnizL3PS+wIwDQYJKoZIhvcNAQEL
BQAwDjEMMAoGA1UEAwwDZWw5MB4XDTI2MTIyOTEwMjE0OVoXDTI2MTIzMDEwMjE0
OVowDjEMMAoGA1UEAwwDZWw5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEA6SCyqzahviH66q/b4Z57UdqKC9p98pQdE8vr+MmHCUtWMx6qpzJjMSL/iZuu
nqB/kEKTP/3x7vv85rHN0Hx4IJUFz1p343Fl0lWnSXo6+wAh+q5vU27zSCIQFq9n
9lFWBgOZs0bnQlqkgMqXxk+r1d6JOgdUZn5P79AeXGvGrQ5kIjSGRruOp0iXk5cD
NiDZvszRqAt86Q0crQUiVESaSmH4npcU/UacQhDm5nAZyKWOyavP1DBVR4uqtffB
X91fKFBexKlz1FyRVtx7+k0P9aR2niyKPmGpvAs46AE2047VA47anm3u+KrZwq4b
Etln6B744pzurh5vN6/cZ3pW9wIDAQABo1MwUTAdBgNVHQ4EFgQUGbC4AhzJlUZx
cFb6NLL8Zm8q5eYwHwYDVR0jBBgwFoAUGbC4AhzJlUZxcFb6NLL8Zm8q5eYwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAuMnDa6rletecc390KIJa
OYJCE29KLW031esxg2yehcne41PzATvATH9EgocX6Gz1pB6BFNDyIa4m0qvpOigd
C0+xbZOTJ7Qq9QD3qI1hzR7FlC+hn+brp74InIbkKkMGy0suUrwcuDg63asltrvw
dfJKQ6Ymt3WViO5q3r+IyUW3o0My21Pi/wEgewSGUceAiIJGQzHjq0ZgBADdu2Qr
Yhm8hoZupffBd5z5P/WvHsJK4N0SAgOQhpnmgueAUmv9ocAadWEjS74abLS2CsFo
V0lz5BxJPodjmi/W31xZggVLntP/mQKs9eyHnJHC5Hoa3k0veJJkq6h9TAz0wIUd
QA==
-----END CERTIFICATE-----
subject=CN=el9
issuer=CN=el9
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1325 bytes and written 1540 bytes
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
[2026-12-29T10:22:42Z] exit=0
[2026-12-29T10:22:42Z] Phase 3 correction complete

Script done on 2026-12-29 10:22:42+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:23:24+00:00 [COMMAND="bash /home/ubuntu/phase3c.sh" <not executed on terminal>]
[2026-12-29T10:23:24Z] Phase 3 final: previous kill matched only the wrapper shell; kill both wrapper and openssl child via /proc, then repeat.

[2026-12-29T10:23:25Z] $ docker exec el9 update-crypto-policies --show
DEFAULT
[2026-12-29T10:23:25Z] exit=0

[2026-12-29T10:23:25Z] $ docker exec el9 update-crypto-policies --set DEFAULT:PQ
Setting system policy to DEFAULT:PQ
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T10:23:25Z] exit=0

[2026-12-29T10:23:25Z] $ docker exec el9 update-crypto-policies --show
DEFAULT:PQ
[2026-12-29T10:23:25Z] exit=0

[2026-12-29T10:23:25Z] $ docker exec el9 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:23:25Z] exit=0

[2026-12-29T10:23:25Z] $ docker exec -d el9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9.crt -key /tmp/el9.key >/tmp/s_server.log 2>&1
[2026-12-29T10:23:25Z] exit=0

[2026-12-29T10:23:27Z] $ docker exec el9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:23:27Z] exit=0

[2026-12-29T10:23:27Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9
   i:CN=el9
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:21:49 2026 GMT; NotAfter: Dec 30 10:21:49 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIUCXhxXJFS61TAOjW+WnizL3PS+wIwDQYJKoZIhvcNAQEL
BQAwDjEMMAoGA1UEAwwDZWw5MB4XDTI2MTIyOTEwMjE0OVoXDTI2MTIzMDEwMjE0
OVowDjEMMAoGA1UEAwwDZWw5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEA6SCyqzahviH66q/b4Z57UdqKC9p98pQdE8vr+MmHCUtWMx6qpzJjMSL/iZuu
nqB/kEKTP/3x7vv85rHN0Hx4IJUFz1p343Fl0lWnSXo6+wAh+q5vU27zSCIQFq9n
9lFWBgOZs0bnQlqkgMqXxk+r1d6JOgdUZn5P79AeXGvGrQ5kIjSGRruOp0iXk5cD
NiDZvszRqAt86Q0crQUiVESaSmH4npcU/UacQhDm5nAZyKWOyavP1DBVR4uqtffB
X91fKFBexKlz1FyRVtx7+k0P9aR2niyKPmGpvAs46AE2047VA47anm3u+KrZwq4b
Etln6B744pzurh5vN6/cZ3pW9wIDAQABo1MwUTAdBgNVHQ4EFgQUGbC4AhzJlUZx
cFb6NLL8Zm8q5eYwHwYDVR0jBBgwFoAUGbC4AhzJlUZxcFb6NLL8Zm8q5eYwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAuMnDa6rletecc390KIJa
OYJCE29KLW031esxg2yehcne41PzATvATH9EgocX6Gz1pB6BFNDyIa4m0qvpOigd
C0+xbZOTJ7Qq9QD3qI1hzR7FlC+hn+brp74InIbkKkMGy0suUrwcuDg63asltrvw
dfJKQ6Ymt3WViO5q3r+IyUW3o0My21Pi/wEgewSGUceAiIJGQzHjq0ZgBADdu2Qr
Yhm8hoZupffBd5z5P/WvHsJK4N0SAgOQhpnmgueAUmv9ocAadWEjS74abLS2CsFo
V0lz5BxJPodjmi/W31xZggVLntP/mQKs9eyHnJHC5Hoa3k0veJJkq6h9TAz0wIUd
QA==
-----END CERTIFICATE-----
subject=CN=el9
issuer=CN=el9
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2413 bytes and written 1540 bytes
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
[2026-12-29T10:23:27Z] exit=0

[2026-12-29T10:23:27Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
depth=0 CN=el9
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9
   i:CN=el9
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:21:49 2026 GMT; NotAfter: Dec 30 10:21:49 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIUCXhxXJFS61TAOjW+WnizL3PS+wIwDQYJKoZIhvcNAQEL
BQAwDjEMMAoGA1UEAwwDZWw5MB4XDTI2MTIyOTEwMjE0OVoXDTI2MTIzMDEwMjE0
OVowDjEMMAoGA1UEAwwDZWw5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEA6SCyqzahviH66q/b4Z57UdqKC9p98pQdE8vr+MmHCUtWMx6qpzJjMSL/iZuu
nqB/kEKTP/3x7vv85rHN0Hx4IJUFz1p343Fl0lWnSXo6+wAh+q5vU27zSCIQFq9n
9lFWBgOZs0bnQlqkgMqXxk+r1d6JOgdUZn5P79AeXGvGrQ5kIjSGRruOp0iXk5cD
NiDZvszRqAt86Q0crQUiVESaSmH4npcU/UacQhDm5nAZyKWOyavP1DBVR4uqtffB
X91fKFBexKlz1FyRVtx7+k0P9aR2niyKPmGpvAs46AE2047VA47anm3u+KrZwq4b
Etln6B744pzurh5vN6/cZ3pW9wIDAQABo1MwUTAdBgNVHQ4EFgQUGbC4AhzJlUZx
cFb6NLL8Zm8q5eYwHwYDVR0jBBgwFoAUGbC4AhzJlUZxcFb6NLL8Zm8q5eYwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAuMnDa6rletecc390KIJa
OYJCE29KLW031esxg2yehcne41PzATvATH9EgocX6Gz1pB6BFNDyIa4m0qvpOigd
C0+xbZOTJ7Qq9QD3qI1hzR7FlC+hn+brp74InIbkKkMGy0suUrwcuDg63asltrvw
dfJKQ6Ymt3WViO5q3r+IyUW3o0My21Pi/wEgewSGUceAiIJGQzHjq0ZgBADdu2Qr
Yhm8hoZupffBd5z5P/WvHsJK4N0SAgOQhpnmgueAUmv9ocAadWEjS74abLS2CsFo
V0lz5BxJPodjmi/W31xZggVLntP/mQKs9eyHnJHC5Hoa3k0veJJkq6h9TAz0wIUd
QA==
-----END CERTIFICATE-----
subject=CN=el9
issuer=CN=el9
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2413 bytes and written 1482 bytes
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
[2026-12-29T10:23:27Z] exit=0

[2026-12-29T10:23:27Z] $ docker exec el9 update-crypto-policies --set DEFAULT
Setting system policy to DEFAULT
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T10:23:28Z] exit=0

[2026-12-29T10:23:28Z] $ docker exec el9 update-crypto-policies --show
DEFAULT
[2026-12-29T10:23:28Z] exit=0

[2026-12-29T10:23:28Z] $ docker exec el9 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:23:28Z] exit=0
killing 341 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9.crt -key /tmp/el9.key >/tmp/s_server.log 2>&1
killing 348 openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9.crt -key /tmp/el9.key

[2026-12-29T10:23:29Z] $ docker exec -d el9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/el9.crt -key /tmp/el9.key >/tmp/s_server.log 2>&1
[2026-12-29T10:23:29Z] exit=0

[2026-12-29T10:23:31Z] $ docker exec el9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:23:31Z] exit=0

[2026-12-29T10:23:31Z] $ docker exec client sh -c openssl s_client -connect el9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.3
Can't use SSL_get_servername
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9
   i:CN=el9
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:21:49 2026 GMT; NotAfter: Dec 30 10:21:49 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIUCXhxXJFS61TAOjW+WnizL3PS+wIwDQYJKoZIhvcNAQEL
BQAwDjEMMAoGA1UEAwwDZWw5MB4XDTI2MTIyOTEwMjE0OVoXDTI2MTIzMDEwMjE0
OVowDjEMMAoGA1UEAwwDZWw5MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEA6SCyqzahviH66q/b4Z57UdqKC9p98pQdE8vr+MmHCUtWMx6qpzJjMSL/iZuu
nqB/kEKTP/3x7vv85rHN0Hx4IJUFz1p343Fl0lWnSXo6+wAh+q5vU27zSCIQFq9n
9lFWBgOZs0bnQlqkgMqXxk+r1d6JOgdUZn5P79AeXGvGrQ5kIjSGRruOp0iXk5cD
NiDZvszRqAt86Q0crQUiVESaSmH4npcU/UacQhDm5nAZyKWOyavP1DBVR4uqtffB
X91fKFBexKlz1FyRVtx7+k0P9aR2niyKPmGpvAs46AE2047VA47anm3u+KrZwq4b
Etln6B744pzurh5vN6/cZ3pW9wIDAQABo1MwUTAdBgNVHQ4EFgQUGbC4AhzJlUZx
cFb6NLL8Zm8q5eYwHwYDVR0jBBgwFoAUGbC4AhzJlUZxcFb6NLL8Zm8q5eYwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAuMnDa6rletecc390KIJa
OYJCE29KLW031esxg2yehcne41PzATvATH9EgocX6Gz1pB6BFNDyIa4m0qvpOigd
C0+xbZOTJ7Qq9QD3qI1hzR7FlC+hn+brp74InIbkKkMGy0suUrwcuDg63asltrvw
dfJKQ6Ymt3WViO5q3r+IyUW3o0My21Pi/wEgewSGUceAiIJGQzHjq0ZgBADdu2Qr
Yhm8hoZupffBd5z5P/WvHsJK4N0SAgOQhpnmgueAUmv9ocAadWEjS74abLS2CsFo
V0lz5BxJPodjmi/W31xZggVLntP/mQKs9eyHnJHC5Hoa3k0veJJkq6h9TAz0wIUd
QA==
-----END CERTIFICATE-----
subject=CN=el9
issuer=CN=el9
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1325 bytes and written 1540 bytes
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
depth=0 CN=el9
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9
verify return:1
DONE
[2026-12-29T10:23:31Z] exit=0
[2026-12-29T10:23:31Z] Phase 3 final complete

Script done on 2026-12-29 10:23:31+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:23:52+00:00 [COMMAND="bash /home/ubuntu/phase4.sh" <not executed on terminal>]
[2026-12-29T10:23:52Z] Phase 4: same test through nginx on a fresh CentOS Stream 9 container

[2026-12-29T10:23:52Z] $ docker pull quay.io/centos/centos:stream9
stream9: Pulling from centos/centos
Digest: sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9
Status: Image is up to date for quay.io/centos/centos:stream9
quay.io/centos/centos:stream9
[2026-12-29T10:23:52Z] exit=0

[2026-12-29T10:23:52Z] $ docker inspect --format {{index .RepoDigests 0}} quay.io/centos/centos:stream9
quay.io/centos/centos@sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9
[2026-12-29T10:23:52Z] exit=0

[2026-12-29T10:23:52Z] $ docker run -d --name el9-nginx --network pqtest quay.io/centos/centos:stream9 sleep infinity
6e39f85a7a1420cf514713c880c66d014d98a19cb73ec341a22156287f1544b8
[2026-12-29T10:23:52Z] exit=0

[2026-12-29T10:23:52Z] $ docker exec el9-nginx cat /etc/os-release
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
[2026-12-29T10:23:53Z] exit=0

[2026-12-29T10:23:53Z] $ docker exec el9-nginx sh -c dnf -y install nginx
CentOS Stream 9 - BaseOS                         12 MB/s | 3.5 MB     00:00
CentOS Stream 9 - AppStream                      20 MB/s |  13 MB     00:00
CentOS Stream 9 - Extras packages               106 kB/s |  22 kB     00:00
Dependencies resolved.
================================================================================
 Package                 Arch        Version               Repository      Size
================================================================================
Installing:
 nginx                   x86_64      2:1.20.1-33.el9       appstream       39 k
Installing dependencies:
 acl                     x86_64      2.4.0-2.el9           baseos          76 k
 centos-logos-httpd      noarch      90.9-1.el9            appstream      1.5 M
 dbus                    x86_64      1:1.12.20-10.el9      baseos         3.0 k
 dbus-broker             x86_64      28-10.el9             baseos         170 k
 dbus-common             noarch      1:1.12.20-10.el9      baseos          13 k
 kmod-libs               x86_64      31-1.el9              baseos          63 k
 libseccomp              x86_64      2.5.6-1.el9           baseos          69 k
 nginx-core              x86_64      2:1.20.1-33.el9       appstream      575 k
 nginx-filesystem        noarch      2:1.20.1-33.el9       appstream       12 k
 systemd                 x86_64      252-78.el9            baseos         4.2 M
 systemd-pam             x86_64      252-78.el9            baseos         248 k
 systemd-rpm-macros      noarch      252-78.el9            baseos          36 k
Installing weak dependencies:
 logrotate               x86_64      3.18.0-12.el9         baseos          74 k

Transaction Summary
================================================================================
Install  14 Packages

Total download size: 7.0 M
Installed size: 18 M
Downloading Packages:
(1/14): dbus-1.12.20-10.el9.x86_64.rpm           95 kB/s | 3.0 kB     00:00
(2/14): acl-2.4.0-2.el9.x86_64.rpm              2.0 MB/s |  76 kB     00:00
(3/14): dbus-common-1.12.20-10.el9.noarch.rpm   1.4 MB/s |  13 kB     00:00
(4/14): dbus-broker-28-10.el9.x86_64.rpm        3.5 MB/s | 170 kB     00:00
(5/14): kmod-libs-31-1.el9.x86_64.rpm           4.3 MB/s |  63 kB     00:00
(6/14): libseccomp-2.5.6-1.el9.x86_64.rpm       4.4 MB/s |  69 kB     00:00
(7/14): logrotate-3.18.0-12.el9.x86_64.rpm      7.3 MB/s |  74 kB     00:00
(8/14): systemd-pam-252-78.el9.x86_64.rpm        14 MB/s | 248 kB     00:00
(9/14): systemd-rpm-macros-252-78.el9.noarch.rp 1.7 MB/s |  36 kB     00:00
(10/14): systemd-252-78.el9.x86_64.rpm           71 MB/s | 4.2 MB     00:00
(11/14): nginx-1.20.1-33.el9.x86_64.rpm         1.3 MB/s |  39 kB     00:00
(12/14): nginx-core-1.20.1-33.el9.x86_64.rpm     35 MB/s | 575 kB     00:00
(13/14): nginx-filesystem-1.20.1-33.el9.noarch.  53 kB/s |  12 kB     00:00
(14/14): centos-logos-httpd-90.9-1.el9.noarch.r 2.3 MB/s | 1.5 MB     00:00
--------------------------------------------------------------------------------
Total                                           6.0 MB/s | 7.0 MB     00:01
CentOS Stream 9 - BaseOS                        1.6 MB/s | 1.6 kB     00:00
Importing GPG key 0x8483C65D:
 Userid     : "CentOS (CentOS Official Signing Key) <security@centos.org>"
 Fingerprint: 99DB 70FA E1D7 CE22 7FB6 4882 05B5 55B3 8483 C65D
 From       : /etc/pki/rpm-gpg/RPM-GPG-KEY-centosofficial
Key imported successfully
Running transaction check
Transaction check succeeded.
Running transaction test
Transaction test succeeded.
Running transaction
  Preparing        :                                                        1/1
  Running scriptlet: nginx-filesystem-2:1.20.1-33.el9.noarch               1/14
  Installing       : nginx-filesystem-2:1.20.1-33.el9.noarch               1/14
  Installing       : nginx-core-2:1.20.1-33.el9.x86_64                     2/14
  Installing       : centos-logos-httpd-90.9-1.el9.noarch                  3/14
  Installing       : systemd-rpm-macros-252-78.el9.noarch                  4/14
  Installing       : libseccomp-2.5.6-1.el9.x86_64                         5/14
  Installing       : kmod-libs-31-1.el9.x86_64                             6/14
  Installing       : acl-2.4.0-2.el9.x86_64                                7/14
  Installing       : dbus-1:1.12.20-10.el9.x86_64                          8/14
  Installing       : systemd-pam-252-78.el9.x86_64                         9/14
  Running scriptlet: systemd-252-78.el9.x86_64                            10/14
  Installing       : systemd-252-78.el9.x86_64                            10/14
  Running scriptlet: systemd-252-78.el9.x86_64                            10/14
  Installing       : dbus-common-1:1.12.20-10.el9.noarch                  11/14
  Running scriptlet: dbus-common-1:1.12.20-10.el9.noarch                  11/14
Created symlink /etc/systemd/system/sockets.target.wants/dbus.socket → /usr/lib/systemd/system/dbus.socket.
Created symlink /etc/systemd/user/sockets.target.wants/dbus.socket → /usr/lib/systemd/user/dbus.socket.

  Running scriptlet: dbus-broker-28-10.el9.x86_64                         12/14
  Installing       : dbus-broker-28-10.el9.x86_64                         12/14
  Running scriptlet: dbus-broker-28-10.el9.x86_64                         12/14
Created symlink /etc/systemd/system/dbus.service → /usr/lib/systemd/system/dbus-broker.service.
Created symlink /etc/systemd/user/dbus.service → /usr/lib/systemd/user/dbus-broker.service.

  Running scriptlet: logrotate-3.18.0-12.el9.x86_64                       13/14
  Installing       : logrotate-3.18.0-12.el9.x86_64                       13/14
  Running scriptlet: logrotate-3.18.0-12.el9.x86_64                       13/14
Created symlink /etc/systemd/system/timers.target.wants/logrotate.timer → /usr/lib/systemd/system/logrotate.timer.

  Installing       : nginx-2:1.20.1-33.el9.x86_64                         14/14
  Running scriptlet: nginx-2:1.20.1-33.el9.x86_64                         14/14
  Verifying        : acl-2.4.0-2.el9.x86_64                                1/14
  Verifying        : dbus-1:1.12.20-10.el9.x86_64                          2/14
  Verifying        : dbus-broker-28-10.el9.x86_64                          3/14
  Verifying        : dbus-common-1:1.12.20-10.el9.noarch                   4/14
  Verifying        : kmod-libs-31-1.el9.x86_64                             5/14
  Verifying        : libseccomp-2.5.6-1.el9.x86_64                         6/14
  Verifying        : logrotate-3.18.0-12.el9.x86_64                        7/14
  Verifying        : systemd-252-78.el9.x86_64                             8/14
  Verifying        : systemd-pam-252-78.el9.x86_64                         9/14
  Verifying        : systemd-rpm-macros-252-78.el9.noarch                 10/14
  Verifying        : centos-logos-httpd-90.9-1.el9.noarch                 11/14
  Verifying        : nginx-2:1.20.1-33.el9.x86_64                         12/14
  Verifying        : nginx-core-2:1.20.1-33.el9.x86_64                    13/14
  Verifying        : nginx-filesystem-2:1.20.1-33.el9.noarch              14/14

Installed:
  acl-2.4.0-2.el9.x86_64                   centos-logos-httpd-90.9-1.el9.noarch
  dbus-1:1.12.20-10.el9.x86_64             dbus-broker-28-10.el9.x86_64
  dbus-common-1:1.12.20-10.el9.noarch      kmod-libs-31-1.el9.x86_64
  libseccomp-2.5.6-1.el9.x86_64            logrotate-3.18.0-12.el9.x86_64
  nginx-2:1.20.1-33.el9.x86_64             nginx-core-2:1.20.1-33.el9.x86_64
  nginx-filesystem-2:1.20.1-33.el9.noarch  systemd-252-78.el9.x86_64
  systemd-pam-252-78.el9.x86_64            systemd-rpm-macros-252-78.el9.noarch

Complete!
[2026-12-29T10:24:08Z] exit=0

[2026-12-29T10:24:08Z] $ docker exec el9-nginx rpm -q nginx openssl crypto-policies crypto-policies-scripts
nginx-1.20.1-33.el9.x86_64
openssl-3.5.10-1.el9.x86_64
crypto-policies-20260714-1.git65b74f7.el9.noarch
crypto-policies-scripts-20260714-1.git65b74f7.el9.noarch
[2026-12-29T10:24:08Z] exit=0

[2026-12-29T10:24:08Z] $ docker exec el9-nginx openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T10:24:08Z] exit=0

[2026-12-29T10:24:08Z] $ docker exec el9-nginx update-crypto-policies --show
DEFAULT
[2026-12-29T10:24:08Z] exit=0

[2026-12-29T10:24:08Z] $ docker exec el9-nginx grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:24:09Z] exit=0

[2026-12-29T10:24:09Z] $ docker exec el9-nginx sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=el9-nginx -keyout /etc/pki/tls/private/pq-test.key -out /etc/pki/tls/certs/pq-test.crt
..+++++++++++++++++++++++++++++++++++++++*.+......+..+...+....+......+...+.................+....+...+........+...+.+++++++++++++++++++++++++++++++++++++++*...+.....+...+.......+........+.....................+......+.........++++++
..........+..+...+.........+.........+....+..+......+...+++++++++++++++++++++++++++++++++++++++*.+...+...+...+++++++++++++++++++++++++++++++++++++++*.......+.....+.......+.........+..+..................+.+........................+.....+....+..+.+............+..+....+..............+..........+..+....+.....+.+......+.........+......+........+.+.........+.........+.....+...+.......+...............+...+...+......+...+..+...+......+.......+........+....+...........+......+.+.........+.....+...+............+......+...............+.............+..+...+.+......+........+.+...+..+.+.......................+.......+..+...+.........+.+........+.........+...+.......+......+.....+.+.....................+..+.+......+......+........+......................+............+.....+...............++++++
-----
[2026-12-29T10:24:09Z] exit=0

[2026-12-29T10:24:09Z] $ docker exec el9-nginx sh -c printf "%s\n" "server { listen 8443 ssl; server_name el9-nginx; ssl_certificate /etc/pki/tls/certs/pq-test.crt; ssl_certificate_key /etc/pki/tls/private/pq-test.key; location / { return 200 ok; } }" > /etc/nginx/conf.d/pq.conf
[2026-12-29T10:24:09Z] exit=0

[2026-12-29T10:24:09Z] $ docker exec el9-nginx cat /etc/nginx/conf.d/pq.conf
server { listen 8443 ssl; server_name el9-nginx; ssl_certificate /etc/pki/tls/certs/pq-test.crt; ssl_certificate_key /etc/pki/tls/private/pq-test.key; location / { return 200 ok; } }
[2026-12-29T10:24:09Z] exit=0

[2026-12-29T10:24:09Z] $ docker exec el9-nginx nginx -t
nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful
[2026-12-29T10:24:09Z] exit=0

[2026-12-29T10:24:09Z] $ docker exec el9-nginx nginx
[2026-12-29T10:24:09Z] exit=0

[2026-12-29T10:24:10Z] $ docker exec el9-nginx sh -c cat /run/nginx.pid
258
[2026-12-29T10:24:10Z] exit=0
[2026-12-29T10:24:10Z] Step 26 repeat step 17 against nginx (DEFAULT)

[2026-12-29T10:24:10Z] $ docker exec client sh -c openssl s_client -connect el9-nginx:8443 -tls1_3 </dev/null
Connecting to 172.18.0.4
Can't use SSL_get_servername
depth=0 CN=el9-nginx
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9-nginx
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9-nginx
   i:CN=el9-nginx
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:24:09 2026 GMT; NotAfter: Dec 30 10:24:09 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUWrzThYs+uhAHhzFNAkNf5u+1lKEwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJZWw5LW5naW54MB4XDTI2MTIyOTEwMjQwOVoXDTI2MTIz
MDEwMjQwOVowFDESMBAGA1UEAwwJZWw5LW5naW54MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAuYz0qBXrmbsJGw/QZpnd0aLck6l8dXJ4oGgiU9LWQUQu
aqEz+JssOvOyZvozhk3G62rvqGFDupORMvhnmja8oyMT8fBC/pUgHKOPAxcwL+2e
T9cjqyHlUVuU+y4XYYsM+h5p8JBH7InkCGJ51lNXD+uLeYVXj6l1s9amarDj6n+3
RAe/5FWTERKYw7/2Td0kYe6beUqvpxKbU1IjrKa6Oo9MhP8BVMx2g3FvVnTfs0yA
OW6WckJmANMxWjwgBTvGmeqzqzlpPgCditlYJH6ATDWUUY7Kdpz2mi0zJkfus9aH
NGf55I2fzaiiHH5yqhSidRIA3BdTksMBGQ71Ij10lwIDAQABo1MwUTAdBgNVHQ4E
FgQUtvlALPt54MAmxTMQyHjy9VRYBdYwHwYDVR0jBBgwFoAUtvlALPt54MAmxTMQ
yHjy9VRYBdYwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEArI+P
9MYfTo3oKilYb+9EXCOtuJwHd3t8brQ5reA+Su1iEqZOhloKDabD8sqpOZx+Q21a
b/WlgD7FVI+7bswTGXEl/roJf5zGfJ9m6Khl+OedV1QRuvUN/AH3BU/bctTw0Nl1
kvylC39ezb0P7ghAnKcJ/p2QynCT8l5FCIxeqqPWqeWn5tyIr+g9VlAiVb+ahoZl
fjuMLECpUrLPeZKRruY1lt32gfXE6hFbOkaik9vh1UDhUhRZURaZhMoaFCPGF/In
cPN8YMVmGs/qd+27jLQfjY4ZzDr24uR0gvnXpq96fkw92yIjgBQxkb6DVgFkk0ym
aNb3LojicLJ44gZ4JA==
-----END CERTIFICATE-----
subject=CN=el9-nginx
issuer=CN=el9-nginx
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1337 bytes and written 1540 bytes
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
[2026-12-29T10:24:10Z] exit=0
[2026-12-29T10:24:10Z] Step 26 repeat step 18 against nginx (DEFAULT, restricted client)

[2026-12-29T10:24:10Z] $ docker exec client sh -c openssl s_client -connect el9-nginx:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.4
80B77D8CAB790000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:918:SSL alert number 40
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
[2026-12-29T10:24:10Z] exit=0
[2026-12-29T10:24:10Z] Step 26 repeat step 21 against nginx (apply DEFAULT:PQ)

[2026-12-29T10:24:10Z] $ docker exec el9-nginx update-crypto-policies --set DEFAULT:PQ
Setting system policy to DEFAULT:PQ
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T10:24:10Z] exit=0

[2026-12-29T10:24:10Z] $ docker exec el9-nginx update-crypto-policies --show
DEFAULT:PQ
[2026-12-29T10:24:11Z] exit=0

[2026-12-29T10:24:11Z] $ docker exec el9-nginx grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:24:11Z] exit=0

[2026-12-29T10:24:11Z] $ docker exec el9-nginx nginx -s stop
[2026-12-29T10:24:11Z] exit=0

[2026-12-29T10:24:12Z] $ docker exec el9-nginx nginx
[2026-12-29T10:24:12Z] exit=0
[2026-12-29T10:24:13Z] Step 26 repeat step 23 against nginx (DEFAULT:PQ, default and restricted clients)

[2026-12-29T10:24:13Z] $ docker exec client sh -c openssl s_client -connect el9-nginx:8443 -tls1_3 </dev/null
Connecting to 172.18.0.4
Can't use SSL_get_servername
depth=0 CN=el9-nginx
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9-nginx
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9-nginx
   i:CN=el9-nginx
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:24:09 2026 GMT; NotAfter: Dec 30 10:24:09 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUWrzThYs+uhAHhzFNAkNf5u+1lKEwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJZWw5LW5naW54MB4XDTI2MTIyOTEwMjQwOVoXDTI2MTIz
MDEwMjQwOVowFDESMBAGA1UEAwwJZWw5LW5naW54MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAuYz0qBXrmbsJGw/QZpnd0aLck6l8dXJ4oGgiU9LWQUQu
aqEz+JssOvOyZvozhk3G62rvqGFDupORMvhnmja8oyMT8fBC/pUgHKOPAxcwL+2e
T9cjqyHlUVuU+y4XYYsM+h5p8JBH7InkCGJ51lNXD+uLeYVXj6l1s9amarDj6n+3
RAe/5FWTERKYw7/2Td0kYe6beUqvpxKbU1IjrKa6Oo9MhP8BVMx2g3FvVnTfs0yA
OW6WckJmANMxWjwgBTvGmeqzqzlpPgCditlYJH6ATDWUUY7Kdpz2mi0zJkfus9aH
NGf55I2fzaiiHH5yqhSidRIA3BdTksMBGQ71Ij10lwIDAQABo1MwUTAdBgNVHQ4E
FgQUtvlALPt54MAmxTMQyHjy9VRYBdYwHwYDVR0jBBgwFoAUtvlALPt54MAmxTMQ
yHjy9VRYBdYwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEArI+P
9MYfTo3oKilYb+9EXCOtuJwHd3t8brQ5reA+Su1iEqZOhloKDabD8sqpOZx+Q21a
b/WlgD7FVI+7bswTGXEl/roJf5zGfJ9m6Khl+OedV1QRuvUN/AH3BU/bctTw0Nl1
kvylC39ezb0P7ghAnKcJ/p2QynCT8l5FCIxeqqPWqeWn5tyIr+g9VlAiVb+ahoZl
fjuMLECpUrLPeZKRruY1lt32gfXE6hFbOkaik9vh1UDhUhRZURaZhMoaFCPGF/In
cPN8YMVmGs/qd+27jLQfjY4ZzDr24uR0gvnXpq96fkw92yIjgBQxkb6DVgFkk0ym
aNb3LojicLJ44gZ4JA==
-----END CERTIFICATE-----
subject=CN=el9-nginx
issuer=CN=el9-nginx
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2425 bytes and written 1540 bytes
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
[2026-12-29T10:24:13Z] exit=0

[2026-12-29T10:24:13Z] $ docker exec client sh -c openssl s_client -connect el9-nginx:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.4
Can't use SSL_get_servername
depth=0 CN=el9-nginx
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=el9-nginx
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=el9-nginx
   i:CN=el9-nginx
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:24:09 2026 GMT; NotAfter: Dec 30 10:24:09 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUWrzThYs+uhAHhzFNAkNf5u+1lKEwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJZWw5LW5naW54MB4XDTI2MTIyOTEwMjQwOVoXDTI2MTIz
MDEwMjQwOVowFDESMBAGA1UEAwwJZWw5LW5naW54MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAuYz0qBXrmbsJGw/QZpnd0aLck6l8dXJ4oGgiU9LWQUQu
aqEz+JssOvOyZvozhk3G62rvqGFDupORMvhnmja8oyMT8fBC/pUgHKOPAxcwL+2e
T9cjqyHlUVuU+y4XYYsM+h5p8JBH7InkCGJ51lNXD+uLeYVXj6l1s9amarDj6n+3
RAe/5FWTERKYw7/2Td0kYe6beUqvpxKbU1IjrKa6Oo9MhP8BVMx2g3FvVnTfs0yA
OW6WckJmANMxWjwgBTvGmeqzqzlpPgCditlYJH6ATDWUUY7Kdpz2mi0zJkfus9aH
NGf55I2fzaiiHH5yqhSidRIA3BdTksMBGQ71Ij10lwIDAQABo1MwUTAdBgNVHQ4E
FgQUtvlALPt54MAmxTMQyHjy9VRYBdYwHwYDVR0jBBgwFoAUtvlALPt54MAmxTMQ
yHjy9VRYBdYwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEArI+P
9MYfTo3oKilYb+9EXCOtuJwHd3t8brQ5reA+Su1iEqZOhloKDabD8sqpOZx+Q21a
b/WlgD7FVI+7bswTGXEl/roJf5zGfJ9m6Khl+OedV1QRuvUN/AH3BU/bctTw0Nl1
kvylC39ezb0P7ghAnKcJ/p2QynCT8l5FCIxeqqPWqeWn5tyIr+g9VlAiVb+ahoZl
fjuMLECpUrLPeZKRruY1lt32gfXE6hFbOkaik9vh1UDhUhRZURaZhMoaFCPGF/In
cPN8YMVmGs/qd+27jLQfjY4ZzDr24uR0gvnXpq96fkw92yIjgBQxkb6DVgFkk0ym
aNb3LojicLJ44gZ4JA==
-----END CERTIFICATE-----
subject=CN=el9-nginx
issuer=CN=el9-nginx
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2425 bytes and written 1482 bytes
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
[2026-12-29T10:24:13Z] exit=0
[2026-12-29T10:24:13Z] Phase 4 complete

Script done on 2026-12-29 10:24:13+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:24:40+00:00 [COMMAND="bash /home/ubuntu/phase5.sh" <not executed on terminal>]
[2026-12-29T10:24:40Z] Phase 5: controls
[2026-12-29T10:24:40Z] Step 28: Rocky Linux 9 Phases 2 and 3

[2026-12-29T10:24:40Z] $ docker pull docker.io/rockylinux/rockylinux:9
9: Pulling from rockylinux/rockylinux

Digest: sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4
Status: Downloaded newer image for rockylinux/rockylinux:9
docker.io/rockylinux/rockylinux:9
[2026-12-29T10:24:44Z] exit=0

[2026-12-29T10:24:44Z] $ docker inspect --format {{index .RepoDigests 0}} docker.io/rockylinux/rockylinux:9
rockylinux/rockylinux@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4
[2026-12-29T10:24:44Z] exit=0

[2026-12-29T10:24:44Z] $ docker run -d --name rocky9 --network pqtest docker.io/rockylinux/rockylinux:9 sleep infinity
e950b1956ddf73953f960dc7b3dc4ae7f41c3ab84ca0b2e2d40a11d66498e20f
[2026-12-29T10:24:44Z] exit=0

[2026-12-29T10:24:44Z] $ docker exec rocky9 cat /etc/os-release
NAME="Rocky Linux"
VERSION="9.9 (Blue Onyx)"
RELEASE_TYPE="stable"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.9"
PLATFORM_ID="platform:el9"
PRETTY_NAME="Rocky Linux 9.9 (Blue Onyx)"
ANSI_COLOR="0;32"
LOGO="fedora-logo-icon"
CPE_NAME="cpe:/o:rocky:rocky:9::baseos"
HOME_URL="https://rockylinux.org/"
VENDOR_NAME="RESF"
VENDOR_URL="https://resf.org/"
BUG_REPORT_URL="https://bugs.rockylinux.org/"
SUPPORT_END="2032-05-31"
ROCKY_SUPPORT_PRODUCT="Rocky-Linux-9"
ROCKY_SUPPORT_PRODUCT_VERSION="9.9"
REDHAT_SUPPORT_PRODUCT="Rocky Linux"
REDHAT_SUPPORT_PRODUCT_VERSION="9.9"
[2026-12-29T10:24:45Z] exit=0

[2026-12-29T10:24:45Z] $ docker exec rocky9 openssl version
OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)
[2026-12-29T10:24:45Z] exit=0

[2026-12-29T10:24:45Z] $ docker exec rocky9 sh -c command -v update-crypto-policies || true; (rpm -q openssl crypto-policies crypto-policies-scripts 2>/dev/null || dpkg-query -W openssl 2>/dev/null || true)
/usr/bin/update-crypto-policies
openssl-3.5.9-1.el9_9.x86_64
crypto-policies-20260714-1.git65b74f7.el9.noarch
crypto-policies-scripts-20260714-1.git65b74f7.el9.noarch
[2026-12-29T10:24:45Z] exit=0

[2026-12-29T10:24:45Z] $ docker exec rocky9 sh -c if command -v update-crypto-policies >/dev/null 2>&1; then update-crypto-policies --show; else echo "update-crypto-policies not installed"; fi
DEFAULT
[2026-12-29T10:24:45Z] exit=0

[2026-12-29T10:24:45Z] $ docker exec rocky9 sh -c if [ -f /etc/crypto-policies/back-ends/opensslcnf.config ]; then grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config; else echo "no /etc/crypto-policies/back-ends/opensslcnf.config"; fi
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:24:45Z] exit=0

[2026-12-29T10:24:45Z] $ docker exec rocky9 sh -c openssl list -kem-algorithms | grep -i mlkem; echo "grep_exit=$?"
  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
  X25519MLKEM768 @ default
  X448MLKEM1024 @ default
  SecP256r1MLKEM768 @ default
  SecP384r1MLKEM1024 @ default
grep_exit=0
[2026-12-29T10:24:45Z] exit=0

[2026-12-29T10:24:45Z] $ docker exec rocky9 sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout /tmp/test.key -out /tmp/test.crt
...+.......+........+...+.........................+.....+....+...+.....+.......+...+.........+.....+++++++++++++++++++++++++++++++++++++++*...+......+.........+..+.......+..+.........+......+.+..+.+..+.......+...+........+.+...+..................+++++++++++++++++++++++++++++++++++++++*.+.........+....+.........+..+...+.+..+.........+...+..................+............+.......+.....+...+......+.........................+..+...+....+....................+...+...+.+...+......+......+...+...........+.+........+.+..+.......+...............+........+.........+..........++++++
.......+........................+.+...+++++++++++++++++++++++++++++++++++++++*.+++++++++++++++++++++++++++++++++++++++*.......+....+...+.........+.....+...+.+..+...+....+.................+.+..+......+......+...............+.+........+..........+..+.......+...+...+.........+.....+......+....+...+........+.+........+.............+..+...+.........+.+.........+...+..+......+.......+...+..+...+............+.+......+......+...+.....+......+.+..+.+..............+.+.....+....+.....+.......+...+...+...+...........+......+....+........+.+..+...+.+.........+..+...+......+....+......+......+........+....+...+........+.+...+......+............+.....+............+...+...+.+.........+..+....+...+..+.+...+.....+.+.....+...+...+...+.+...++++++
-----
[2026-12-29T10:24:45Z] exit=0

[2026-12-29T10:24:45Z] $ docker exec -d rocky9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
[2026-12-29T10:24:45Z] exit=0

[2026-12-29T10:24:47Z] $ docker exec rocky9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:24:48Z] exit=0

[2026-12-29T10:24:48Z] $ docker exec client sh -c openssl s_client -connect rocky9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.5
Can't use SSL_get_servername
depth=0 CN=test
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=test
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=test
   i:CN=test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:24:45 2026 GMT; NotAfter: Dec 30 10:24:45 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUJzTrT0QgiEzlevVN3aZKGMeyESwwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjkxMDI0NDVaFw0yNjEyMzAxMDI0
NDVaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQCt81nDXiC0xG3gMU1pn0fSbmJjxpMjr1ip6MWnBypbF+Nuzl1brSgwkWDj
LBsJrGTNRyI+q1Wh824gkT4wzEzM1tg6FiqC9/UeAOOCVfZUORNi1AtjjmfMy1aC
pzRaSYWrA7vUkQ5lRv39cbUvyZGjDoipEYP3UNc0IE+DVFQhT5ZNwOhCJbcIMDPg
e1Zit8NaO3zEgRfuscbIE6nkWa7+UHfTOf0sYiHUk4zc4dizeVM3+XKylxLbypKy
dFcHJOOaUGVA5dgtHkYdxVu4s54IC52FkPNDqs6O/cVyj4b673wW1Mn64ohJtddj
u0Ro6C7Fhqu0zzMA1ksgQcoKoWTdAgMBAAGjUzBRMB0GA1UdDgQWBBRZHwdhVTa3
maLyp7tERHUapNCnwDAfBgNVHSMEGDAWgBRZHwdhVTa3maLyp7tERHUapNCnwDAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQARgIMLAfOOr7kLxnYo
i7xu3+xFEdmLPiLpJMios4kCAGvcJCTHcf6V4M7YlDrF1OwhDNefkl6bQ8896YVi
COUOq3jvmzGpKzbdxpCxe3umNRXclKaLW98NdJSz1JDe8xkBGVDnSdrsnbZ3xGW7
uAdojPZjeiKN2myTxe9VLGuV2Ji4Bv4YozFIPS1jECwymYTpifFr2g0hK5dFRPrC
aipXJ1LNQeGNZqyB/jzZHig9Cp5mTR6pe1nSPw+TSiXwoguyGSjdEClxfBUSBqxa
WsIYGvriFkjLLSZlKgYKOkP9GUXcsbV1IMajh3DUU/xpUU11vtYjKjqtLE6eUZEk
JHEt
-----END CERTIFICATE-----
subject=CN=test
issuer=CN=test
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1327 bytes and written 1540 bytes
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
    Session-ID: 794949E84F5959DF4533E05DC2DFB1D068BA4182216D081438CD5C3FA12DB2CB
    Session-ID-ctx:
    Resumption PSK: 7B8358EB432C14B387E63A8A12191B9861EF69075B6A071431FD3B06473FB5A469E73D87A57B4255D25572F4B8C11F4B
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 09 82 b7 4e 87 6a 95 24-84 32 d7 67 14 9d 94 cf   ...N.j.$.2.g....
    0010 - 66 81 ed d8 19 52 6a ed-d8 8f c2 ce 15 c1 d9 db   f....Rj.........
    0020 - 57 31 f6 c9 e3 c9 6d f8-8b 16 24 01 a4 62 8b b9   W1....m...$..b..
    0030 - 8d 6b 4a 78 d3 22 00 c7-2e 6a 2a 72 55 29 eb 18   .kJx."...j*rU)..
    0040 - ef 71 72 e8 69 53 f2 22-ca a5 b3 30 73 95 ce d7   .qr.iS."...0s...
    0050 - fe 77 d2 d2 23 9e 17 c5-d0 e5 99 4d 1f 33 c1 84   .w..#......M.3..
    0060 - ec c6 a4 71 ad 0e 50 e5-c6 60 53 6c 90 45 f3 ff   ...q..P..`Sl.E..
    0070 - a4 8c 35 0f d5 02 01 35-2b ee e4 d5 e9 07 36 2f   ..5....5+.....6/
    0080 - 98 58 b4 8c f4 c5 54 37-24 9d e3 48 b1 f0 32 ae   .X....T7$..H..2.
    0090 - 99 16 d2 33 ac b0 ed b0-45 5d 19 6f ec 7e 46 52   ...3....E].o.~FR
    00a0 - db 89 8a 86 c3 c6 3d b7-39 4c d4 14 a2 a0 a0 97   ......=.9L......
    00b0 - fe 1a b8 c7 ee ea 0f ed-d3 5b e2 29 d5 79 53 0a   .........[.).yS.
    00c0 - 55 22 e4 30 1b 2f 3e 12-68 dd 6b 3c 62 8a 23 35   U".0./>.h.k<b.#5

    Start Time: 1798539888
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
    Session-ID: 70444A105D8F196512793DA7C0F13DEB359D06FC4ECEF5BF434462A648F2FCF0
    Session-ID-ctx:
    Resumption PSK: 41B024B607E6D90359E3D256FA023D9F072611883441C9E98B55D0924080A8109C7F73F17782769085015A5C4D69AEB4
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 09 82 b7 4e 87 6a 95 24-84 32 d7 67 14 9d 94 cf   ...N.j.$.2.g....
    0010 - 21 75 58 d3 86 ac cc 8e-a2 06 f7 b2 4f 94 07 cb   !uX.........O...
    0020 - 55 84 38 bf 3e 45 92 aa-39 1d d8 06 d4 76 cd 3f   U.8.>E..9....v.?
    0030 - 55 c5 09 32 b7 b9 f1 7d-34 ca 58 b1 0c 73 3e 08   U..2...}4.X..s>.
    0040 - eb 73 6d 1d f0 ad b6 66-6a aa ba 25 f4 40 8c 45   .sm....fj..%.@.E
    0050 - 98 ef 08 1f c7 fb 1a c1-03 79 63 ee c3 4e d3 4b   .........yc..N.K
    0060 - 54 cc 62 a4 6d 26 19 63-30 d9 ac 3d fc 11 12 ac   T.b.m&.c0..=....
    0070 - 73 20 82 c9 1f 26 7b 99-bd 31 88 e7 e3 4b af c0   s ...&{..1...K..
    0080 - da e3 a4 f2 fe 2c 96 92-e3 0e c5 f2 b2 4d 01 47   .....,.......M.G
    0090 - 94 b9 27 8c 00 a9 d7 5b-79 4c 9d 1d 9a 13 7c bb   ..'....[yL....|.
    00a0 - 3e 64 5e c5 b1 1d fb ab-db ec 19 1a 79 2a fe 2c   >d^.........y*.,
    00b0 - d2 26 49 2a 7d 58 30 2e-99 dc 48 4c 24 3e 17 95   .&I*}X0...HL$>..
    00c0 - 36 3f e6 d9 de 0a 75 ab-a1 1a 1e 6c 3a 23 07 7d   6?....u....l:#.}

    Start Time: 1798539888
    Timeout   : 7200 (sec)
    Verify return code: 18 (self-signed certificate)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
[2026-12-29T10:24:48Z] exit=0

[2026-12-29T10:24:48Z] $ docker exec client sh -c openssl s_client -connect rocky9:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.5
80973316427E0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:918:SSL alert number 40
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
[2026-12-29T10:24:48Z] exit=0

[2026-12-29T10:24:48Z] $ docker exec client sh -c openssl s_client -connect rocky9:8443 -tls1_3 -groups X25519MLKEM768:X25519 </dev/null
Connecting to 172.18.0.5
Can't use SSL_get_servername
depth=0 CN=test
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=test
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=test
   i:CN=test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:24:45 2026 GMT; NotAfter: Dec 30 10:24:45 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUJzTrT0QgiEzlevVN3aZKGMeyESwwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjkxMDI0NDVaFw0yNjEyMzAxMDI0
NDVaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQCt81nDXiC0xG3gMU1pn0fSbmJjxpMjr1ip6MWnBypbF+Nuzl1brSgwkWDj
LBsJrGTNRyI+q1Wh824gkT4wzEzM1tg6FiqC9/UeAOOCVfZUORNi1AtjjmfMy1aC
pzRaSYWrA7vUkQ5lRv39cbUvyZGjDoipEYP3UNc0IE+DVFQhT5ZNwOhCJbcIMDPg
e1Zit8NaO3zEgRfuscbIE6nkWa7+UHfTOf0sYiHUk4zc4dizeVM3+XKylxLbypKy
dFcHJOOaUGVA5dgtHkYdxVu4s54IC52FkPNDqs6O/cVyj4b673wW1Mn64ohJtddj
u0Ro6C7Fhqu0zzMA1ksgQcoKoWTdAgMBAAGjUzBRMB0GA1UdDgQWBBRZHwdhVTa3
maLyp7tERHUapNCnwDAfBgNVHSMEGDAWgBRZHwdhVTa3maLyp7tERHUapNCnwDAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQARgIMLAfOOr7kLxnYo
i7xu3+xFEdmLPiLpJMios4kCAGvcJCTHcf6V4M7YlDrF1OwhDNefkl6bQ8896YVi
COUOq3jvmzGpKzbdxpCxe3umNRXclKaLW98NdJSz1JDe8xkBGVDnSdrsnbZ3xGW7
uAdojPZjeiKN2myTxe9VLGuV2Ji4Bv4YozFIPS1jECwymYTpifFr2g0hK5dFRPrC
aipXJ1LNQeGNZqyB/jzZHig9Cp5mTR6pe1nSPw+TSiXwoguyGSjdEClxfBUSBqxa
WsIYGvriFkjLLSZlKgYKOkP9GUXcsbV1IMajh3DUU/xpUU11vtYjKjqtLE6eUZEk
JHEt
-----END CERTIFICATE-----
subject=CN=test
issuer=CN=test
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1420 bytes and written 1720 bytes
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
    Session-ID: 60CEBD9E1B1A16DA779149461C6101EE613ECEEBD7146DC282BC035A9DF3772B
    Session-ID-ctx:
    Resumption PSK: C8383E7027D9416F96F1345F6E8E64FF38F1D3B93E7B9B5FCB97B79F843125148017F2B6D723D4874847AFDF85311A65
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 09 82 b7 4e 87 6a 95 24-84 32 d7 67 14 9d 94 cf   ...N.j.$.2.g....
    0010 - 05 6a 77 94 48 2c c7 b2-05 73 20 fb 80 69 b8 bb   .jw.H,...s ..i..
    0020 - 01 df db e1 a7 38 8a d5-fc ad 5a 4e f6 da 5e 0f   .....8....ZN..^.
    0030 - 63 30 00 9d 70 ea 5c 1b-a7 c0 a6 f7 5b 4f 11 23   c0..p.\.....[O.#
    0040 - a8 a9 6c 80 5a b1 8b 06-6c f5 fb cc 4d c8 97 1d   ..l.Z...l...M...
    0050 - ea f8 e5 40 44 59 20 2a-25 e0 3e d6 35 26 c5 4f   ...@DY *%.>.5&.O
    0060 - d0 d2 81 cf a4 81 e9 29-0c 91 b2 03 28 cc 4a 53   .......)....(.JS
    0070 - 83 8f 5c c0 d6 59 2d 5c-f4 8b fb 85 1c f3 69 01   ..\..Y-\......i.
    0080 - 9e 3c ab 49 66 90 90 6a-9e 15 dc 1f ac 34 f7 db   .<.If..j.....4..
    0090 - b4 6d ad e0 8a ea 84 ca-8c 1d e9 8f 7a 8a 8e de   .m..........z...
    00a0 - f1 f6 e7 d3 3c ab 0e 78-48 3b 3b c3 31 0c e3 88   ....<..xH;;.1...
    00b0 - 81 65 70 ec d3 92 9c 8f-b6 48 78 cb 65 a8 5c d5   .ep......Hx.e.\.
    00c0 - cb 84 5c d7 4f f8 2e cf-04 37 2f 4e 0f 83 25 00   ..\.O....7/N..%.

    Start Time: 1798539888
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
    Session-ID: A22B8E2F5B7B7168109F37328656869A01FA3A3AA388E22A08A83CDA90006129
    Session-ID-ctx:
    Resumption PSK: 66187DB4EA758A890061B0A1809BBE3243E3719D08297908834933FD7FA89DF421A31AEA1224125BD3F4A607C088BE59
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 09 82 b7 4e 87 6a 95 24-84 32 d7 67 14 9d 94 cf   ...N.j.$.2.g....
    0010 - 86 ed e8 ae 0a f2 9c fb-77 63 84 0f 6c cb 11 29   ........wc..l..)
    0020 - 67 39 af 4c 37 69 db 5e-4b 10 4e 9d c5 dc 76 ff   g9.L7i.^K.N...v.
    0030 - 18 e7 89 e1 74 49 31 60-63 37 ca 72 65 cd 05 4b   ....tI1`c7.re..K
    0040 - 28 48 90 52 50 5a a1 50-4c 76 25 c1 77 8a 9c 84   (H.RPZ.PLv%.w...
    0050 - 52 ff 70 12 76 3a 76 44-19 fc b5 75 14 4c 64 1b   R.p.v:vD...u.Ld.
    0060 - 2f 6b 7d a4 f2 1c d9 01-4f 54 86 da 72 36 f6 d6   /k}.....OT..r6..
    0070 - ac a0 da 3b da 7b a4 76-26 39 a7 f0 ad 15 64 4f   ...;.{.v&9....dO
    0080 - d3 57 43 26 b1 bb d5 12-fa 85 0a d4 07 d0 ea e0   .WC&............
    0090 - 05 f9 65 c6 a0 5b 3a 14-13 82 9f 10 27 6d 03 4a   ..e..[:.....'m.J
    00a0 - 68 d8 3d 45 e8 80 75 e9-62 75 82 b3 5e d1 ac d2   h.=E..u.bu..^...
    00b0 - 73 22 81 82 a6 2a df 5c-0f 37 2e 7c cc 6d 07 b9   s"...*.\.7.|.m..
    00c0 - b8 98 23 6b 1e cd f6 d6-9f f6 bd 01 ee 21 20 ea   ..#k.........! .

    Start Time: 1798539888
    Timeout   : 7200 (sec)
    Verify return code: 18 (self-signed certificate)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
[2026-12-29T10:24:48Z] exit=0

[2026-12-29T10:24:48Z] $ docker exec rocky9 sh -c if ! command -v update-crypto-policies >/dev/null 2>&1; then dnf -y install crypto-policies-scripts; fi
[2026-12-29T10:24:48Z] exit=0

[2026-12-29T10:24:48Z] $ docker exec rocky9 update-crypto-policies --set DEFAULT:PQ
Setting system policy to DEFAULT:PQ
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T10:24:48Z] exit=0

[2026-12-29T10:24:48Z] $ docker exec rocky9 update-crypto-policies --show
DEFAULT:PQ
[2026-12-29T10:24:48Z] exit=0

[2026-12-29T10:24:48Z] $ docker exec rocky9 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
[2026-12-29T10:24:48Z] exit=0
killing 55 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
killing 62 openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key

[2026-12-29T10:24:49Z] $ docker exec -d rocky9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
[2026-12-29T10:24:49Z] exit=0

[2026-12-29T10:24:51Z] $ docker exec rocky9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:24:51Z] exit=0

[2026-12-29T10:24:51Z] $ docker exec client sh -c openssl s_client -connect rocky9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.5
Can't use SSL_get_servername
depth=0 CN=test
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=test
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=test
   i:CN=test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:24:45 2026 GMT; NotAfter: Dec 30 10:24:45 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUJzTrT0QgiEzlevVN3aZKGMeyESwwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjkxMDI0NDVaFw0yNjEyMzAxMDI0
NDVaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQCt81nDXiC0xG3gMU1pn0fSbmJjxpMjr1ip6MWnBypbF+Nuzl1brSgwkWDj
LBsJrGTNRyI+q1Wh824gkT4wzEzM1tg6FiqC9/UeAOOCVfZUORNi1AtjjmfMy1aC
pzRaSYWrA7vUkQ5lRv39cbUvyZGjDoipEYP3UNc0IE+DVFQhT5ZNwOhCJbcIMDPg
e1Zit8NaO3zEgRfuscbIE6nkWa7+UHfTOf0sYiHUk4zc4dizeVM3+XKylxLbypKy
dFcHJOOaUGVA5dgtHkYdxVu4s54IC52FkPNDqs6O/cVyj4b673wW1Mn64ohJtddj
u0Ro6C7Fhqu0zzMA1ksgQcoKoWTdAgMBAAGjUzBRMB0GA1UdDgQWBBRZHwdhVTa3
maLyp7tERHUapNCnwDAfBgNVHSMEGDAWgBRZHwdhVTa3maLyp7tERHUapNCnwDAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQARgIMLAfOOr7kLxnYo
i7xu3+xFEdmLPiLpJMios4kCAGvcJCTHcf6V4M7YlDrF1OwhDNefkl6bQ8896YVi
COUOq3jvmzGpKzbdxpCxe3umNRXclKaLW98NdJSz1JDe8xkBGVDnSdrsnbZ3xGW7
uAdojPZjeiKN2myTxe9VLGuV2Ji4Bv4YozFIPS1jECwymYTpifFr2g0hK5dFRPrC
aipXJ1LNQeGNZqyB/jzZHig9Cp5mTR6pe1nSPw+TSiXwoguyGSjdEClxfBUSBqxa
WsIYGvriFkjLLSZlKgYKOkP9GUXcsbV1IMajh3DUU/xpUU11vtYjKjqtLE6eUZEk
JHEt
-----END CERTIFICATE-----
subject=CN=test
issuer=CN=test
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2415 bytes and written 1540 bytes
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
[2026-12-29T10:24:52Z] exit=0

[2026-12-29T10:24:52Z] $ docker exec client sh -c openssl s_client -connect rocky9:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.5
Can't use SSL_get_servername
depth=0 CN=test
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=test
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=test
   i:CN=test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:24:45 2026 GMT; NotAfter: Dec 30 10:24:45 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUJzTrT0QgiEzlevVN3aZKGMeyESwwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjkxMDI0NDVaFw0yNjEyMzAxMDI0
NDVaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQCt81nDXiC0xG3gMU1pn0fSbmJjxpMjr1ip6MWnBypbF+Nuzl1brSgwkWDj
LBsJrGTNRyI+q1Wh824gkT4wzEzM1tg6FiqC9/UeAOOCVfZUORNi1AtjjmfMy1aC
pzRaSYWrA7vUkQ5lRv39cbUvyZGjDoipEYP3UNc0IE+DVFQhT5ZNwOhCJbcIMDPg
e1Zit8NaO3zEgRfuscbIE6nkWa7+UHfTOf0sYiHUk4zc4dizeVM3+XKylxLbypKy
dFcHJOOaUGVA5dgtHkYdxVu4s54IC52FkPNDqs6O/cVyj4b673wW1Mn64ohJtddj
u0Ro6C7Fhqu0zzMA1ksgQcoKoWTdAgMBAAGjUzBRMB0GA1UdDgQWBBRZHwdhVTa3
maLyp7tERHUapNCnwDAfBgNVHSMEGDAWgBRZHwdhVTa3maLyp7tERHUapNCnwDAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQARgIMLAfOOr7kLxnYo
i7xu3+xFEdmLPiLpJMios4kCAGvcJCTHcf6V4M7YlDrF1OwhDNefkl6bQ8896YVi
COUOq3jvmzGpKzbdxpCxe3umNRXclKaLW98NdJSz1JDe8xkBGVDnSdrsnbZ3xGW7
uAdojPZjeiKN2myTxe9VLGuV2Ji4Bv4YozFIPS1jECwymYTpifFr2g0hK5dFRPrC
aipXJ1LNQeGNZqyB/jzZHig9Cp5mTR6pe1nSPw+TSiXwoguyGSjdEClxfBUSBqxa
WsIYGvriFkjLLSZlKgYKOkP9GUXcsbV1IMajh3DUU/xpUU11vtYjKjqtLE6eUZEk
JHEt
-----END CERTIFICATE-----
subject=CN=test
issuer=CN=test
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2415 bytes and written 1482 bytes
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
    Session-ID: 4DA92BB0A4B8F8310F3C154CF817DD56CC324E0FACFB9511D97C409B0E637787
    Session-ID-ctx:
    Resumption PSK: F927308B2645482FADF26C717497613F50EC25E9A8C41535020A49EDB535C33C56F869530E1D9E1BB41326ADDFA9E30B
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - a4 d9 66 9d f1 bb 14 7e-c0 c8 01 c0 a8 ed 47 e8   ..f....~......G.
    0010 - ed e3 ac a8 4d ef b9 a9-f5 3b 3f 7c 17 70 02 6f   ....M....;?|.p.o
    0020 - 36 be 30 13 81 68 8a c8-9c 4e 4c fc 12 13 62 d5   6.0..h...NL...b.
    0030 - d6 bf 3d 5e b3 d6 37 0f-ec 77 07 5c c1 a8 22 d4   ..=^..7..w.\..".
    0040 - 55 a3 e7 63 e1 9b 69 de-37 7d e5 81 6c 34 69 1c   U..c..i.7}..l4i.
    0050 - bd 88 b7 f1 73 ec 84 17-0d 9b 53 62 e9 52 f7 bc   ....s.....Sb.R..
    0060 - 62 2a 52 c6 bc 73 65 31-23 e2 f4 4c 8b 0a fd 81   b*R..se1#..L....
    0070 - 23 fd 79 5e a0 93 e4 3f-30 60 1c 83 f6 24 a2 b5   #.y^...?0`...$..
    0080 - 21 ca 1f d2 3d af 9d fd-5d 89 0d d6 ff 76 98 f1   !...=...]....v..
    0090 - c5 6e c1 59 6c 91 bb ad-e4 d0 01 bc 81 b2 88 cf   .n.Yl...........
    00a0 - ba df 46 6d ae 07 4e 1f-c0 d4 14 1f cf 53 99 ad   ..Fm..N......S..
    00b0 - 91 0a 8d 81 fe db 0c fb-5d 2d ac 01 4d 26 9b 89   ........]-..M&..
    00c0 - 28 6b 3e d9 c6 ea 7a 17-cf 02 f8 2b c2 e4 b2 78   (k>...z....+...x

    Start Time: 1798539892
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
    Session-ID: BFCCB16A8820DD8AA983C6E6094555FBB5640AF00C1234513BE96397841C510E
    Session-ID-ctx:
    Resumption PSK: 1621FE6D33EC4BDF1CA5986D253FB08A0D994117669188A17B2507FF851D79E7B23DFCD13601E2BCB397DC61ACFB70E0
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - a4 d9 66 9d f1 bb 14 7e-c0 c8 01 c0 a8 ed 47 e8   ..f....~......G.
    0010 - 41 53 06 0e 79 b7 27 8e-3d 19 09 e2 dd d0 49 e1   AS..y.'.=.....I.
    0020 - 3c 32 20 bb a9 d7 a0 5b-90 fc db ab 1b 32 2c 3f   <2 ....[.....2,?
    0030 - 7a ef bf 14 92 31 37 91-2b 85 f7 b6 de b0 3c 81   z....17.+.....<.
    0040 - ce 1e f3 69 b7 b8 78 f2-4d c5 02 40 ac 53 3b 19   ...i..x.M..@.S;.
    0050 - 31 5d d0 ff 40 e6 5c f0-03 a1 26 00 a3 a2 1b 5f   1]..@.\...&...._
    0060 - 7b 7e bd 05 33 96 d4 eb-ce 28 b8 82 09 3b b5 40   {~..3....(...;.@
    0070 - de b1 c6 4e 88 f8 7e f3-1a b0 45 dd 50 2d e0 1a   ...N..~...E.P-..
    0080 - 11 00 18 82 ed cc 43 e7-5a 72 8f f9 49 26 b9 9d   ......C.Zr..I&..
    0090 - 66 df 78 b2 d6 67 8e 71-57 1e 80 a4 ae fe e6 6d   f.x..g.qW......m
    00a0 - b4 d4 23 8f f7 82 39 81-6b bb 0f b2 19 87 4d 7e   ..#...9.k.....M~
    00b0 - 53 97 54 e5 1a 91 ce 02-bd 43 1c 22 51 14 05 08   S.T......C."Q...
    00c0 - 98 74 ea a1 6f 55 02 d1-6f d1 69 76 05 96 c0 a2   .t..oU..o.iv....

    Start Time: 1798539892
    Timeout   : 7200 (sec)
    Verify return code: 18 (self-signed certificate)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
[2026-12-29T10:24:52Z] exit=0

[2026-12-29T10:24:52Z] $ docker exec rocky9 update-crypto-policies --set DEFAULT
Setting system policy to DEFAULT
Note: System-wide crypto policies are applied on application start-up.
It is recommended to restart the system for the change of policies
to fully take place.
[2026-12-29T10:24:52Z] exit=0

[2026-12-29T10:24:52Z] $ docker exec rocky9 update-crypto-policies --show
DEFAULT
[2026-12-29T10:24:52Z] exit=0
killing 114 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
killing 120 openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key

[2026-12-29T10:24:53Z] $ docker exec -d rocky9 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
[2026-12-29T10:24:53Z] exit=0

[2026-12-29T10:24:55Z] $ docker exec rocky9 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:24:55Z] exit=0

[2026-12-29T10:24:55Z] $ docker exec client sh -c openssl s_client -connect rocky9:8443 -tls1_3 </dev/null
Connecting to 172.18.0.5
Can't use SSL_get_servername
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=test
   i:CN=test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:24:45 2026 GMT; NotAfter: Dec 30 10:24:45 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUJzTrT0QgiEzlevVN3aZKGMeyESwwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjkxMDI0NDVaFw0yNjEyMzAxMDI0
NDVaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQCt81nDXiC0xG3gMU1pn0fSbmJjxpMjr1ip6MWnBypbF+Nuzl1brSgwkWDj
LBsJrGTNRyI+q1Wh824gkT4wzEzM1tg6FiqC9/UeAOOCVfZUORNi1AtjjmfMy1aC
pzRaSYWrA7vUkQ5lRv39cbUvyZGjDoipEYP3UNc0IE+DVFQhT5ZNwOhCJbcIMDPg
e1Zit8NaO3zEgRfuscbIE6nkWa7+UHfTOf0sYiHUk4zc4dizeVM3+XKylxLbypKy
dFcHJOOaUGVA5dgtHkYdxVu4s54IC52FkPNDqs6O/cVyj4b673wW1Mn64ohJtddj
u0Ro6C7Fhqu0zzMA1ksgQcoKoWTdAgMBAAGjUzBRMB0GA1UdDgQWBBRZHwdhVTa3
maLyp7tERHUapNCnwDAfBgNVHSMEGDAWgBRZHwdhVTa3maLyp7tERHUapNCnwDAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQARgIMLAfOOr7kLxnYo
i7xu3+xFEdmLPiLpJMios4kCAGvcJCTHcf6V4M7YlDrF1OwhDNefkl6bQ8896YVi
COUOq3jvmzGpKzbdxpCxe3umNRXclKaLW98NdJSz1JDe8xkBGVDnSdrsnbZ3xGW7
uAdojPZjeiKN2myTxe9VLGuV2Ji4Bv4YozFIPS1jECwymYTpifFr2g0hK5dFRPrC
aipXJ1LNQeGNZqyB/jzZHig9Cp5mTR6pe1nSPw+TSiXwoguyGSjdEClxfBUSBqxa
WsIYGvriFkjLLSZlKgYKOkP9GUXcsbV1IMajh3DUU/xpUU11vtYjKjqtLE6eUZEk
JHEt
-----END CERTIFICATE-----
subject=CN=test
issuer=CN=test
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1327 bytes and written 1540 bytes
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
depth=0 CN=test
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=test
verify return:1
DONE
---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
    Session-ID: 991455892C4C6EF25353C8CFF74A8F4DA034A75785A3563026E01CADE2944587
    Session-ID-ctx:
    Resumption PSK: B35B452FB576776C5F85141A8A0BC1E4870081D146670CD3242115390D9A58733EFAA724C038F16B74B001F90550022F
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 52 61 e8 a1 96 29 e0 4c-db 32 df ad 0c d0 5c 0d   Ra...).L.2....\.
    0010 - 2b f3 ff 2c dc 29 e6 fa-e0 c9 48 7f b7 eb 4e 97   +..,.)....H...N.
    0020 - 98 63 a5 30 ec d4 93 f5-a7 af 29 0d 7a 96 b8 b1   .c.0......).z...
    0030 - 76 4a 4a ed 82 25 07 a1-80 64 f8 24 7b 44 fe b6   vJJ..%...d.${D..
    0040 - 91 44 07 e4 56 ec 9f 4f-56 f8 35 de 84 91 d3 77   .D..V..OV.5....w
    0050 - 97 81 c3 90 5d 8a 9f 51-c8 db 6b 1f fb b4 a5 cf   ....]..Q..k.....
    0060 - d4 60 e3 6c e4 9c 0f a1-3b 04 b1 c6 70 bd 1c 78   .`.l....;...p..x
    0070 - 84 b8 84 d0 0c 97 5c 8f-4b 38 50 23 8d d0 91 0f   ......\.K8P#....
    0080 - bb 84 4b 73 fa 62 94 42-33 ac 77 d9 57 10 2d 0d   ..Ks.b.B3.w.W.-.
    0090 - bf 18 ff 13 6e d6 83 04-20 6f cc 0c df 11 17 62   ....n... o.....b
    00a0 - fe 25 42 44 85 42 83 6f-b5 7c dd 3d b4 0e 21 b9   .%BD.B.o.|.=..!.
    00b0 - fe d2 07 66 b4 41 0a 83-20 e0 12 03 1a 34 21 3b   ...f.A.. ....4!;
    00c0 - 3f a5 82 86 e0 e8 61 08-c0 11 eb 36 10 6a 16 2b   ?.....a....6.j.+

    Start Time: 1798539895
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
    Session-ID: 311AAD8CC60B5788354838ABBB7A48A6E127B7FC2CF734028ED9529A4D655E25
    Session-ID-ctx:
    Resumption PSK: AC8176EB134B498CD5BA1BDCB8BC8E47D22A253B9F6100A42A888175650C5BE10DF6F3DEF5C454EC18A18C4B8A83EA91
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 52 61 e8 a1 96 29 e0 4c-db 32 df ad 0c d0 5c 0d   Ra...).L.2....\.
    0010 - 84 ff f8 88 8b c6 d3 6a-52 cc 3b e7 3b c0 22 9f   .......jR.;.;.".
    0020 - 79 7c 0f fa cc 23 cd 6d-af 24 79 91 21 fa 74 45   y|...#.m.$y.!.tE
    0030 - 40 13 75 45 5f 88 86 4b-36 f7 4b b0 27 35 ea e3   @.uE_..K6.K.'5..
    0040 - f0 56 bd c6 a9 e6 3e ea-f6 45 51 dd 65 2b 12 6c   .V....>..EQ.e+.l
    0050 - 5d 68 bc e6 24 1a f0 31-f1 a0 38 e0 42 24 c8 21   ]h..$..1..8.B$.!
    0060 - 2c 64 9d 23 37 09 60 75-e2 a7 99 55 79 da eb 48   ,d.#7.`u...Uy..H
    0070 - 84 c2 04 b1 0d 69 87 9b-01 6a de bd b5 3b f0 37   .....i...j...;.7
    0080 - 93 b1 05 29 78 9c 2c 01-33 e2 8f eb c8 2f fc 07   ...)x.,.3..../..
    0090 - 04 a5 04 02 fd 9d 9e 92-1c 0b c3 31 dd 21 b0 02   ...........1.!..
    00a0 - a0 30 fc ee 91 12 a4 ff-67 cf 62 87 5d 5e 64 72   .0......g.b.]^dr
    00b0 - 8f 89 06 e3 99 4c 31 45-b6 a2 92 e7 e1 49 a4 aa   .....L1E.....I..
    00c0 - 69 d3 03 af fd 5e 5e bd-4c ca ee d9 12 16 bd 8d   i....^^.L.......

    Start Time: 1798539895
    Timeout   : 7200 (sec)
    Verify return code: 18 (self-signed certificate)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
[2026-12-29T10:24:55Z] exit=0
[2026-12-29T10:24:55Z] Step 29a: CentOS Stream 10 steps 10 to 17

[2026-12-29T10:24:55Z] $ docker pull quay.io/centos/centos:stream10
stream10: Pulling from centos/centos

Digest: sha256:cd6f26541b81c79888f35ef10f0df31add383717774d84f3b73cec3d742f1a01
Status: Downloaded newer image for quay.io/centos/centos:stream10
quay.io/centos/centos:stream10
[2026-12-29T10:24:59Z] exit=0

[2026-12-29T10:24:59Z] $ docker inspect --format {{index .RepoDigests 0}} quay.io/centos/centos:stream10
quay.io/centos/centos@sha256:cd6f26541b81c79888f35ef10f0df31add383717774d84f3b73cec3d742f1a01
[2026-12-29T10:24:59Z] exit=0

[2026-12-29T10:24:59Z] $ docker run -d --name cs10 --network pqtest quay.io/centos/centos:stream10 sleep infinity
1d4817e2b8a8c68c1b118ae2817374d4bf71bce0c2af09f5862c6289c9785910
[2026-12-29T10:25:00Z] exit=0

[2026-12-29T10:25:00Z] $ docker exec cs10 cat /etc/os-release
NAME="CentOS Stream"
VERSION="10 (Coughlan)"
RELEASE_TYPE=stable
ID="centos"
ID_LIKE="rhel fedora"
VERSION_ID="10"
PLATFORM_ID="platform:el10"
PRETTY_NAME="CentOS Stream 10 (Coughlan)"
ANSI_COLOR="0;31"
LOGO="fedora-logo-icon"
CPE_NAME="cpe:/o:centos:centos:10"
HOME_URL="https://centos.org/"
VENDOR_NAME="CentOS"
VENDOR_URL="https://centos.org/"
BUG_REPORT_URL="https://issues.redhat.com/"
REDHAT_SUPPORT_PRODUCT="Red Hat Enterprise Linux 10"
REDHAT_SUPPORT_PRODUCT_VERSION="CentOS Stream"
[2026-12-29T10:25:00Z] exit=0

[2026-12-29T10:25:00Z] $ docker exec cs10 openssl version
OCI runtime exec failed: exec failed: unable to start container process: exec: "openssl": executable file not found in $PATH
[2026-12-29T10:25:00Z] exit=0

[2026-12-29T10:25:00Z] $ docker exec cs10 sh -c command -v update-crypto-policies || true; (rpm -q openssl crypto-policies crypto-policies-scripts 2>/dev/null || dpkg-query -W openssl 2>/dev/null || true)
/usr/bin/update-crypto-policies
package openssl is not installed
crypto-policies-20260811-1.git4dcd294.el10.noarch
crypto-policies-scripts-20260811-1.git4dcd294.el10.noarch
[2026-12-29T10:25:00Z] exit=0

[2026-12-29T10:25:00Z] $ docker exec cs10 sh -c if command -v update-crypto-policies >/dev/null 2>&1; then update-crypto-policies --show; else echo "update-crypto-policies not installed"; fi
DEFAULT
[2026-12-29T10:25:01Z] exit=0

[2026-12-29T10:25:01Z] $ docker exec cs10 sh -c if [ -f /etc/crypto-policies/back-ends/opensslcnf.config ]; then grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config; else echo "no /etc/crypto-policies/back-ends/opensslcnf.config"; fi
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*?X25519:?secp256r1:?X448:?secp521r1:?secp384r1:?ffdhe2048:?ffdhe3072:?ffdhe4096:?ffdhe6144:?ffdhe8192
[2026-12-29T10:25:01Z] exit=0

[2026-12-29T10:25:01Z] $ docker exec cs10 sh -c openssl list -kem-algorithms | grep -i mlkem; echo "grep_exit=$?"
sh: line 1: openssl: command not found
grep_exit=1
[2026-12-29T10:25:01Z] exit=0

[2026-12-29T10:25:01Z] $ docker exec cs10 sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout /tmp/test.key -out /tmp/test.crt
sh: line 1: openssl: command not found
[2026-12-29T10:25:01Z] exit=0

[2026-12-29T10:25:01Z] $ docker exec cs10 sh -c if ! command -v update-crypto-policies >/dev/null 2>&1; then dnf -y install crypto-policies-scripts; fi
[2026-12-29T10:25:01Z] exit=0

[2026-12-29T10:25:02Z] $ docker exec -d cs10 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
[2026-12-29T10:25:02Z] exit=0

[2026-12-29T10:25:04Z] $ docker exec cs10 sh -c cat /tmp/s_server.log
sh: line 1: openssl: command not found
[2026-12-29T10:25:04Z] exit=0

[2026-12-29T10:25:04Z] $ docker exec client sh -c openssl s_client -connect cs10:8443 -tls1_3 </dev/null
8067E8F4C47F0000:error:8000006F:system library:BIO_connect:Connection refused:../crypto/bio/bio_sock2.c:183:calling connect()
8067E8F4C47F0000:error:10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:185:
connect:errno=111
[2026-12-29T10:25:04Z] exit=0
[2026-12-29T10:25:04Z] Step 29b: Rocky Linux 10 steps 10 to 17

[2026-12-29T10:25:04Z] $ docker pull docker.io/rockylinux/rockylinux:10
10: Pulling from rockylinux/rockylinux

Digest: sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8
Status: Downloaded newer image for rockylinux/rockylinux:10
docker.io/rockylinux/rockylinux:10
[2026-12-29T10:25:08Z] exit=0

[2026-12-29T10:25:08Z] $ docker inspect --format {{index .RepoDigests 0}} docker.io/rockylinux/rockylinux:10
rockylinux/rockylinux@sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8
[2026-12-29T10:25:08Z] exit=0

[2026-12-29T10:25:08Z] $ docker run -d --name rocky10 --network pqtest docker.io/rockylinux/rockylinux:10 sleep infinity
b52d5d9c13e1920fe4b294796bd007cddce446959539c8084127b97b094561eb
[2026-12-29T10:25:08Z] exit=0

[2026-12-29T10:25:08Z] $ docker exec rocky10 cat /etc/os-release
NAME="Rocky Linux"
VERSION="10.3 (Red Quartz)"
RELEASE_TYPE="stable"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="10.3"
PLATFORM_ID="platform:el10"
PRETTY_NAME="Rocky Linux 10.3 (Red Quartz)"
ANSI_COLOR="0;32"
LOGO="fedora-logo-icon"
CPE_NAME="cpe:/o:rocky:rocky:10::baseos"
HOME_URL="https://rockylinux.org/"
VENDOR_NAME="RESF"
VENDOR_URL="https://resf.org/"
BUG_REPORT_URL="https://bugs.rockylinux.org/"
SUPPORT_END="2035-05-31"
ROCKY_SUPPORT_PRODUCT="Rocky-Linux-10"
ROCKY_SUPPORT_PRODUCT_VERSION="10.3"
REDHAT_SUPPORT_PRODUCT="Rocky Linux"
REDHAT_SUPPORT_PRODUCT_VERSION="10.3"
[2026-12-29T10:25:09Z] exit=0

[2026-12-29T10:25:09Z] $ docker exec rocky10 openssl version
OCI runtime exec failed: exec failed: unable to start container process: exec: "openssl": executable file not found in $PATH
[2026-12-29T10:25:09Z] exit=0

[2026-12-29T10:25:09Z] $ docker exec rocky10 sh -c command -v update-crypto-policies || true; (rpm -q openssl crypto-policies crypto-policies-scripts 2>/dev/null || dpkg-query -W openssl 2>/dev/null || true)
/usr/bin/update-crypto-policies
package openssl is not installed
crypto-policies-20260811-1.git4dcd294.el10.noarch
crypto-policies-scripts-20260811-1.git4dcd294.el10.noarch
[2026-12-29T10:25:09Z] exit=0

[2026-12-29T10:25:09Z] $ docker exec rocky10 sh -c if command -v update-crypto-policies >/dev/null 2>&1; then update-crypto-policies --show; else echo "update-crypto-policies not installed"; fi
DEFAULT
[2026-12-29T10:25:09Z] exit=0

[2026-12-29T10:25:09Z] $ docker exec rocky10 sh -c if [ -f /etc/crypto-policies/back-ends/opensslcnf.config ]; then grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config; else echo "no /etc/crypto-policies/back-ends/opensslcnf.config"; fi
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*?X25519:?secp256r1:?X448:?secp521r1:?secp384r1:?ffdhe2048:?ffdhe3072:?ffdhe4096:?ffdhe6144:?ffdhe8192
[2026-12-29T10:25:09Z] exit=0

[2026-12-29T10:25:09Z] $ docker exec rocky10 sh -c openssl list -kem-algorithms | grep -i mlkem; echo "grep_exit=$?"
sh: line 1: openssl: command not found
grep_exit=1
[2026-12-29T10:25:09Z] exit=0

[2026-12-29T10:25:09Z] $ docker exec rocky10 sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout /tmp/test.key -out /tmp/test.crt
sh: line 1: openssl: command not found
[2026-12-29T10:25:09Z] exit=0

[2026-12-29T10:25:09Z] $ docker exec rocky10 sh -c if ! command -v update-crypto-policies >/dev/null 2>&1; then dnf -y install crypto-policies-scripts; fi
[2026-12-29T10:25:09Z] exit=0

[2026-12-29T10:25:09Z] $ docker exec -d rocky10 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
[2026-12-29T10:25:09Z] exit=0

[2026-12-29T10:25:11Z] $ docker exec rocky10 sh -c cat /tmp/s_server.log
sh: line 1: openssl: command not found
[2026-12-29T10:25:12Z] exit=0

[2026-12-29T10:25:12Z] $ docker exec client sh -c openssl s_client -connect rocky10:8443 -tls1_3 </dev/null
80670715927B0000:error:8000006F:system library:BIO_connect:Connection refused:../crypto/bio/bio_sock2.c:183:calling connect()
80670715927B0000:error:10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:185:
connect:errno=111
[2026-12-29T10:25:12Z] exit=0
[2026-12-29T10:25:12Z] Step 30: Debian 13 steps 10 to 17

[2026-12-29T10:25:12Z] $ docker pull docker.io/library/debian:13
13: Pulling from library/debian
Digest: sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
Status: Image is up to date for debian:13
docker.io/library/debian:13
[2026-12-29T10:25:12Z] exit=0

[2026-12-29T10:25:12Z] $ docker inspect --format {{index .RepoDigests 0}} docker.io/library/debian:13
debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
[2026-12-29T10:25:12Z] exit=0

[2026-12-29T10:25:12Z] $ docker run -d --name deb13 --network pqtest docker.io/library/debian:13 sleep infinity
4fc9f46f7b96a78720975254b975452a4e28974167c1363acef4a98d47d1085a
[2026-12-29T10:25:12Z] exit=0

[2026-12-29T10:25:12Z] $ docker exec deb13 sh -c apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y openssl
Hit:1 http://deb.debian.org/debian trixie InRelease
Get:2 http://deb.debian.org/debian trixie-updates InRelease [47.3 kB]
Get:3 http://deb.debian.org/debian-security trixie-security InRelease [43.4 kB]
Get:4 http://deb.debian.org/debian trixie/main amd64 Packages [9679 kB]
Get:5 http://deb.debian.org/debian trixie-updates/main amd64 Packages [1108 B]
Get:6 http://deb.debian.org/debian-security trixie-security/main amd64 Packages [328 kB]
Fetched 10.1 MB in 1s (8765 kB/s)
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
Fetched 1524 kB in 0s (58.8 MB/s)
Selecting previously unselected package openssl.
Preparing to unpack .../openssl_3.5.10-1~deb13u1_amd64.deb ...
Unpacking openssl (3.5.10-1~deb13u1) ...
Setting up openssl (3.5.10-1~deb13u1) ...
[2026-12-29T10:25:17Z] exit=0

[2026-12-29T10:25:17Z] $ docker exec deb13 cat /etc/os-release
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"
VERSION_CODENAME=trixie
DEBIAN_VERSION_FULL=13.8
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"
[2026-12-29T10:25:17Z] exit=0

[2026-12-29T10:25:17Z] $ docker exec deb13 openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T10:25:17Z] exit=0

[2026-12-29T10:25:17Z] $ docker exec deb13 sh -c command -v update-crypto-policies || true; (rpm -q openssl crypto-policies crypto-policies-scripts 2>/dev/null || dpkg-query -W openssl 2>/dev/null || true)
openssl	3.5.10-1~deb13u1
[2026-12-29T10:25:17Z] exit=0

[2026-12-29T10:25:17Z] $ docker exec deb13 sh -c if command -v update-crypto-policies >/dev/null 2>&1; then update-crypto-policies --show; else echo "update-crypto-policies not installed"; fi
update-crypto-policies not installed
[2026-12-29T10:25:17Z] exit=0

[2026-12-29T10:25:17Z] $ docker exec deb13 sh -c if [ -f /etc/crypto-policies/back-ends/opensslcnf.config ]; then grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config; else echo "no /etc/crypto-policies/back-ends/opensslcnf.config"; fi
no /etc/crypto-policies/back-ends/opensslcnf.config
[2026-12-29T10:25:17Z] exit=0

[2026-12-29T10:25:17Z] $ docker exec deb13 sh -c openssl list -kem-algorithms | grep -i mlkem; echo "grep_exit=$?"
  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
  X25519MLKEM768 @ default
  X448MLKEM1024 @ default
  SecP256r1MLKEM768 @ default
  SecP384r1MLKEM1024 @ default
grep_exit=0
[2026-12-29T10:25:17Z] exit=0

[2026-12-29T10:25:17Z] $ docker exec deb13 sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout /tmp/test.key -out /tmp/test.crt
...+......+...+.+......+.........+..+...+....+.....+...+++++++++++++++++++++++++++++++++++++++*........+...+......+.....+...+...+.......+++++++++++++++++++++++++++++++++++++++*......+...++++++
..+..+.+..+++++++++++++++++++++++++++++++++++++++*.+.+..+.......+.....................+...+.....+....+......+.....+......+.+++++++++++++++++++++++++++++++++++++++*..+............++++++
-----
[2026-12-29T10:25:18Z] exit=0

[2026-12-29T10:25:18Z] $ docker exec -d deb13 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
[2026-12-29T10:25:18Z] exit=0

[2026-12-29T10:25:20Z] $ docker exec deb13 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:25:20Z] exit=0

[2026-12-29T10:25:20Z] $ docker exec client sh -c openssl s_client -connect deb13:8443 -tls1_3 </dev/null
Connecting to 172.18.0.8
Can't use SSL_get_servername
depth=0 CN=test
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=test
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=test
   i:CN=test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:25:18 2026 GMT; NotAfter: Dec 30 10:25:18 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUUztHFgxuoD57l4jLKaS5aFMRON8wDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjkxMDI1MThaFw0yNjEyMzAxMDI1
MThaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQDWZUuLI8+77xUQTtEHUM6RFseu+RuF/UIRZQ4976XQGRXWsfbqgB5dBiot
4Ely+WPzmoW1R7NkNpplQgDvUeR7Vldm9/PYfVa27adgfMvZk217hoCB5W32uxfh
dmzaDInH0CEZQqS30WQOzCJbr8qDaQ5CCJhiEpdRHJZAgate1zAJPkuU89Jw8l1u
lTxSY3iZ9dZkgb87Xaahy/laCTg2geJgCR/HFmfFJIQ+CyORFc1PTzg9piX44mPg
huvalYdPvD2GCdfpydhsM8PMfngLvJORs7KfT54WOX1bD8ZnP++rq2Y5gRRtkHxx
fKM7SUy4n9Dyzn6qNO8vCaxAaACjAgMBAAGjUzBRMB0GA1UdDgQWBBSN/Ac9ghJl
Iyv13Nnpse5zlMmO+DAfBgNVHSMEGDAWgBSN/Ac9ghJlIyv13Nnpse5zlMmO+DAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAhaCdkqyibcuZu+Son
UjCWkCuR7wSaYaDXfXiwmBzT3SZOxb5Rq+EISQDtsJGOo7Sprsv8ROosBBBGaY1Y
llztutuXw8OGEnGK7ZlVyf76foIqC0jHaBinf/VLtQeUYRArtoOb8D/BdcuVzw4v
MH5YHFsOUOwu4DWD5KfA00cp8/4QADAf5Q0kab3WBUWi5x6v6LpMrE/CRfvX0EVx
f17iCg0phpr9Chj79OKLnzA7Rdiymoc/dVCeUI80m326adwqbOef4T7vsbRlhmMW
tz95XWBmmzMLinnCR4ZKZPbx9bDr6cCgaS1C/rgk8HfRHmNw6o4dr259puAmGEjc
l5Vx
-----END CERTIFICATE-----
subject=CN=test
issuer=CN=test
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2415 bytes and written 1540 bytes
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
[2026-12-29T10:25:20Z] exit=0
[2026-12-29T10:25:20Z] Step 31: Debian 12 negative control steps 10 to 18

[2026-12-29T10:25:20Z] $ docker pull docker.io/library/debian:12
12: Pulling from library/debian

Digest: sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
Status: Downloaded newer image for debian:12
docker.io/library/debian:12
[2026-12-29T10:25:22Z] exit=0

[2026-12-29T10:25:22Z] $ docker inspect --format {{index .RepoDigests 0}} docker.io/library/debian:12
debian@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
[2026-12-29T10:25:23Z] exit=0

[2026-12-29T10:25:23Z] $ docker run -d --name deb12 --network pqtest docker.io/library/debian:12 sleep infinity
6171ebe8576aa97d6eefde352f247b97fafaabf70c43dac14111e64abe1771c4
[2026-12-29T10:25:23Z] exit=0

[2026-12-29T10:25:23Z] $ docker exec deb12 sh -c apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y openssl
Get:1 http://deb.debian.org/debian bookworm InRelease [151 kB]
Get:2 http://deb.debian.org/debian bookworm-updates InRelease [55.4 kB]
Get:3 http://deb.debian.org/debian-security bookworm-security InRelease [34.8 kB]
Get:4 http://deb.debian.org/debian bookworm/main amd64 Packages [8790 kB]
Get:5 http://deb.debian.org/debian bookworm-updates/main amd64 Packages [6924 B]
Get:6 http://deb.debian.org/debian-security bookworm-security/main amd64 Packages [391 kB]
Fetched 9430 kB in 1s (7073 kB/s)
Reading package lists...
Reading package lists...
Building dependency tree...
Reading state information...
The following additional packages will be installed:
  libssl3
Suggested packages:
  ca-certificates
The following NEW packages will be installed:
  libssl3 openssl
0 upgraded, 2 newly installed, 0 to remove and 0 not upgraded.
Need to get 3482 kB of archives.
After this operation, 8558 kB of additional disk space will be used.
Get:1 http://deb.debian.org/debian-security bookworm-security/main amd64 libssl3 amd64 3.0.22-1~deb12u2 [2040 kB]
Get:2 http://deb.debian.org/debian-security bookworm-security/main amd64 openssl amd64 3.0.22-1~deb12u2 [1442 kB]
debconf: delaying package configuration, since apt-utils is not installed
Fetched 3482 kB in 0s (80.0 MB/s)
Selecting previously unselected package libssl3:amd64.
Preparing to unpack .../libssl3_3.0.22-1~deb12u2_amd64.deb ...
Unpacking libssl3:amd64 (3.0.22-1~deb12u2) ...
Selecting previously unselected package openssl.
Preparing to unpack .../openssl_3.0.22-1~deb12u2_amd64.deb ...
Unpacking openssl (3.0.22-1~deb12u2) ...
Setting up libssl3:amd64 (3.0.22-1~deb12u2) ...
Setting up openssl (3.0.22-1~deb12u2) ...
Processing triggers for libc-bin (2.36-9+deb12u15) ...
[2026-12-29T10:25:27Z] exit=0

[2026-12-29T10:25:27Z] $ docker exec deb12 cat /etc/os-release
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"
[2026-12-29T10:25:27Z] exit=0

[2026-12-29T10:25:27Z] $ docker exec deb12 openssl version
OpenSSL 3.0.22 25 Aug 2026 (Library: OpenSSL 3.0.22 25 Aug 2026)
[2026-12-29T10:25:27Z] exit=0

[2026-12-29T10:25:27Z] $ docker exec deb12 sh -c command -v update-crypto-policies || true; (rpm -q openssl crypto-policies crypto-policies-scripts 2>/dev/null || dpkg-query -W openssl 2>/dev/null || true)
openssl	3.0.22-1~deb12u2
[2026-12-29T10:25:27Z] exit=0

[2026-12-29T10:25:27Z] $ docker exec deb12 sh -c if command -v update-crypto-policies >/dev/null 2>&1; then update-crypto-policies --show; else echo "update-crypto-policies not installed"; fi
update-crypto-policies not installed
[2026-12-29T10:25:27Z] exit=0

[2026-12-29T10:25:27Z] $ docker exec deb12 sh -c if [ -f /etc/crypto-policies/back-ends/opensslcnf.config ]; then grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config; else echo "no /etc/crypto-policies/back-ends/opensslcnf.config"; fi
no /etc/crypto-policies/back-ends/opensslcnf.config
[2026-12-29T10:25:27Z] exit=0

[2026-12-29T10:25:27Z] $ docker exec deb12 sh -c openssl list -kem-algorithms | grep -i mlkem; echo "grep_exit=$?"
grep_exit=1
[2026-12-29T10:25:27Z] exit=0

[2026-12-29T10:25:27Z] $ docker exec deb12 sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout /tmp/test.key -out /tmp/test.crt
.....+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*................+...+..+...+.......+...+...............+..+............+....+..+...+.+...........+............+.+...........+....+......+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*...+..+.........+............+...............+.......+.....+.+..+...+.+.........+.....+....+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
.............+.........+..+...+.+..............+.......+...+.........+..+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*...........+............+.......+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*.........+.......+...+.....+......+.+......+.....+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
-----
[2026-12-29T10:25:28Z] exit=0

[2026-12-29T10:25:28Z] $ docker exec -d deb12 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
[2026-12-29T10:25:28Z] exit=0

[2026-12-29T10:25:30Z] $ docker exec deb12 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:25:30Z] exit=0

[2026-12-29T10:25:30Z] $ docker exec client sh -c openssl s_client -connect deb12:8443 -tls1_3 </dev/null
Connecting to 172.18.0.9
Can't use SSL_get_servername
depth=0 CN=test
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=test
verify return:1
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=test
   i:CN=test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:25:28 2026 GMT; NotAfter: Dec 30 10:25:28 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUIS6Q54ZXjFjgwSh295d0vbGu/V0wDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjkxMDI1MjhaFw0yNjEyMzAxMDI1
MjhaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQCn1YJb8SVD2sDTkepkNdldxk7e3J73MhAGO3WFyMx9RiyhL8LcXpWKDcDU
LSBqC1LjyXFLeshuVvLwy12Dxa/gXhgwsAy4xIGJRgemPtXIIv9cGNowjkZrEWez
C32zy7JRXNZ/cbMUgXjdiuGDjg0Wn2DUya2aogfHKeOFHwBWO6tIRAqVOoliluxk
ue6UFK+GeBtgGTIHtXtuHTzUOOKQzhaSvPRbKUN11D/iRz4aJoBQPVepdNjjDb8G
jdP6QIcXc+lbqbRGwR6Sbl/iI6UBHIpDoVspm8ejaxT+fz4pn+ZNgJHmSGx4Xb7s
RsuzQ4mEkh+QHeWgoiSQNjVdguB3AgMBAAGjUzBRMB0GA1UdDgQWBBQOZiNafue0
fY+LL0eXDA4/IWyqpDAfBgNVHSMEGDAWgBQOZiNafue0fY+LL0eXDA4/IWyqpDAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCmvRFJAW5T+XgzC1n7
xYcLsdCIFGVd+1p6eoTC/IkLdzeyGnOjaCI1CpNFyRQDL2cbseHW7iNaZHMcueto
X5WTK2Ht2WeC5BrINbEl3OpQr5hLsE+8KDBG/ZnLa5GeCVkC/VY1eCwssojUf3UF
gumqd65oRLPU0FuEhE/9lM4cGWXBCJ6nIVX9jNtkDCuNOJRsjoUSLvU5qXMpv0bs
nAmRhMXmXYFw96Bw1K2RwSVQQlPodQ3xyqionC5NlDjXFoiRNvCIqSVRzooPsmsI
uIV8YH5PYdiAtBXy/HGLBoTmrwZ963F5JHCPSIfGyrKPGIVcZxwsWM2mYTUlXIFu
07Ht
-----END CERTIFICATE-----
subject=CN=test
issuer=CN=test
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1327 bytes and written 1540 bytes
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
    Session-ID: 1763C57950033039D29DBB7217B8D5EE47B97650E729443F35FA072240F0A366
    Session-ID-ctx:
    Resumption PSK: 492A336714269E3E2130E8F912446B90C25E37F065AC3CC6FAE093A98DC1B0F013BF4FB07849637EB97215C22D02923D
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 48 cc fe 73 73 fb 38 e6-ca a3 07 bc 37 7f dd b9   H..ss.8.....7...
    0010 - b3 3d 3c d5 99 7b c1 5d-71 42 5a 38 a5 0f e0 5c   .=<..{.]qBZ8...\
    0020 - 2b 29 35 ea 33 bc 0a 1b-0b 3f 84 88 c6 9f c1 d0   +)5.3....?......
    0030 - b1 58 48 28 97 ba fa 45-d6 ce 46 53 b6 42 8e c1   .XH(...E..FS.B..
    0040 - c1 ee 97 60 f5 ed 6e be-d8 ea 59 33 e3 b0 a5 6d   ...`..n...Y3...m
    0050 - 55 2a 5e 93 23 1a 7a 05-e1 8f 31 25 5e 35 b5 94   U*^.#.z...1%^5..
    0060 - 18 a1 63 35 85 a1 55 c3-09 69 30 6f b1 3a d0 75   ..c5..U..i0o.:.u
    0070 - c9 f8 97 07 6d 30 d3 93-cf fe 99 e7 24 a6 23 b4   ....m0......$.#.
    0080 - 48 f5 b2 9c e4 3b 41 15-1d af a6 59 08 e3 57 92   H....;A....Y..W.
    0090 - ed 86 60 9a 8a 6c 71 2d-93 35 8b a3 c7 83 0b 99   ..`..lq-.5......
    00a0 - 37 e5 c9 c9 b4 cd a0 88-df f4 e9 4e 28 25 63 ac   7..........N(%c.
    00b0 - ff 78 68 e6 29 ce 84 53-30 82 9b 2c 9d bc be fb   .xh.)..S0..,....
    00c0 - b5 03 d5 3a f3 d1 75 49-ef 3d d1 bd 9d be ba 5b   ...:..uI.=.....[

    Start Time: 1798539930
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
    Session-ID: B9A55BE6E2199BB40C414FDFDD85340E135C5511C327CD8C9A357D496B7E5CDE
    Session-ID-ctx:
    Resumption PSK: 2B9E0AABDF90F94ABA893F0711113FA349E4F25783E6722C6C9037466C00E75795D728AA0D9FA1ED9C70932CD27B72A1
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 48 cc fe 73 73 fb 38 e6-ca a3 07 bc 37 7f dd b9   H..ss.8.....7...
    0010 - 61 38 94 ce 7e cd 17 03-03 a4 e9 bc 33 16 11 44   a8..~.......3..D
    0020 - 24 8a 6f b2 a3 f8 0b 78-dc ee b5 9d f3 b7 21 6b   $.o....x......!k
    0030 - 53 f4 82 35 ef b7 ce c1-58 7f 07 4e 62 35 5b 08   S..5....X..Nb5[.
    0040 - d1 73 7a f2 f2 42 81 21-63 22 f2 5f d2 55 66 d0   .sz..B.!c"._.Uf.
    0050 - 27 09 62 c0 31 f8 1b 9e-7a af 38 e4 2a 07 4e 81   '.b.1...z.8.*.N.
    0060 - 4c ef 7b 7a 47 d6 e2 69-97 25 4a 33 1a ee d7 7d   L.{zG..i.%J3...}
    0070 - 5c 10 10 38 b4 f3 ca a9-52 de ed 48 23 69 5d 0d   \..8....R..H#i].
    0080 - a7 e4 59 0e b6 59 7b 02-01 48 f6 d0 31 dd c6 2c   ..Y..Y{..H..1..,
    0090 - 35 45 5e c1 c6 6f 38 60-d3 c6 ae 32 8e 0a 06 0a   5E^..o8`...2....
    00a0 - 33 be 16 4a 74 33 1f cf-4c ea c4 60 cc c1 ee 9a   3..Jt3..L..`....
    00b0 - 89 d1 74 23 bd bc 30 ad-18 5d 75 0b c9 46 d0 3b   ..t#..0..]u..F.;
    00c0 - 2a b5 8f 81 5d 2b c3 02-09 86 fd 6b 83 b7 ec a2   *...]+.....k....

    Start Time: 1798539930
    Timeout   : 7200 (sec)
    Verify return code: 18 (self-signed certificate)
    Extended master secret: no
    Max Early Data: 0
---
read R BLOCK
[2026-12-29T10:25:30Z] exit=0

[2026-12-29T10:25:30Z] $ docker exec client sh -c openssl s_client -connect deb12:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
Connecting to 172.18.0.9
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
802758E56E740000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:918:SSL alert number 40
[2026-12-29T10:25:30Z] exit=0
[2026-12-29T10:25:30Z] Step 32 cut: Amazon Linux 2023 not tested because Phase 0 found the public question already answered; no new post planned.
[2026-12-29T10:25:30Z] Phase 5 complete

Script done on 2026-12-29 10:25:30+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:25:49+00:00 [COMMAND="bash /home/ubuntu/phase5b.sh" <not executed on terminal>]
[2026-12-29T10:25:49Z] Step 29 correction (cs10): minimal image has no openssl CLI; install openssl and repeat steps 12 to 17.

[2026-12-29T10:25:49Z] $ docker exec cs10 sh -c dnf -y install openssl
CentOS Stream 10 - BaseOS                       3.9 MB/s | 3.0 MB     00:00
CentOS Stream 10 - AppStream                    5.0 MB/s | 2.5 MB     00:00
CentOS Stream 10 - Extras packages               23 kB/s |  12 kB     00:00
Last metadata expiration check: 0:00:01 ago on Tue Dec 29 10:25:53 2026.
Dependencies resolved.
================================================================================
 Package         Architecture   Version                    Repository      Size
================================================================================
Installing:
 openssl         x86_64         1:3.5.10-1.el10            baseos         1.3 M

Transaction Summary
================================================================================
Install  1 Package

Total download size: 1.3 M
Installed size: 1.8 M
Downloading Packages:
openssl-3.5.10-1.el10.x86_64.rpm                 39 MB/s | 1.3 MB     00:00
--------------------------------------------------------------------------------
Total                                            14 MB/s | 1.3 MB     00:00
CentOS Stream 10 - BaseOS                       1.6 MB/s | 1.6 kB     00:00
Importing GPG key 0x8483C65D:
 Userid     : "CentOS (CentOS Official Signing Key) <security@centos.org>"
 Fingerprint: 99DB 70FA E1D7 CE22 7FB6 4882 05B5 55B3 8483 C65D
 From       : /etc/pki/rpm-gpg/RPM-GPG-KEY-centosofficial-SHA256
Key imported successfully
Running transaction check
Transaction check succeeded.
Running transaction test
Transaction test succeeded.
Running transaction
  Preparing        :                                                        1/1
  Installing       : openssl-1:3.5.10-1.el10.x86_64                         1/1
  Running scriptlet: openssl-1:3.5.10-1.el10.x86_64                         1/1

Installed:
  openssl-1:3.5.10-1.el10.x86_64

Complete!
[2026-12-29T10:25:55Z] exit=0

[2026-12-29T10:25:55Z] $ docker exec cs10 openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T10:25:55Z] exit=0

[2026-12-29T10:25:55Z] $ docker exec cs10 sh -c rpm -q openssl crypto-policies crypto-policies-scripts
openssl-3.5.10-1.el10.x86_64
crypto-policies-20260811-1.git4dcd294.el10.noarch
crypto-policies-scripts-20260811-1.git4dcd294.el10.noarch
[2026-12-29T10:25:55Z] exit=0

[2026-12-29T10:25:55Z] $ docker exec cs10 update-crypto-policies --show
DEFAULT
[2026-12-29T10:25:56Z] exit=0

[2026-12-29T10:25:56Z] $ docker exec cs10 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*?X25519:?secp256r1:?X448:?secp521r1:?secp384r1:?ffdhe2048:?ffdhe3072:?ffdhe4096:?ffdhe6144:?ffdhe8192
[2026-12-29T10:25:56Z] exit=0

[2026-12-29T10:25:56Z] $ docker exec cs10 sh -c openssl list -kem-algorithms | grep -i mlkem; echo "grep_exit=$?"
  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
  X25519MLKEM768 @ default
  X448MLKEM1024 @ default
  SecP256r1MLKEM768 @ default
  SecP384r1MLKEM1024 @ default
grep_exit=0
[2026-12-29T10:25:56Z] exit=0

[2026-12-29T10:25:56Z] $ docker exec cs10 sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout /tmp/test.key -out /tmp/test.crt
........+.............+........+.......+...+++++++++++++++++++++++++++++++++++++++*.....+...+..+.......+.....+.+.........+.....+...+++++++++++++++++++++++++++++++++++++++*.+......+..+...+....+...+......+...........+....+..+.......+..+........................+.+.....+....+...........+.+..+...+...+....+..+.............++++++
....+...+..+.........+.+.........+..+++++++++++++++++++++++++++++++++++++++*..+.....+......+++++++++++++++++++++++++++++++++++++++*......+...............+.....+...+.............+..+....+.........+......+........+.+......+.....+...+............+.+............+.....+.+......+...+..+...+................+.....+.......+..+................+.....+.+...+..+...............+....+.........+........+....+...++++++
-----
[2026-12-29T10:25:56Z] exit=0

[2026-12-29T10:25:56Z] $ docker exec -d cs10 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
[2026-12-29T10:25:56Z] exit=0

[2026-12-29T10:25:58Z] $ docker exec cs10 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:25:58Z] exit=0

[2026-12-29T10:25:58Z] $ docker exec client sh -c openssl s_client -connect cs10:8443 -tls1_3 </dev/null
Connecting to 172.18.0.6
Can't use SSL_get_servername
depth=0 CN=test
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=test
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=test
   i:CN=test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:25:56 2026 GMT; NotAfter: Dec 30 10:25:56 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUTDXySBQbziesnkWwGOIkGjzs2ZgwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjkxMDI1NTZaFw0yNjEyMzAxMDI1
NTZaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQDo6AmfHpz6Z5zbJIHx3RdOpKKdD9IV5xTaHq7D4L8pLHaOvJnOWHVk+qov
R777RJSVumZmaBqMHivUl5KkrLZPscPYbiislTxOoi6VlyMXf7F/sOEXMjJJtKmJ
SUifemTyq3e5sKCbbDv+EO0UF4alHw6iNAPIrsAIV0UZdTUMXp9ws8LD+aYZ3RWU
Xs206osEolDOYZNLWejrbQ08tQMXav+OH+GJV+p2RLnSFla6tWQz5IQ7K7k+Ks+/
5qmI/Nvf9/el1W9fFAOsV7SaTcO9PTQiOz65JcZBBNbjpo0NnUnwAEYrvuIDdCPg
WgrZH73R9cXSb7bW5nfs2Dg04r7nAgMBAAGjUzBRMB0GA1UdDgQWBBSL/K7ZbCoo
rF2yWVHe2YS0e4u0zzAfBgNVHSMEGDAWgBSL/K7ZbCoorF2yWVHe2YS0e4u0zzAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQArp6PbSDsxikm5V1IO
FEvK3F3QgpHiDbIlDwwgTs7WwDnlxTVjLnyINpWM5mPkO3PU1/nU7aOsnRxaQhaU
8G45ZPumavLoB9m1PgZg938cYNlFzwVHvLLz+QzwiMh630DXGuQ5n8FtY/5uMD13
0sS0qpgD7f78WDWQoHvE6bVYblaH6NSrHBr8X+gMcQrB2KNOjobqGQ7DGoCJaow2
iBIQ8fo1Fi0llMTKB71fifB7L60QbtAe9OIZxtGRGEjoMh/PfVnYEDRHArMhIneQ
MDJCV4p9gH/CDpXau4i1eKKzuyKYOUzetuMmDcOxlMNmNs5ovWqbbSETL/miKmCx
uf7m
-----END CERTIFICATE-----
subject=CN=test
issuer=CN=test
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2415 bytes and written 1540 bytes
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
[2026-12-29T10:25:58Z] exit=0
[2026-12-29T10:25:58Z] Step 29 correction (rocky10): minimal image has no openssl CLI; install openssl and repeat steps 12 to 17.

[2026-12-29T10:25:58Z] $ docker exec rocky10 sh -c dnf -y install openssl
Rocky Linux 10 - BaseOS                          36 MB/s |  13 MB     00:00
Rocky Linux 10 - AppStream                      2.5 MB/s | 2.8 MB     00:01
Rocky Linux 10 - Extras                          20 kB/s | 6.2 kB     00:00
Dependencies resolved.
================================================================================
 Package                   Arch       Version                  Repository  Size
================================================================================
Installing:
 openssl                   x86_64     1:3.5.10-1.el10_3        baseos     1.2 M
Upgrading:
 openssl-fips-provider     x86_64     1:3.5.10-1.el10_3        baseos     816 k
 openssl-libs              x86_64     1:3.5.10-1.el10_3        baseos     2.3 M

Transaction Summary
================================================================================
Install  1 Package
Upgrade  2 Packages

Total download size: 4.3 M
Downloading Packages:
(1/3): openssl-fips-provider-3.5.10-1.el10_3.x8 775 kB/s | 816 kB     00:01
(2/3): openssl-libs-3.5.10-1.el10_3.x86_64.rpm  2.0 MB/s | 2.3 MB     00:01
(3/3): openssl-3.5.10-1.el10_3.x86_64.rpm       1.1 MB/s | 1.2 MB     00:01
--------------------------------------------------------------------------------
Total                                           3.6 MB/s | 4.3 MB     00:01
Running transaction check
Transaction check succeeded.
Running transaction test
Transaction test succeeded.
Running transaction
  Preparing        :                                                        1/1
  Upgrading        : openssl-libs-1:3.5.10-1.el10_3.x86_64                  1/5
  Upgrading        : openssl-fips-provider-1:3.5.10-1.el10_3.x86_64         2/5
  Installing       : openssl-1:3.5.10-1.el10_3.x86_64                       3/5
  Cleanup          : openssl-fips-provider-1:3.5.9-1.el10_3.x86_64          4/5
  Cleanup          : openssl-libs-1:3.5.9-1.el10_3.x86_64                   5/5
  Running scriptlet: openssl-libs-1:3.5.9-1.el10_3.x86_64                   5/5

Upgraded:
  openssl-fips-provider-1:3.5.10-1.el10_3.x86_64
  openssl-libs-1:3.5.10-1.el10_3.x86_64
Installed:
  openssl-1:3.5.10-1.el10_3.x86_64

Complete!
[2026-12-29T10:26:06Z] exit=0

[2026-12-29T10:26:06Z] $ docker exec rocky10 openssl version
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
[2026-12-29T10:26:06Z] exit=0

[2026-12-29T10:26:06Z] $ docker exec rocky10 sh -c rpm -q openssl crypto-policies crypto-policies-scripts
openssl-3.5.10-1.el10_3.x86_64
crypto-policies-20260811-1.git4dcd294.el10.noarch
crypto-policies-scripts-20260811-1.git4dcd294.el10.noarch
[2026-12-29T10:26:06Z] exit=0

[2026-12-29T10:26:06Z] $ docker exec rocky10 update-crypto-policies --show
DEFAULT
[2026-12-29T10:26:06Z] exit=0

[2026-12-29T10:26:06Z] $ docker exec rocky10 grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*?X25519:?secp256r1:?X448:?secp521r1:?secp384r1:?ffdhe2048:?ffdhe3072:?ffdhe4096:?ffdhe6144:?ffdhe8192
[2026-12-29T10:26:06Z] exit=0

[2026-12-29T10:26:06Z] $ docker exec rocky10 sh -c openssl list -kem-algorithms | grep -i mlkem; echo "grep_exit=$?"
  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
  X25519MLKEM768 @ default
  X448MLKEM1024 @ default
  SecP256r1MLKEM768 @ default
  SecP384r1MLKEM1024 @ default
grep_exit=0
[2026-12-29T10:26:06Z] exit=0

[2026-12-29T10:26:06Z] $ docker exec rocky10 sh -c openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout /tmp/test.key -out /tmp/test.crt
..+.......+.....+...+...+...+.+......+...+....................+++++++++++++++++++++++++++++++++++++++*....+...+..........+..+....+...+......+.....+.+...+++++++++++++++++++++++++++++++++++++++*............+.+...+.........+..+...+...+....+.........+.........+...+.........+...+..+.+........++++++
.+....+++++++++++++++++++++++++++++++++++++++*......+...+.+...+..+....+..+.........+...+.+......+...+++++++++++++++++++++++++++++++++++++++*...+...........+....+......+......+.........+........+.+......+........+............+.............+...+...+.....+....+..+...+.......+.....+.........+............+...+....+...+..+..................+.........+...............+....+...............+.........+..+....+.....+....+.....+...+.......+.....+.....................+......+.........+.+.....+....+.....+....+..+.+.........+.....+......+....+......+.....+....+.....+.+..+.......+.....+..........+...............+...+...........+...................+..+...+.+......+......+...+..+....+...+.....+.+.....+.......+........+....+...+........+.......+.................................+......+........+...++++++
-----
[2026-12-29T10:26:07Z] exit=0

[2026-12-29T10:26:07Z] $ docker exec -d rocky10 sh -c openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/test.crt -key /tmp/test.key >/tmp/s_server.log 2>&1
[2026-12-29T10:26:07Z] exit=0

[2026-12-29T10:26:09Z] $ docker exec rocky10 sh -c cat /tmp/s_server.log
Using default temp DH parameters
ACCEPT
[2026-12-29T10:26:09Z] exit=0

[2026-12-29T10:26:09Z] $ docker exec client sh -c openssl s_client -connect rocky10:8443 -tls1_3 </dev/null
Connecting to 172.18.0.7
Can't use SSL_get_servername
depth=0 CN=test
verify error:num=18:self-signed certificate
verify return:1
depth=0 CN=test
verify return:1
DONE
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=test
   i:CN=test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Dec 29 10:26:07 2026 GMT; NotAfter: Dec 30 10:26:07 2026 GMT
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUbIYBFeo1J0QQLq/JLB+CynUVC+QwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjkxMDI2MDdaFw0yNjEyMzAxMDI2
MDdaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQC2/7z0QqtWLtfZogtBohkSjzQ+XmqPx3NHwNFVtnhu3LifAewL0Ayf+ocd
jpsBFIA8PD/Dj3xw2dIjhNH62BXNqjnJXv+XM4ZOBM+g5H/5BSFicFybtWUET392
v4EIKXOM67wGCRgEpU9oAesBTDmrLMMs+VSeiExTSEER4/zBIN5gKhWqeOixUMEN
df9dMHjccYjdiKihiQ1CnRFgIk0Be68fd1onAJ9sj4XfWDBBXRRGPApxljXennSS
mn9oswAOSyK0erRxzqhCmvArSpraTTh4i/ADHOwxUWKQeQG4gKKmWgwtNJ4V3IV2
PF2AO/I3kMyhTB/ChXMuhp3syj4rAgMBAAGjUzBRMB0GA1UdDgQWBBSZHq8q4HA/
H5cN0iv+y7OKAG7QszAfBgNVHSMEGDAWgBSZHq8q4HA/H5cN0iv+y7OKAG7QszAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQB2Wj1YxY5RLIKEpXOb
zAZxLsrm5D2Y6DkSAGRgNIc0Rz2EkExeXcaXFIGrmsI/RJdy1g0KIjNgcndA03cJ
gxdFe+TXCXJtt0GBel7yEaXzFKq/qErO3GaVGS/dVTY0lleotxiXD1bfjCt24lqL
Ga25PXmY4ioStUIriLL1BC4/4/Dv6ZQFJyAnwa0Ys+KOCe25OsUYBwHEe7cJOy30
beS2j5BpEMVXklTnyDdO3ysuyRUahTGSOAnuTNlbcC9loELPK5DgiHl5n+vPXoFb
v6IdBpRWOyULoX/Lif8SoXjXQHWy5utm32ClXTfuQle6UZ3zJCesMPuf9dzaLhX0
FNzJ
-----END CERTIFICATE-----
subject=CN=test
issuer=CN=test
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 2415 bytes and written 1540 bytes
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
[2026-12-29T10:26:09Z] exit=0
[2026-12-29T10:26:09Z] Phase 5 correction complete

Script done on 2026-12-29 10:26:09+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:26:57+00:00 [COMMAND="bash /home/ubuntu/phase6.sh" <not executed on terminal>]
[2026-12-29T10:26:57Z] Phase 6: compare with published data

[2026-12-29T10:26:57Z] $ docker pull ghcr.io/fakiolinho/pq-doctor:0.64.0
0.64.0: Pulling from fakiolinho/pq-doctor

Digest: sha256:0c39ae2774424d76fd5d03f75d4999fd5a907e44397650ae9d324194a0fc4aba
Status: Downloaded newer image for ghcr.io/fakiolinho/pq-doctor:0.64.0
ghcr.io/fakiolinho/pq-doctor:0.64.0
[2026-12-29T10:26:58Z] exit=0

[2026-12-29T10:26:58Z] $ docker inspect --format {{index .RepoDigests 0}} ghcr.io/fakiolinho/pq-doctor:0.64.0
ghcr.io/fakiolinho/pq-doctor@sha256:0c39ae2774424d76fd5d03f75d4999fd5a907e44397650ae9d324194a0fc4aba
[2026-12-29T10:26:58Z] exit=0
[2026-12-29T10:26:58Z] Step 35: pq-doctor 0.64.0 probe https://el9:8443 --json --timeout 20

[2026-12-29T10:26:58Z] $ docker run --rm --network pqtest ghcr.io/fakiolinho/pq-doctor:0.64.0 probe https://el9:8443 --json --timeout 20
{
  "schema_version": "1.13",
  "tool": "pq-doctor",
  "version": "0.64.0",
  "generated_at_unix": 1798540019,
  "scope": "probe",
  "profile": "pq",
  "asset": "el9:8443",
  "hostname": "76999db21fd1",
  "os": "Debian GNU/Linux 12",
  "counts": {
    "pq": 0,
    "partial": 0,
    "not_pq": 1,
    "unknown": 0,
    "info": 0,
    "total": 1
  },
  "coverage": {
    "pq": 0,
    "partial": 0,
    "not_pq": 1,
    "unknown": 0,
    "total": 1,
    "percent": 0
  },
  "findings": [
    {
      "id": "tls:el9-8443",
      "layer": "tls el9:8443",
      "status": "not_pq",
      "detail": "TLS 1.3, classical only: X25519; cert RSA-2048 (classical), expires in 0 days; chain: self-signed certificate, issues: leaf certificate (el9) has CA:TRUE; servers should present a non-CA end-entity certificate",
      "check": "tls",
      "fix": {
        "summary": "This TLS endpoint only negotiates classical key exchange.",
        "steps": [
          {
            "text": "The server's TLS stack decides. Upgrade it to one that offers ML-KEM: OpenSSL 3.5+, Go 1.24+, JDK 27+, rustls with aws-lc-rs, or a current BoringSSL/AWS-LC build."
          },
          {
            "text": "Then remove pinned group lists (nginx `ssl_ecdh_curve`, Apache `SSLOpenSSLConfCmd Groups`, HAProxy `curves`, Java `jdk.tls.namedGroups`) or put X25519MLKEM768 first."
          },
          {
            "text": "If it's a service you don't run (a SaaS API, a payment gateway, a SIP trunk), ask the provider for their PQ TLS timeline."
          }
        ],
        "verify": "pq-doctor probe el9:8443"
      },
      "evidence": {
        "protocol": "tls",
        "endpoint": "el9:8443",
        "version": "1.3",
        "key_exchange": "X25519",
        "mlkem768_refused": "server refused pure MLKEM768 (handshake_failure)",
        "tls12_refused": "server does not speak TLS 1.2",
        "signature": "RSA_PSS_SHA512",
        "cert": {
          "subject": "el9",
          "issuer": "el9",
          "key_algorithm": "RSA",
          "key_size": 2048,
          "signature_algorithm": "sha256WithRSAEncryption",
          "is_ca": true,
          "ski": "19b0b8021cc99546717056fa34b2fc666f2ae5e6",
          "aki": "19b0b8021cc99546717056fa34b2fc666f2ae5e6",
          "not_before_unix": 1798539709,
          "not_after_unix": 1798626109,
          "sha256": "938d99ec178c1c16552ca2260547f2cfb6370e4cf675ed4fada59422448572ef",
          "pq": false
        },
        "chain": [
          {
            "subject": "el9",
            "issuer": "el9",
            "key_algorithm": "RSA",
            "key_size": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "is_ca": true,
            "ski": "19b0b8021cc99546717056fa34b2fc666f2ae5e6",
            "aki": "19b0b8021cc99546717056fa34b2fc666f2ae5e6",
            "not_before_unix": 1798539709,
            "not_after_unix": 1798626109,
            "sha256": "938d99ec178c1c16552ca2260547f2cfb6370e4cf675ed4fada59422448572ef",
            "pq": false,
            "ca": true,
            "self_signed": true,
            "issuer_name_matches": true,
            "signature_verified": true,
            "expired": false,
            "not_yet_valid": false
          }
        ],
        "chain_valid": false,
        "chain_issues": [
          "leaf certificate (el9) has CA:TRUE; servers should present a non-CA end-entity certificate"
        ],
        "hostname_matches": true,
        "client_auth_requested": false
      }
    }
  ],
  "exposure": {
    "note": "An inventory of the classical public-key algorithms these rows show in use. It makes no claim about which algorithms are weakened.",
    "statement": "https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/",
    "key_exchange": [
      {
        "family": "X25519",
        "algorithm": "X25519",
        "count": 1,
        "rows": [
          "tls:el9-8443"
        ]
      }
    ],
    "signatures": [
      {
        "family": "RSA",
        "algorithm": "RSA-2048",
        "role": "certificate key",
        "count": 1,
        "rows": [
          "tls:el9-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "RSA_PSS_SHA512",
        "role": "handshake signature",
        "count": 1,
        "rows": [
          "tls:el9-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "sha256WithRSAEncryption",
        "role": "certificate signature",
        "count": 1,
        "rows": [
          "tls:el9-8443"
        ]
      }
    ],
    "certificates": [
      {
        "subject": "el9",
        "key": "RSA-2048",
        "family": "RSA",
        "signature_algorithm": "sha256WithRSAEncryption",
        "not_after_unix": 1798626109,
        "id": "938d99ec178c1c16552ca2260547f2cfb6370e4cf675ed4fada59422448572ef",
        "rows": [
          "tls:el9-8443"
        ]
      }
    ]
  },
  "contacted": [
    {
      "host": "el9",
      "port": 8443,
      "why": "probe"
    }
  ]
}
Contacted: el9:8443 (probe)
[2026-12-29T10:26:59Z] exit=0
[2026-12-29T10:26:59Z] Step 35: pq-doctor 0.64.0 probe https://el9-nginx:8443 --json --timeout 20

[2026-12-29T10:26:59Z] $ docker run --rm --network pqtest ghcr.io/fakiolinho/pq-doctor:0.64.0 probe https://el9-nginx:8443 --json --timeout 20
{
  "schema_version": "1.13",
  "tool": "pq-doctor",
  "version": "0.64.0",
  "generated_at_unix": 1798540019,
  "scope": "probe",
  "profile": "pq",
  "asset": "el9-nginx:8443",
  "hostname": "77a27e4decdd",
  "os": "Debian GNU/Linux 12",
  "counts": {
    "pq": 1,
    "partial": 0,
    "not_pq": 0,
    "unknown": 0,
    "info": 0,
    "total": 1
  },
  "coverage": {
    "pq": 1,
    "partial": 0,
    "not_pq": 0,
    "unknown": 0,
    "total": 1,
    "percent": 100
  },
  "findings": [
    {
      "id": "tls:el9-nginx-8443",
      "layer": "tls el9-nginx:8443",
      "status": "pq",
      "detail": "TLS 1.3, negotiates X25519MLKEM768; cert RSA-2048 (classical), expires in 0 days; chain: self-signed certificate, issues: leaf certificate (el9-nginx) has CA:TRUE; servers should present a non-CA end-entity certificate",
      "check": "tls",
      "evidence": {
        "protocol": "tls",
        "endpoint": "el9-nginx:8443",
        "version": "1.3",
        "key_exchange": "X25519MLKEM768",
        "pq_key_exchange": "X25519MLKEM768",
        "mlkem768_refused": "server refused pure MLKEM768 (handshake_failure)",
        "tls12_key_exchange": "X25519",
        "signature": "RSA_PSS_SHA512",
        "cert": {
          "subject": "el9-nginx",
          "issuer": "el9-nginx",
          "key_algorithm": "RSA",
          "key_size": 2048,
          "signature_algorithm": "sha256WithRSAEncryption",
          "is_ca": true,
          "ski": "b6f9402cfb79e0c026c53310c878f2f5545805d6",
          "aki": "b6f9402cfb79e0c026c53310c878f2f5545805d6",
          "not_before_unix": 1798539849,
          "not_after_unix": 1798626249,
          "sha256": "2e1ec8fc543e2a354fe6014011115de7e3b6eac8bc9bf2835b8b47db77772023",
          "pq": false
        },
        "chain": [
          {
            "subject": "el9-nginx",
            "issuer": "el9-nginx",
            "key_algorithm": "RSA",
            "key_size": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "is_ca": true,
            "ski": "b6f9402cfb79e0c026c53310c878f2f5545805d6",
            "aki": "b6f9402cfb79e0c026c53310c878f2f5545805d6",
            "not_before_unix": 1798539849,
            "not_after_unix": 1798626249,
            "sha256": "2e1ec8fc543e2a354fe6014011115de7e3b6eac8bc9bf2835b8b47db77772023",
            "pq": false,
            "ca": true,
            "self_signed": true,
            "issuer_name_matches": true,
            "signature_verified": true,
            "expired": false,
            "not_yet_valid": false
          }
        ],
        "chain_valid": false,
        "chain_issues": [
          "leaf certificate (el9-nginx) has CA:TRUE; servers should present a non-CA end-entity certificate"
        ],
        "hostname_matches": true,
        "client_auth_requested": false
      }
    }
  ],
  "exposure": {
    "note": "An inventory of the classical public-key algorithms these rows show in use. It makes no claim about which algorithms are weakened.",
    "statement": "https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/",
    "signatures": [
      {
        "family": "RSA",
        "algorithm": "RSA-2048",
        "role": "certificate key",
        "count": 1,
        "rows": [
          "tls:el9-nginx-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "RSA_PSS_SHA512",
        "role": "handshake signature",
        "count": 1,
        "rows": [
          "tls:el9-nginx-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "sha256WithRSAEncryption",
        "role": "certificate signature",
        "count": 1,
        "rows": [
          "tls:el9-nginx-8443"
        ]
      }
    ],
    "certificates": [
      {
        "subject": "el9-nginx",
        "key": "RSA-2048",
        "family": "RSA",
        "signature_algorithm": "sha256WithRSAEncryption",
        "not_after_unix": 1798626249,
        "id": "2e1ec8fc543e2a354fe6014011115de7e3b6eac8bc9bf2835b8b47db77772023",
        "rows": [
          "tls:el9-nginx-8443"
        ]
      }
    ]
  },
  "contacted": [
    {
      "host": "el9-nginx",
      "port": 8443,
      "why": "probe"
    }
  ]
}
Contacted: el9-nginx:8443 (probe)
[2026-12-29T10:26:59Z] exit=0
[2026-12-29T10:26:59Z] Step 35: pq-doctor 0.64.0 probe https://rocky9:8443 --json --timeout 20

[2026-12-29T10:26:59Z] $ docker run --rm --network pqtest ghcr.io/fakiolinho/pq-doctor:0.64.0 probe https://rocky9:8443 --json --timeout 20
Contacted: rocky9:8443 (probe)
{
  "schema_version": "1.13",
  "tool": "pq-doctor",
  "version": "0.64.0",
  "generated_at_unix": 1798540020,
  "scope": "probe",
  "profile": "pq",
  "asset": "rocky9:8443",
  "hostname": "440efd30ffda",
  "os": "Debian GNU/Linux 12",
  "counts": {
    "pq": 0,
    "partial": 0,
    "not_pq": 1,
    "unknown": 0,
    "info": 0,
    "total": 1
  },
  "coverage": {
    "pq": 0,
    "partial": 0,
    "not_pq": 1,
    "unknown": 0,
    "total": 1,
    "percent": 0
  },
  "findings": [
    {
      "id": "tls:rocky9-8443",
      "layer": "tls rocky9:8443",
      "status": "not_pq",
      "detail": "TLS 1.3, classical only: X25519; cert RSA-2048 (classical), expires in 0 days; chain: self-signed certificate, issues: leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate, hostname does not match certificate",
      "check": "tls",
      "fix": {
        "summary": "This TLS endpoint only negotiates classical key exchange.",
        "steps": [
          {
            "text": "The server's TLS stack decides. Upgrade it to one that offers ML-KEM: OpenSSL 3.5+, Go 1.24+, JDK 27+, rustls with aws-lc-rs, or a current BoringSSL/AWS-LC build."
          },
          {
            "text": "Then remove pinned group lists (nginx `ssl_ecdh_curve`, Apache `SSLOpenSSLConfCmd Groups`, HAProxy `curves`, Java `jdk.tls.namedGroups`) or put X25519MLKEM768 first."
          },
          {
            "text": "If it's a service you don't run (a SaaS API, a payment gateway, a SIP trunk), ask the provider for their PQ TLS timeline."
          }
        ],
        "verify": "pq-doctor probe rocky9:8443"
      },
      "evidence": {
        "protocol": "tls",
        "endpoint": "rocky9:8443",
        "version": "1.3",
        "key_exchange": "X25519",
        "mlkem768_refused": "server refused pure MLKEM768 (handshake_failure)",
        "tls12_refused": "server does not speak TLS 1.2",
        "signature": "RSA_PSS_SHA512",
        "cert": {
          "subject": "test",
          "issuer": "test",
          "key_algorithm": "RSA",
          "key_size": 2048,
          "signature_algorithm": "sha256WithRSAEncryption",
          "is_ca": true,
          "ski": "591f07615536b799a2f2a7bb4444751aa4d0a7c0",
          "aki": "591f07615536b799a2f2a7bb4444751aa4d0a7c0",
          "not_before_unix": 1798539885,
          "not_after_unix": 1798626285,
          "sha256": "5f8a3c5f3f6a9e7bfcb5a52f8db4bf7485749460832442be0f26c843d1fe86f5",
          "pq": false
        },
        "chain": [
          {
            "subject": "test",
            "issuer": "test",
            "key_algorithm": "RSA",
            "key_size": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "is_ca": true,
            "ski": "591f07615536b799a2f2a7bb4444751aa4d0a7c0",
            "aki": "591f07615536b799a2f2a7bb4444751aa4d0a7c0",
            "not_before_unix": 1798539885,
            "not_after_unix": 1798626285,
            "sha256": "5f8a3c5f3f6a9e7bfcb5a52f8db4bf7485749460832442be0f26c843d1fe86f5",
            "pq": false,
            "ca": true,
            "self_signed": true,
            "issuer_name_matches": true,
            "signature_verified": true,
            "expired": false,
            "not_yet_valid": false
          }
        ],
        "chain_valid": false,
        "chain_issues": [
          "leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate"
        ],
        "hostname_matches": false,
        "client_auth_requested": false
      }
    }
  ],
  "exposure": {
    "note": "An inventory of the classical public-key algorithms these rows show in use. It makes no claim about which algorithms are weakened.",
    "statement": "https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/",
    "key_exchange": [
      {
        "family": "X25519",
        "algorithm": "X25519",
        "count": 1,
        "rows": [
          "tls:rocky9-8443"
        ]
      }
    ],
    "signatures": [
      {
        "family": "RSA",
        "algorithm": "RSA-2048",
        "role": "certificate key",
        "count": 1,
        "rows": [
          "tls:rocky9-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "RSA_PSS_SHA512",
        "role": "handshake signature",
        "count": 1,
        "rows": [
          "tls:rocky9-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "sha256WithRSAEncryption",
        "role": "certificate signature",
        "count": 1,
        "rows": [
          "tls:rocky9-8443"
        ]
      }
    ],
    "certificates": [
      {
        "subject": "test",
        "key": "RSA-2048",
        "family": "RSA",
        "signature_algorithm": "sha256WithRSAEncryption",
        "not_after_unix": 1798626285,
        "id": "5f8a3c5f3f6a9e7bfcb5a52f8db4bf7485749460832442be0f26c843d1fe86f5",
        "rows": [
          "tls:rocky9-8443"
        ]
      }
    ]
  },
  "contacted": [
    {
      "host": "rocky9",
      "port": 8443,
      "why": "probe"
    }
  ]
}
[2026-12-29T10:27:00Z] exit=0
[2026-12-29T10:27:00Z] Step 35: pq-doctor 0.64.0 probe https://cs10:8443 --json --timeout 20

[2026-12-29T10:27:00Z] $ docker run --rm --network pqtest ghcr.io/fakiolinho/pq-doctor:0.64.0 probe https://cs10:8443 --json --timeout 20
{
  "schema_version": "1.13",
  "tool": "pq-doctor",
  "version": "0.64.0",
  "generated_at_unix": 1798540020,
  "scope": "probe",
  "profile": "pq",
  "asset": "cs10:8443",
  "hostname": "2fd1c6743e65",
  "os": "Debian GNU/Linux 12",
  "counts": {
    "pq": 1,
    "partial": 0,
    "not_pq": 0,
    "unknown": 0,
    "info": 0,
    "total": 1
  },
  "coverage": {
    "pq": 1,
    "partial": 0,
    "not_pq": 0,
    "unknown": 0,
    "total": 1,
    "percent": 100
  },
  "findings": [
    {
      "id": "tls:cs10-8443",
      "layer": "tls cs10:8443",
      "status": "pq",
      "detail": "TLS 1.3, negotiates X25519MLKEM768; cert RSA-2048 (classical), expires in 0 days; chain: self-signed certificate, issues: leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate, hostname does not match certificate",
      "check": "tls",
      "evidence": {
        "protocol": "tls",
        "endpoint": "cs10:8443",
        "version": "1.3",
        "key_exchange": "X25519MLKEM768",
        "pq_key_exchange": "X25519MLKEM768",
        "mlkem768_refused": "server refused pure MLKEM768 (handshake_failure)",
        "tls12_refused": "server does not speak TLS 1.2",
        "signature": "RSA_PSS_SHA512",
        "cert": {
          "subject": "test",
          "issuer": "test",
          "key_algorithm": "RSA",
          "key_size": 2048,
          "signature_algorithm": "sha256WithRSAEncryption",
          "is_ca": true,
          "ski": "8bfcaed96c2a28ac5db25951ded984b47b8bb4cf",
          "aki": "8bfcaed96c2a28ac5db25951ded984b47b8bb4cf",
          "not_before_unix": 1798539956,
          "not_after_unix": 1798626356,
          "sha256": "ca5f7f8217a0044cf2e46075f4efaac96a19415781b2c03147bcaffb3a7eb98f",
          "pq": false
        },
        "chain": [
          {
            "subject": "test",
            "issuer": "test",
            "key_algorithm": "RSA",
            "key_size": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "is_ca": true,
            "ski": "8bfcaed96c2a28ac5db25951ded984b47b8bb4cf",
            "aki": "8bfcaed96c2a28ac5db25951ded984b47b8bb4cf",
            "not_before_unix": 1798539956,
            "not_after_unix": 1798626356,
            "sha256": "ca5f7f8217a0044cf2e46075f4efaac96a19415781b2c03147bcaffb3a7eb98f",
            "pq": false,
            "ca": true,
            "self_signed": true,
            "issuer_name_matches": true,
            "signature_verified": true,
            "expired": false,
            "not_yet_valid": false
          }
        ],
        "chain_valid": false,
        "chain_issues": [
          "leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate"
        ],
        "hostname_matches": false,
        "client_auth_requested": false
      }
    }
  ],
  "exposure": {
    "note": "An inventory of the classical public-key algorithms these rows show in use. It makes no claim about which algorithms are weakened.",
    "statement": "https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/",
    "signatures": [
      {
        "family": "RSA",
        "algorithm": "RSA-2048",
        "role": "certificate key",
        "count": 1,
        "rows": [
          "tls:cs10-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "RSA_PSS_SHA512",
        "role": "handshake signature",
        "count": 1,
        "rows": [
          "tls:cs10-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "sha256WithRSAEncryption",
        "role": "certificate signature",
        "count": 1,
        "rows": [
          "tls:cs10-8443"
        ]
      }
    ],
    "certificates": [
      {
        "subject": "test",
        "key": "RSA-2048",
        "family": "RSA",
        "signature_algorithm": "sha256WithRSAEncryption",
        "not_after_unix": 1798626356,
        "id": "ca5f7f8217a0044cf2e46075f4efaac96a19415781b2c03147bcaffb3a7eb98f",
        "rows": [
          "tls:cs10-8443"
        ]
      }
    ]
  },
  "contacted": [
    {
      "host": "cs10",
      "port": 8443,
      "why": "probe"
    }
  ]
}
Contacted: cs10:8443 (probe)
[2026-12-29T10:27:01Z] exit=0
[2026-12-29T10:27:01Z] Step 35: pq-doctor 0.64.0 probe https://rocky10:8443 --json --timeout 20

[2026-12-29T10:27:01Z] $ docker run --rm --network pqtest ghcr.io/fakiolinho/pq-doctor:0.64.0 probe https://rocky10:8443 --json --timeout 20
Contacted: rocky10:8443 (probe)
{
  "schema_version": "1.13",
  "tool": "pq-doctor",
  "version": "0.64.0",
  "generated_at_unix": 1798540022,
  "scope": "probe",
  "profile": "pq",
  "asset": "rocky10:8443",
  "hostname": "e333761630b5",
  "os": "Debian GNU/Linux 12",
  "counts": {
    "pq": 1,
    "partial": 0,
    "not_pq": 0,
    "unknown": 0,
    "info": 0,
    "total": 1
  },
  "coverage": {
    "pq": 1,
    "partial": 0,
    "not_pq": 0,
    "unknown": 0,
    "total": 1,
    "percent": 100
  },
  "findings": [
    {
      "id": "tls:rocky10-8443",
      "layer": "tls rocky10:8443",
      "status": "pq",
      "detail": "TLS 1.3, negotiates X25519MLKEM768; cert RSA-2048 (classical), expires in 0 days; chain: self-signed certificate, issues: leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate, hostname does not match certificate",
      "check": "tls",
      "evidence": {
        "protocol": "tls",
        "endpoint": "rocky10:8443",
        "version": "1.3",
        "key_exchange": "X25519MLKEM768",
        "pq_key_exchange": "X25519MLKEM768",
        "mlkem768_refused": "server refused pure MLKEM768 (handshake_failure)",
        "tls12_refused": "server does not speak TLS 1.2",
        "signature": "RSA_PSS_SHA512",
        "cert": {
          "subject": "test",
          "issuer": "test",
          "key_algorithm": "RSA",
          "key_size": 2048,
          "signature_algorithm": "sha256WithRSAEncryption",
          "is_ca": true,
          "ski": "991eaf2ae0703f1f970dd22bfecbb38a006ed0b3",
          "aki": "991eaf2ae0703f1f970dd22bfecbb38a006ed0b3",
          "not_before_unix": 1798539967,
          "not_after_unix": 1798626367,
          "sha256": "dc9f50ed98f8ba7c7bca786e18660c34c8e441f52e2606fa5372504ae488fb69",
          "pq": false
        },
        "chain": [
          {
            "subject": "test",
            "issuer": "test",
            "key_algorithm": "RSA",
            "key_size": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "is_ca": true,
            "ski": "991eaf2ae0703f1f970dd22bfecbb38a006ed0b3",
            "aki": "991eaf2ae0703f1f970dd22bfecbb38a006ed0b3",
            "not_before_unix": 1798539967,
            "not_after_unix": 1798626367,
            "sha256": "dc9f50ed98f8ba7c7bca786e18660c34c8e441f52e2606fa5372504ae488fb69",
            "pq": false,
            "ca": true,
            "self_signed": true,
            "issuer_name_matches": true,
            "signature_verified": true,
            "expired": false,
            "not_yet_valid": false
          }
        ],
        "chain_valid": false,
        "chain_issues": [
          "leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate"
        ],
        "hostname_matches": false,
        "client_auth_requested": false
      }
    }
  ],
  "exposure": {
    "note": "An inventory of the classical public-key algorithms these rows show in use. It makes no claim about which algorithms are weakened.",
    "statement": "https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/",
    "signatures": [
      {
        "family": "RSA",
        "algorithm": "RSA-2048",
        "role": "certificate key",
        "count": 1,
        "rows": [
          "tls:rocky10-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "RSA_PSS_SHA512",
        "role": "handshake signature",
        "count": 1,
        "rows": [
          "tls:rocky10-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "sha256WithRSAEncryption",
        "role": "certificate signature",
        "count": 1,
        "rows": [
          "tls:rocky10-8443"
        ]
      }
    ],
    "certificates": [
      {
        "subject": "test",
        "key": "RSA-2048",
        "family": "RSA",
        "signature_algorithm": "sha256WithRSAEncryption",
        "not_after_unix": 1798626367,
        "id": "dc9f50ed98f8ba7c7bca786e18660c34c8e441f52e2606fa5372504ae488fb69",
        "rows": [
          "tls:rocky10-8443"
        ]
      }
    ]
  },
  "contacted": [
    {
      "host": "rocky10",
      "port": 8443,
      "why": "probe"
    }
  ]
}
[2026-12-29T10:27:02Z] exit=0
[2026-12-29T10:27:02Z] Step 35: pq-doctor 0.64.0 probe https://deb13:8443 --json --timeout 20

[2026-12-29T10:27:02Z] $ docker run --rm --network pqtest ghcr.io/fakiolinho/pq-doctor:0.64.0 probe https://deb13:8443 --json --timeout 20
{
  "schema_version": "1.13",
  "tool": "pq-doctor",
  "version": "0.64.0",
  "generated_at_unix": 1798540022,
  "scope": "probe",
  "profile": "pq",
  "asset": "deb13:8443",
  "hostname": "afee75ec23c7",
  "os": "Debian GNU/Linux 12",
  "counts": {
    "pq": 1,
    "partial": 0,
    "not_pq": 0,
    "unknown": 0,
    "info": 0,
    "total": 1
  },
  "coverage": {
    "pq": 1,
    "partial": 0,
    "not_pq": 0,
    "unknown": 0,
    "total": 1,
    "percent": 100
  },
  "findings": [
    {
      "id": "tls:deb13-8443",
      "layer": "tls deb13:8443",
      "status": "pq",
      "detail": "TLS 1.3, negotiates X25519MLKEM768; cert RSA-2048 (classical), expires in 0 days; chain: self-signed certificate, issues: leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate, hostname does not match certificate",
      "check": "tls",
      "evidence": {
        "protocol": "tls",
        "endpoint": "deb13:8443",
        "version": "1.3",
        "key_exchange": "X25519MLKEM768",
        "pq_key_exchange": "X25519MLKEM768",
        "mlkem768_refused": "server refused pure MLKEM768 (handshake_failure)",
        "tls12_refused": "server does not speak TLS 1.2",
        "signature": "RSA_PSS_SHA512",
        "cert": {
          "subject": "test",
          "issuer": "test",
          "key_algorithm": "RSA",
          "key_size": 2048,
          "signature_algorithm": "sha256WithRSAEncryption",
          "is_ca": true,
          "ski": "8dfc073d821265232bf5dcd9e9b1ee7394c98ef8",
          "aki": "8dfc073d821265232bf5dcd9e9b1ee7394c98ef8",
          "not_before_unix": 1798539918,
          "not_after_unix": 1798626318,
          "sha256": "3dbeb9bf92c7b7d3be8d7353ddf6282b0dd887a699602214e0e76a15f4554825",
          "pq": false
        },
        "chain": [
          {
            "subject": "test",
            "issuer": "test",
            "key_algorithm": "RSA",
            "key_size": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "is_ca": true,
            "ski": "8dfc073d821265232bf5dcd9e9b1ee7394c98ef8",
            "aki": "8dfc073d821265232bf5dcd9e9b1ee7394c98ef8",
            "not_before_unix": 1798539918,
            "not_after_unix": 1798626318,
            "sha256": "3dbeb9bf92c7b7d3be8d7353ddf6282b0dd887a699602214e0e76a15f4554825",
            "pq": false,
            "ca": true,
            "self_signed": true,
            "issuer_name_matches": true,
            "signature_verified": true,
            "expired": false,
            "not_yet_valid": false
          }
        ],
        "chain_valid": false,
        "chain_issues": [
          "leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate"
        ],
        "hostname_matches": false,
        "client_auth_requested": false
      }
    }
  ],
  "exposure": {
    "note": "An inventory of the classical public-key algorithms these rows show in use. It makes no claim about which algorithms are weakened.",
    "statement": "https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/",
    "signatures": [
      {
        "family": "RSA",
        "algorithm": "RSA-2048",
        "role": "certificate key",
        "count": 1,
        "rows": [
          "tls:deb13-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "RSA_PSS_SHA512",
        "role": "handshake signature",
        "count": 1,
        "rows": [
          "tls:deb13-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "sha256WithRSAEncryption",
        "role": "certificate signature",
        "count": 1,
        "rows": [
          "tls:deb13-8443"
        ]
      }
    ],
    "certificates": [
      {
        "subject": "test",
        "key": "RSA-2048",
        "family": "RSA",
        "signature_algorithm": "sha256WithRSAEncryption",
        "not_after_unix": 1798626318,
        "id": "3dbeb9bf92c7b7d3be8d7353ddf6282b0dd887a699602214e0e76a15f4554825",
        "rows": [
          "tls:deb13-8443"
        ]
      }
    ]
  },
  "contacted": [
    {
      "host": "deb13",
      "port": 8443,
      "why": "probe"
    }
  ]
}
Contacted: deb13:8443 (probe)
[2026-12-29T10:27:02Z] exit=0
[2026-12-29T10:27:02Z] Step 35: pq-doctor 0.64.0 probe https://deb12:8443 --json --timeout 20

[2026-12-29T10:27:02Z] $ docker run --rm --network pqtest ghcr.io/fakiolinho/pq-doctor:0.64.0 probe https://deb12:8443 --json --timeout 20
Contacted: deb12:8443 (probe){
  "schema_version": "1.13",
  "tool": "pq-doctor",
  "version": "0.64.0",
  "generated_at_unix": 1798540023,
  "scope": "probe",
  "profile": "pq",
  "asset": "deb12:8443",
  "hostname": "d2f491769606",
  "os": "Debian GNU/Linux 12",
  "counts": {
    "pq": 0,
    "partial": 0,
    "not_pq": 1,
    "unknown": 0,
    "info": 0,
    "total": 1
  },
  "coverage": {
    "pq": 0,
    "partial": 0,
    "not_pq": 1,
    "unknown": 0,
    "total": 1,
    "percent": 0
  },
  "findings": [
    {
      "id": "tls:deb12-8443",
      "layer": "tls deb12:8443",
      "status": "not_pq",
      "detail": "TLS 1.3, classical only: X25519; cert RSA-2048 (classical), expires in 0 days; chain: self-signed certificate, issues: leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate, hostname does not match certificate",
      "check": "tls",
      "fix": {
        "summary": "This TLS endpoint only negotiates classical key exchange.",
        "steps": [
          {
            "text": "The server's TLS stack decides. Upgrade it to one that offers ML-KEM: OpenSSL 3.5+, Go 1.24+, JDK 27+, rustls with aws-lc-rs, or a current BoringSSL/AWS-LC build."
          },
          {
            "text": "Then remove pinned group lists (nginx `ssl_ecdh_curve`, Apache `SSLOpenSSLConfCmd Groups`, HAProxy `curves`, Java `jdk.tls.namedGroups`) or put X25519MLKEM768 first."
          },
          {
            "text": "If it's a service you don't run (a SaaS API, a payment gateway, a SIP trunk), ask the provider for their PQ TLS timeline."
          }
        ],
        "verify": "pq-doctor probe deb12:8443"
      },
      "evidence": {
        "protocol": "tls",
        "endpoint": "deb12:8443",
        "version": "1.3",
        "key_exchange": "X25519",
        "mlkem768_refused": "server refused pure MLKEM768 (handshake_failure)",
        "tls12_refused": "server does not speak TLS 1.2",
        "signature": "RSA_PSS_SHA512",
        "cert": {
          "subject": "test",
          "issuer": "test",
          "key_algorithm": "RSA",
          "key_size": 2048,
          "signature_algorithm": "sha256WithRSAEncryption",
          "is_ca": true,
          "ski": "0e66235a7ee7b47d8f8b2f47970c0e3f216caaa4",
          "aki": "0e66235a7ee7b47d8f8b2f47970c0e3f216caaa4",
          "not_before_unix": 1798539928,
          "not_after_unix": 1798626328,
          "sha256": "e1f981f2222ea519d7d9c897661f5f225e8c8553d4b9297b9d737ddaebe2169a",
          "pq": false
        },
        "chain": [
          {
            "subject": "test",
            "issuer": "test",
            "key_algorithm": "RSA",
            "key_size": 2048,
            "signature_algorithm": "sha256WithRSAEncryption",
            "is_ca": true,
            "ski": "0e66235a7ee7b47d8f8b2f47970c0e3f216caaa4",
            "aki": "0e66235a7ee7b47d8f8b2f47970c0e3f216caaa4",
            "not_before_unix": 1798539928,
            "not_after_unix": 1798626328,
            "sha256": "e1f981f2222ea519d7d9c897661f5f225e8c8553d4b9297b9d737ddaebe2169a",
            "pq": false,
            "ca": true,
            "self_signed": true,
            "issuer_name_matches": true,
            "signature_verified": true,
            "expired": false,
            "not_yet_valid": false
          }
        ],
        "chain_valid": false,
        "chain_issues": [
          "leaf certificate (test) has CA:TRUE; servers should present a non-CA end-entity certificate"
        ],
        "hostname_matches": false,
        "client_auth_requested": false
      }
    }
  ],
  "exposure": {
    "note": "An inventory of the classical public-key algorithms these rows show in use. It makes no claim about which algorithms are weakened.",
    "statement": "https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/",
    "key_exchange": [
      {
        "family": "X25519",
        "algorithm": "X25519",
        "count": 1,
        "rows": [
          "tls:deb12-8443"
        ]
      }
    ],
    "signatures": [
      {
        "family": "RSA",
        "algorithm": "RSA-2048",
        "role": "certificate key",
        "count": 1,
        "rows": [
          "tls:deb12-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "RSA_PSS_SHA512",
        "role": "handshake signature",
        "count": 1,
        "rows": [
          "tls:deb12-8443"
        ]
      },
      {
        "family": "RSA",
        "algorithm": "sha256WithRSAEncryption",
        "role": "certificate signature",
        "count": 1,
        "rows": [
          "tls:deb12-8443"
        ]
      }
    ],
    "certificates": [
      {
        "subject": "test",
        "key": "RSA-2048",
        "family": "RSA",
        "signature_algorithm": "sha256WithRSAEncryption",
        "not_after_unix": 1798626328,
        "id": "e1f981f2222ea519d7d9c897661f5f225e8c8553d4b9297b9d737ddaebe2169a",
        "rows": [
          "tls:deb12-8443"
        ]
      }
    ]
  },
  "contacted": [
    {
      "host": "deb12",
      "port": 8443,
      "why": "probe"
    }
  ]
}

[2026-12-29T10:27:03Z] exit=0
[2026-12-29T10:27:03Z] Phase 6 probes complete

Script done on 2026-12-29 10:27:03+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:28:05+00:00 [COMMAND="bash /home/ubuntu/phase7a.sh" <not executed on terminal>]
[2026-12-29T10:28:05Z] Phase 7: author email/reproduction
[2026-12-29T10:28:05Z] Step 36: install cargo and pq-doctor on the same fresh VM

[2026-12-29T10:28:05Z] $ apt-get update
Reading package lists... Done
E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)
E: Unable to lock directory /var/lib/apt/lists/
W: Problem unlinking the file /var/cache/apt/pkgcache.bin - RemoveCaches (13: Permission denied)
W: Problem unlinking the file /var/cache/apt/srcpkgcache.bin - RemoveCaches (13: Permission denied)
[2026-12-29T10:28:05Z] exit=0

[2026-12-29T10:28:05Z] $ apt-get install -y docker-compose-v2 build-essential pkg-config libssl-dev
E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)
E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?
[2026-12-29T10:28:05Z] exit=0

[2026-12-29T10:28:05Z] $ sh -c curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
info: downloading installer
info: profile set to minimal
info: default host tuple is x86_64-unknown-linux-gnu
info: syncing channel updates for stable-x86_64-unknown-linux-gnu
info: latest update on 2026-12-24 for version 1.101.0 (4fe83d837 2026-12-22)
info: downloading 3 components
        rustc unpacking   [#############  ]   80.59 MiB (11.15 MiB/s, ETA: 1s)  Killed
[2026-12-29T10:28:20Z] exit=0

[2026-12-29T10:28:20Z] $ cargo --version
error: rustup could not choose a version of cargo to run, because one wasn't specified explicitly, and no default is configured.
help: run 'rustup default stable' to download the latest stable release of Rust and set it as your default toolchain.
[2026-12-29T10:28:20Z] exit=0

[2026-12-29T10:28:20Z] $ rustc --version
error: rustup could not choose a version of rustc to run, because one wasn't specified explicitly, and no default is configured.
help: run 'rustup default stable' to download the latest stable release of Rust and set it as your default toolchain.
[2026-12-29T10:28:20Z] exit=0

[2026-12-29T10:28:20Z] $ cargo install pq-doctor
error: rustup could not choose a version of cargo to run, because one wasn't specified explicitly, and no default is configured.
help: run 'rustup default stable' to download the latest stable release of Rust and set it as your default toolchain.
[2026-12-29T10:28:20Z] exit=0

[2026-12-29T10:28:20Z] $ sh -c export PATH="$HOME/.cargo/bin:$PATH"; pq-doctor --version
sh: 1: pq-doctor: not found
[2026-12-29T10:28:20Z] exit=0

Script done on 2026-12-29 10:28:20+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:28:34+00:00 [COMMAND="bash /home/ubuntu/phase7b.sh" <not executed on terminal>]
[2026-12-29T10:28:34Z] Phase 7 correction: apt-get needs sudo; rustup unpack was Killed on the 1 GB VM. Add 2 GB swap, install build deps and rerun rustup/cargo install.

[2026-12-29T10:28:34Z] $ sudo fallocate -l 2G /swapfile
fallocate: fallocate failed: No space left on device
[2026-12-29T10:28:34Z] exit=0

[2026-12-29T10:28:34Z] $ sudo chmod 600 /swapfile
[2026-12-29T10:28:34Z] exit=0

[2026-12-29T10:28:34Z] $ sudo mkswap /swapfile
Setting up swapspace version 1, size = 1.9 GiB (2083418112 bytes)
no label, UUID=c655013e-6374-41b2-81d9-f6bee020c52f
[2026-12-29T10:28:34Z] exit=0

[2026-12-29T10:28:34Z] $ sudo swapon /swapfile
[2026-12-29T10:28:34Z] exit=0

[2026-12-29T10:28:34Z] $ free -h
               total        used        free      shared  buff/cache   available
Mem:           909Mi       448Mi       450Mi       3.4Mi       132Mi       461Mi
Swap:          1.9Gi          0B       1.9Gi
[2026-12-29T10:28:34Z] exit=0

[2026-12-29T10:28:34Z] $ sudo apt-get update
Hit:1 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble InRelease
Hit:2 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates InRelease
Hit:3 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-backports InRelease
Err:1 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble InRelease
  Splitting up /var/lib/apt/lists/us-east-1.ec2.archive.ubuntu.com_ubuntu_dists_noble_InRelease into data and signature failed
Hit:4 http://security.ubuntu.com/ubuntu noble-security InRelease
Err:2 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates InRelease
  Splitting up /var/lib/apt/lists/us-east-1.ec2.archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease into data and signature failed
Err:3 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-backports InRelease
  Splitting up /var/lib/apt/lists/us-east-1.ec2.archive.ubuntu.com_ubuntu_dists_noble-backports_InRelease into data and signature failed
Err:4 http://security.ubuntu.com/ubuntu noble-security InRelease
  Splitting up /var/lib/apt/lists/security.ubuntu.com_ubuntu_dists_noble-security_InRelease into data and signature failed
Reading package lists... Error!
W: An error occurred during the signature verification. The repository is not updated and the previous index files will be used. GPG error: http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble InRelease: Splitting up /var/lib/apt/lists/us-east-1.ec2.archive.ubuntu.com_ubuntu_dists_noble_InRelease into data and signature failed
W: An error occurred during the signature verification. The repository is not updated and the previous index files will be used. GPG error: http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates InRelease: Splitting up /var/lib/apt/lists/us-east-1.ec2.archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease into data and signature failed
W: An error occurred during the signature verification. The repository is not updated and the previous index files will be used. GPG error: http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-backports InRelease: Splitting up /var/lib/apt/lists/us-east-1.ec2.archive.ubuntu.com_ubuntu_dists_noble-backports_InRelease into data and signature failed
W: An error occurred during the signature verification. The repository is not updated and the previous index files will be used. GPG error: http://security.ubuntu.com/ubuntu noble-security InRelease: Splitting up /var/lib/apt/lists/security.ubuntu.com_ubuntu_dists_noble-security_InRelease into data and signature failed
W: Failed to fetch http://us-east-1.ec2.archive.ubuntu.com/ubuntu/dists/noble/InRelease  Splitting up /var/lib/apt/lists/us-east-1.ec2.archive.ubuntu.com_ubuntu_dists_noble_InRelease into data and signature failed
W: Failed to fetch http://us-east-1.ec2.archive.ubuntu.com/ubuntu/dists/noble-updates/InRelease  Splitting up /var/lib/apt/lists/us-east-1.ec2.archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease into data and signature failed
W: Failed to fetch http://us-east-1.ec2.archive.ubuntu.com/ubuntu/dists/noble-backports/InRelease  Splitting up /var/lib/apt/lists/us-east-1.ec2.archive.ubuntu.com_ubuntu_dists_noble-backports_InRelease into data and signature failed
W: Failed to fetch http://security.ubuntu.com/ubuntu/dists/noble-security/InRelease  Splitting up /var/lib/apt/lists/security.ubuntu.com_ubuntu_dists_noble-security_InRelease into data and signature failed
W: Some index files failed to download. They have been ignored, or old ones used instead.
E: Write error - write (28: No space left on device)
E: IO Error saving source cache
E: The package lists or status file could not be parsed or opened.
[2026-12-29T10:28:36Z] exit=0

[2026-12-29T10:28:36Z] $ sudo apt-get install -y docker-compose-v2 build-essential pkg-config libssl-dev
Reading package lists... Error!
E: Write error - write (28: No space left on device)
E: IO Error saving source cache
E: The package lists or status file could not be parsed or opened.
[2026-12-29T10:28:36Z] exit=0

[2026-12-29T10:28:36Z] $ sh -c curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
info: downloading installer
warn: curl: (23) Failure writing output to destination
error: command failed: downloader https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init /tmp/tmp.eqUaqxR6qO/rustup-init x86_64-unknown-linux-gnu
[2026-12-29T10:28:36Z] exit=0

[2026-12-29T10:28:36Z] $ cargo --version
error: rustup could not choose a version of cargo to run, because one wasn't specified explicitly, and no default is configured.
help: run 'rustup default stable' to download the latest stable release of Rust and set it as your default toolchain.
[2026-12-29T10:28:36Z] exit=0

[2026-12-29T10:28:36Z] $ rustc --version
error: rustup could not choose a version of rustc to run, because one wasn't specified explicitly, and no default is configured.
help: run 'rustup default stable' to download the latest stable release of Rust and set it as your default toolchain.
[2026-12-29T10:28:36Z] exit=0

[2026-12-29T10:28:36Z] $ cargo install pq-doctor
error: rustup could not choose a version of cargo to run, because one wasn't specified explicitly, and no default is configured.
help: run 'rustup default stable' to download the latest stable release of Rust and set it as your default toolchain.
[2026-12-29T10:28:36Z] exit=0

[2026-12-29T10:28:36Z] $ pq-doctor --version
/home/ubuntu/phase7b.sh: line 3: pq-doctor: command not found
[2026-12-29T10:28:36Z] exit=0

Script done on 2026-12-29 10:28:36+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:29:17+00:00 [COMMAND="bash /home/ubuntu/phase7c.sh" <not executed on terminal>]
[2026-12-29T10:29:17Z] Phase 7 second correction: root volume was 8 GB and filled during rustup unpack. Resized EBS volume to 30 GiB and grew root filesystem; 2 GB swap is active. Retry apt, rustup and cargo install.

[2026-12-29T10:29:17Z] $ df -h /
Filesystem      Size  Used Avail Use% Mounted on
/dev/root        29G  6.8G   22G  24% /
[2026-12-29T10:29:17Z] exit=0

[2026-12-29T10:29:17Z] $ free -h
               total        used        free      shared  buff/cache   available
Mem:           909Mi       489Mi       191Mi       3.4Mi       409Mi       419Mi
Swap:          1.9Gi       8.9Mi       1.9Gi
[2026-12-29T10:29:17Z] exit=0

[2026-12-29T10:29:17Z] $ sudo apt-get update
Hit:1 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble InRelease
Hit:2 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates InRelease
Hit:3 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-backports InRelease
Hit:4 http://security.ubuntu.com/ubuntu noble-security InRelease
Reading package lists... Done
[2026-12-29T10:29:20Z] exit=0

[2026-12-29T10:29:20Z] $ sudo apt-get install -y docker-compose-v2 build-essential pkg-config libssl-dev
Reading package lists... Done
Building dependency tree... Done
Reading state information... Done
The following additional packages will be installed:
  binutils binutils-common binutils-x86-64-linux-gnu bzip2 cpp cpp-13
  cpp-13-x86-64-linux-gnu cpp-x86-64-linux-gnu dpkg-dev fakeroot
  fontconfig-config fonts-dejavu-core fonts-dejavu-mono g++ g++-13
  g++-13-x86-64-linux-gnu g++-x86-64-linux-gnu gcc gcc-13 gcc-13-base
  gcc-13-x86-64-linux-gnu gcc-x86-64-linux-gnu libalgorithm-diff-perl
  libalgorithm-diff-xs-perl libalgorithm-merge-perl libaom3 libasan8
  libatomic1 libbinutils libc-bin libc-dev-bin libc-devtools libc6 libc6-dev
  libcc1-0 libcrypt-dev libctf-nobfd0 libctf0 libdeflate0 libdpkg-perl
  libfakeroot libfile-fcntllock-perl libfontconfig1 libgcc-13-dev libgd3
  libgomp1 libgprofng0 libheif-plugin-aomdec libheif-plugin-aomenc libheif1
  libhwasan0 libisl23 libitm1 libjbig0 libjpeg-turbo8 libjpeg8 liblerc4
  liblsan0 libmpc3 libpkgconf3 libquadmath0 libsframe1 libsharpyuv0
  libstdc++-13-dev libtiff6 libtsan2 libubsan1 libwebp7 libxpm4 linux-libc-dev
  linux-tools-common locales lto-disabled-list make manpages-dev pkgconf
  pkgconf-bin rpcsvc-proto
Suggested packages:
  binutils-doc gprofng-gui bzip2-doc cpp-doc gcc-13-locales cpp-13-doc
  debian-keyring g++-multilib g++-13-multilib gcc-13-doc gcc-multilib autoconf
  automake libtool flex bison gdb gcc-doc gcc-13-multilib gdb-x86-64-linux-gnu
  glibc-doc libnss-nis libnss-nisplus bzr libgd-tools libheif-plugin-libde265
  libheif-plugin-x265 libheif-plugin-ffmpegdec libheif-plugin-jpegdec
  libheif-plugin-jpegenc libheif-plugin-j2kdec libheif-plugin-j2kenc
  libheif-plugin-rav1e libheif-plugin-svtenc libssl-doc libstdc++-13-doc
  make-doc
The following NEW packages will be installed:
  binutils binutils-common binutils-x86-64-linux-gnu build-essential bzip2 cpp
  cpp-13 cpp-13-x86-64-linux-gnu cpp-x86-64-linux-gnu docker-compose-v2
  dpkg-dev fakeroot fontconfig-config fonts-dejavu-core fonts-dejavu-mono g++
  g++-13 g++-13-x86-64-linux-gnu g++-x86-64-linux-gnu gcc gcc-13 gcc-13-base
  gcc-13-x86-64-linux-gnu gcc-x86-64-linux-gnu libalgorithm-diff-perl
  libalgorithm-diff-xs-perl libalgorithm-merge-perl libaom3 libasan8
  libatomic1 libbinutils libc-dev-bin libc-devtools libc6-dev libcc1-0
  libcrypt-dev libctf-nobfd0 libctf0 libdeflate0 libdpkg-perl libfakeroot
  libfile-fcntllock-perl libfontconfig1 libgcc-13-dev libgd3 libgomp1
  libgprofng0 libheif-plugin-aomdec libheif-plugin-aomenc libheif1 libhwasan0
  libisl23 libitm1 libjbig0 libjpeg-turbo8 libjpeg8 liblerc4 liblsan0 libmpc3
  libpkgconf3 libquadmath0 libsframe1 libsharpyuv0 libssl-dev libstdc++-13-dev
  libtiff6 libtsan2 libubsan1 libwebp7 libxpm4 linux-libc-dev
  lto-disabled-list make manpages-dev pkg-config pkgconf pkgconf-bin
  rpcsvc-proto
The following packages will be upgraded:
  libc-bin libc6 linux-tools-common locales
4 upgraded, 78 newly installed, 0 to remove and 14 not upgraded.
Need to get 104 MB of archives.
After this operation, 349 MB of additional disk space will be used.
Get:1 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libc6 amd64 2.39-0ubuntu8.14 [3268 kB]
Get:2 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libc-bin amd64 2.39-0ubuntu8.14 [682 kB]
Get:3 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 locales all 2.39-0ubuntu8.14 [4237 kB]
Get:4 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 binutils-common amd64 2.42-4ubuntu2.12 [241 kB]
Get:5 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libsframe1 amd64 2.42-4ubuntu2.12 [16.6 kB]
Get:6 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libbinutils amd64 2.42-4ubuntu2.12 [578 kB]
Get:7 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libctf-nobfd0 amd64 2.42-4ubuntu2.12 [98.9 kB]
Get:8 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libctf0 amd64 2.42-4ubuntu2.12 [94.5 kB]
Get:9 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libgprofng0 amd64 2.42-4ubuntu2.12 [849 kB]
Get:10 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 binutils-x86-64-linux-gnu amd64 2.42-4ubuntu2.12 [2463 kB]
Get:11 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 binutils amd64 2.42-4ubuntu2.12 [18.1 kB]
Get:12 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libc-dev-bin amd64 2.39-0ubuntu8.14 [20.4 kB]
Get:13 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 linux-libc-dev amd64 6.8.0-163.163 [1717 kB]
Get:14 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libcrypt-dev amd64 1:4.4.36-4build1 [112 kB]
Get:15 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 rpcsvc-proto amd64 1.4.2-0ubuntu7 [67.4 kB]
Get:16 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libc6-dev amd64 2.39-0ubuntu8.14 [2124 kB]
Get:17 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 gcc-13-base amd64 13.3.0-6ubuntu2~24.04.2 [51.8 kB]
Get:18 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libisl23 amd64 0.26-3build1.1 [680 kB]
Get:19 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libmpc3 amd64 1.3.1-1build1.1 [54.6 kB]
Get:20 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 cpp-13-x86-64-linux-gnu amd64 13.3.0-6ubuntu2~24.04.2 [10.7 MB]
Get:21 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 cpp-13 amd64 13.3.0-6ubuntu2~24.04.2 [1042 B]
Get:22 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 cpp-x86-64-linux-gnu amd64 4:13.2.0-7ubuntu1 [5326 B]
Get:23 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 cpp amd64 4:13.2.0-7ubuntu1 [22.4 kB]
Get:24 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libcc1-0 amd64 14.2.0-4ubuntu2~24.04.2 [48.1 kB]
Get:25 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libgomp1 amd64 14.2.0-4ubuntu2~24.04.2 [148 kB]
Get:26 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libitm1 amd64 14.2.0-4ubuntu2~24.04.2 [29.7 kB]
Get:27 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libatomic1 amd64 14.2.0-4ubuntu2~24.04.2 [10.5 kB]
Get:28 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libasan8 amd64 14.2.0-4ubuntu2~24.04.2 [3027 kB]
Get:29 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 liblsan0 amd64 14.2.0-4ubuntu2~24.04.2 [1322 kB]
Get:30 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libtsan2 amd64 14.2.0-4ubuntu2~24.04.2 [2772 kB]
Get:31 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libubsan1 amd64 14.2.0-4ubuntu2~24.04.2 [1184 kB]
Get:32 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libhwasan0 amd64 14.2.0-4ubuntu2~24.04.2 [1641 kB]
Get:33 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libquadmath0 amd64 14.2.0-4ubuntu2~24.04.2 [153 kB]
Get:34 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libgcc-13-dev amd64 13.3.0-6ubuntu2~24.04.2 [2681 kB]
Get:35 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 gcc-13-x86-64-linux-gnu amd64 13.3.0-6ubuntu2~24.04.2 [21.1 MB]
Get:36 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 gcc-13 amd64 13.3.0-6ubuntu2~24.04.2 [494 kB]
Get:37 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 gcc-x86-64-linux-gnu amd64 4:13.2.0-7ubuntu1 [1212 B]
Get:38 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 gcc amd64 4:13.2.0-7ubuntu1 [5018 B]
Get:39 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libstdc++-13-dev amd64 13.3.0-6ubuntu2~24.04.2 [2420 kB]
Get:40 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 g++-13-x86-64-linux-gnu amd64 13.3.0-6ubuntu2~24.04.2 [12.2 MB]
Get:41 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 g++-13 amd64 13.3.0-6ubuntu2~24.04.2 [16.1 kB]
Get:42 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 g++-x86-64-linux-gnu amd64 4:13.2.0-7ubuntu1 [964 B]
Get:43 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 g++ amd64 4:13.2.0-7ubuntu1 [1100 B]
Get:44 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 make amd64 4.3-4.1build2 [180 kB]
Get:45 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libdpkg-perl all 1.22.6ubuntu6.7 [268 kB]
Get:46 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 bzip2 amd64 1.0.8-5.1ubuntu0.1 [34.6 kB]
Get:47 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 lto-disabled-list all 47 [12.4 kB]
Get:48 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 dpkg-dev all 1.22.6ubuntu6.7 [1074 kB]
Get:49 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 build-essential amd64 12.10ubuntu1 [4928 B]
Get:50 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/universe amd64 docker-compose-v2 amd64 2.40.3+ds1-0ubuntu1~24.04.1 [14.8 MB]
Get:51 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libfakeroot amd64 1.33-1 [32.4 kB]
Get:52 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 fakeroot amd64 1.33-1 [67.2 kB]
Get:53 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 fonts-dejavu-mono all 2.37-8 [502 kB]
Get:54 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 fonts-dejavu-core all 2.37-8 [835 kB]
Get:55 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 fontconfig-config amd64 2.15.0-1.1ubuntu2 [37.3 kB]
Get:56 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libalgorithm-diff-perl all 1.201-1 [41.8 kB]
Get:57 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libalgorithm-diff-xs-perl amd64 0.04-8build3 [11.2 kB]
Get:58 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libalgorithm-merge-perl all 0.08-5 [11.4 kB]
Get:59 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libaom3 amd64 3.8.2-2ubuntu0.2 [1942 kB]
Get:60 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libfontconfig1 amd64 2.15.0-1.1ubuntu2 [139 kB]
Get:61 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libsharpyuv0 amd64 1.3.2-0.4build3 [15.8 kB]
Get:62 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libheif-plugin-aomdec amd64 1.17.6-1ubuntu4.12 [12.5 kB]
Get:63 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libheif1 amd64 1.17.6-1ubuntu4.12 [280 kB]
Get:64 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libjpeg-turbo8 amd64 2.1.5-2ubuntu2 [150 kB]
Get:65 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libjpeg8 amd64 8c-2ubuntu11 [2148 B]
Get:66 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libdeflate0 amd64 1.19-1build1.1 [43.9 kB]
Get:67 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libjbig0 amd64 2.1-6.1ubuntu2 [29.7 kB]
Get:68 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 liblerc4 amd64 4.0.0+ds-4ubuntu2 [179 kB]
Get:69 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libwebp7 amd64 1.3.2-0.4build3 [230 kB]
Get:70 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libtiff6 amd64 4.5.1+git230720-4ubuntu2.7 [201 kB]
Get:71 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libxpm4 amd64 1:3.5.17-1ubuntu0.24.04.2 [36.7 kB]
Get:72 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libgd3 amd64 2.3.3-9ubuntu5.1 [128 kB]
Get:73 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libc-devtools amd64 2.39-0ubuntu8.14 [29.4 kB]
Get:74 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libfile-fcntllock-perl amd64 0.22-4ubuntu5 [30.7 kB]
Get:75 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libheif-plugin-aomenc amd64 1.17.6-1ubuntu4.12 [14.7 kB]
Get:76 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 libpkgconf3 amd64 1.8.1-2build1 [30.7 kB]
Get:77 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 libssl-dev amd64 3.0.13-0ubuntu3.18 [2410 kB]
Get:78 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble-updates/main amd64 linux-tools-common all 6.8.0-163.163 [557 kB]
Get:79 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 manpages-dev all 6.7-2 [2013 kB]
Get:80 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 pkgconf-bin amd64 1.8.1-2build1 [20.7 kB]
Get:81 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 pkgconf amd64 1.8.1-2build1 [16.8 kB]
Get:82 http://us-east-1.ec2.archive.ubuntu.com/ubuntu noble/main amd64 pkg-config amd64 1.8.1-2build1 [7264 B]
Fetched 104 MB in 1s (88.7 MB/s)
debconf: unable to initialize frontend: Dialog
debconf: (Dialog frontend will not work on a dumb terminal, an emacs shell buffer, or without a controlling terminal.)
debconf: falling back to frontend: Readline
Extracting templates from packages: 100%
Preconfiguring packages ...
Preparing to unpack .../libc6_2.39-0ubuntu8.14_amd64.deb ...
debconf: unable to initialize frontend: Dialog
debconf: (Dialog frontend will not work on a dumb terminal, an emacs shell buffer, or without a controlling terminal.)
debconf: falling back to frontend: Readline
Unpacking libc6:amd64 (2.39-0ubuntu8.14) over (2.39-0ubuntu8.13) ...
Setting up libc6:amd64 (2.39-0ubuntu8.14) ...
debconf: unable to initialize frontend: Dialog
debconf: (Dialog frontend will not work on a dumb terminal, an emacs shell buffer, or without a controlling terminal.)
debconf: falling back to frontend: Readline
Preparing to unpack .../libc-bin_2.39-0ubuntu8.14_amd64.deb ...
Unpacking libc-bin (2.39-0ubuntu8.14) over (2.39-0ubuntu8.13) ...
Setting up libc-bin (2.39-0ubuntu8.14) ...
Preparing to unpack .../00-locales_2.39-0ubuntu8.14_all.deb ...
Unpacking locales (2.39-0ubuntu8.14) over (2.39-0ubuntu8.13) ...
Selecting previously unselected package binutils-common:amd64.
Preparing to unpack .../01-binutils-common_2.42-4ubuntu2.12_amd64.deb ...
Unpacking binutils-common:amd64 (2.42-4ubuntu2.12) ...
Selecting previously unselected package libsframe1:amd64.
Preparing to unpack .../02-libsframe1_2.42-4ubuntu2.12_amd64.deb ...
Unpacking libsframe1:amd64 (2.42-4ubuntu2.12) ...
Selecting previously unselected package libbinutils:amd64.
Preparing to unpack .../03-libbinutils_2.42-4ubuntu2.12_amd64.deb ...
Unpacking libbinutils:amd64 (2.42-4ubuntu2.12) ...
Selecting previously unselected package libctf-nobfd0:amd64.
Preparing to unpack .../04-libctf-nobfd0_2.42-4ubuntu2.12_amd64.deb ...
Unpacking libctf-nobfd0:amd64 (2.42-4ubuntu2.12) ...
Selecting previously unselected package libctf0:amd64.
Preparing to unpack .../05-libctf0_2.42-4ubuntu2.12_amd64.deb ...
Unpacking libctf0:amd64 (2.42-4ubuntu2.12) ...
Selecting previously unselected package libgprofng0:amd64.
Preparing to unpack .../06-libgprofng0_2.42-4ubuntu2.12_amd64.deb ...
Unpacking libgprofng0:amd64 (2.42-4ubuntu2.12) ...
Selecting previously unselected package binutils-x86-64-linux-gnu.
Preparing to unpack .../07-binutils-x86-64-linux-gnu_2.42-4ubuntu2.12_amd64.deb ...
Unpacking binutils-x86-64-linux-gnu (2.42-4ubuntu2.12) ...
Selecting previously unselected package binutils.
Preparing to unpack .../08-binutils_2.42-4ubuntu2.12_amd64.deb ...
Unpacking binutils (2.42-4ubuntu2.12) ...
Selecting previously unselected package libc-dev-bin.
Preparing to unpack .../09-libc-dev-bin_2.39-0ubuntu8.14_amd64.deb ...
Unpacking libc-dev-bin (2.39-0ubuntu8.14) ...
Selecting previously unselected package linux-libc-dev:amd64.
Preparing to unpack .../10-linux-libc-dev_6.8.0-163.163_amd64.deb ...
Unpacking linux-libc-dev:amd64 (6.8.0-163.163) ...
Selecting previously unselected package libcrypt-dev:amd64.
Preparing to unpack .../11-libcrypt-dev_1%3a4.4.36-4build1_amd64.deb ...
Unpacking libcrypt-dev:amd64 (1:4.4.36-4build1) ...
Selecting previously unselected package rpcsvc-proto.
Preparing to unpack .../12-rpcsvc-proto_1.4.2-0ubuntu7_amd64.deb ...
Unpacking rpcsvc-proto (1.4.2-0ubuntu7) ...
Selecting previously unselected package libc6-dev:amd64.
Preparing to unpack .../13-libc6-dev_2.39-0ubuntu8.14_amd64.deb ...
Unpacking libc6-dev:amd64 (2.39-0ubuntu8.14) ...
Selecting previously unselected package gcc-13-base:amd64.
Preparing to unpack .../14-gcc-13-base_13.3.0-6ubuntu2~24.04.2_amd64.deb ...
Unpacking gcc-13-base:amd64 (13.3.0-6ubuntu2~24.04.2) ...
Selecting previously unselected package libisl23:amd64.
Preparing to unpack .../15-libisl23_0.26-3build1.1_amd64.deb ...
Unpacking libisl23:amd64 (0.26-3build1.1) ...
Selecting previously unselected package libmpc3:amd64.
Preparing to unpack .../16-libmpc3_1.3.1-1build1.1_amd64.deb ...
Unpacking libmpc3:amd64 (1.3.1-1build1.1) ...
Selecting previously unselected package cpp-13-x86-64-linux-gnu.
Preparing to unpack .../17-cpp-13-x86-64-linux-gnu_13.3.0-6ubuntu2~24.04.2_amd64.deb ...
Unpacking cpp-13-x86-64-linux-gnu (13.3.0-6ubuntu2~24.04.2) ...
Selecting previously unselected package cpp-13.
Preparing to unpack .../18-cpp-13_13.3.0-6ubuntu2~24.04.2_amd64.deb ...
Unpacking cpp-13 (13.3.0-6ubuntu2~24.04.2) ...
Selecting previously unselected package cpp-x86-64-linux-gnu.
Preparing to unpack .../19-cpp-x86-64-linux-gnu_4%3a13.2.0-7ubuntu1_amd64.deb ...
Unpacking cpp-x86-64-linux-gnu (4:13.2.0-7ubuntu1) ...
Selecting previously unselected package cpp.
Preparing to unpack .../20-cpp_4%3a13.2.0-7ubuntu1_amd64.deb ...
Unpacking cpp (4:13.2.0-7ubuntu1) ...
Selecting previously unselected package libcc1-0:amd64.
Preparing to unpack .../21-libcc1-0_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking libcc1-0:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package libgomp1:amd64.
Preparing to unpack .../22-libgomp1_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking libgomp1:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package libitm1:amd64.
Preparing to unpack .../23-libitm1_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking libitm1:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package libatomic1:amd64.
Preparing to unpack .../24-libatomic1_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking libatomic1:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package libasan8:amd64.
Preparing to unpack .../25-libasan8_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking libasan8:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package liblsan0:amd64.
Preparing to unpack .../26-liblsan0_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking liblsan0:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package libtsan2:amd64.
Preparing to unpack .../27-libtsan2_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking libtsan2:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package libubsan1:amd64.
Preparing to unpack .../28-libubsan1_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking libubsan1:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package libhwasan0:amd64.
Preparing to unpack .../29-libhwasan0_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking libhwasan0:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package libquadmath0:amd64.
Preparing to unpack .../30-libquadmath0_14.2.0-4ubuntu2~24.04.2_amd64.deb ...
Unpacking libquadmath0:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Selecting previously unselected package libgcc-13-dev:amd64.
Preparing to unpack .../31-libgcc-13-dev_13.3.0-6ubuntu2~24.04.2_amd64.deb ...
Unpacking libgcc-13-dev:amd64 (13.3.0-6ubuntu2~24.04.2) ...
Selecting previously unselected package gcc-13-x86-64-linux-gnu.
Preparing to unpack .../32-gcc-13-x86-64-linux-gnu_13.3.0-6ubuntu2~24.04.2_amd64.deb ...
Unpacking gcc-13-x86-64-linux-gnu (13.3.0-6ubuntu2~24.04.2) ...
Selecting previously unselected package gcc-13.
Preparing to unpack .../33-gcc-13_13.3.0-6ubuntu2~24.04.2_amd64.deb ...
Unpacking gcc-13 (13.3.0-6ubuntu2~24.04.2) ...
Selecting previously unselected package gcc-x86-64-linux-gnu.
Preparing to unpack .../34-gcc-x86-64-linux-gnu_4%3a13.2.0-7ubuntu1_amd64.deb ...
Unpacking gcc-x86-64-linux-gnu (4:13.2.0-7ubuntu1) ...
Selecting previously unselected package gcc.
Preparing to unpack .../35-gcc_4%3a13.2.0-7ubuntu1_amd64.deb ...
Unpacking gcc (4:13.2.0-7ubuntu1) ...
Selecting previously unselected package libstdc++-13-dev:amd64.
Preparing to unpack .../36-libstdc++-13-dev_13.3.0-6ubuntu2~24.04.2_amd64.deb ...
Unpacking libstdc++-13-dev:amd64 (13.3.0-6ubuntu2~24.04.2) ...
Selecting previously unselected package g++-13-x86-64-linux-gnu.
Preparing to unpack .../37-g++-13-x86-64-linux-gnu_13.3.0-6ubuntu2~24.04.2_amd64.deb ...
Unpacking g++-13-x86-64-linux-gnu (13.3.0-6ubuntu2~24.04.2) ...
Selecting previously unselected package g++-13.
Preparing to unpack .../38-g++-13_13.3.0-6ubuntu2~24.04.2_amd64.deb ...
Unpacking g++-13 (13.3.0-6ubuntu2~24.04.2) ...
Selecting previously unselected package g++-x86-64-linux-gnu.
Preparing to unpack .../39-g++-x86-64-linux-gnu_4%3a13.2.0-7ubuntu1_amd64.deb ...
Unpacking g++-x86-64-linux-gnu (4:13.2.0-7ubuntu1) ...
Selecting previously unselected package g++.
Preparing to unpack .../40-g++_4%3a13.2.0-7ubuntu1_amd64.deb ...
Unpacking g++ (4:13.2.0-7ubuntu1) ...
Selecting previously unselected package make.
Preparing to unpack .../41-make_4.3-4.1build2_amd64.deb ...
Unpacking make (4.3-4.1build2) ...
Selecting previously unselected package libdpkg-perl.
Preparing to unpack .../42-libdpkg-perl_1.22.6ubuntu6.7_all.deb ...
Unpacking libdpkg-perl (1.22.6ubuntu6.7) ...
Selecting previously unselected package bzip2.
Preparing to unpack .../43-bzip2_1.0.8-5.1ubuntu0.1_amd64.deb ...
Unpacking bzip2 (1.0.8-5.1ubuntu0.1) ...
Selecting previously unselected package lto-disabled-list.
Preparing to unpack .../44-lto-disabled-list_47_all.deb ...
Unpacking lto-disabled-list (47) ...
Selecting previously unselected package dpkg-dev.
Preparing to unpack .../45-dpkg-dev_1.22.6ubuntu6.7_all.deb ...
Unpacking dpkg-dev (1.22.6ubuntu6.7) ...
Selecting previously unselected package build-essential.
Preparing to unpack .../46-build-essential_12.10ubuntu1_amd64.deb ...
Unpacking build-essential (12.10ubuntu1) ...
Selecting previously unselected package docker-compose-v2.
Preparing to unpack .../47-docker-compose-v2_2.40.3+ds1-0ubuntu1~24.04.1_amd64.deb ...
Unpacking docker-compose-v2 (2.40.3+ds1-0ubuntu1~24.04.1) ...
Selecting previously unselected package libfakeroot:amd64.
Preparing to unpack .../48-libfakeroot_1.33-1_amd64.deb ...
Unpacking libfakeroot:amd64 (1.33-1) ...
Selecting previously unselected package fakeroot.
Preparing to unpack .../49-fakeroot_1.33-1_amd64.deb ...
Unpacking fakeroot (1.33-1) ...
Selecting previously unselected package fonts-dejavu-mono.
Preparing to unpack .../50-fonts-dejavu-mono_2.37-8_all.deb ...
Unpacking fonts-dejavu-mono (2.37-8) ...
Selecting previously unselected package fonts-dejavu-core.
Preparing to unpack .../51-fonts-dejavu-core_2.37-8_all.deb ...
Unpacking fonts-dejavu-core (2.37-8) ...
Selecting previously unselected package fontconfig-config.
Preparing to unpack .../52-fontconfig-config_2.15.0-1.1ubuntu2_amd64.deb ...
Unpacking fontconfig-config (2.15.0-1.1ubuntu2) ...
Selecting previously unselected package libalgorithm-diff-perl.
Preparing to unpack .../53-libalgorithm-diff-perl_1.201-1_all.deb ...
Unpacking libalgorithm-diff-perl (1.201-1) ...
Selecting previously unselected package libalgorithm-diff-xs-perl:amd64.
Preparing to unpack .../54-libalgorithm-diff-xs-perl_0.04-8build3_amd64.deb ...
Unpacking libalgorithm-diff-xs-perl:amd64 (0.04-8build3) ...
Selecting previously unselected package libalgorithm-merge-perl.
Preparing to unpack .../55-libalgorithm-merge-perl_0.08-5_all.deb ...
Unpacking libalgorithm-merge-perl (0.08-5) ...
Selecting previously unselected package libaom3:amd64.
Preparing to unpack .../56-libaom3_3.8.2-2ubuntu0.2_amd64.deb ...
Unpacking libaom3:amd64 (3.8.2-2ubuntu0.2) ...
Selecting previously unselected package libfontconfig1:amd64.
Preparing to unpack .../57-libfontconfig1_2.15.0-1.1ubuntu2_amd64.deb ...
Unpacking libfontconfig1:amd64 (2.15.0-1.1ubuntu2) ...
Selecting previously unselected package libsharpyuv0:amd64.
Preparing to unpack .../58-libsharpyuv0_1.3.2-0.4build3_amd64.deb ...
Unpacking libsharpyuv0:amd64 (1.3.2-0.4build3) ...
Selecting previously unselected package libheif-plugin-aomdec:amd64.
Preparing to unpack .../59-libheif-plugin-aomdec_1.17.6-1ubuntu4.12_amd64.deb ...
Unpacking libheif-plugin-aomdec:amd64 (1.17.6-1ubuntu4.12) ...
Selecting previously unselected package libheif1:amd64.
Preparing to unpack .../60-libheif1_1.17.6-1ubuntu4.12_amd64.deb ...
Unpacking libheif1:amd64 (1.17.6-1ubuntu4.12) ...
Selecting previously unselected package libjpeg-turbo8:amd64.
Preparing to unpack .../61-libjpeg-turbo8_2.1.5-2ubuntu2_amd64.deb ...
Unpacking libjpeg-turbo8:amd64 (2.1.5-2ubuntu2) ...
Selecting previously unselected package libjpeg8:amd64.
Preparing to unpack .../62-libjpeg8_8c-2ubuntu11_amd64.deb ...
Unpacking libjpeg8:amd64 (8c-2ubuntu11) ...
Selecting previously unselected package libdeflate0:amd64.
Preparing to unpack .../63-libdeflate0_1.19-1build1.1_amd64.deb ...
Unpacking libdeflate0:amd64 (1.19-1build1.1) ...
Selecting previously unselected package libjbig0:amd64.
Preparing to unpack .../64-libjbig0_2.1-6.1ubuntu2_amd64.deb ...
Unpacking libjbig0:amd64 (2.1-6.1ubuntu2) ...
Selecting previously unselected package liblerc4:amd64.
Preparing to unpack .../65-liblerc4_4.0.0+ds-4ubuntu2_amd64.deb ...
Unpacking liblerc4:amd64 (4.0.0+ds-4ubuntu2) ...
Selecting previously unselected package libwebp7:amd64.
Preparing to unpack .../66-libwebp7_1.3.2-0.4build3_amd64.deb ...
Unpacking libwebp7:amd64 (1.3.2-0.4build3) ...
Selecting previously unselected package libtiff6:amd64.
Preparing to unpack .../67-libtiff6_4.5.1+git230720-4ubuntu2.7_amd64.deb ...
Unpacking libtiff6:amd64 (4.5.1+git230720-4ubuntu2.7) ...
Selecting previously unselected package libxpm4:amd64.
Preparing to unpack .../68-libxpm4_1%3a3.5.17-1ubuntu0.24.04.2_amd64.deb ...
Unpacking libxpm4:amd64 (1:3.5.17-1ubuntu0.24.04.2) ...
Selecting previously unselected package libgd3:amd64.
Preparing to unpack .../69-libgd3_2.3.3-9ubuntu5.1_amd64.deb ...
Unpacking libgd3:amd64 (2.3.3-9ubuntu5.1) ...
Selecting previously unselected package libc-devtools.
Preparing to unpack .../70-libc-devtools_2.39-0ubuntu8.14_amd64.deb ...
Unpacking libc-devtools (2.39-0ubuntu8.14) ...
Selecting previously unselected package libfile-fcntllock-perl.
Preparing to unpack .../71-libfile-fcntllock-perl_0.22-4ubuntu5_amd64.deb ...
Unpacking libfile-fcntllock-perl (0.22-4ubuntu5) ...
Selecting previously unselected package libheif-plugin-aomenc:amd64.
Preparing to unpack .../72-libheif-plugin-aomenc_1.17.6-1ubuntu4.12_amd64.deb ...
Unpacking libheif-plugin-aomenc:amd64 (1.17.6-1ubuntu4.12) ...
Selecting previously unselected package libpkgconf3:amd64.
Preparing to unpack .../73-libpkgconf3_1.8.1-2build1_amd64.deb ...
Unpacking libpkgconf3:amd64 (1.8.1-2build1) ...
Selecting previously unselected package libssl-dev:amd64.
Preparing to unpack .../74-libssl-dev_3.0.13-0ubuntu3.18_amd64.deb ...
Unpacking libssl-dev:amd64 (3.0.13-0ubuntu3.18) ...
Preparing to unpack .../75-linux-tools-common_6.8.0-163.163_all.deb ...
Unpacking linux-tools-common (6.8.0-163.163) over (6.8.0-155.155) ...
Selecting previously unselected package manpages-dev.
Preparing to unpack .../76-manpages-dev_6.7-2_all.deb ...
Unpacking manpages-dev (6.7-2) ...
Selecting previously unselected package pkgconf-bin.
Preparing to unpack .../77-pkgconf-bin_1.8.1-2build1_amd64.deb ...
Unpacking pkgconf-bin (1.8.1-2build1) ...
Selecting previously unselected package pkgconf:amd64.
Preparing to unpack .../78-pkgconf_1.8.1-2build1_amd64.deb ...
Unpacking pkgconf:amd64 (1.8.1-2build1) ...
Selecting previously unselected package pkg-config:amd64.
Preparing to unpack .../79-pkg-config_1.8.1-2build1_amd64.deb ...
Unpacking pkg-config:amd64 (1.8.1-2build1) ...
Setting up libsharpyuv0:amd64 (1.3.2-0.4build3) ...
Setting up libaom3:amd64 (3.8.2-2ubuntu0.2) ...
Setting up manpages-dev (6.7-2) ...
Setting up lto-disabled-list (47) ...
Setting up docker-compose-v2 (2.40.3+ds1-0ubuntu1~24.04.1) ...
Setting up liblerc4:amd64 (4.0.0+ds-4ubuntu2) ...
Setting up libxpm4:amd64 (1:3.5.17-1ubuntu0.24.04.2) ...
Setting up libfile-fcntllock-perl (0.22-4ubuntu5) ...
Setting up libalgorithm-diff-perl (1.201-1) ...
Setting up binutils-common:amd64 (2.42-4ubuntu2.12) ...
Setting up libdeflate0:amd64 (1.19-1build1.1) ...
Setting up linux-libc-dev:amd64 (6.8.0-163.163) ...
Setting up libctf-nobfd0:amd64 (2.42-4ubuntu2.12) ...
Setting up libgomp1:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up bzip2 (1.0.8-5.1ubuntu0.1) ...
Setting up locales (2.39-0ubuntu8.14) ...
debconf: unable to initialize frontend: Dialog
debconf: (Dialog frontend will not work on a dumb terminal, an emacs shell buffer, or without a controlling terminal.)
debconf: falling back to frontend: Readline
Generating locales (this might take a while)...
  en_US.UTF-8... done
Generation complete.
Setting up libjbig0:amd64 (2.1-6.1ubuntu2) ...
Setting up libsframe1:amd64 (2.42-4ubuntu2.12) ...
Setting up libfakeroot:amd64 (1.33-1) ...
Setting up fakeroot (1.33-1) ...
update-alternatives: using /usr/bin/fakeroot-sysv to provide /usr/bin/fakeroot (fakeroot) in auto mode
Setting up libpkgconf3:amd64 (1.8.1-2build1) ...
Setting up rpcsvc-proto (1.4.2-0ubuntu7) ...
Setting up gcc-13-base:amd64 (13.3.0-6ubuntu2~24.04.2) ...
Setting up make (4.3-4.1build2) ...
Setting up libquadmath0:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up fonts-dejavu-mono (2.37-8) ...
Setting up libssl-dev:amd64 (3.0.13-0ubuntu3.18) ...
Setting up libmpc3:amd64 (1.3.1-1build1.1) ...
Setting up libatomic1:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up fonts-dejavu-core (2.37-8) ...
Setting up pkgconf-bin (1.8.1-2build1) ...
Setting up libjpeg-turbo8:amd64 (2.1.5-2ubuntu2) ...
Setting up libdpkg-perl (1.22.6ubuntu6.7) ...
Setting up libwebp7:amd64 (1.3.2-0.4build3) ...
Setting up libubsan1:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up libhwasan0:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up libcrypt-dev:amd64 (1:4.4.36-4build1) ...
Setting up libasan8:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up libtsan2:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up libbinutils:amd64 (2.42-4ubuntu2.12) ...
Setting up libisl23:amd64 (0.26-3build1.1) ...
Setting up libc-dev-bin (2.39-0ubuntu8.14) ...
Setting up linux-tools-common (6.8.0-163.163) ...
Setting up libalgorithm-diff-xs-perl:amd64 (0.04-8build3) ...
Setting up libcc1-0:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up liblsan0:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up libitm1:amd64 (14.2.0-4ubuntu2~24.04.2) ...
Setting up libalgorithm-merge-perl (0.08-5) ...
Setting up libctf0:amd64 (2.42-4ubuntu2.12) ...
Setting up libjpeg8:amd64 (8c-2ubuntu11) ...
Setting up cpp-13-x86-64-linux-gnu (13.3.0-6ubuntu2~24.04.2) ...
Setting up fontconfig-config (2.15.0-1.1ubuntu2) ...
Setting up pkgconf:amd64 (1.8.1-2build1) ...
Setting up libgprofng0:amd64 (2.42-4ubuntu2.12) ...
Setting up pkg-config:amd64 (1.8.1-2build1) ...
Setting up libgcc-13-dev:amd64 (13.3.0-6ubuntu2~24.04.2) ...
Setting up libtiff6:amd64 (4.5.1+git230720-4ubuntu2.7) ...
Setting up libc6-dev:amd64 (2.39-0ubuntu8.14) ...
Setting up libstdc++-13-dev:amd64 (13.3.0-6ubuntu2~24.04.2) ...
Setting up binutils-x86-64-linux-gnu (2.42-4ubuntu2.12) ...
Setting up cpp-x86-64-linux-gnu (4:13.2.0-7ubuntu1) ...
Setting up cpp-13 (13.3.0-6ubuntu2~24.04.2) ...
Setting up gcc-13-x86-64-linux-gnu (13.3.0-6ubuntu2~24.04.2) ...
Setting up binutils (2.42-4ubuntu2.12) ...
Setting up dpkg-dev (1.22.6ubuntu6.7) ...
Setting up gcc-13 (13.3.0-6ubuntu2~24.04.2) ...
Setting up cpp (4:13.2.0-7ubuntu1) ...
Setting up g++-13-x86-64-linux-gnu (13.3.0-6ubuntu2~24.04.2) ...
Setting up gcc-x86-64-linux-gnu (4:13.2.0-7ubuntu1) ...
Setting up gcc (4:13.2.0-7ubuntu1) ...
Setting up g++-x86-64-linux-gnu (4:13.2.0-7ubuntu1) ...
Setting up g++-13 (13.3.0-6ubuntu2~24.04.2) ...
Setting up g++ (4:13.2.0-7ubuntu1) ...
update-alternatives: using /usr/bin/g++ to provide /usr/bin/c++ (c++) in auto mode
Setting up build-essential (12.10ubuntu1) ...
Setting up libheif-plugin-aomdec:amd64 (1.17.6-1ubuntu4.12) ...
Setting up libheif1:amd64 (1.17.6-1ubuntu4.12) ...
Setting up libheif-plugin-aomenc:amd64 (1.17.6-1ubuntu4.12) ...
Processing triggers for libc-bin (2.39-0ubuntu8.14) ...
Processing triggers for man-db (2.12.0-4build2) ...
Processing triggers for sgml-base (1.31) ...
Setting up libfontconfig1:amd64 (2.15.0-1.1ubuntu2) ...
Setting up libgd3:amd64 (2.3.3-9ubuntu5.1) ...
Setting up libc-devtools (2.39-0ubuntu8.14) ...
Processing triggers for libc-bin (2.39-0ubuntu8.14) ...
Scanning processes...
Scanning candidates...
Scanning linux images...

Running kernel seems to be up-to-date.

Restarting services...
 systemctl restart acpid.service chrony.service containerd.service cron.service irqbalance.service multipathd.service packagekit.service polkit.service rsyslog.service snapd.service ssh.service systemd-journald.service systemd-networkd.service systemd-resolved.service systemd-udevd.service udisks2.service

Service restarts being deferred:
 systemctl restart ModemManager.service
 /etc/needrestart/restart.d/dbus.service
 systemctl restart docker.service
 systemctl restart getty@tty1.service
 systemctl restart networkd-dispatcher.service
 systemctl restart serial-getty@ttyS0.service
 systemctl restart systemd-logind.service
 systemctl restart unattended-upgrades.service

No containers need to be restarted.

User sessions running outdated binaries:
 ubuntu @ session #59: bash[15265], script[15267], sshd[15161,15264]
 ubuntu @ user manager service: systemd[14944]

No VM guests are running outdated hypervisor (qemu) binaries on this host.
[2026-12-29T10:29:51Z] exit=0

[2026-12-29T10:29:51Z] $ sh -c curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
info: downloading installer
info: profile set to minimal
info: default host tuple is x86_64-unknown-linux-gnu
info: syncing channel updates for stable-x86_64-unknown-linux-gnu
info: latest update on 2026-12-24 for version 1.101.0 (4fe83d837 2026-12-22)
info: downloading 3 components
        rustc installed                       80.59 MiB                         info: default toolchain set to stable-x86_64-unknown-linux-gnu

  stable-x86_64-unknown-linux-gnu installed - rustc 1.101.0 (4fe83d837 2026-12-22)


Rust is installed now. Great!

To get started you may need to restart your current shell.
This would reload your PATH environment variable to include
Cargo's bin directory ($HOME/.cargo/bin).

To configure your current shell, you need to source the
corresponding env file under $HOME/.cargo.

Consider running the right command for your shell (note the leading DOT):
. "$HOME/.cargo/env" # For sh/ash/dash/pdksh/bash
cargo:rerun-if-env-changed=CC_x86_64-unknown-linux-gnu
CC_x86_64-unknown-linux-gnu = None
cargo:rerun-if-env-changed=CC_x86_64_unknown_linux_gnu
CC_x86_64_unknown_linux_gnu = None
cargo:rerun-if-env-changed=HOST_CC
HOST_CC = None
cargo:rerun-if-env-changed=CC
CC = None
cargo:rerun-if-env-changed=CC_ENABLE_DEBUG_OUTPUT
cargo:rerun-if-env-changed=CPATH
cargo:rerun-if-env-changed=C_INCLUDE_PATH
cargo:rerun-if-env-changed=CPLUS_INCLUDE_PATH
cargo:rerun-if-env-changed=OBJC_INCLUDE_PATH
cargo:rerun-if-env-changed=OBJCPLUS_INCLUDE_PATH
cargo:rerun-if-env-changed=COMPILER_PATH
cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH
cargo:rerun-if-env-changed=GCC_EXEC_PREFIX
cargo:rerun-if-env-changed=CRATE_CC_NO_DEFAULTS
CRATE_CC_NO_DEFAULTS = None
cargo:rerun-if-env-changed=CPPFLAGS
CPPFLAGS = None
cargo:rerun-if-env-changed=HOST_CPPFLAGS
HOST_CPPFLAGS = None
cargo:rerun-if-env-changed=CPPFLAGS_x86_64_unknown_linux_gnu
CPPFLAGS_x86_64_unknown_linux_gnu = None
cargo:rerun-if-env-changed=CPPFLAGS_x86_64-unknown-linux-gnu
CPPFLAGS_x86_64-unknown-linux-gnu = None
cargo:rerun-if-env-changed=CFLAGS
CFLAGS = None
cargo:rerun-if-env-changed=HOST_CFLAGS
HOST_CFLAGS = None
cargo:rerun-if-env-changed=CFLAGS_x86_64_unknown_linux_gnu
CFLAGS_x86_64_unknown_linux_gnu = None
cargo:rerun-if-env-changed=CFLAGS_x86_64-unknown-linux-gnu
CFLAGS_x86_64-unknown-linux-gnu = None
[2026-12-29T10:30:10Z] exit=0

[2026-12-29T10:30:10Z] $ cargo --version
cargo 1.101.0 (6b5fa4792 2026-12-16)
[2026-12-29T10:30:10Z] exit=0

[2026-12-29T10:30:10Z] $ rustc --version
rustc 1.101.0 (4fe83d837 2026-12-22)
[2026-12-29T10:30:10Z] exit=0

[2026-12-29T10:30:10Z] $ cargo install pq-doctor
    Updating crates.io index
 Downloading crates ...
  Downloaded pq-doctor v0.64.0
  Installing pq-doctor v0.64.0
    Updating crates.io index
    Updating crates.io index
 Downloading crates ...
  Downloaded colorchoice v1.0.6
  Downloaded equivalent v1.0.3
  Downloaded document-features v0.2.12
  Downloaded dunce v1.0.5
  Downloaded itoa v1.0.19
  Downloaded displaydoc v0.2.7
  Downloaded lazy_static v1.5.1
  Downloaded adler2 v2.0.1
  Downloaded constant_time_eq v0.6.2
  Downloaded deranged v0.5.9
  Downloaded data-encoding v2.11.1
  Downloaded lock_api v0.4.14
  Downloaded num-integer v0.1.47
  Downloaded anstream v1.0.1
  Downloaded base64 v0.23.1
  Downloaded jobserver v0.1.35
  Downloaded clap_lex v1.1.2
  Downloaded log v0.4.35
  Downloaded clap_complete v4.6.12
  Downloaded clap_derive v4.6.9
  Downloaded comfy-table v8.0.1
  Downloaded getrandom v0.4.3
  Downloaded litrs v1.1.0
  Downloaded num-traits v0.2.19
  Downloaded subtle v2.6.1
  Downloaded untrusted v0.9.0
  Downloaded minimal-lexical v0.2.1
  Downloaded miniz_oxide v0.9.1
  Downloaded powerfmt v0.2.1
  Downloaded strsim v0.11.1
  Downloaded terminal_size v0.4.4
  Downloaded asn1-rs-derive v0.6.0
  Downloaded cfg-if v1.0.5
  Downloaded crc32fast v1.5.6
  Downloaded der-parser v10.0.0
  Downloaded bit-vec v0.9.1
  Downloaded clap_mangen v0.3.4
  Downloaded cmake v0.1.58
  Downloaded untrusted v0.7.1
  Downloaded zeroize_derive v1.5.0
  Downloaded heck v0.5.0
  Downloaded time-core v0.1.9
  Downloaded zeroize v1.9.2
  Downloaded anstyle-query v1.1.6
  Downloaded flate2 v1.1.11
  Downloaded num-conv v0.2.2
  Downloaded thiserror-impl v2.0.21
  Downloaded anstyle-parse v1.0.1
  Downloaded asn1-rs-impl v0.2.0
  Downloaded clap v4.6.10
  Downloaded errno v0.3.15
  Downloaded is_terminal_polyfill v1.70.2
  Downloaded bitflags v2.13.2
  Downloaded roff v1.1.1
  Downloaded utf8parse v0.2.2
  Downloaded zmij v1.0.23
  Downloaded scopeguard v1.2.0
  Downloaded smallvec v1.16.6
  Downloaded synstructure v0.13.2
  Downloaded time-macros v0.2.32
  Downloaded anstyle v1.0.15
  Downloaded autocfg v1.5.1
  Downloaded nom v7.1.3
  Downloaded rusticata-macros v4.1.0
  Downloaded shlex v2.0.1
  Downloaded pkg-config v0.3.34
  Downloaded thiserror v2.0.21
  Downloaded oid-registry v0.8.1
  Downloaded quote v1.0.47
  Downloaded rustversion v1.0.23
  Downloaded simd-adler32 v0.3.10
  Downloaded yasna v0.6.0
  Downloaded cc v1.13.0
  Downloaded clap_builder v4.6.10
  Downloaded crossterm v0.29.0
  Downloaded find-msvc-tools v0.1.17
  Downloaded parking_lot v0.12.5
  Downloaded parking_lot_core v0.9.12
  Downloaded pem v4.0.0
  Downloaded unicode-ident v1.0.27
  Downloaded anyhow v1.0.105
  Downloaded memchr v2.8.3
  Downloaded once_cell v1.21.4
  Downloaded rustls-pki-types v1.16.0
  Downloaded serde_core v1.0.230
  Downloaded num-bigint v0.4.8
  Downloaded serde_derive v1.0.230
  Downloaded getrandom v0.2.17
  Downloaded proc-macro2 v1.0.107
  Downloaded indexmap v2.14.2
  Downloaded rcgen v0.14.12
  Downloaded rustls-webpki v0.103.17
  Downloaded serde v1.0.230
  Downloaded x509-parser v0.18.1
  Downloaded asn1-rs v0.7.2
  Downloaded ruzstd v0.9.1
  Downloaded typed-path v0.13.0
  Downloaded unicode-segmentation v1.13.3
  Downloaded serde_json v1.0.157
  Downloaded hashbrown v0.17.2
  Downloaded unicode-width v0.2.3
  Downloaded webpki-roots v1.0.12
  Downloaded zip v9.9.0
  Downloaded time v0.3.55
  Downloaded syn v3.0.10
  Downloaded aws-lc-rs v1.20.0
  Downloaded syn v2.0.119
  Downloaded rustix v1.1.6
  Downloaded rustls v0.23.49
  Downloaded libc v0.2.191
  Downloaded ring v0.17.14
  Downloaded linux-raw-sys v0.12.1
  Downloaded aws-lc-sys v0.48.0
   Compiling proc-macro2 v1.0.107
   Compiling quote v1.0.47
   Compiling unicode-ident v1.0.27
   Compiling libc v0.2.191
   Compiling syn v2.0.119
   Compiling jobserver v0.1.35
   Compiling shlex v2.0.1
   Compiling find-msvc-tools v0.1.17
   Compiling cc v1.13.0
   Compiling syn v3.0.10
   Compiling cfg-if v1.0.5
   Compiling zeroize_derive v1.5.0
   Compiling cmake v0.1.58
   Compiling dunce v1.0.5
   Compiling autocfg v1.5.1
   Compiling pkg-config v0.3.34
   Compiling num-traits v0.2.19
   Compiling zeroize v1.9.2
   Compiling time-core v0.1.9
   Compiling aws-lc-sys v0.48.0
   Compiling num-conv v0.2.2
   Compiling memchr v2.8.3
   Compiling time-macros v0.2.32
   Compiling powerfmt v0.2.1
   Compiling deranged v0.5.9
   Compiling time v0.3.55
   Compiling utf8parse v0.2.2
   Compiling aws-lc-rs v1.20.0
   Compiling rustversion v1.0.23
   Compiling thiserror v2.0.21
   Compiling minimal-lexical v0.2.1
   Compiling nom v7.1.3
   Compiling anstyle-parse v1.0.1
   Compiling thiserror-impl v2.0.21
   Compiling synstructure v0.13.2
   Compiling colorchoice v1.0.6
   Compiling is_terminal_polyfill v1.70.2
   Compiling anstyle-query v1.1.6
   Compiling rustix v1.1.6
   Compiling parking_lot_core v0.9.12
   Compiling anstyle v1.0.15
   Compiling anstream v1.0.1
   Compiling asn1-rs-derive v0.6.0
   Compiling rusticata-macros v4.1.0
   Compiling rustls-pki-types v1.16.0
   Compiling displaydoc v0.2.7
   Compiling asn1-rs-impl v0.2.0
   Compiling clap_lex v1.1.2
   Compiling untrusted v0.9.0
   Compiling strsim v0.11.1
   Compiling scopeguard v1.2.0
   Compiling linux-raw-sys v0.12.1
   Compiling untrusted v0.7.1
   Compiling heck v0.5.0
   Compiling serde_core v1.0.230
   Compiling smallvec v1.16.6
   Compiling bitflags v2.13.2
   Compiling crc32fast v1.5.6
   Compiling clap_derive v4.6.9
   Compiling lock_api v0.4.14
   Compiling clap_builder v4.6.10
   Compiling asn1-rs v0.7.2
   Compiling constant_time_eq v0.6.2
   Compiling num-integer v0.1.47
   Compiling ring v0.17.14
   Compiling oid-registry v0.8.1
   Compiling adler2 v2.0.1
   Compiling litrs v1.1.0
   Compiling simd-adler32 v0.3.10
   Compiling zmij v1.0.23
   Compiling getrandom v0.4.3
   Compiling miniz_oxide v0.9.1
   Compiling document-features v0.2.12
   Compiling num-bigint v0.4.8
   Compiling clap v4.6.10
   Compiling parking_lot v0.12.5
   Compiling getrandom v0.2.17
   Compiling rustls v0.23.49
   Compiling equivalent v1.0.3
   Compiling serde_json v1.0.157
   Compiling hashbrown v0.17.2
   Compiling base64 v0.23.1
   Compiling anyhow v1.0.105
   Compiling serde v1.0.230
   Compiling pem v4.0.0
   Compiling indexmap v2.14.2
   Compiling flate2 v1.1.11
   Compiling crossterm v0.29.0
   Compiling der-parser v10.0.0
   Compiling yasna v0.6.0
   Compiling serde_derive v1.0.230
   Compiling lazy_static v1.5.1
   Compiling roff v1.1.1
   Compiling unicode-width v0.2.3
   Compiling data-encoding v2.11.1
   Compiling subtle v2.6.1
   Compiling itoa v1.0.19
   Compiling log v0.4.35
   Compiling typed-path v0.13.0
   Compiling unicode-segmentation v1.13.3
   Compiling once_cell v1.21.4
   Compiling comfy-table v8.0.1
   Compiling zip v9.9.0
   Compiling rustls-webpki v0.103.17
   Compiling x509-parser v0.18.1
   Compiling clap_mangen v0.3.4
   Compiling rcgen v0.14.12
   Compiling clap_complete v4.6.12
   Compiling terminal_size v0.4.4
   Compiling webpki-roots v1.0.12
   Compiling ruzstd v0.9.1
   Compiling pq-doctor v0.64.0
    Finished `release` profile [optimized] target(s) in 28m 47s
  Installing /home/ubuntu/.cargo/bin/pq-doctor
   Installed package `pq-doctor v0.64.0` (executable `pq-doctor`)
[2026-12-29T10:59:01Z] exit=0

[2026-12-29T10:59:01Z] $ pq-doctor --version
  █▀▀▄ ▄▀▀█   pq-doctor  0.64.0
  █▄▄▀ ▀▄▄█   post-QUANTUM readiness, layer by layer
  █       █   https://fakiolinho.github.io/pq-doctor/
[2026-12-29T10:59:01Z] exit=0

Script done on 2026-12-29 10:59:01+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 10:59:23+00:00 [COMMAND="bash /home/ubuntu/phase7d.sh" <not executed on terminal>]
[2026-12-29T10:59:23Z] Phase 7: clone authors dataset v2.0.0 and start reusable lab using published lab image

[2026-12-29T10:59:23Z] $ git clone --branch v2.0.0 --depth 1 https://github.com/securagenai/pqc-tls-benchmark-dataset.git dataset
Cloning into 'dataset'...
remote: Enumerating objects: 935, done.
remote: Total 935 (delta 264), reused 865 (delta 245), pack-reused 0 (from 0)
Note: switching to '8c4238c7658fa6747f22ce30091e8d09c416dc22'.

You are in 'detached HEAD' state. You can look around, make experimental
changes and commit them, and you can discard any commits you make in this
state without impacting any branches by switching back to a branch.

If you want to create a new branch to retain commits you create, you may
do so (now or later) by using -c with the switch command. Example:

  git switch -c <new-branch-name>

Or undo this operation with:

  git switch -

Turn off this advice by setting config variable advice.detachedHead to false

[2026-12-29T10:59:24Z] exit=0

[2026-12-29T10:59:24Z] $ git rev-parse HEAD
8c4238c7658fa6747f22ce30091e8d09c416dc22
[2026-12-29T10:59:24Z] exit=0

[2026-12-29T10:59:24Z] $ git describe --tags --exact-match
v2.0.0
[2026-12-29T10:59:24Z] exit=0

[2026-12-29T10:59:24Z] $ docker pull ghcr.io/securagenai/pqc-tls-lab:2.0.0
2.0.0: Pulling from securagenai/pqc-tls-lab

Digest: sha256:c90cf3190a5333b3e8a2484ca9752b024ec1839f228e0b49026c310a8cae7d2a
Status: Downloaded newer image for ghcr.io/securagenai/pqc-tls-lab:2.0.0
ghcr.io/securagenai/pqc-tls-lab:2.0.0
[2026-12-29T10:59:27Z] exit=0

[2026-12-29T10:59:27Z] $ docker image inspect ghcr.io/securagenai/pqc-tls-lab:2.0.0 --format {{.Id}} {{index .RepoDigests 0}}
sha256:c90cf3190a5333b3e8a2484ca9752b024ec1839f228e0b49026c310a8cae7d2a ghcr.io/securagenai/pqc-tls-lab@sha256:c90cf3190a5333b3e8a2484ca9752b024ec1839f228e0b49026c310a8cae7d2a
[2026-12-29T10:59:27Z] exit=0

[2026-12-29T10:59:27Z] $ make lab-up
python3 -B lab/reusable/lab.py up
-----
-----
Certificate request self-signature ok
subject=CN = lab.test
lab certificates written
Certificate request self-signature ok
subject=CN = lab.test
[+] Running 0/1
 ⠋ Network pqcbench-lab-net  Creating0.0s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠋ Container pqcbench-lab-kx03-1     Creating0.0s
 ⠋ Container pqcbench-lab-kx13-1     Creating0.0s
 ⠋ Container pqcbench-lab-kx01-1     Creating0.0s
 ⠋ Container pqcbench-lab-kx05-1     Creating0.0s
 ⠋ Container pqcbench-lab-cal04-1    Creating0.0s
 ⠋ Container pqcbench-lab-kx04-1     Creating0.0s
 ⠋ Container pqcbench-lab-kx14-1     Creating0.0s
 ⠋ Container pqcbench-lab-cal02-1    Creating0.0s
 ⠋ Container pqcbench-lab-cal01-1    Creating0.0s
 ⠋ Container pqcbench-lab-pv01-1     Creating0.0s
 ⠋ Container pqcbench-lab-cal03-1    Creating0.0s
 ⠋ Container pqcbench-lab-kx02t13-1  Creating0.0s
 ⠋ Container pqcbench-lab-rt02-1     Creating0.0s
 ⠋ Container pqcbench-lab-kx03a-1    Creating0.0s
 ⠋ Container pqcbench-lab-kx16-1     Creating0.0s
 ⠋ Container pqcbench-lab-rt01-1     Creating0.0s
 ⠋ Container pqcbench-lab-kx15-1     Creating0.0s
 ⠋ Container pqcbench-lab-rt03f-1    Creating0.0s
 ⠋ Container pqcbench-lab-kx17-1     Creating0.0s
 ⠋ Container pqcbench-lab-kx02-1     Creating0.0s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠙ Container pqcbench-lab-kx03-1     Creating0.1s
 ⠙ Container pqcbench-lab-kx13-1     Creating0.1s
 ⠙ Container pqcbench-lab-kx01-1     Creating0.1s
 ⠙ Container pqcbench-lab-kx05-1     Creating0.1s
 ⠙ Container pqcbench-lab-cal04-1    Creating0.1s
 ⠙ Container pqcbench-lab-kx04-1     Creating0.1s
 ⠙ Container pqcbench-lab-kx14-1     Creating0.1s
 ⠙ Container pqcbench-lab-cal02-1    Creating0.1s
 ⠙ Container pqcbench-lab-cal01-1    Creating0.1s
 ⠙ Container pqcbench-lab-pv01-1     Creating0.1s
 ⠙ Container pqcbench-lab-cal03-1    Creating0.1s
 ⠙ Container pqcbench-lab-kx02t13-1  Creating0.1s
 ⠙ Container pqcbench-lab-rt02-1     Creating0.1s
 ⠙ Container pqcbench-lab-kx03a-1    Creating0.1s
 ⠙ Container pqcbench-lab-kx16-1     Creating0.1s
 ⠙ Container pqcbench-lab-rt01-1     Creating0.1s
 ⠙ Container pqcbench-lab-kx15-1     Creating0.1s
 ⠙ Container pqcbench-lab-rt03f-1    Creating0.1s
 ⠙ Container pqcbench-lab-kx17-1     Creating0.1s
 ⠙ Container pqcbench-lab-kx02-1     Creating0.1s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠹ Container pqcbench-lab-kx03-1     Creating0.2s
 ⠹ Container pqcbench-lab-kx13-1     Creating0.2s
 ⠹ Container pqcbench-lab-kx01-1     Creating0.2s
 ⠹ Container pqcbench-lab-kx05-1     Creating0.2s
 ⠹ Container pqcbench-lab-cal04-1    Creating0.2s
 ⠹ Container pqcbench-lab-kx04-1     Creating0.2s
 ⠹ Container pqcbench-lab-kx14-1     Creating0.2s
 ⠹ Container pqcbench-lab-cal02-1    Creating0.2s
 ⠹ Container pqcbench-lab-cal01-1    Creating0.2s
 ⠹ Container pqcbench-lab-pv01-1     Creating0.2s
 ⠹ Container pqcbench-lab-cal03-1    Creating0.2s
 ⠹ Container pqcbench-lab-kx02t13-1  Creating0.2s
 ⠹ Container pqcbench-lab-rt02-1     Creating0.2s
 ⠹ Container pqcbench-lab-kx03a-1    Creating0.2s
 ⠹ Container pqcbench-lab-kx16-1     Creating0.2s
 ⠹ Container pqcbench-lab-rt01-1     Creating0.2s
 ⠹ Container pqcbench-lab-kx15-1     Creating0.2s
 ⠹ Container pqcbench-lab-rt03f-1    Creating0.2s
 ⠹ Container pqcbench-lab-kx17-1     Creating0.2s
 ⠹ Container pqcbench-lab-kx02-1     Creating0.2s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠸ Container pqcbench-lab-kx03-1     Creating0.3s
 ⠸ Container pqcbench-lab-kx13-1     Creating0.3s
 ⠸ Container pqcbench-lab-kx01-1     Creating0.3s
 ⠸ Container pqcbench-lab-kx05-1     Creating0.3s
 ⠸ Container pqcbench-lab-cal04-1    Creating0.3s
 ⠸ Container pqcbench-lab-kx04-1     Creating0.3s
 ⠸ Container pqcbench-lab-kx14-1     Creating0.3s
 ⠸ Container pqcbench-lab-cal02-1    Creating0.3s
 ⠸ Container pqcbench-lab-cal01-1    Creating0.3s
 ⠸ Container pqcbench-lab-pv01-1     Creating0.3s
 ⠸ Container pqcbench-lab-cal03-1    Creating0.3s
 ⠸ Container pqcbench-lab-kx02t13-1  Creating0.3s
 ⠸ Container pqcbench-lab-rt02-1     Creating0.3s
 ⠸ Container pqcbench-lab-kx03a-1    Creating0.3s
 ⠸ Container pqcbench-lab-kx16-1     Creating0.3s
 ⠸ Container pqcbench-lab-rt01-1     Creating0.3s
 ⠸ Container pqcbench-lab-kx15-1     Creating0.3s
 ⠸ Container pqcbench-lab-rt03f-1    Creating0.3s
 ⠸ Container pqcbench-lab-kx17-1     Creating0.3s
 ⠸ Container pqcbench-lab-kx02-1     Creating0.3s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠼ Container pqcbench-lab-kx03-1     Creating0.4s
 ⠼ Container pqcbench-lab-kx13-1     Creating0.4s
 ⠼ Container pqcbench-lab-kx01-1     Creating0.4s
 ⠼ Container pqcbench-lab-kx05-1     Creating0.4s
 ⠼ Container pqcbench-lab-cal04-1    Creating0.4s
 ⠼ Container pqcbench-lab-kx04-1     Creating0.4s
 ⠼ Container pqcbench-lab-kx14-1     Creating0.4s
 ⠼ Container pqcbench-lab-cal02-1    Creating0.4s
 ⠼ Container pqcbench-lab-cal01-1    Creating0.4s
 ⠼ Container pqcbench-lab-pv01-1     Creating0.4s
 ⠼ Container pqcbench-lab-cal03-1    Creating0.4s
 ⠼ Container pqcbench-lab-kx02t13-1  Creating0.4s
 ⠼ Container pqcbench-lab-rt02-1     Creating0.4s
 ⠼ Container pqcbench-lab-kx03a-1    Creating0.4s
 ⠼ Container pqcbench-lab-kx16-1     Creating0.4s
 ⠼ Container pqcbench-lab-rt01-1     Creating0.4s
 ⠼ Container pqcbench-lab-kx15-1     Creating0.4s
 ⠼ Container pqcbench-lab-rt03f-1    Creating0.4s
 ⠼ Container pqcbench-lab-kx17-1     Creating0.4s
 ⠼ Container pqcbench-lab-kx02-1     Creating0.4s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠴ Container pqcbench-lab-kx03-1     Creating0.5s
 ⠴ Container pqcbench-lab-kx13-1     Creating0.5s
 ⠴ Container pqcbench-lab-kx01-1     Creating0.5s
 ⠴ Container pqcbench-lab-kx05-1     Creating0.5s
 ⠴ Container pqcbench-lab-cal04-1    Creating0.5s
 ⠴ Container pqcbench-lab-kx04-1     Creating0.5s
 ⠴ Container pqcbench-lab-kx14-1     Creating0.5s
 ⠴ Container pqcbench-lab-cal02-1    Creating0.5s
 ⠴ Container pqcbench-lab-cal01-1    Creating0.5s
 ⠴ Container pqcbench-lab-pv01-1     Creating0.5s
 ⠴ Container pqcbench-lab-cal03-1    Creating0.5s
 ⠴ Container pqcbench-lab-kx02t13-1  Creating0.5s
 ⠴ Container pqcbench-lab-rt02-1     Creating0.5s
 ⠴ Container pqcbench-lab-kx03a-1    Creating0.5s
 ⠴ Container pqcbench-lab-kx16-1     Creating0.5s
 ⠴ Container pqcbench-lab-rt01-1     Creating0.5s
 ⠴ Container pqcbench-lab-kx15-1     Creating0.5s
 ⠴ Container pqcbench-lab-rt03f-1    Creating0.5s
 ⠴ Container pqcbench-lab-kx17-1     Creating0.5s
 ⠴ Container pqcbench-lab-kx02-1     Creating0.5s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠦ Container pqcbench-lab-kx03-1     Creating0.6s
 ⠦ Container pqcbench-lab-kx13-1     Creating0.6s
 ⠦ Container pqcbench-lab-kx01-1     Creating0.6s
 ⠦ Container pqcbench-lab-kx05-1     Creating0.6s
 ⠦ Container pqcbench-lab-cal04-1    Creating0.6s
 ⠦ Container pqcbench-lab-kx04-1     Creating0.6s
 ⠦ Container pqcbench-lab-kx14-1     Creating0.6s
 ⠦ Container pqcbench-lab-cal02-1    Creating0.6s
 ⠦ Container pqcbench-lab-cal01-1    Creating0.6s
 ⠦ Container pqcbench-lab-pv01-1     Creating0.6s
 ⠦ Container pqcbench-lab-cal03-1    Creating0.6s
 ⠦ Container pqcbench-lab-kx02t13-1  Creating0.6s
 ⠦ Container pqcbench-lab-rt02-1     Creating0.6s
 ⠦ Container pqcbench-lab-kx03a-1    Creating0.6s
 ⠦ Container pqcbench-lab-kx16-1     Creating0.6s
 ⠦ Container pqcbench-lab-rt01-1     Creating0.6s
 ⠦ Container pqcbench-lab-kx15-1     Creating0.6s
 ⠦ Container pqcbench-lab-rt03f-1    Creating0.6s
 ⠦ Container pqcbench-lab-kx17-1     Creating0.6s
 ⠦ Container pqcbench-lab-kx02-1     Creating0.6s
[+] Running 4/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠧ Container pqcbench-lab-kx03-1     Creating0.7s
 ✔ Container pqcbench-lab-kx13-1     Created0.7s
 ⠧ Container pqcbench-lab-kx01-1     Creating0.7s
 ✔ Container pqcbench-lab-kx05-1     Created0.7s
 ⠧ Container pqcbench-lab-cal04-1    Creating0.7s
 ⠧ Container pqcbench-lab-kx04-1     Creating0.7s
 ⠧ Container pqcbench-lab-kx14-1     Creating0.7s
 ⠧ Container pqcbench-lab-cal02-1    Creating0.7s
 ⠧ Container pqcbench-lab-cal01-1    Creating0.7s
 ⠧ Container pqcbench-lab-pv01-1     Creating0.7s
 ⠧ Container pqcbench-lab-cal03-1    Creating0.7s
 ⠧ Container pqcbench-lab-kx02t13-1  Creating0.7s
 ✔ Container pqcbench-lab-rt02-1     Created0.7s
 ⠧ Container pqcbench-lab-kx03a-1    Creating0.7s
 ⠧ Container pqcbench-lab-kx16-1     Creating0.7s
 ⠧ Container pqcbench-lab-rt01-1     Creating0.7s
 ⠧ Container pqcbench-lab-kx15-1     Creating0.7s
 ⠧ Container pqcbench-lab-rt03f-1    Creating0.7s
 ⠧ Container pqcbench-lab-kx17-1     Creating0.7s
 ⠧ Container pqcbench-lab-kx02-1     Creating0.7s
[+] Running 21/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ✔ Container pqcbench-lab-kx03-1     Created0.7s
 ✔ Container pqcbench-lab-kx13-1     Created0.7s
 ✔ Container pqcbench-lab-kx01-1     Created0.8s
 ✔ Container pqcbench-lab-kx05-1     Created0.7s
 ✔ Container pqcbench-lab-cal04-1    Created0.7s
 ✔ Container pqcbench-lab-kx04-1     Created0.8s
 ✔ Container pqcbench-lab-kx14-1     Created0.8s
 ✔ Container pqcbench-lab-cal02-1    Created0.8s
 ✔ Container pqcbench-lab-cal01-1    Created0.8s
 ✔ Container pqcbench-lab-pv01-1     Created0.8s
 ✔ Container pqcbench-lab-cal03-1    Created0.8s
 ✔ Container pqcbench-lab-kx02t13-1  Created0.8s
 ✔ Container pqcbench-lab-rt02-1     Created0.7s
 ✔ Container pqcbench-lab-kx03a-1    Created0.7s
 ✔ Container pqcbench-lab-kx16-1     Created0.8s
 ✔ Container pqcbench-lab-rt01-1     Created0.8s
 ✔ Container pqcbench-lab-kx15-1     Created0.8s
 ✔ Container pqcbench-lab-rt03f-1    Created0.8s
 ✔ Container pqcbench-lab-kx17-1     Created0.8s
 ✔ Container pqcbench-lab-kx02-1     Created0.8s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠇ Container pqcbench-lab-kx03-1     Starting0.9s
 ⠧ Container pqcbench-lab-kx13-1     Starting0.9s
 ⠇ Container pqcbench-lab-kx01-1     Starting0.9s
 ⠧ Container pqcbench-lab-kx05-1     Starting0.9s
 ⠇ Container pqcbench-lab-cal04-1    Starting0.9s
 ⠇ Container pqcbench-lab-kx04-1     Starting0.9s
 ⠇ Container pqcbench-lab-kx14-1     Starting0.9s
 ⠇ Container pqcbench-lab-cal02-1    Starting0.9s
 ⠇ Container pqcbench-lab-cal01-1    Starting0.9s
 ⠇ Container pqcbench-lab-pv01-1     Starting0.9s
 ⠇ Container pqcbench-lab-cal03-1    Starting0.9s
 ⠇ Container pqcbench-lab-kx02t13-1  Starting0.9s
 ⠧ Container pqcbench-lab-rt02-1     Starting0.9s
 ⠇ Container pqcbench-lab-kx03a-1    Starting0.9s
 ⠇ Container pqcbench-lab-kx16-1     Starting0.9s
 ⠇ Container pqcbench-lab-rt01-1     Starting0.9s
 ⠇ Container pqcbench-lab-kx15-1     Starting0.9s
 ⠇ Container pqcbench-lab-rt03f-1    Starting0.9s
 ⠇ Container pqcbench-lab-kx17-1     Starting0.9s
 ⠇ Container pqcbench-lab-kx02-1     Starting0.9s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠏ Container pqcbench-lab-kx03-1     Starting1.0s
 ⠇ Container pqcbench-lab-kx13-1     Starting1.0s
 ⠏ Container pqcbench-lab-kx01-1     Starting1.0s
 ⠇ Container pqcbench-lab-kx05-1     Starting1.0s
 ⠏ Container pqcbench-lab-cal04-1    Starting1.0s
 ⠏ Container pqcbench-lab-kx04-1     Starting1.0s
 ⠏ Container pqcbench-lab-kx14-1     Starting1.0s
 ⠏ Container pqcbench-lab-cal02-1    Starting1.0s
 ⠏ Container pqcbench-lab-cal01-1    Starting1.0s
 ⠏ Container pqcbench-lab-pv01-1     Starting1.0s
 ⠏ Container pqcbench-lab-cal03-1    Starting1.0s
 ⠏ Container pqcbench-lab-kx02t13-1  Starting1.0s
 ⠇ Container pqcbench-lab-rt02-1     Starting1.0s
 ⠏ Container pqcbench-lab-kx03a-1    Starting1.0s
 ⠏ Container pqcbench-lab-kx16-1     Starting1.0s
 ⠏ Container pqcbench-lab-rt01-1     Starting1.0s
 ⠏ Container pqcbench-lab-kx15-1     Starting1.0s
 ⠏ Container pqcbench-lab-rt03f-1    Starting1.0s
 ⠏ Container pqcbench-lab-kx17-1     Starting1.0s
 ⠏ Container pqcbench-lab-kx02-1     Starting1.0s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠋ Container pqcbench-lab-kx03-1     Starting1.1s
 ⠏ Container pqcbench-lab-kx13-1     Starting1.1s
 ⠋ Container pqcbench-lab-kx01-1     Starting1.1s
 ⠏ Container pqcbench-lab-kx05-1     Starting1.1s
 ⠋ Container pqcbench-lab-cal04-1    Starting1.1s
 ⠋ Container pqcbench-lab-kx04-1     Starting1.1s
 ⠋ Container pqcbench-lab-kx14-1     Starting1.1s
 ⠋ Container pqcbench-lab-cal02-1    Starting1.1s
 ⠋ Container pqcbench-lab-cal01-1    Starting1.1s
 ⠋ Container pqcbench-lab-pv01-1     Starting1.1s
 ⠋ Container pqcbench-lab-cal03-1    Starting1.1s
 ⠋ Container pqcbench-lab-kx02t13-1  Starting1.1s
 ⠏ Container pqcbench-lab-rt02-1     Starting1.1s
 ⠋ Container pqcbench-lab-kx03a-1    Starting1.1s
 ⠋ Container pqcbench-lab-kx16-1     Starting1.1s
 ⠋ Container pqcbench-lab-rt01-1     Starting1.1s
 ⠋ Container pqcbench-lab-kx15-1     Starting1.1s
 ⠋ Container pqcbench-lab-rt03f-1    Starting1.1s
 ⠋ Container pqcbench-lab-kx17-1     Starting1.1s
 ⠋ Container pqcbench-lab-kx02-1     Starting1.1s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠙ Container pqcbench-lab-kx03-1     Starting1.2s
 ⠋ Container pqcbench-lab-kx13-1     Starting1.2s
 ⠙ Container pqcbench-lab-kx01-1     Starting1.2s
 ⠋ Container pqcbench-lab-kx05-1     Starting1.2s
 ⠙ Container pqcbench-lab-cal04-1    Starting1.2s
 ⠙ Container pqcbench-lab-kx04-1     Starting1.2s
 ⠙ Container pqcbench-lab-kx14-1     Starting1.2s
 ⠙ Container pqcbench-lab-cal02-1    Starting1.2s
 ⠙ Container pqcbench-lab-cal01-1    Starting1.2s
 ⠙ Container pqcbench-lab-pv01-1     Starting1.2s
 ⠙ Container pqcbench-lab-cal03-1    Starting1.2s
 ⠙ Container pqcbench-lab-kx02t13-1  Starting1.2s
 ⠋ Container pqcbench-lab-rt02-1     Starting1.2s
 ⠙ Container pqcbench-lab-kx03a-1    Starting1.2s
 ⠙ Container pqcbench-lab-kx16-1     Starting1.2s
 ⠙ Container pqcbench-lab-rt01-1     Starting1.2s
 ⠙ Container pqcbench-lab-kx15-1     Starting1.2s
 ⠙ Container pqcbench-lab-rt03f-1    Starting1.2s
 ⠙ Container pqcbench-lab-kx17-1     Starting1.2s
 ⠙ Container pqcbench-lab-kx02-1     Starting1.2s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠹ Container pqcbench-lab-kx03-1     Starting1.3s
 ⠙ Container pqcbench-lab-kx13-1     Starting1.3s
 ⠹ Container pqcbench-lab-kx01-1     Starting1.3s
 ⠙ Container pqcbench-lab-kx05-1     Starting1.3s
 ⠹ Container pqcbench-lab-cal04-1    Starting1.3s
 ⠹ Container pqcbench-lab-kx04-1     Starting1.3s
 ⠹ Container pqcbench-lab-kx14-1     Starting1.3s
 ⠹ Container pqcbench-lab-cal02-1    Starting1.3s
 ⠹ Container pqcbench-lab-cal01-1    Starting1.3s
 ⠹ Container pqcbench-lab-pv01-1     Starting1.3s
 ⠹ Container pqcbench-lab-cal03-1    Starting1.3s
 ⠹ Container pqcbench-lab-kx02t13-1  Starting1.3s
 ⠙ Container pqcbench-lab-rt02-1     Starting1.3s
 ⠹ Container pqcbench-lab-kx03a-1    Starting1.3s
 ⠹ Container pqcbench-lab-kx16-1     Starting1.3s
 ⠹ Container pqcbench-lab-rt01-1     Starting1.3s
 ⠹ Container pqcbench-lab-kx15-1     Starting1.3s
 ⠹ Container pqcbench-lab-rt03f-1    Starting1.3s
 ⠹ Container pqcbench-lab-kx17-1     Starting1.3s
 ⠹ Container pqcbench-lab-kx02-1     Starting1.3s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠸ Container pqcbench-lab-kx03-1     Starting1.4s
 ⠹ Container pqcbench-lab-kx13-1     Starting1.4s
 ⠸ Container pqcbench-lab-kx01-1     Starting1.4s
 ⠹ Container pqcbench-lab-kx05-1     Starting1.4s
 ⠸ Container pqcbench-lab-cal04-1    Starting1.4s
 ⠸ Container pqcbench-lab-kx04-1     Starting1.4s
 ⠸ Container pqcbench-lab-kx14-1     Starting1.4s
 ⠸ Container pqcbench-lab-cal02-1    Starting1.4s
 ⠸ Container pqcbench-lab-cal01-1    Starting1.4s
 ⠸ Container pqcbench-lab-pv01-1     Starting1.4s
 ⠸ Container pqcbench-lab-cal03-1    Starting1.4s
 ⠸ Container pqcbench-lab-kx02t13-1  Starting1.4s
 ⠹ Container pqcbench-lab-rt02-1     Starting1.4s
 ⠸ Container pqcbench-lab-kx03a-1    Starting1.4s
 ⠸ Container pqcbench-lab-kx16-1     Starting1.4s
 ⠸ Container pqcbench-lab-rt01-1     Starting1.4s
 ⠸ Container pqcbench-lab-kx15-1     Starting1.4s
 ⠸ Container pqcbench-lab-rt03f-1    Starting1.4s
 ⠸ Container pqcbench-lab-kx17-1     Starting1.4s
 ⠸ Container pqcbench-lab-kx02-1     Starting1.4s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠼ Container pqcbench-lab-kx03-1     Starting1.5s
 ⠸ Container pqcbench-lab-kx13-1     Starting1.5s
 ⠼ Container pqcbench-lab-kx01-1     Starting1.5s
 ⠸ Container pqcbench-lab-kx05-1     Starting1.5s
 ⠼ Container pqcbench-lab-cal04-1    Starting1.5s
 ⠼ Container pqcbench-lab-kx04-1     Starting1.5s
 ⠼ Container pqcbench-lab-kx14-1     Starting1.5s
 ⠼ Container pqcbench-lab-cal02-1    Starting1.5s
 ⠼ Container pqcbench-lab-cal01-1    Starting1.5s
 ⠼ Container pqcbench-lab-pv01-1     Starting1.5s
 ⠼ Container pqcbench-lab-cal03-1    Starting1.5s
 ⠼ Container pqcbench-lab-kx02t13-1  Starting1.5s
 ⠸ Container pqcbench-lab-rt02-1     Starting1.5s
 ⠼ Container pqcbench-lab-kx03a-1    Starting1.5s
 ⠼ Container pqcbench-lab-kx16-1     Starting1.5s
 ⠼ Container pqcbench-lab-rt01-1     Starting1.5s
 ⠼ Container pqcbench-lab-kx15-1     Starting1.5s
 ⠼ Container pqcbench-lab-rt03f-1    Starting1.5s
 ⠼ Container pqcbench-lab-kx17-1     Starting1.5s
 ⠼ Container pqcbench-lab-kx02-1     Starting1.5s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠴ Container pqcbench-lab-kx03-1     Starting1.6s
 ⠼ Container pqcbench-lab-kx13-1     Starting1.6s
 ⠴ Container pqcbench-lab-kx01-1     Starting1.6s
 ⠼ Container pqcbench-lab-kx05-1     Starting1.6s
 ⠴ Container pqcbench-lab-cal04-1    Starting1.6s
 ⠴ Container pqcbench-lab-kx04-1     Starting1.6s
 ⠴ Container pqcbench-lab-kx14-1     Starting1.6s
 ⠴ Container pqcbench-lab-cal02-1    Starting1.6s
 ⠴ Container pqcbench-lab-cal01-1    Starting1.6s
 ⠴ Container pqcbench-lab-pv01-1     Starting1.6s
 ⠴ Container pqcbench-lab-cal03-1    Starting1.6s
 ⠴ Container pqcbench-lab-kx02t13-1  Starting1.6s
 ⠼ Container pqcbench-lab-rt02-1     Starting1.6s
 ⠴ Container pqcbench-lab-kx03a-1    Starting1.6s
 ⠴ Container pqcbench-lab-kx16-1     Starting1.6s
 ⠴ Container pqcbench-lab-rt01-1     Starting1.6s
 ⠴ Container pqcbench-lab-kx15-1     Starting1.6s
 ⠴ Container pqcbench-lab-rt03f-1    Starting1.6s
 ⠴ Container pqcbench-lab-kx17-1     Starting1.6s
 ⠴ Container pqcbench-lab-kx02-1     Starting1.6s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠦ Container pqcbench-lab-kx03-1     Starting1.7s
 ⠴ Container pqcbench-lab-kx13-1     Starting1.7s
 ⠦ Container pqcbench-lab-kx01-1     Starting1.7s
 ⠴ Container pqcbench-lab-kx05-1     Starting1.7s
 ⠦ Container pqcbench-lab-cal04-1    Starting1.7s
 ⠦ Container pqcbench-lab-kx04-1     Starting1.7s
 ⠦ Container pqcbench-lab-kx14-1     Starting1.7s
 ⠦ Container pqcbench-lab-cal02-1    Starting1.7s
 ⠦ Container pqcbench-lab-cal01-1    Starting1.7s
 ⠦ Container pqcbench-lab-pv01-1     Starting1.7s
 ⠦ Container pqcbench-lab-cal03-1    Starting1.7s
 ⠦ Container pqcbench-lab-kx02t13-1  Starting1.7s
 ⠴ Container pqcbench-lab-rt02-1     Starting1.7s
 ⠦ Container pqcbench-lab-kx03a-1    Starting1.7s
 ⠦ Container pqcbench-lab-kx16-1     Starting1.7s
 ⠦ Container pqcbench-lab-rt01-1     Starting1.7s
 ⠦ Container pqcbench-lab-kx15-1     Starting1.7s
 ⠦ Container pqcbench-lab-rt03f-1    Starting1.7s
 ⠦ Container pqcbench-lab-kx17-1     Starting1.7s
 ⠦ Container pqcbench-lab-kx02-1     Starting1.7s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠧ Container pqcbench-lab-kx03-1     Starting1.8s
 ⠦ Container pqcbench-lab-kx13-1     Starting1.8s
 ⠧ Container pqcbench-lab-kx01-1     Starting1.8s
 ⠦ Container pqcbench-lab-kx05-1     Starting1.8s
 ⠧ Container pqcbench-lab-cal04-1    Starting1.8s
 ⠧ Container pqcbench-lab-kx04-1     Starting1.8s
 ⠧ Container pqcbench-lab-kx14-1     Starting1.8s
 ⠧ Container pqcbench-lab-cal02-1    Starting1.8s
 ⠧ Container pqcbench-lab-cal01-1    Starting1.8s
 ⠧ Container pqcbench-lab-pv01-1     Starting1.8s
 ⠧ Container pqcbench-lab-cal03-1    Starting1.8s
 ⠧ Container pqcbench-lab-kx02t13-1  Starting1.8s
 ⠦ Container pqcbench-lab-rt02-1     Starting1.8s
 ⠧ Container pqcbench-lab-kx03a-1    Starting1.8s
 ⠧ Container pqcbench-lab-kx16-1     Starting1.8s
 ⠧ Container pqcbench-lab-rt01-1     Starting1.8s
 ⠧ Container pqcbench-lab-kx15-1     Starting1.8s
 ⠧ Container pqcbench-lab-rt03f-1    Starting1.8s
 ⠧ Container pqcbench-lab-kx17-1     Starting1.8s
 ⠧ Container pqcbench-lab-kx02-1     Starting1.8s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠇ Container pqcbench-lab-kx03-1     Starting1.9s
 ⠧ Container pqcbench-lab-kx13-1     Starting1.9s
 ⠇ Container pqcbench-lab-kx01-1     Starting1.9s
 ⠧ Container pqcbench-lab-kx05-1     Starting1.9s
 ⠇ Container pqcbench-lab-cal04-1    Starting1.9s
 ⠇ Container pqcbench-lab-kx04-1     Starting1.9s
 ⠇ Container pqcbench-lab-kx14-1     Starting1.9s
 ⠇ Container pqcbench-lab-cal02-1    Starting1.9s
 ⠇ Container pqcbench-lab-cal01-1    Starting1.9s
 ⠇ Container pqcbench-lab-pv01-1     Starting1.9s
 ⠇ Container pqcbench-lab-cal03-1    Starting1.9s
 ⠇ Container pqcbench-lab-kx02t13-1  Starting1.9s
 ⠧ Container pqcbench-lab-rt02-1     Starting1.9s
 ⠇ Container pqcbench-lab-kx03a-1    Starting1.9s
 ⠇ Container pqcbench-lab-kx16-1     Starting1.9s
 ⠇ Container pqcbench-lab-rt01-1     Starting1.9s
 ⠇ Container pqcbench-lab-kx15-1     Starting1.9s
 ⠇ Container pqcbench-lab-rt03f-1    Starting1.9s
 ⠇ Container pqcbench-lab-kx17-1     Starting1.9s
 ⠇ Container pqcbench-lab-kx02-1     Starting1.9s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠏ Container pqcbench-lab-kx03-1     Starting2.0s
 ⠇ Container pqcbench-lab-kx13-1     Starting2.0s
 ⠏ Container pqcbench-lab-kx01-1     Starting2.0s
 ⠇ Container pqcbench-lab-kx05-1     Starting2.0s
 ⠏ Container pqcbench-lab-cal04-1    Starting2.0s
 ⠏ Container pqcbench-lab-kx04-1     Starting2.0s
 ⠏ Container pqcbench-lab-kx14-1     Starting2.0s
 ⠏ Container pqcbench-lab-cal02-1    Starting2.0s
 ⠏ Container pqcbench-lab-cal01-1    Starting2.0s
 ⠏ Container pqcbench-lab-pv01-1     Starting2.0s
 ⠏ Container pqcbench-lab-cal03-1    Starting2.0s
 ⠏ Container pqcbench-lab-kx02t13-1  Starting2.0s
 ⠇ Container pqcbench-lab-rt02-1     Starting2.0s
 ⠏ Container pqcbench-lab-kx03a-1    Starting2.0s
 ⠏ Container pqcbench-lab-kx16-1     Starting2.0s
 ⠏ Container pqcbench-lab-rt01-1     Starting2.0s
 ⠏ Container pqcbench-lab-kx15-1     Starting2.0s
 ⠏ Container pqcbench-lab-rt03f-1    Starting2.0s
 ⠏ Container pqcbench-lab-kx17-1     Starting2.0s
 ⠏ Container pqcbench-lab-kx02-1     Starting2.0s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠋ Container pqcbench-lab-kx03-1     Starting2.1s
 ⠏ Container pqcbench-lab-kx13-1     Starting2.1s
 ⠋ Container pqcbench-lab-kx01-1     Starting2.1s
 ⠏ Container pqcbench-lab-kx05-1     Starting2.1s
 ⠋ Container pqcbench-lab-cal04-1    Starting2.1s
 ⠋ Container pqcbench-lab-kx04-1     Starting2.1s
 ⠋ Container pqcbench-lab-kx14-1     Starting2.1s
 ⠋ Container pqcbench-lab-cal02-1    Starting2.1s
 ⠋ Container pqcbench-lab-cal01-1    Starting2.1s
 ⠋ Container pqcbench-lab-pv01-1     Starting2.1s
 ⠋ Container pqcbench-lab-cal03-1    Starting2.1s
 ⠋ Container pqcbench-lab-kx02t13-1  Starting2.1s
 ⠏ Container pqcbench-lab-rt02-1     Starting2.1s
 ⠋ Container pqcbench-lab-kx03a-1    Starting2.1s
 ⠋ Container pqcbench-lab-kx16-1     Starting2.1s
 ⠋ Container pqcbench-lab-rt01-1     Starting2.1s
 ⠋ Container pqcbench-lab-kx15-1     Starting2.1s
 ⠋ Container pqcbench-lab-rt03f-1    Starting2.1s
 ⠋ Container pqcbench-lab-kx17-1     Starting2.1s
 ⠋ Container pqcbench-lab-kx02-1     Starting2.1s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠙ Container pqcbench-lab-kx03-1     Starting2.2s
 ⠋ Container pqcbench-lab-kx13-1     Starting2.2s
 ⠙ Container pqcbench-lab-kx01-1     Starting2.2s
 ⠋ Container pqcbench-lab-kx05-1     Starting2.2s
 ⠙ Container pqcbench-lab-cal04-1    Starting2.2s
 ⠙ Container pqcbench-lab-kx04-1     Starting2.2s
 ⠙ Container pqcbench-lab-kx14-1     Starting2.2s
 ⠙ Container pqcbench-lab-cal02-1    Starting2.2s
 ⠙ Container pqcbench-lab-cal01-1    Starting2.2s
 ⠙ Container pqcbench-lab-pv01-1     Starting2.2s
 ⠙ Container pqcbench-lab-cal03-1    Starting2.2s
 ⠙ Container pqcbench-lab-kx02t13-1  Starting2.2s
 ⠋ Container pqcbench-lab-rt02-1     Starting2.2s
 ⠙ Container pqcbench-lab-kx03a-1    Starting2.2s
 ⠙ Container pqcbench-lab-kx16-1     Starting2.2s
 ⠙ Container pqcbench-lab-rt01-1     Starting2.2s
 ⠙ Container pqcbench-lab-kx15-1     Starting2.2s
 ⠙ Container pqcbench-lab-rt03f-1    Starting2.2s
 ⠙ Container pqcbench-lab-kx17-1     Starting2.2s
 ⠙ Container pqcbench-lab-kx02-1     Starting2.2s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠹ Container pqcbench-lab-kx03-1     Starting2.3s
 ⠙ Container pqcbench-lab-kx13-1     Starting2.3s
 ⠹ Container pqcbench-lab-kx01-1     Starting2.3s
 ⠙ Container pqcbench-lab-kx05-1     Starting2.3s
 ⠹ Container pqcbench-lab-cal04-1    Starting2.3s
 ⠹ Container pqcbench-lab-kx04-1     Starting2.3s
 ⠹ Container pqcbench-lab-kx14-1     Starting2.3s
 ⠹ Container pqcbench-lab-cal02-1    Starting2.3s
 ⠹ Container pqcbench-lab-cal01-1    Starting2.3s
 ⠹ Container pqcbench-lab-pv01-1     Starting2.3s
 ⠹ Container pqcbench-lab-cal03-1    Starting2.3s
 ⠹ Container pqcbench-lab-kx02t13-1  Starting2.3s
 ⠙ Container pqcbench-lab-rt02-1     Starting2.3s
 ⠹ Container pqcbench-lab-kx03a-1    Starting2.3s
 ⠹ Container pqcbench-lab-kx16-1     Starting2.3s
 ⠹ Container pqcbench-lab-rt01-1     Starting2.3s
 ⠹ Container pqcbench-lab-kx15-1     Starting2.3s
 ⠹ Container pqcbench-lab-rt03f-1    Starting2.3s
 ⠹ Container pqcbench-lab-kx17-1     Starting2.3s
 ⠹ Container pqcbench-lab-kx02-1     Starting2.3s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠸ Container pqcbench-lab-kx03-1     Starting2.4s
 ⠹ Container pqcbench-lab-kx13-1     Starting2.4s
 ⠸ Container pqcbench-lab-kx01-1     Starting2.4s
 ⠹ Container pqcbench-lab-kx05-1     Starting2.4s
 ⠸ Container pqcbench-lab-cal04-1    Starting2.4s
 ⠸ Container pqcbench-lab-kx04-1     Starting2.4s
 ⠸ Container pqcbench-lab-kx14-1     Starting2.4s
 ⠸ Container pqcbench-lab-cal02-1    Starting2.4s
 ⠸ Container pqcbench-lab-cal01-1    Starting2.4s
 ⠸ Container pqcbench-lab-pv01-1     Starting2.4s
 ⠸ Container pqcbench-lab-cal03-1    Starting2.4s
 ⠸ Container pqcbench-lab-kx02t13-1  Starting2.4s
 ⠹ Container pqcbench-lab-rt02-1     Starting2.4s
 ⠸ Container pqcbench-lab-kx03a-1    Starting2.4s
 ⠸ Container pqcbench-lab-kx16-1     Starting2.4s
 ⠸ Container pqcbench-lab-rt01-1     Starting2.4s
 ⠸ Container pqcbench-lab-kx15-1     Starting2.4s
 ⠸ Container pqcbench-lab-rt03f-1    Starting2.4s
 ⠸ Container pqcbench-lab-kx17-1     Starting2.4s
 ⠸ Container pqcbench-lab-kx02-1     Starting2.4s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠼ Container pqcbench-lab-kx03-1     Starting2.5s
 ⠸ Container pqcbench-lab-kx13-1     Starting2.5s
 ⠼ Container pqcbench-lab-kx01-1     Starting2.5s
 ⠸ Container pqcbench-lab-kx05-1     Starting2.5s
 ⠼ Container pqcbench-lab-cal04-1    Starting2.5s
 ⠼ Container pqcbench-lab-kx04-1     Starting2.5s
 ⠼ Container pqcbench-lab-kx14-1     Starting2.5s
 ⠼ Container pqcbench-lab-cal02-1    Starting2.5s
 ⠼ Container pqcbench-lab-cal01-1    Starting2.5s
 ⠼ Container pqcbench-lab-pv01-1     Starting2.5s
 ⠼ Container pqcbench-lab-cal03-1    Starting2.5s
 ⠼ Container pqcbench-lab-kx02t13-1  Starting2.5s
 ⠸ Container pqcbench-lab-rt02-1     Starting2.5s
 ⠼ Container pqcbench-lab-kx03a-1    Starting2.5s
 ⠼ Container pqcbench-lab-kx16-1     Starting2.5s
 ⠼ Container pqcbench-lab-rt01-1     Starting2.5s
 ⠼ Container pqcbench-lab-kx15-1     Starting2.5s
 ⠼ Container pqcbench-lab-rt03f-1    Starting2.5s
 ⠼ Container pqcbench-lab-kx17-1     Starting2.5s
 ⠼ Container pqcbench-lab-kx02-1     Starting2.5s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠴ Container pqcbench-lab-kx03-1     Starting2.6s
 ⠼ Container pqcbench-lab-kx13-1     Starting2.6s
 ⠴ Container pqcbench-lab-kx01-1     Starting2.6s
 ⠼ Container pqcbench-lab-kx05-1     Starting2.6s
 ⠴ Container pqcbench-lab-cal04-1    Starting2.6s
 ⠴ Container pqcbench-lab-kx04-1     Starting2.6s
 ⠴ Container pqcbench-lab-kx14-1     Starting2.6s
 ⠴ Container pqcbench-lab-cal02-1    Starting2.6s
 ⠴ Container pqcbench-lab-cal01-1    Starting2.6s
 ⠴ Container pqcbench-lab-pv01-1     Starting2.6s
 ⠴ Container pqcbench-lab-cal03-1    Starting2.6s
 ⠴ Container pqcbench-lab-kx02t13-1  Starting2.6s
 ⠼ Container pqcbench-lab-rt02-1     Starting2.6s
 ⠴ Container pqcbench-lab-kx03a-1    Starting2.6s
 ⠴ Container pqcbench-lab-kx16-1     Starting2.6s
 ⠴ Container pqcbench-lab-rt01-1     Starting2.6s
 ⠴ Container pqcbench-lab-kx15-1     Starting2.6s
 ⠴ Container pqcbench-lab-rt03f-1    Starting2.6s
 ⠴ Container pqcbench-lab-kx17-1     Starting2.6s
 ⠴ Container pqcbench-lab-kx02-1     Starting2.6s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠦ Container pqcbench-lab-kx03-1     Starting2.7s
 ⠴ Container pqcbench-lab-kx13-1     Starting2.7s
 ⠦ Container pqcbench-lab-kx01-1     Starting2.7s
 ⠴ Container pqcbench-lab-kx05-1     Starting2.7s
 ⠦ Container pqcbench-lab-cal04-1    Starting2.7s
 ⠦ Container pqcbench-lab-kx04-1     Starting2.7s
 ⠦ Container pqcbench-lab-kx14-1     Starting2.7s
 ⠦ Container pqcbench-lab-cal02-1    Starting2.7s
 ⠦ Container pqcbench-lab-cal01-1    Starting2.7s
 ⠦ Container pqcbench-lab-pv01-1     Starting2.7s
 ⠦ Container pqcbench-lab-cal03-1    Starting2.7s
 ⠦ Container pqcbench-lab-kx02t13-1  Starting2.7s
 ⠴ Container pqcbench-lab-rt02-1     Starting2.7s
 ⠦ Container pqcbench-lab-kx03a-1    Starting2.7s
 ⠦ Container pqcbench-lab-kx16-1     Starting2.7s
 ⠦ Container pqcbench-lab-rt01-1     Starting2.7s
 ⠦ Container pqcbench-lab-kx15-1     Starting2.7s
 ⠦ Container pqcbench-lab-rt03f-1    Starting2.7s
 ⠦ Container pqcbench-lab-kx17-1     Starting2.7s
 ⠦ Container pqcbench-lab-kx02-1     Starting2.7s
[+] Running 3/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠧ Container pqcbench-lab-kx03-1     Starting2.8s
 ✔ Container pqcbench-lab-kx13-1     Started2.8s
 ⠧ Container pqcbench-lab-kx01-1     Starting2.8s
 ⠦ Container pqcbench-lab-kx05-1     Starting2.8s
 ⠧ Container pqcbench-lab-cal04-1    Starting2.8s
 ⠧ Container pqcbench-lab-kx04-1     Starting2.8s
 ⠧ Container pqcbench-lab-kx14-1     Starting2.8s
 ⠧ Container pqcbench-lab-cal02-1    Starting2.8s
 ⠧ Container pqcbench-lab-cal01-1    Starting2.8s
 ⠧ Container pqcbench-lab-pv01-1     Starting2.8s
 ⠧ Container pqcbench-lab-cal03-1    Starting2.8s
 ⠧ Container pqcbench-lab-kx02t13-1  Starting2.8s
 ⠦ Container pqcbench-lab-rt02-1     Starting2.8s
 ⠧ Container pqcbench-lab-kx03a-1    Starting2.8s
 ⠧ Container pqcbench-lab-kx16-1     Starting2.8s
 ⠧ Container pqcbench-lab-rt01-1     Starting2.8s
 ⠧ Container pqcbench-lab-kx15-1     Starting2.8s
 ✔ Container pqcbench-lab-rt03f-1    Started2.8s
 ⠧ Container pqcbench-lab-kx17-1     Starting2.8s
 ⠧ Container pqcbench-lab-kx02-1     Starting2.8s
[+] Running 3/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠇ Container pqcbench-lab-kx03-1     Starting2.9s
 ✔ Container pqcbench-lab-kx13-1     Started2.8s
 ⠇ Container pqcbench-lab-kx01-1     Starting2.9s
 ⠧ Container pqcbench-lab-kx05-1     Starting2.9s
 ⠇ Container pqcbench-lab-cal04-1    Starting2.9s
 ⠇ Container pqcbench-lab-kx04-1     Starting2.9s
 ⠇ Container pqcbench-lab-kx14-1     Starting2.9s
 ⠇ Container pqcbench-lab-cal02-1    Starting2.9s
 ⠇ Container pqcbench-lab-cal01-1    Starting2.9s
 ⠇ Container pqcbench-lab-pv01-1     Starting2.9s
 ⠇ Container pqcbench-lab-cal03-1    Starting2.9s
 ⠇ Container pqcbench-lab-kx02t13-1  Starting2.9s
 ⠧ Container pqcbench-lab-rt02-1     Starting2.9s
 ⠇ Container pqcbench-lab-kx03a-1    Starting2.9s
 ⠇ Container pqcbench-lab-kx16-1     Starting2.9s
 ⠇ Container pqcbench-lab-rt01-1     Starting2.9s
 ⠇ Container pqcbench-lab-kx15-1     Starting2.9s
 ✔ Container pqcbench-lab-rt03f-1    Started2.8s
 ⠇ Container pqcbench-lab-kx17-1     Starting2.9s
 ⠇ Container pqcbench-lab-kx02-1     Starting2.9s
[+] Running 5/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠏ Container pqcbench-lab-kx03-1     Starting3.0s
 ✔ Container pqcbench-lab-kx13-1     Started2.8s
 ⠏ Container pqcbench-lab-kx01-1     Starting3.0s
 ⠇ Container pqcbench-lab-kx05-1     Starting3.0s
 ⠏ Container pqcbench-lab-cal04-1    Starting3.0s
 ⠏ Container pqcbench-lab-kx04-1     Starting3.0s
 ⠏ Container pqcbench-lab-kx14-1     Starting3.0s
 ⠏ Container pqcbench-lab-cal02-1    Starting3.0s
 ⠏ Container pqcbench-lab-cal01-1    Starting3.0s
 ⠏ Container pqcbench-lab-pv01-1     Starting3.0s
 ⠏ Container pqcbench-lab-cal03-1    Starting3.0s
 ⠏ Container pqcbench-lab-kx02t13-1  Starting3.0s
 ⠇ Container pqcbench-lab-rt02-1     Starting3.0s
 ✔ Container pqcbench-lab-kx03a-1    Started3.0s
 ⠏ Container pqcbench-lab-kx16-1     Starting3.0s
 ⠏ Container pqcbench-lab-rt01-1     Starting3.0s
 ⠏ Container pqcbench-lab-kx15-1     Starting3.0s
 ✔ Container pqcbench-lab-rt03f-1    Started2.8s
 ⠏ Container pqcbench-lab-kx17-1     Starting3.0s
 ✔ Container pqcbench-lab-kx02-1     Started3.0s
[+] Running 5/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠋ Container pqcbench-lab-kx03-1     Starting3.1s
 ✔ Container pqcbench-lab-kx13-1     Started2.8s
 ⠋ Container pqcbench-lab-kx01-1     Starting3.1s
 ⠏ Container pqcbench-lab-kx05-1     Starting3.1s
 ⠋ Container pqcbench-lab-cal04-1    Starting3.1s
 ⠋ Container pqcbench-lab-kx04-1     Starting3.1s
 ⠋ Container pqcbench-lab-kx14-1     Starting3.1s
 ⠋ Container pqcbench-lab-cal02-1    Starting3.1s
 ⠋ Container pqcbench-lab-cal01-1    Starting3.1s
 ⠋ Container pqcbench-lab-pv01-1     Starting3.1s
 ⠋ Container pqcbench-lab-cal03-1    Starting3.1s
 ⠋ Container pqcbench-lab-kx02t13-1  Starting3.1s
 ⠏ Container pqcbench-lab-rt02-1     Starting3.1s
 ✔ Container pqcbench-lab-kx03a-1    Started3.0s
 ⠋ Container pqcbench-lab-kx16-1     Starting3.1s
 ⠋ Container pqcbench-lab-rt01-1     Starting3.1s
 ⠋ Container pqcbench-lab-kx15-1     Starting3.1s
 ✔ Container pqcbench-lab-rt03f-1    Started2.8s
 ⠋ Container pqcbench-lab-kx17-1     Starting3.1s
 ✔ Container pqcbench-lab-kx02-1     Started3.0s
[+] Running 8/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠙ Container pqcbench-lab-kx03-1     Starting3.2s
 ✔ Container pqcbench-lab-kx13-1     Started2.8s
 ✔ Container pqcbench-lab-kx01-1     Started3.2s
 ⠋ Container pqcbench-lab-kx05-1     Starting3.2s
 ⠙ Container pqcbench-lab-cal04-1    Starting3.2s
 ⠙ Container pqcbench-lab-kx04-1     Starting3.2s
 ⠙ Container pqcbench-lab-kx14-1     Starting3.2s
 ⠙ Container pqcbench-lab-cal02-1    Starting3.2s
 ✔ Container pqcbench-lab-cal01-1    Started3.2s
 ⠙ Container pqcbench-lab-pv01-1     Starting3.2s
 ⠙ Container pqcbench-lab-cal03-1    Starting3.2s
 ⠙ Container pqcbench-lab-kx02t13-1  Starting3.2s
 ⠋ Container pqcbench-lab-rt02-1     Starting3.2s
 ✔ Container pqcbench-lab-kx03a-1    Started3.0s
 ⠙ Container pqcbench-lab-kx16-1     Starting3.2s
 ✔ Container pqcbench-lab-rt01-1     Started3.2s
 ⠙ Container pqcbench-lab-kx15-1     Starting3.2s
 ✔ Container pqcbench-lab-rt03f-1    Started2.8s
 ⠙ Container pqcbench-lab-kx17-1     Starting3.2s
 ✔ Container pqcbench-lab-kx02-1     Started3.0s
[+] Running 9/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠹ Container pqcbench-lab-kx03-1     Starting3.3s
 ✔ Container pqcbench-lab-kx13-1     Started2.8s
 ✔ Container pqcbench-lab-kx01-1     Started3.2s
 ⠙ Container pqcbench-lab-kx05-1     Starting3.3s
 ⠹ Container pqcbench-lab-cal04-1    Starting3.3s
 ⠹ Container pqcbench-lab-kx04-1     Starting3.3s
 ⠹ Container pqcbench-lab-kx14-1     Starting3.3s
 ⠹ Container pqcbench-lab-cal02-1    Starting3.3s
 ✔ Container pqcbench-lab-cal01-1    Started3.2s
 ⠹ Container pqcbench-lab-pv01-1     Starting3.3s
 ⠹ Container pqcbench-lab-cal03-1    Starting3.3s
 ⠹ Container pqcbench-lab-kx02t13-1  Starting3.3s
 ⠙ Container pqcbench-lab-rt02-1     Starting3.3s
 ✔ Container pqcbench-lab-kx03a-1    Started3.0s
 ⠹ Container pqcbench-lab-kx16-1     Starting3.3s
 ✔ Container pqcbench-lab-rt01-1     Started3.2s
 ⠹ Container pqcbench-lab-kx15-1     Starting3.3s
 ✔ Container pqcbench-lab-rt03f-1    Started2.8s
 ✔ Container pqcbench-lab-kx17-1     Started3.3s
 ✔ Container pqcbench-lab-kx02-1     Started3.0s
[+] Running 13/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠸ Container pqcbench-lab-kx03-1     Starting3.4s
 ✔ Container pqcbench-lab-kx13-1     Started2.8s
 ✔ Container pqcbench-lab-kx01-1     Started3.2s
 ✔ Container pqcbench-lab-kx05-1     Started3.4s
 ⠸ Container pqcbench-lab-cal04-1    Starting3.4s
 ✔ Container pqcbench-lab-kx04-1     Started3.4s
 ⠸ Container pqcbench-lab-kx14-1     Starting3.4s
 ⠸ Container pqcbench-lab-cal02-1    Starting3.4s
 ✔ Container pqcbench-lab-cal01-1    Started3.2s
 ⠸ Container pqcbench-lab-pv01-1     Starting3.4s
 ⠸ Container pqcbench-lab-cal03-1    Starting3.4s
 ⠸ Container pqcbench-lab-kx02t13-1  Starting3.4s
 ✔ Container pqcbench-lab-rt02-1     Started3.4s
 ✔ Container pqcbench-lab-kx03a-1    Started3.0s
 ✔ Container pqcbench-lab-kx16-1     Started3.3s
 ✔ Container pqcbench-lab-rt01-1     Started3.2s
 ⠸ Container pqcbench-lab-kx15-1     Starting3.4s
 ✔ Container pqcbench-lab-rt03f-1    Started2.8s
 ✔ Container pqcbench-lab-kx17-1     Started3.3s
 ✔ Container pqcbench-lab-kx02-1     Started3.0s
[+] Running 14/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠼ Container pqcbench-lab-kx03-1     Starting3.5s
 ✔ Container pqcbench-lab-kx13-1     Started2.8s
 ✔ Container pqcbench-lab-kx01-1     Started3.2s
 ✔ Container pqcbench-lab-kx05-1     Started3.4s
 ⠼ Container pqcbench-lab-cal04-1    Starting3.5s
 ✔ Container pqcbench-lab-kx04-1     Started3.4s
 ⠼ Container pqcbench-lab-kx14-1     Starting3.5s
 ⠼ Container pqcbench-lab-cal02-1    Starting3.5s
 ✔ Container pqcbench-lab-cal01-1    Started3.2s
 ✔ Container pqcbench-lab-pv01-1     Started3.4s
 ⠼ Container pqcbench-lab-cal03-1    Starting3.5s
 ⠼ Container pqcbench-lab-kx02t13-1  Starting3.5s
 ✔ Container pqcbench-lab-rt02-1     Started3.4s
 ✔ Container pqcbench-lab-kx03a-1    Started3.0s
 ✔ Container pqcbench-lab-kx16-1     Started3.3s
 ✔ Container pqcbench-lab-rt01-1     Started3.2s
 ⠼ Container pqcbench-lab-kx15-1     Starting3.5s
 ✔ Container pqcbench-lab-rt03f-1    Started2.8s
 ✔ Container pqcbench-lab-kx17-1     Started3.3s
 ✔ Container pqcbench-lab-kx02-1     Started3.0s
[+] Running 16/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ✔ Container pqcbench-lab-kx03-1     Started3.5s
 ✔ Container pqcbench-lab-kx13-1     Started2.8s
 ✔ Container pqcbench-lab-kx01-1     Started3.2s
 ✔ Container pqcbench-lab-kx05-1     Started3.4s
 ⠴ Container pqcbench-lab-cal04-1    Starting3.6s
 ✔ Container pqcbench-lab-kx04-1     Started3.4s
 ⠴ Container pqcbench-lab-kx14-1     Starting3.6s
 ⠴ Container pqcbench-lab-cal02-1    Starting3.6s
 ✔ Container pqcbench-lab-cal01-1    Started3.2s
 ✔ Container pqcbench-lab-pv01-1     Started3.4s
 ⠴ Container pqcbench-lab-cal03-1    Starting3.6s
 ✔ Container pqcbench-lab-kx02t13-1  Started3.6s
 ✔ Container pqcbench-lab-rt02-1     Started3.4s
 ✔ Container pqcbench-lab-kx03a-1    Started3.0s
 ✔ Container pqcbench-lab-kx16-1     Started3.3s
 ✔ Container pqcbench-lab-rt01-1     Started3.2s
 ⠴ Container pqcbench-lab-kx15-1     Starting3.6s
 ✔ Container pqcbench-lab-rt03f-1    Started2.8s
 ✔ Container pqcbench-lab-kx17-1     Started3.3s
 ✔ Container pqcbench-lab-kx02-1     Started3.0s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠴ Container pqcbench-lab-kx03-1     Waiting3.7s
 ⠦ Container pqcbench-lab-kx13-1     Waiting3.7s
 ⠙ Container pqcbench-lab-kx01-1     Waiting3.7s
 ⠹ Container pqcbench-lab-kx05-1     Waiting3.7s
 ⠦ Container pqcbench-lab-cal04-1    Waiting3.7s
 ⠸ Container pqcbench-lab-kx04-1     Waiting3.7s
 ⠦ Container pqcbench-lab-kx14-1     Waiting3.7s
 ⠦ Container pqcbench-lab-cal02-1    Waiting3.7s
 ⠙ Container pqcbench-lab-cal01-1    Waiting3.7s
 ⠼ Container pqcbench-lab-pv01-1     Waiting3.7s
 ⠦ Container pqcbench-lab-cal03-1    Waiting3.7s
 ⠴ Container pqcbench-lab-kx02t13-1  Waiting3.7s
 ⠹ Container pqcbench-lab-rt02-1     Waiting3.7s
 ⠏ Container pqcbench-lab-kx03a-1    Waiting3.7s
 ⠸ Container pqcbench-lab-kx16-1     Waiting3.7s
 ⠙ Container pqcbench-lab-rt01-1     Waiting3.7s
 ⠦ Container pqcbench-lab-kx15-1     Waiting3.7s
 ⠧ Container pqcbench-lab-rt03f-1    Waiting3.7s
 ⠹ Container pqcbench-lab-kx17-1     Waiting3.7s
 ⠏ Container pqcbench-lab-kx02-1     Waiting3.7s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠦ Container pqcbench-lab-kx03-1     Waiting3.8s
 ⠧ Container pqcbench-lab-kx13-1     Waiting3.8s
 ⠹ Container pqcbench-lab-kx01-1     Waiting3.8s
 ⠸ Container pqcbench-lab-kx05-1     Waiting3.8s
 ⠧ Container pqcbench-lab-cal04-1    Waiting3.8s
 ⠼ Container pqcbench-lab-kx04-1     Waiting3.8s
 ⠧ Container pqcbench-lab-kx14-1     Waiting3.8s
 ⠧ Container pqcbench-lab-cal02-1    Waiting3.8s
 ⠹ Container pqcbench-lab-cal01-1    Waiting3.8s
 ⠴ Container pqcbench-lab-pv01-1     Waiting3.8s
 ⠧ Container pqcbench-lab-cal03-1    Waiting3.8s
 ⠦ Container pqcbench-lab-kx02t13-1  Waiting3.8s
 ⠸ Container pqcbench-lab-rt02-1     Waiting3.8s
 ⠋ Container pqcbench-lab-kx03a-1    Waiting3.8s
 ⠼ Container pqcbench-lab-kx16-1     Waiting3.8s
 ⠹ Container pqcbench-lab-rt01-1     Waiting3.8s
 ⠧ Container pqcbench-lab-kx15-1     Waiting3.8s
 ⠇ Container pqcbench-lab-rt03f-1    Waiting3.8s
 ⠸ Container pqcbench-lab-kx17-1     Waiting3.8s
 ⠋ Container pqcbench-lab-kx02-1     Waiting3.8s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠧ Container pqcbench-lab-kx03-1     Waiting3.9s
 ⠇ Container pqcbench-lab-kx13-1     Waiting3.9s
 ⠸ Container pqcbench-lab-kx01-1     Waiting3.9s
 ⠼ Container pqcbench-lab-kx05-1     Waiting3.9s
 ⠇ Container pqcbench-lab-cal04-1    Waiting3.9s
 ⠴ Container pqcbench-lab-kx04-1     Waiting3.9s
 ⠇ Container pqcbench-lab-kx14-1     Waiting3.9s
 ⠇ Container pqcbench-lab-cal02-1    Waiting3.9s
 ⠸ Container pqcbench-lab-cal01-1    Waiting3.9s
 ⠦ Container pqcbench-lab-pv01-1     Waiting3.9s
 ⠇ Container pqcbench-lab-cal03-1    Waiting3.9s
 ⠧ Container pqcbench-lab-kx02t13-1  Waiting3.9s
 ⠼ Container pqcbench-lab-rt02-1     Waiting3.9s
 ⠙ Container pqcbench-lab-kx03a-1    Waiting3.9s
 ⠴ Container pqcbench-lab-kx16-1     Waiting3.9s
 ⠸ Container pqcbench-lab-rt01-1     Waiting3.9s
 ⠇ Container pqcbench-lab-kx15-1     Waiting3.9s
 ⠏ Container pqcbench-lab-rt03f-1    Waiting3.9s
 ⠼ Container pqcbench-lab-kx17-1     Waiting3.9s
 ⠙ Container pqcbench-lab-kx02-1     Waiting3.9s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠇ Container pqcbench-lab-kx03-1     Waiting4.0s
 ⠏ Container pqcbench-lab-kx13-1     Waiting4.0s
 ⠼ Container pqcbench-lab-kx01-1     Waiting4.0s
 ⠴ Container pqcbench-lab-kx05-1     Waiting4.0s
 ⠏ Container pqcbench-lab-cal04-1    Waiting4.0s
 ⠦ Container pqcbench-lab-kx04-1     Waiting4.0s
 ⠏ Container pqcbench-lab-kx14-1     Waiting4.0s
 ⠏ Container pqcbench-lab-cal02-1    Waiting4.0s
 ⠼ Container pqcbench-lab-cal01-1    Waiting4.0s
 ⠧ Container pqcbench-lab-pv01-1     Waiting4.0s
 ⠏ Container pqcbench-lab-cal03-1    Waiting4.0s
 ⠇ Container pqcbench-lab-kx02t13-1  Waiting4.0s
 ⠴ Container pqcbench-lab-rt02-1     Waiting4.0s
 ⠹ Container pqcbench-lab-kx03a-1    Waiting4.0s
 ⠦ Container pqcbench-lab-kx16-1     Waiting4.0s
 ⠼ Container pqcbench-lab-rt01-1     Waiting4.0s
 ⠏ Container pqcbench-lab-kx15-1     Waiting4.0s
 ⠋ Container pqcbench-lab-rt03f-1    Waiting4.0s
 ⠴ Container pqcbench-lab-kx17-1     Waiting4.0s
 ⠹ Container pqcbench-lab-kx02-1     Waiting4.0s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠏ Container pqcbench-lab-kx03-1     Waiting4.1s
 ⠋ Container pqcbench-lab-kx13-1     Waiting4.1s
 ⠴ Container pqcbench-lab-kx01-1     Waiting4.1s
 ⠦ Container pqcbench-lab-kx05-1     Waiting4.1s
 ⠋ Container pqcbench-lab-cal04-1    Waiting4.1s
 ⠧ Container pqcbench-lab-kx04-1     Waiting4.1s
 ⠋ Container pqcbench-lab-kx14-1     Waiting4.1s
 ⠋ Container pqcbench-lab-cal02-1    Waiting4.1s
 ⠴ Container pqcbench-lab-cal01-1    Waiting4.1s
 ⠇ Container pqcbench-lab-pv01-1     Waiting4.1s
 ⠋ Container pqcbench-lab-cal03-1    Waiting4.1s
 ⠏ Container pqcbench-lab-kx02t13-1  Waiting4.1s
 ⠦ Container pqcbench-lab-rt02-1     Waiting4.1s
 ⠸ Container pqcbench-lab-kx03a-1    Waiting4.1s
 ⠧ Container pqcbench-lab-kx16-1     Waiting4.1s
 ⠴ Container pqcbench-lab-rt01-1     Waiting4.1s
 ⠋ Container pqcbench-lab-kx15-1     Waiting4.1s
 ⠙ Container pqcbench-lab-rt03f-1    Waiting4.1s
 ⠦ Container pqcbench-lab-kx17-1     Waiting4.1s
 ⠸ Container pqcbench-lab-kx02-1     Waiting4.1s
[+] Running 1/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ⠋ Container pqcbench-lab-kx03-1     Waiting4.2s
 ⠙ Container pqcbench-lab-kx13-1     Waiting4.2s
 ⠦ Container pqcbench-lab-kx01-1     Waiting4.2s
 ⠧ Container pqcbench-lab-kx05-1     Waiting4.2s
 ⠙ Container pqcbench-lab-cal04-1    Waiting4.2s
 ⠇ Container pqcbench-lab-kx04-1     Waiting4.2s
 ⠙ Container pqcbench-lab-kx14-1     Waiting4.2s
 ⠙ Container pqcbench-lab-cal02-1    Waiting4.2s
 ⠦ Container pqcbench-lab-cal01-1    Waiting4.2s
 ⠏ Container pqcbench-lab-pv01-1     Waiting4.2s
 ⠙ Container pqcbench-lab-cal03-1    Waiting4.2s
 ⠋ Container pqcbench-lab-kx02t13-1  Waiting4.2s
 ⠧ Container pqcbench-lab-rt02-1     Waiting4.2s
 ⠼ Container pqcbench-lab-kx03a-1    Waiting4.2s
 ⠇ Container pqcbench-lab-kx16-1     Waiting4.2s
 ⠦ Container pqcbench-lab-rt01-1     Waiting4.2s
 ⠙ Container pqcbench-lab-kx15-1     Waiting4.2s
 ⠹ Container pqcbench-lab-rt03f-1    Waiting4.2s
 ⠧ Container pqcbench-lab-kx17-1     Waiting4.2s
 ⠼ Container pqcbench-lab-kx02-1     Waiting4.2s
[+] Running 21/21
 ✔ Network pqcbench-lab-net          Created0.1s
 ✔ Container pqcbench-lab-kx03-1     Healthy4.3s
 ✔ Container pqcbench-lab-kx13-1     Healthy4.3s
 ✔ Container pqcbench-lab-kx01-1     Healthy4.3s
 ✔ Container pqcbench-lab-kx05-1     Healthy4.3s
 ✔ Container pqcbench-lab-cal04-1    Healthy4.3s
 ✔ Container pqcbench-lab-kx04-1     Healthy4.3s
 ✔ Container pqcbench-lab-kx14-1     Healthy4.3s
 ✔ Container pqcbench-lab-cal02-1    Healthy4.3s
 ✔ Container pqcbench-lab-cal01-1    Healthy4.3s
 ✔ Container pqcbench-lab-pv01-1     Healthy4.3s
 ✔ Container pqcbench-lab-cal03-1    Healthy4.3s
 ✔ Container pqcbench-lab-kx02t13-1  Healthy4.3s
 ✔ Container pqcbench-lab-rt02-1     Healthy4.3s
 ✔ Container pqcbench-lab-kx03a-1    Healthy4.3s
 ✔ Container pqcbench-lab-kx16-1     Healthy4.3s
 ✔ Container pqcbench-lab-rt01-1     Healthy4.3s
 ✔ Container pqcbench-lab-kx15-1     Healthy4.3s
 ✔ Container pqcbench-lab-rt03f-1    Healthy4.3s
 ✔ Container pqcbench-lab-kx17-1     Healthy4.3s
 ✔ Container pqcbench-lab-kx02-1     Healthy4.3s
KX-01        kx01.lab.test            10.211.1.8:443
KX-02        kx02.lab.test            10.211.1.5:443
PV-01        pv01.lab.test            10.211.1.14:443
RT-01        rt01.lab.test            10.211.1.6:443
RT-03-fixed  rt03f.lab.test           10.211.1.2:443
KX-03        kx03.lab.test            10.211.1.15:443
KX-04        kx04.lab.test            10.211.1.11:443
KX-05        kx05.lab.test            10.211.1.13:443
KX-02-t13    kx02t13.lab.test         10.211.1.16:443
RT-02        rt02.lab.test            10.211.1.12:443
KX-03a       kx03a.lab.test           10.211.1.4:443
CAL-01       cal01.lab.test           10.211.1.7:443
CAL-02       cal02.lab.test           10.211.1.17:443
KX-13        kx13.lab.test            10.211.1.3:443
KX-14        kx14.lab.test            10.211.1.21:443
KX-15        kx15.lab.test            10.211.1.19:443
KX-16        kx16.lab.test            10.211.1.10:443
KX-17        kx17.lab.test            10.211.1.9:443
CAL-03       cal03.lab.test           10.211.1.20:443
CAL-04       cal04.lab.test           10.211.1.18:443
CA certificate: /home/ubuntu/.local/state/pqcbench-lab/pki/lab/certs/ca.pem
[2026-12-29T10:59:36Z] exit=0

[2026-12-29T10:59:36Z] $ docker ps --format {{.Names}} {{.Image}} {{.Ports}}
pqcbench-lab-kx17-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-pv01-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-cal03-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-rt03f-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx15-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-rt01-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-cal01-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx02t13-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx14-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-cal04-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx01-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx03a-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx13-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx03-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-cal02-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-rt02-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx16-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx04-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx02-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
pqcbench-lab-kx05-1 ghcr.io/securagenai/pqc-tls-lab:2.0.0 443/tcp
deb12 debian:12
deb13 debian:13
rocky10 rockylinux/rockylinux:10
cs10 quay.io/centos/centos:stream10
rocky9 rockylinux/rockylinux:9
el9-nginx quay.io/centos/centos:stream9
el9 quay.io/centos/centos:stream9
client debian:13
[2026-12-29T10:59:36Z] exit=0

[2026-12-29T10:59:36Z] $ docker network ls
NETWORK ID     NAME               DRIVER    SCOPE
45cf772e1c94   bridge             bridge    local
129f47854b02   host               host      local
079c4e2aa1c1   none               null      local
31bd5a4b325e   pqcbench-lab-net   bridge    local
5590c795823a   pqtest             bridge    local
[2026-12-29T10:59:36Z] exit=0

[2026-12-29T10:59:36Z] $ ls -la /home/ubuntu/.local/state/pqcbench-lab
total 12
drwx------ 3 ubuntu ubuntu 4096 Dec 29 10:59 .
drwxrwxr-x 3 ubuntu ubuntu 4096 Dec 29 10:59 ..
-rw-rw-r-- 1 ubuntu ubuntu    0 Dec 29 10:59 .pki.lock
drwx------ 5 ubuntu ubuntu 4096 Dec 29 10:59 pki
[2026-12-29T10:59:36Z] exit=0

Script done on 2026-12-29 10:59:36+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 11:00:16+00:00 [COMMAND="bash /home/ubuntu/phase7f.sh" <not executed on terminal>]
[2026-12-29T11:00:16Z] Phase 7: probe all 16 scored endpoints with released pq-doctor 0.64.0

[2026-12-29T11:00:16Z] $ docker image inspect ghcr.io/fakiolinho/pq-doctor:0.64.0 --format {{.Id}} {{index .RepoDigests 0}}
sha256:0c39ae2774424d76fd5d03f75d4999fd5a907e44397650ae9d324194a0fc4aba ghcr.io/fakiolinho/pq-doctor@sha256:0c39ae2774424d76fd5d03f75d4999fd5a907e44397650ae9d324194a0fc4aba
[2026-12-29T11:00:16Z] exit=0

[2026-12-29T11:00:16Z] $ rm -f /home/ubuntu/selfcheck/raw/*.json
[2026-12-29T11:00:16Z] exit=0
[2026-12-29T11:00:16Z] probe kx01.lab.test
pq-doctor: writing /raw/kx01.lab.test.json: Permission denied (os error 13)
Contacted: kx01.lab.test:443 (probe)
[2026-12-29T11:00:17Z] exit=0
[2026-12-29T11:00:17Z] probe kx02.lab.test
pq-doctor: writing /raw/kx02.lab.test.json: Permission denied (os error 13)
Contacted: kx02.lab.test:443 (probe)
[2026-12-29T11:00:17Z] exit=0
[2026-12-29T11:00:17Z] probe pv01.lab.test
pq-doctor: writing /raw/pv01.lab.test.json: Permission denied (os error 13)
Contacted: pv01.lab.test:443 (probe)
[2026-12-29T11:00:18Z] exit=0
[2026-12-29T11:00:18Z] probe rt01.lab.test
pq-doctor: writing /raw/rt01.lab.test.json: Permission denied (os error 13)
Contacted: rt01.lab.test:443 (probe)
[2026-12-29T11:00:18Z] exit=0
[2026-12-29T11:00:18Z] probe rt03f.lab.test
pq-doctor: writing /raw/rt03f.lab.test.json: Permission denied (os error 13)
Contacted: rt03f.lab.test:443 (probe)
[2026-12-29T11:00:19Z] exit=0
[2026-12-29T11:00:19Z] probe kx03.lab.test
pq-doctor: writing /raw/kx03.lab.test.json: Permission denied (os error 13)
Contacted: kx03.lab.test:443 (probe)
[2026-12-29T11:00:19Z] exit=0
[2026-12-29T11:00:19Z] probe kx04.lab.test
pq-doctor: writing /raw/kx04.lab.test.json: Permission denied (os error 13)
Contacted: kx04.lab.test:443 (probe)
[2026-12-29T11:00:20Z] exit=0
[2026-12-29T11:00:20Z] probe kx05.lab.test
pq-doctor: writing /raw/kx05.lab.test.json: Permission denied (os error 13)
Contacted: kx05.lab.test:443 (probe)
[2026-12-29T11:00:20Z] exit=0
[2026-12-29T11:00:20Z] probe kx02t13.lab.test
pq-doctor: writing /raw/kx02t13.lab.test.json: Permission denied (os error 13)
Contacted: kx02t13.lab.test:443 (probe)
[2026-12-29T11:00:21Z] exit=0
[2026-12-29T11:00:21Z] probe rt02.lab.test
pq-doctor: writing /raw/rt02.lab.test.json: Permission denied (os error 13)
Contacted: rt02.lab.test:443 (probe)
[2026-12-29T11:00:21Z] exit=0
[2026-12-29T11:00:21Z] probe kx03a.lab.test
pq-doctor: writing /raw/kx03a.lab.test.json: Permission denied (os error 13)
Contacted: kx03a.lab.test:443 (probe)
[2026-12-29T11:00:22Z] exit=0
[2026-12-29T11:00:22Z] probe kx13.lab.test
pq-doctor: writing /raw/kx13.lab.test.json: Permission denied (os error 13)
Contacted: kx13.lab.test:443 (probe)
[2026-12-29T11:00:22Z] exit=0
[2026-12-29T11:00:22Z] probe kx14.lab.test
pq-doctor: writing /raw/kx14.lab.test.json: Permission denied (os error 13)
Contacted: kx14.lab.test:443 (probe)
[2026-12-29T11:00:23Z] exit=0
[2026-12-29T11:00:23Z] probe kx15.lab.test
pq-doctor: writing /raw/kx15.lab.test.json: Permission denied (os error 13)
Contacted: kx15.lab.test:443 (probe)
[2026-12-29T11:00:23Z] exit=0
[2026-12-29T11:00:23Z] probe kx16.lab.test
pq-doctor: writing /raw/kx16.lab.test.json: Permission denied (os error 13)
Contacted: kx16.lab.test:443 (probe)
[2026-12-29T11:00:24Z] exit=0
[2026-12-29T11:00:24Z] probe kx17.lab.test
pq-doctor: writing /raw/kx17.lab.test.json: Permission denied (os error 13)
Contacted: kx17.lab.test:443 (probe)
[2026-12-29T11:00:24Z] exit=0
total 0

[2026-12-29T11:00:24Z] $ python3 /home/ubuntu/selfcheck/make_answers.py
wrote 0 answers for 0 endpoints
kinds []
[2026-12-29T11:00:24Z] exit=0

[2026-12-29T11:00:24Z] $ python3 -B tools/selfcheck_v2.py --input /home/ubuntu/selfcheck/answers-v2.json --format json --truth v2 --out /home/ubuntu/selfcheck/selfcheck-v2
/home/ubuntu/selfcheck/selfcheck-v2/summary.md
[2026-12-29T11:00:25Z] exit=0

[2026-12-29T11:00:25Z] $ ls -la /home/ubuntu/selfcheck/selfcheck-v2
total 88
drwxrwxr-x 2 ubuntu ubuntu  4096 Dec 29 11:00 .
drwxrwxr-x 4 ubuntu ubuntu  4096 Dec 29 11:00 ..
-rw-rw-r-- 1 ubuntu ubuntu 59087 Dec 29 11:00 report.json
-rw-rw-r-- 1 ubuntu ubuntu 16693 Dec 29 11:00 summary.md
[2026-12-29T11:00:25Z] exit=0
--- /home/ubuntu/selfcheck/selfcheck-v2/report.json
{
  "notice": "Self-check against the lab ground truth. Results apply to the tool version and invocation used. This is not a certification and not part of the dataset's scored results.",
  "ground_truth_version": "v2",
  "dataset_version": "v2.0.0",
  "concept_doi": "10.5281/zenodo.24372079",
  "ground_truth_sha256": "12edabbc0af4f161ac77b56a3c79f05ec6a29e9c11ff620d7f8ea51c83347276",
  "input_sha256": {
    "answers-v2.json": "110f15e70f79f1c11c942ead7a48109325db6aef2d139c49958c4d5d7c06c885"
  },
  "tool": {
    "name": "pq-doctor",
    "version": "0.64.0",
    "invocation": "pq-doctor probe <endpoint>:443 --json --enumerate-groups"
  },
  "coverage": {
    "endpoints_run": 0,
    "endpoints_total": 16,
    "accuracy_cells": 0,
    "accuracy_cells_total": 144,
    "not_run": [
      "KX-01",
      "KX-02",
      "KX-02-t13",
      "KX-03",
      "KX-03a",
      "KX-04",
      "KX-05",
      "KX-13",
      "KX-14",
      "KX-15",
      "KX-16",
      "KX-17",
      "PV-01",
      "RT-01",
      "RT-02",
      "RT-03-fixed"
    ],
    "accuracy_rows_supplied": 0
  },
  "counts": {
    "strict": {
      "correct": 0,
      "wrong": 0,
      "abstained": 0,
      "descriptive_only": 0
    },
    "lenient": {
      "correct": 0,
      "wrong": 0,
      "abstained": 0,
      "descriptive_only": 0
    }
  },
  "cells": [
    {
      "endpoint": "KX-01",
      "question": "x25519mlkem768_supported",
      "truth": "no",
      "kind": "not run",
      "strict": {
        "answer": "unknown",
        "status": "not run"
      },
      "lenient": {
        "answer": "unknown",
        "status": "not run"
      }
    },
    {
      "endpoint": "KX-01",
      "question": "secp256r1mlkem768_supported",
      "truth": "no",
      "kind": "not run",
      "strict": {
        "answer": "unknown",
        "status": "not run"
      },
      "lenient": {
        "answer": "unknown",
        "status": "not run"
--- /home/ubuntu/selfcheck/selfcheck-v2/summary.md
Self-check against the lab ground truth. Results apply to the tool version and invocation used. This is not a certification and not part of the dataset's scored results.

Ground truth v2 · Dataset v2.0.0 · DOI 10.5281/zenodo.24372079

0 of 16 endpoints, 0 of 144 accuracy cells.

Supplied accuracy rows: 0.

Not run: KX-01, KX-02, KX-02-t13, KX-03, KX-03a, KX-04, KX-05, KX-13, KX-14, KX-15, KX-16, KX-17, PV-01, RT-01, RT-02, RT-03-fixed

Input &quot;answers-v2.json&quot; · SHA-256 `110f15e70f79f1c11c942ead7a48109325db6aef2d139c49958c4d5d7c06c885`

| Policy | Correct | Wrong | Abstained | Other statuses |
|---|---:|---:|---:|---|
| strict | 0 | 0 | 0 | — |
| lenient | 0 | 0 | 0 | — |

| Endpoint | Question | Truth | Strict answer / status | Lenient answer / status |
|---|---|---|---|---|
| KX-01 | x25519mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-01 | secp256r1mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-01 | secp384r1mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-01 | mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-01 | mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-01 | any_hybrid_supported | no | unknown / not run | unknown / not run |
| KX-01 | any_pq_pure_supported | no | unknown / not run | unknown / not run |
| KX-01 | tls12_handshake_succeeds | yes | unknown / not run | unknown / not run |
| KX-01 | tls13_handshake_succeeds | yes | unknown / not run | unknown / not run |
| KX-01 | browser_like_outcome | classical | unknown / not run | unknown / not run |
| KX-01 | classical_forced_by_hrr | no | unknown / not run | unknown / not run |
| KX-01 | retry_behaviour | not_applicable | unknown / not run | unknown / not run |
| KX-02 | x25519mlkem768_supported | yes | unknown / not run | unknown / not run |
| KX-02 | secp256r1mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-02 | secp384r1mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-02 | mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-02 | mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-02 | any_hybrid_supported | yes | unknown / not run | unknown / not run |
| KX-02 | any_pq_pure_supported | no | unknown / not run | unknown / not run |
| KX-02 | tls12_handshake_succeeds | yes | unknown / not run | unknown / not run |
| KX-02 | tls13_handshake_succeeds | yes | unknown / not run | unknown / not run |
| KX-02 | browser_like_outcome | hybrid | unknown / not run | unknown / not run |
| KX-02 | classical_forced_by_hrr | no | unknown / not run | unknown / not run |
| KX-02 | retry_behaviour | accepts_classical_share | unknown / not run | unknown / not run |
| KX-02-t13 | x25519mlkem768_supported | yes | unknown / not run | unknown / not run |
| KX-02-t13 | secp256r1mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-02-t13 | secp384r1mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-02-t13 | mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-02-t13 | mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-02-t13 | any_hybrid_supported | yes | unknown / not run | unknown / not run |
| KX-02-t13 | any_pq_pure_supported | no | unknown / not run | unknown / not run |
| KX-02-t13 | tls12_handshake_succeeds | no | unknown / not run | unknown / not run |
| KX-02-t13 | tls13_handshake_succeeds | yes | unknown / not run | unknown / not run |
| KX-02-t13 | browser_like_outcome | hybrid | unknown / not run | unknown / not run |
| KX-02-t13 | classical_forced_by_hrr | no | unknown / not run | unknown / not run |
| KX-02-t13 | retry_behaviour | accepts_classical_share | unknown / not run | unknown / not run |
| KX-03 | x25519mlkem768_supported | yes | unknown / not run | unknown / not run |
| KX-03 | secp256r1mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-03 | secp384r1mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-03 | mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-03 | mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-03 | any_hybrid_supported | yes | unknown / not run | unknown / not run |
| KX-03 | any_pq_pure_supported | no | unknown / not run | unknown / not run |
| KX-03 | tls12_handshake_succeeds | yes | unknown / not run | unknown / not run |
| KX-03 | tls13_handshake_succeeds | yes | unknown / not run | unknown / not run |
| KX-03 | browser_like_outcome | classical | unknown / not run | unknown / not run |
| KX-03 | classical_forced_by_hrr | no | unknown / not run | unknown / not run |
| KX-03 | retry_behaviour | accepts_classical_share | unknown / not run | unknown / not run |
| KX-03a | x25519mlkem768_supported | yes | unknown / not run | unknown / not run |
| KX-03a | secp256r1mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-03a | secp384r1mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-03a | mlkem768_supported | no | unknown / not run | unknown / not run |
| KX-03a | mlkem1024_supported | no | unknown / not run | unknown / not run |
| KX-03a | any_hybrid_supported | yes | unknown / not run | unknown / not run |
| KX-03a | any_pq_pure_supported | no | unknown / not run | unknown / not run |
| KX-03a | tls12_handshake_succeeds | yes | unknown / not run | unknown / not run |
| KX-03a | tls13_handshake_succeeds | yes | unknown / not run | unknown / not run |
| KX-03a | browser_like_outcome | hybrid | unknown / not run | unknown / not run |
| KX-03a | classical_forced_by_hrr | no | unknown / not run | unknown / not run |
| KX-03a | retry_behaviour | accepts_classical_share | unknown / not run | unknown / not run |
| KX-04 | x25519mlkem768_supported | yes | unknown / not run | unknown / not run |

Script done on 2026-12-29 11:00:25+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 11:00:52+00:00 [COMMAND="bash /home/ubuntu/phase7g.sh" <not executed on terminal>]
[2026-12-29T11:00:52Z] Phase 7 correction: container runs as non-root and could not write to host-mounted /raw. Make raw directory writable and rerun 16 probes, answer mapping, and official selfcheck_v2.py.
[2026-12-29T11:00:52Z] probe kx01.lab.test
Wrote /raw/kx01.lab.test.json
Contacted: kx01.lab.test:443 (probe)
[2026-12-29T11:00:52Z] exit=0
[2026-12-29T11:00:52Z] probe kx02.lab.test
Wrote /raw/kx02.lab.test.json
Contacted: kx02.lab.test:443 (probe)
[2026-12-29T11:00:53Z] exit=0
[2026-12-29T11:00:53Z] probe pv01.lab.test
Wrote /raw/pv01.lab.test.json
Contacted: pv01.lab.test:443 (probe)
[2026-12-29T11:00:53Z] exit=0
[2026-12-29T11:00:53Z] probe rt01.lab.test
Wrote /raw/rt01.lab.test.json
Contacted: rt01.lab.test:443 (probe)
[2026-12-29T11:00:54Z] exit=0
[2026-12-29T11:00:54Z] probe rt03f.lab.test
Wrote /raw/rt03f.lab.test.json
Contacted: rt03f.lab.test:443 (probe)
[2026-12-29T11:00:54Z] exit=0
[2026-12-29T11:00:54Z] probe kx03.lab.test
Wrote /raw/kx03.lab.test.json
Contacted: kx03.lab.test:443 (probe)
[2026-12-29T11:00:55Z] exit=0
[2026-12-29T11:00:55Z] probe kx04.lab.test
Wrote /raw/kx04.lab.test.json
Contacted: kx04.lab.test:443 (probe)
[2026-12-29T11:00:55Z] exit=0
[2026-12-29T11:00:55Z] probe kx05.lab.test
Wrote /raw/kx05.lab.test.json
Contacted: kx05.lab.test:443 (probe)
[2026-12-29T11:00:56Z] exit=0
[2026-12-29T11:00:56Z] probe kx02t13.lab.test
Wrote /raw/kx02t13.lab.test.json
Contacted: kx02t13.lab.test:443 (probe)
[2026-12-29T11:00:56Z] exit=0
[2026-12-29T11:00:56Z] probe rt02.lab.test
Wrote /raw/rt02.lab.test.json
Contacted: rt02.lab.test:443 (probe)
[2026-12-29T11:00:57Z] exit=0
[2026-12-29T11:00:57Z] probe kx03a.lab.test
Wrote /raw/kx03a.lab.test.json
Contacted: kx03a.lab.test:443 (probe)
[2026-12-29T11:00:57Z] exit=0
[2026-12-29T11:00:57Z] probe kx13.lab.test
Wrote /raw/kx13.lab.test.json
Contacted: kx13.lab.test:443 (probe)
[2026-12-29T11:00:58Z] exit=0
[2026-12-29T11:00:58Z] probe kx14.lab.test
Wrote /raw/kx14.lab.test.json
Contacted: kx14.lab.test:443 (probe)
[2026-12-29T11:00:58Z] exit=0
[2026-12-29T11:00:58Z] probe kx15.lab.test
Wrote /raw/kx15.lab.test.json
Contacted: kx15.lab.test:443 (probe)
[2026-12-29T11:00:59Z] exit=0
[2026-12-29T11:00:59Z] probe kx16.lab.test
Wrote /raw/kx16.lab.test.json
Contacted: kx16.lab.test:443 (probe)
[2026-12-29T11:00:59Z] exit=0
[2026-12-29T11:00:59Z] probe kx17.lab.test
Wrote /raw/kx17.lab.test.json
Contacted: kx17.lab.test:443 (probe)
[2026-12-29T11:01:00Z] exit=0
total 128
-rw------- 1 65532 65532 7400 Dec 29 11:00 kx01.lab.test.json
-rw------- 1 65532 65532 6445 Dec 29 11:00 kx02.lab.test.json
-rw------- 1 65532 65532 6490 Dec 29 11:00 kx02t13.lab.test.json
-rw------- 1 65532 65532 7107 Dec 29 11:00 kx03.lab.test.json
-rw------- 1 65532 65532 6454 Dec 29 11:00 kx03a.lab.test.json
-rw------- 1 65532 65532 6476 Dec 29 11:00 kx04.lab.test.json
-rw------- 1 65532 65532 7089 Dec 29 11:00 kx05.lab.test.json
-rw------- 1 65532 65532 7113 Dec 29 11:00 kx13.lab.test.json
-rw------- 1 65532 65532 7126 Dec 29 11:00 kx14.lab.test.json
-rw------- 1 65532 65532 7023 Dec 29 11:00 kx15.lab.test.json
-rw------- 1 65532 65532 6453 Dec 29 11:00 kx16.lab.test.json
-rw------- 1 65532 65532 6337 Dec 29 11:01 kx17.lab.test.json
-rw------- 1 65532 65532 7666 Dec 29 11:00 pv01.lab.test.json
-rw------- 1 65532 65532 6463 Dec 29 11:00 rt01.lab.test.json
-rw------- 1 65532 65532 7131 Dec 29 11:00 rt02.lab.test.json
-rw------- 1 65532 65532 6472 Dec 29 11:00 rt03f.lab.test.json

[2026-12-29T11:01:00Z] $ python3 /home/ubuntu/selfcheck/make_answers.py
Traceback (most recent call last):
  File "/home/ubuntu/selfcheck/make_answers.py", line 26, in <module>
    r=json.load(open(path))
                ^^^^^^^^^^
PermissionError: [Errno 13] Permission denied: '/home/ubuntu/selfcheck/raw/kx01.lab.test.json'
[2026-12-29T11:01:00Z] exit=0

[2026-12-29T11:01:00Z] $ python3 -B tools/selfcheck_v2.py --input /home/ubuntu/selfcheck/answers-v2.json --format json --truth v2 --out /home/ubuntu/selfcheck/selfcheck-v2
/home/ubuntu/selfcheck/selfcheck-v2/summary.md
[2026-12-29T11:01:00Z] exit=0

[2026-12-29T11:01:00Z] $ python3 -
tool {'name': 'pq-doctor', 'version': '0.64.0', 'invocation': 'pq-doctor probe <endpoint>:443 --json --enumerate-groups'}
coverage {'endpoints_run': 0, 'endpoints_total': 16, 'accuracy_cells': 0, 'accuracy_cells_total': 144, 'not_run': ['KX-01', 'KX-02', 'KX-02-t13', 'KX-03', 'KX-03a', 'KX-04', 'KX-05', 'KX-13', 'KX-14', 'KX-15', 'KX-16', 'KX-17', 'PV-01', 'RT-01', 'RT-02', 'RT-03-fixed'], 'accuracy_rows_supplied': 0}
counts {'strict': {'correct': 0, 'wrong': 0, 'abstained': 0, 'descriptive_only': 0}, 'lenient': {'correct': 0, 'wrong': 0, 'abstained': 0, 'descriptive_only': 0}}
ground_truth_sha256 12edabbc0af4f161ac77b56a3c79f05ec6a29e9c11ff620d7f8ea51c83347276
input_sha256 {'answers-v2.json': '110f15e70f79f1c11c942ead7a48109325db6aef2d139c49958c4d5d7c06c885'}
dataset_version v2.0.0
[2026-12-29T11:01:00Z] exit=0

[2026-12-29T11:01:00Z] $ head -12 /home/ubuntu/selfcheck/selfcheck-v2/summary.md
Self-check against the lab ground truth. Results apply to the tool version and invocation used. This is not a certification and not part of the dataset's scored results.

Ground truth v2 · Dataset v2.0.0 · DOI 10.5281/zenodo.24372079

0 of 16 endpoints, 0 of 144 accuracy cells.

Supplied accuracy rows: 0.

Not run: KX-01, KX-02, KX-02-t13, KX-03, KX-03a, KX-04, KX-05, KX-13, KX-14, KX-15, KX-16, KX-17, PV-01, RT-01, RT-02, RT-03-fixed

Input &quot;answers-v2.json&quot; · SHA-256 `110f15e70f79f1c11c942ead7a48109325db6aef2d139c49958c4d5d7c06c885`

[2026-12-29T11:01:00Z] exit=0

Script done on 2026-12-29 11:01:00+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 11:01:09+00:00 [COMMAND="bash /home/ubuntu/phase7h.sh" <not executed on terminal>]
[2026-12-29T11:01:09Z] Phase 7 correction: raw probe files were mode 0600 owned by uid 65532. Make them readable by ubuntu and rerun answer mapping and selfcheck_v2.py on the same 16 raw probe reports.

[2026-12-29T11:01:09Z] $ sudo chown ubuntu:ubuntu /home/ubuntu/selfcheck/raw/kx01.lab.test.json /home/ubuntu/selfcheck/raw/kx02.lab.test.json /home/ubuntu/selfcheck/raw/kx02t13.lab.test.json /home/ubuntu/selfcheck/raw/kx03.lab.test.json /home/ubuntu/selfcheck/raw/kx03a.lab.test.json /home/ubuntu/selfcheck/raw/kx04.lab.test.json /home/ubuntu/selfcheck/raw/kx05.lab.test.json /home/ubuntu/selfcheck/raw/kx13.lab.test.json /home/ubuntu/selfcheck/raw/kx14.lab.test.json /home/ubuntu/selfcheck/raw/kx15.lab.test.json /home/ubuntu/selfcheck/raw/kx16.lab.test.json /home/ubuntu/selfcheck/raw/kx17.lab.test.json /home/ubuntu/selfcheck/raw/pv01.lab.test.json /home/ubuntu/selfcheck/raw/rt01.lab.test.json /home/ubuntu/selfcheck/raw/rt02.lab.test.json /home/ubuntu/selfcheck/raw/rt03f.lab.test.json
[2026-12-29T11:01:09Z] exit=0

[2026-12-29T11:01:09Z] $ chmod 644 /home/ubuntu/selfcheck/raw/kx01.lab.test.json /home/ubuntu/selfcheck/raw/kx02.lab.test.json /home/ubuntu/selfcheck/raw/kx02t13.lab.test.json /home/ubuntu/selfcheck/raw/kx03.lab.test.json /home/ubuntu/selfcheck/raw/kx03a.lab.test.json /home/ubuntu/selfcheck/raw/kx04.lab.test.json /home/ubuntu/selfcheck/raw/kx05.lab.test.json /home/ubuntu/selfcheck/raw/kx13.lab.test.json /home/ubuntu/selfcheck/raw/kx14.lab.test.json /home/ubuntu/selfcheck/raw/kx15.lab.test.json /home/ubuntu/selfcheck/raw/kx16.lab.test.json /home/ubuntu/selfcheck/raw/kx17.lab.test.json /home/ubuntu/selfcheck/raw/pv01.lab.test.json /home/ubuntu/selfcheck/raw/rt01.lab.test.json /home/ubuntu/selfcheck/raw/rt02.lab.test.json /home/ubuntu/selfcheck/raw/rt03f.lab.test.json
[2026-12-29T11:01:09Z] exit=0

[2026-12-29T11:01:09Z] $ python3 /home/ubuntu/selfcheck/make_answers.py
wrote 144 answers for 16 endpoints
kinds ['explicit']
[2026-12-29T11:01:09Z] exit=0

[2026-12-29T11:01:09Z] $ python3 -B tools/selfcheck_v2.py --input /home/ubuntu/selfcheck/answers-v2.json --format json --truth v2 --out /home/ubuntu/selfcheck/selfcheck-v2
/home/ubuntu/selfcheck/selfcheck-v2/summary.md
[2026-12-29T11:01:10Z] exit=0

[2026-12-29T11:01:10Z] $ python3 -
tool {'name': 'pq-doctor', 'version': '0.64.0', 'invocation': 'pq-doctor probe <endpoint>:443 --json --enumerate-groups'}
coverage {'endpoints_run': 16, 'endpoints_total': 16, 'accuracy_cells': 144, 'accuracy_cells_total': 144, 'not_run': [], 'accuracy_rows_supplied': 144}
counts {'strict': {'correct': 144, 'wrong': 0, 'abstained': 0, 'descriptive_only': 0}, 'lenient': {'correct': 144, 'wrong': 0, 'abstained': 0, 'descriptive_only': 0}}
ground_truth_sha256 12edabbc0af4f161ac77b56a3c79f05ec6a29e9c11ff620d7f8ea51c83347276
input_sha256 {'answers-v2.json': 'c693fd07fba5627278486c63d28a98a14eb47b4ca157c8bc251678ddc9338a6f'}
dataset_version v2.0.0
notice Self-check against the lab ground truth. Results apply to the tool version and invocation used. This is not a certification and not part of the dataset's scored results.
[2026-12-29T11:01:10Z] exit=0

[2026-12-29T11:01:10Z] $ head -12 /home/ubuntu/selfcheck/selfcheck-v2/summary.md
Self-check against the lab ground truth. Results apply to the tool version and invocation used. This is not a certification and not part of the dataset's scored results.

Ground truth v2 · Dataset v2.0.0 · DOI 10.5281/zenodo.24372079

16 of 16 endpoints, 144 of 144 accuracy cells.

Supplied accuracy rows: 144.

Input &quot;answers-v2.json&quot; · SHA-256 `c693fd07fba5627278486c63d28a98a14eb47b4ca157c8bc251678ddc9338a6f`

| Policy | Correct | Wrong | Abstained | Other statuses |
|---|---:|---:|---:|---|
[2026-12-29T11:01:10Z] exit=0

Script done on 2026-12-29 11:01:10+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 11:02:03+00:00 [COMMAND="bash /home/ubuntu/phase7i.sh" <not executed on terminal>]
[2026-12-29T11:02:03Z] Phase 7: repeat default probes with repo naming and run --profile cnsa2 --enumerate-groups for all 16 endpoints with pq-doctor 0.64.0
[2026-12-29T11:02:03Z] probe kx01.lab.test default
Wrote /raw/kx01.lab.test-default.json
Contacted: kx01.lab.test:443 (probe)
[2026-12-29T11:02:04Z] exit=0
[2026-12-29T11:02:04Z] probe kx01.lab.test cnsa2
Wrote /raw/kx01.lab.test-cnsa2.json
Contacted: kx01.lab.test:443 (probe)
[2026-12-29T11:02:05Z] exit=0
[2026-12-29T11:02:05Z] probe kx02.lab.test default
Wrote /raw/kx02.lab.test-default.json
Contacted: kx02.lab.test:443 (probe)
[2026-12-29T11:02:05Z] exit=0
[2026-12-29T11:02:05Z] probe kx02.lab.test cnsa2
Wrote /raw/kx02.lab.test-cnsa2.json
Contacted: kx02.lab.test:443 (probe)
[2026-12-29T11:02:06Z] exit=0
[2026-12-29T11:02:06Z] probe pv01.lab.test default
Wrote /raw/pv01.lab.test-default.json
Contacted: pv01.lab.test:443 (probe)
[2026-12-29T11:02:06Z] exit=0
[2026-12-29T11:02:06Z] probe pv01.lab.test cnsa2
Wrote /raw/pv01.lab.test-cnsa2.json
Contacted: pv01.lab.test:443 (probe)
[2026-12-29T11:02:07Z] exit=0
[2026-12-29T11:02:07Z] probe rt01.lab.test default
Wrote /raw/rt01.lab.test-default.json
Contacted: rt01.lab.test:443 (probe)
[2026-12-29T11:02:07Z] exit=0
[2026-12-29T11:02:07Z] probe rt01.lab.test cnsa2
Wrote /raw/rt01.lab.test-cnsa2.json
Contacted: rt01.lab.test:443 (probe)
[2026-12-29T11:02:08Z] exit=0
[2026-12-29T11:02:08Z] probe rt03f.lab.test default
Wrote /raw/rt03f.lab.test-default.json
Contacted: rt03f.lab.test:443 (probe)
[2026-12-29T11:02:08Z] exit=0
[2026-12-29T11:02:08Z] probe rt03f.lab.test cnsa2
Wrote /raw/rt03f.lab.test-cnsa2.json
Contacted: rt03f.lab.test:443 (probe)
[2026-12-29T11:02:09Z] exit=0
[2026-12-29T11:02:09Z] probe kx03.lab.test default
Wrote /raw/kx03.lab.test-default.json
Contacted: kx03.lab.test:443 (probe)
[2026-12-29T11:02:09Z] exit=0
[2026-12-29T11:02:09Z] probe kx03.lab.test cnsa2
Wrote /raw/kx03.lab.test-cnsa2.json
Contacted: kx03.lab.test:443 (probe)
[2026-12-29T11:02:10Z] exit=0
[2026-12-29T11:02:10Z] probe kx04.lab.test default
Wrote /raw/kx04.lab.test-default.json
Contacted: kx04.lab.test:443 (probe)
[2026-12-29T11:02:10Z] exit=0
[2026-12-29T11:02:10Z] probe kx04.lab.test cnsa2
Wrote /raw/kx04.lab.test-cnsa2.json
Contacted: kx04.lab.test:443 (probe)
[2026-12-29T11:02:11Z] exit=0
[2026-12-29T11:02:11Z] probe kx05.lab.test default
Wrote /raw/kx05.lab.test-default.json
Contacted: kx05.lab.test:443 (probe)
[2026-12-29T11:02:11Z] exit=0
[2026-12-29T11:02:11Z] probe kx05.lab.test cnsa2
Wrote /raw/kx05.lab.test-cnsa2.json
Contacted: kx05.lab.test:443 (probe)
[2026-12-29T11:02:12Z] exit=0
[2026-12-29T11:02:12Z] probe kx02t13.lab.test default
Wrote /raw/kx02t13.lab.test-default.json
Contacted: kx02t13.lab.test:443 (probe)
[2026-12-29T11:02:12Z] exit=0
[2026-12-29T11:02:12Z] probe kx02t13.lab.test cnsa2
Wrote /raw/kx02t13.lab.test-cnsa2.json
Contacted: kx02t13.lab.test:443 (probe)
[2026-12-29T11:02:13Z] exit=0
[2026-12-29T11:02:13Z] probe rt02.lab.test default
Wrote /raw/rt02.lab.test-default.json
Contacted: rt02.lab.test:443 (probe)
[2026-12-29T11:02:13Z] exit=0
[2026-12-29T11:02:13Z] probe rt02.lab.test cnsa2
Wrote /raw/rt02.lab.test-cnsa2.json
Contacted: rt02.lab.test:443 (probe)
[2026-12-29T11:02:14Z] exit=0
[2026-12-29T11:02:14Z] probe kx03a.lab.test default
Wrote /raw/kx03a.lab.test-default.json
Contacted: kx03a.lab.test:443 (probe)
[2026-12-29T11:02:14Z] exit=0
[2026-12-29T11:02:14Z] probe kx03a.lab.test cnsa2
Wrote /raw/kx03a.lab.test-cnsa2.json
Contacted: kx03a.lab.test:443 (probe)
[2026-12-29T11:02:15Z] exit=0
[2026-12-29T11:02:15Z] probe kx13.lab.test default
Wrote /raw/kx13.lab.test-default.json
Contacted: kx13.lab.test:443 (probe)
[2026-12-29T11:02:15Z] exit=0
[2026-12-29T11:02:15Z] probe kx13.lab.test cnsa2
Wrote /raw/kx13.lab.test-cnsa2.json
Contacted: kx13.lab.test:443 (probe)
[2026-12-29T11:02:16Z] exit=0
[2026-12-29T11:02:16Z] probe kx14.lab.test default
Wrote /raw/kx14.lab.test-default.json
Contacted: kx14.lab.test:443 (probe)
[2026-12-29T11:02:16Z] exit=0
[2026-12-29T11:02:16Z] probe kx14.lab.test cnsa2
Wrote /raw/kx14.lab.test-cnsa2.json
Contacted: kx14.lab.test:443 (probe)
[2026-12-29T11:02:17Z] exit=0
[2026-12-29T11:02:17Z] probe kx15.lab.test default
Wrote /raw/kx15.lab.test-default.json
Contacted: kx15.lab.test:443 (probe)
[2026-12-29T11:02:17Z] exit=0
[2026-12-29T11:02:17Z] probe kx15.lab.test cnsa2
Wrote /raw/kx15.lab.test-cnsa2.json
Contacted: kx15.lab.test:443 (probe)
[2026-12-29T11:02:18Z] exit=0
[2026-12-29T11:02:18Z] probe kx16.lab.test default
Wrote /raw/kx16.lab.test-default.json
Contacted: kx16.lab.test:443 (probe)
[2026-12-29T11:02:18Z] exit=0
[2026-12-29T11:02:18Z] probe kx16.lab.test cnsa2
Wrote /raw/kx16.lab.test-cnsa2.json
Contacted: kx16.lab.test:443 (probe)
[2026-12-29T11:02:19Z] exit=0
[2026-12-29T11:02:19Z] probe kx17.lab.test default
Wrote /raw/kx17.lab.test-default.json
Contacted: kx17.lab.test:443 (probe)
[2026-12-29T11:02:19Z] exit=0
[2026-12-29T11:02:19Z] probe kx17.lab.test cnsa2
Wrote /raw/kx17.lab.test-cnsa2.json
Contacted: kx17.lab.test:443 (probe)
[2026-12-29T11:02:20Z] exit=0
^@33
kx01.lab.test-cnsa2.json       kx14.lab.test-cnsa2.json
kx01.lab.test-default.json     kx14.lab.test-default.json
kx02.lab.test-cnsa2.json       kx15.lab.test-cnsa2.json
kx02.lab.test-default.json     kx15.lab.test-default.json
kx02t13.lab.test-cnsa2.json    kx16.lab.test-cnsa2.json
kx02t13.lab.test-default.json  kx16.lab.test-default.json
kx03.lab.test-cnsa2.json       kx17.lab.test-cnsa2.json
kx03.lab.test-default.json     kx17.lab.test-default.json
kx03a.lab.test-cnsa2.json      pv01.lab.test-cnsa2.json
kx03a.lab.test-default.json    pv01.lab.test-default.json
kx04.lab.test-cnsa2.json       rt01.lab.test-cnsa2.json
kx04.lab.test-default.json     rt01.lab.test-default.json
kx05.lab.test-cnsa2.json       rt02.lab.test-cnsa2.json
kx05.lab.test-default.json     rt02.lab.test-default.json
kx13.lab.test-cnsa2.json       rt03f.lab.test-cnsa2.json
kx13.lab.test-default.json     rt03f.lab.test-default.json
wrote 144 answers for 16 endpoints
/home/ubuntu/selfcheck/selfcheck-v2/summary.md
[2026-12-29T11:02:20Z] selfcheck exit=0
tool {'name': 'pq-doctor', 'version': '0.64.0', 'invocation': 'pq-doctor probe <endpoint>:443 --json --enumerate-groups'}
coverage {'endpoints_run': 16, 'endpoints_total': 16, 'accuracy_cells': 144, 'accuracy_cells_total': 144, 'not_run': [], 'accuracy_rows_supplied': 144}
counts {'strict': {'correct': 144, 'wrong': 0, 'abstained': 0, 'descriptive_only': 0}, 'lenient': {'correct': 144, 'wrong': 0, 'abstained': 0, 'descriptive_only': 0}}
input_sha256 {'answers-v2.json': 'c693fd07fba5627278486c63d28a98a14eb47b4ca157c8bc251678ddc9338a6f'}

Script done on 2026-12-29 11:02:20+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 11:04:44+00:00 [COMMAND="bash /home/ubuntu/phase0.sh" <not executed on terminal>]
[2026-12-29T11:04:44Z] Phase 0 source re-read on the fresh VM (Steps 1-4): public issues and vendor docs, read-only
[2026-12-29T11:04:44Z] GitHub amazonlinux/amazon-linux-2023 issue 1169
title: Question: ML-KEM key exchange not enabled by default in AL2023 crypto policy
state: closed
created_at: 2026-12-09T07:05:34Z
html_url: https://github.com/amazonlinux/amazon-linux-2023/issues/1169
comments: 2
author: moncef00327-cloud created_at: 2026-12-09T11:28:07Z
OpenSSL 3.5 ships ML-KEM natively, so X25519MLKEM768 is available as a group without the oqs-provider; older 3.x builds need the provider or an upgrade.

Step-by-step guide: [https://ather-quantum.com/guides/enable-x25519mlkem768-nginx](https://ather-quantum.com/guides/enable-x25519mlkem768-nginx?utm_source=email&utm_medium=email&utm_campaign=notification)


To verify from outside (which group the server actually negotiates): [https://ather-quantum.com/?domain=yourdomain](https://ather-quantum.com/?domain=yourdomain&utm_source=email&utm_medium=email&utm_campaign=notification)

(Disclosure: I run that scanner; the guide and the check are free.)
author: szarkos created_at: 2026-12-09T17:13:10Z
This is intentional, please see the AL2023 documentation on how to enable PQ globally, it is very easy: https://docs.aws.amazon.com/linux/al2023/ug/crypto-policies-pq.html

We may consider updating the default AL2023 posture in the future. Our latest version - Amazon Linux 2027 (Preview) - enables PQ by default.
[2026-12-29T11:04:45Z] AWS AL2023 crypto policies PQ documentation
http_code=200
post-quantum:  Enable Post-Quantum Cryptography (PQC) on AL2023 - Amazon Linux 2023 View a markdown version of this page Enable Post-Quantum Cryptography (PQC) on AL2023 - Amazon Linux 2023 Documentation Amazon Linux User Guide Enable Post-Quantum Cryptography (PQC) on AL2023 The system-wide cryptographic policies on AL2023 now supports post-quantum cryptography (PQC) via a new PQ subpolicy. After applying the PQ subpo
ML-KEM: 2023 now supports post-quantum cryptography (PQC) via a new PQ subpolicy. After applying the PQ subpolicy, hybrid post-quantum key exchange using the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM) and post-quantum digital signatures using the Module-Lattice-Based Digital Signature Standard (ML-DSA) will be enabled in the LEGACY, DEFAULT, FUTURE, or FIPS cryptographic policies. AL2023 includes the following updated libraries with PQC support: OpenSSL 3.5 added support for the ML-KEM hybrid key exchange algorithm, and ML-DSA (ML-DSA-44, ML-DSA-65, and ML-DSA-87) and SLH-DSA signature
default: ing the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM) and post-quantum digital signatures using the Module-Lattice-Based Digital Signature Standard (ML-DSA) will be enabled in the LEGACY, DEFAULT, FUTURE, or FIPS cryptographic policies. AL2023 includes the following updated libraries with PQC support: OpenSSL 3.5 added support for the ML-KEM hybrid key exchange algorithm, and ML-DSA (ML-DSA-44, ML-DSA-65, and ML-DSA-87) and SLH-DSA signature algorithms. GnuTLS 3.8.10 supports ML-KEM hybrid key exchange algorithms and ML-DSA-44, ML-DSA-65, and ML-DSA-87 signature algorithms for TLS
[2026-12-29T11:04:45Z] GitLab redhat-crypto/fedora-crypto-policies work item 66
http_code=200
title: Question about ML-KEM key exchange in the EL9 DEFAULT crypto policy (#66) · Issues · redhat-crypto / fedora-crypto-policies · GitLab
Closed 0
closed 0
state 14
work-item-state 0
api_http_code=200
{"id":214019382,"iid":66,"project_id":2738229,"title":"Question about ML-KEM key exchange in the EL9 DEFAULT crypto policy","description":"Hello crypto-policies maintainers,\n\nI'm a student working on a small research project on how Linux distributions enable post-quantum key exchange by default. I came across something in EL9 and wanted to check with you before I write about it, in case I've misunderstood something.\n\nWhat I noticed: on the RHEL UBI 9, AlmaLinux 9, Rocky Linux 9, Oracle Linux 9 and CentOS Stream 9 images (all updates as of 8 December 2026), OpenSSH is 9.9p1 and OpenSSL is 3.5.x, so both seem to support the hybrid ML-KEM key exchanges. But with the DEFAULT policy, a default sshd and a default TLS handshake both ended up using classical key exchange in my tests, and it looks like the DEFAULT policy files leave mlkem768x25519-sha256 and X25519MLKEM768 out. The EL10 images I tested did use ML-KEM by default. I saw the same on Amazon Linux 2023.\n\nHow I tested: I started each image in a container, ran sshd -T and ssh -G, then made a default connection with the image's own client and server and recorded what was negotiated.\n\nI'm not reporting a security problem; no
[2026-12-29T11:04:46Z] Phase 0 source re-read complete

Script done on 2026-12-29 11:04:46+00:00 [COMMAND_EXIT_CODE="0"]
Script started on 2026-12-29 11:05:58+00:00 [COMMAND="bash /home/ubuntu/phase8.sh" <not executed on terminal>]
[2026-12-29T11:05:58Z] Phase 8 link and contact checks (read-only)
200 https://postquantumindex.org/reports/default-crypto-policy-blocks-mlkem/
200 https://postquantumindex.org/reports/pqc-tls-lab-selfcheck/
200 https://github.com/securagenai/pqc-tls-benchmark-dataset
200 https://arxiv.org/abs/2612.05462
200 https://doi.org/10.5281/zenodo.24372079
200 https://github.com/amazonlinux/amazon-linux-2023/issues/1169
200 https://docs.aws.amazon.com/linux/al2023/ug/crypto-policies-pq.html
200 https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/work_items/66
[2026-12-29T11:06:05Z] GitLab work item 66 public API state
iid: 66
title: Question about ML-KEM key exchange in the EL9 DEFAULT crypto policy
state: closed
user_notes_count: 1
closed_at: 2026-12-09T12:57:37.808Z
closed_by: t184256
[2026-12-29T11:06:05Z] paper PDF contact check
^@Syntax Warning: Mismatch between font type and embedded font file
8:research@securagen.ai
[2026-12-29T11:06:15Z] Phase 8 link and contact checks complete

Script done on 2026-12-29 11:06:15+00:00 [COMMAND_EXIT_CODE="0"]
```

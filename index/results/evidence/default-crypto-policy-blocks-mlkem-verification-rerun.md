# Second agent reread and rerun on a second VM for Steps 10-23 (2026-12-29)

A second fresh-context agent read only the raw command transcript above and wrote a self-contained replay script for the CentOS Stream 9 default-policy and `DEFAULT:PQ` fix demonstration (Steps 10-23). The script was not taken from any earlier phase script.

- Reviewer output: `/tmp/phase9-reread.sh`, SHA-256 `685952c4122a79ed42be786b757be6a251fa73300b9273e514ac418664681bae`.
- Executed on a second fresh Ubuntu 24.04.5 AWS EC2 VM `i-0d9d1789ea3300b9e` (us-east-1), Docker 29.1.3, isolated network `pq9-replay`.
- Result: **38 PASS, 0 FAIL, OVERALL PASS**. Client and server image digests matched the main transcript (`debian:13` `sha256:db311a…`; CentOS Stream 9 `sha256:b33c020…`), OpenSSL was 3.5.10 on both sides, `DEFAULT` negotiated X25519 and refused X25519MLKEM768-only with TLS alert 40, combined offer chose X25519, `DEFAULT:PQ` negotiated X25519MLKEM768 for both default and restricted clients, and reverting to `DEFAULT` restored X25519.
- The replay script emitted one shell warning while stopping `s_server` (`return: can only return from a function or sourced script`), because the stop helper used `return` in an `sh -c` snippet. The kill itself succeeded; each restarted server log was checked for `ACCEPT` and no `Address already in use`, and all handshake assertions passed.

```text
Script started on 2026-12-29 11:09:57+00:00 [COMMAND="bash /home/ubuntu/phase9-reread.sh" <not executed on terminal>]
=== pq9-replay: fresh isolated CentOS Stream 9 DEFAULT / DEFAULT:PQ replay ===
Network: pq9-replay
Client container:  pq9-replay-client-20261229110957-2640 (debian:13)
Server container:  pq9-replay-server-20261229110957-2640 (quay.io/centos/centos:stream9)

13: Pulling from library/debian

Digest: sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
Status: Downloaded newer image for debian:13
docker.io/library/debian:13
stream9: Pulling from centos/centos

Digest: sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9
Status: Downloaded newer image for quay.io/centos/centos:stream9
quay.io/centos/centos:stream9
=== Installing OpenSSL CLI in Debian 13 client ===
Hit:1 http://deb.debian.org/debian trixie InRelease
Get:2 http://deb.debian.org/debian trixie-updates InRelease [47.3 kB]
Get:3 http://deb.debian.org/debian-security trixie-security InRelease [43.4 kB]
Get:4 http://deb.debian.org/debian trixie/main amd64 Packages [9679 kB]
Get:5 http://deb.debian.org/debian trixie-updates/main amd64 Packages [1108 B]
Get:6 http://deb.debian.org/debian-security trixie-security/main amd64 Packages [328 kB]
Fetched 10.1 MB in 1s (8909 kB/s)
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
Fetched 1524 kB in 0s (55.4 MB/s)
Selecting previously unselected package openssl.
Preparing to unpack .../openssl_3.5.10-1~deb13u1_amd64.deb ...
Unpacking openssl (3.5.10-1~deb13u1) ...
Setting up openssl (3.5.10-1~deb13u1) ...

=== Recorded environment ===
Client image digest:  debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
Server image digest:  quay.io/centos/centos@sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9
Client OS: Debian GNU/Linux 13 (trixie) (ID=debian VERSION_ID=13)
Server OS: CentOS Stream 9 (ID=centos VERSION_ID=9)
Client OpenSSL: OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
Server OpenSSL: OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
Client policy: update-crypto-policies not installed
Client group list: no OS crypto-policy group list
Server initial policy: DEFAULT
Server initial group list: Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
Server OpenSSL KEM algorithms (ML-KEM lines):
    { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
    { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
    { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
    X25519MLKEM768 @ default
    X448MLKEM1024 @ default
    SecP256r1MLKEM768 @ default
    SecP384r1MLKEM1024 @ default
Server X25519MLKEM768 present in OpenSSL KEM list: yes
Server X25519MLKEM768 present in initial policy Groups: no

=== Assertions: recorded environment and initial DEFAULT policy ===
PASS: client image digest recorded (debian@sha256:...)
PASS: server image digest recorded (quay.io/centos/centos@sha256:...)
PASS: client OS is Debian 13
PASS: server OS is CentOS Stream 9
PASS: client OpenSSL is 3.5.x
PASS: server OpenSSL is 3.5.x
PASS: server OpenSSL lists X25519MLKEM768 even under DEFAULT policy
PASS: initial policy is DEFAULT
PASS: initial DEFAULT group list matches transcript
PASS: initial DEFAULT group list does not list X25519MLKEM768

=== Initial DEFAULT: start s_server and test clients ===
PASS: initial s_server started cleanly on TLS 8443 (log ACCEPT)
PASS: initial s_server log contains ACCEPT
PASS: initial s_server log has no bind failure
Initial DEFAULT default-client summary:
  Peer Temp Key: X25519, 253 bits
  New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Initial DEFAULT restricted-client summary:
  8077B919C8750000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:918:SSL alert number 40
  no peer certificate available
  Negotiated TLS1.3 group: <NULL>
  New, (NONE), Cipher is (NONE)
Initial DEFAULT combined-client summary:
  Peer Temp Key: X25519, 253 bits
  New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

PASS: DEFAULT: default s_client handshake succeeds
PASS: DEFAULT: default s_client negotiates X25519 (not PQ)
PASS: DEFAULT: X25519MLKEM768-only s_client fails handshake
PASS: DEFAULT: X25519MLKEM768:X25519 s_client handshake succeeds
PASS: DEFAULT: X25519MLKEM768:X25519 falls back to X25519

=== Applying DEFAULT:PQ and restarting s_server ===
  Setting system policy to DEFAULT:PQ
  Note: System-wide crypto policies are applied on application start-up.
  It is recommended to restart the system for the change of policies
  to fully take place.
PASS: update-crypto-policies --set DEFAULT:PQ reports setting system policy
Server DEFAULT:PQ policy: DEFAULT:PQ
Server DEFAULT:PQ group list: Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
PASS: policy after --set DEFAULT:PQ shows DEFAULT:PQ
PASS: DEFAULT:PQ group list matches transcript
PASS: DEFAULT:PQ group list lists *?X25519MLKEM768
  killing 83 openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/pq9-replay.crt -key /tmp/pq9-replay.key
  sh: line 45: return: can only `return' from a function or sourced script
PASS: DEFAULT:PQ s_server restarted cleanly on TLS 8443 (log ACCEPT)
PASS: DEFAULT:PQ s_server log contains ACCEPT
PASS: DEFAULT:PQ s_server log has no bind failure
DEFAULT:PQ default-client summary:
  Negotiated TLS1.3 group: X25519MLKEM768
  New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
DEFAULT:PQ restricted-client summary:
  Negotiated TLS1.3 group: X25519MLKEM768
  New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

PASS: DEFAULT:PQ: default s_client handshake succeeds
PASS: DEFAULT:PQ: default s_client negotiates X25519MLKEM768
PASS: DEFAULT:PQ: X25519MLKEM768-only s_client handshake succeeds
PASS: DEFAULT:PQ: X25519MLKEM768-only s_client negotiates X25519MLKEM768

=== Reverting to DEFAULT and restarting s_server ===
  Setting system policy to DEFAULT
  Note: System-wide crypto policies are applied on application start-up.
  It is recommended to restart the system for the change of policies
  to fully take place.
PASS: update-crypto-policies --set DEFAULT reports setting system policy
Reverted policy: DEFAULT
Reverted group list: Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
PASS: reverted policy shows DEFAULT
PASS: reverted DEFAULT group list matches transcript
PASS: reverted DEFAULT group list does not list X25519MLKEM768
  killing 152 openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/pq9-replay.crt -key /tmp/pq9-replay.key
  sh: line 45: return: can only `return' from a function or sourced script
PASS: reverted DEFAULT s_server restarted cleanly on TLS 8443 (log ACCEPT)
PASS: reverted DEFAULT s_server log contains ACCEPT
PASS: reverted DEFAULT s_server log has no bind failure
Reverted DEFAULT default-client summary:
  Peer Temp Key: X25519, 253 bits
  New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

PASS: reverted DEFAULT: default s_client handshake succeeds
PASS: reverted DEFAULT: default s_client negotiates X25519 again (not PQ)

=== Results ===
Passed: 38
Failed: 0
OVERALL: PASS

=== Cleanup ===
Cleanup complete (client=pq9-replay-client-20261229110957-2640, server=pq9-replay-server-20261229110957-2640, network=pq9-replay).

Script done on 2026-12-29 11:10:15+00:00 [COMMAND_EXIT_CODE="0"]

```

## Replay script used by the fresh-context reviewer

```bash
#!/usr/bin/env bash
# Independent replay of Steps 10-23 from /tmp/pq-transcript-final-raw.log:
# CentOS Stream 9 DEFAULT crypto policy vs DEFAULT:PQ, using OpenSSL s_server/s_client.
set -uo pipefail

NETWORK="pq9-replay"
SUFFIX="$(date +%Y%m%d%H%M%S)-$$"
CLIENT="pq9-replay-client-${SUFFIX}"
SERVER="pq9-replay-server-${SUFFIX}"
CLIENT_IMAGE="debian:13"
SERVER_IMAGE="quay.io/centos/centos:stream9"

EXPECTED_DEFAULT_GROUPS='Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192'
EXPECTED_PQ_GROUPS='Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192'

CREATED_NETWORK=0
CREATED_CLIENT=0
CREATED_SERVER=0
PASSES=0
FAILURES=0

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  echo
  echo "=== Cleanup ==="
  if [ "$CREATED_CLIENT" -eq 1 ]; then
    docker rm -f "$CLIENT" >/dev/null 2>&1 || true
  fi
  if [ "$CREATED_SERVER" -eq 1 ]; then
    docker rm -f "$SERVER" >/dev/null 2>&1 || true
  fi
  if [ "$CREATED_NETWORK" -eq 1 ]; then
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
  fi
  echo "Cleanup complete (client=$CLIENT, server=$SERVER, network=$NETWORK)."
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

die() {
  echo "ERROR: $*" >&2
  exit 1
}

report() {
  local ok="$1" desc="$2"
  if [ "$ok" -eq 1 ]; then
    echo "PASS: $desc"
    PASSES=$((PASSES + 1))
  else
    echo "FAIL: $desc"
    FAILURES=$((FAILURES + 1))
  fi
}

assert_eq() {
  local desc="$1" expected="$2" actual="$3" ok=0
  if [ "$expected" = "$actual" ]; then ok=1; fi
  report "$ok" "$desc"
  if [ "$ok" -eq 0 ]; then
    echo "  expected: [$expected]"
    echo "  actual:   [$actual]"
  fi
}

assert_contains() {
  local desc="$1" needle="$2" haystack="$3" ok=0
  if printf '%s\n' "$haystack" | grep -Fq -- "$needle"; then ok=1; fi
  report "$ok" "$desc"
  if [ "$ok" -eq 0 ]; then
    echo "  missing substring: [$needle]"
  fi
}

assert_not_contains() {
  local desc="$1" needle="$2" haystack="$3" ok=0
  if ! printf '%s\n' "$haystack" | grep -Fq -- "$needle"; then ok=1; fi
  report "$ok" "$desc"
  if [ "$ok" -eq 0 ]; then
    echo "  unexpected substring present: [$needle]"
  fi
}

assert_match_regex() {
  local desc="$1" regex="$2" haystack="$3" ok=0
  if printf '%s\n' "$haystack" | grep -Eq -- "$regex"; then ok=1; fi
  report "$ok" "$desc"
  if [ "$ok" -eq 0 ]; then
    echo "  did not match regex: [$regex]"
  fi
}

assert_handshake_ok() {
  local desc="$1" out="$2" ok=0
  if printf '%s\n' "$out" | grep -Eq 'New, TLSv1\.3, Cipher is TLS_'; then ok=1; fi
  report "$ok" "$desc"
  if [ "$ok" -eq 0 ]; then
    echo "  handshake output summary:"
    printf '%s\n' "$out" | grep -E 'CONNECTED|handshake failure|Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|no peer certificate' | sed 's/^/    /' || true
  fi
}

assert_handshake_failed() {
  local desc="$1" out="$2" ok=0
  if printf '%s\n' "$out" | grep -Fq 'handshake failure' \
     && printf '%s\n' "$out" | grep -Fq 'Negotiated TLS1.3 group: <NULL>' \
     && ! printf '%s\n' "$out" | grep -Fq 'Cipher is TLS_'; then
    ok=1
  fi
  report "$ok" "$desc"
  if [ "$ok" -eq 0 ]; then
    echo "  handshake output summary:"
    printf '%s\n' "$out" | grep -E 'CONNECTED|handshake failure|Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|no peer certificate' | sed 's/^/    /' || true
  fi
}

assert_negotiated_pq() {
  local desc="$1" out="$2" ok=0
  if printf '%s\n' "$out" | grep -Fq 'Negotiated TLS1.3 group: X25519MLKEM768'; then ok=1; fi
  report "$ok" "$desc"
  if [ "$ok" -eq 0 ]; then
    echo "  handshake output summary:"
    printf '%s\n' "$out" | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|handshake failure' | sed 's/^/    /' || true
  fi
}

assert_negotiated_x25519() {
  local desc="$1" out="$2" ok=0
  if { printf '%s\n' "$out" | grep -Fq 'Peer Temp Key: X25519, 253 bits' \
       || printf '%s\n' "$out" | grep -Eq '^Negotiated TLS1\.3 group: X25519$'; } \
     && ! printf '%s\n' "$out" | grep -Fq 'Negotiated TLS1.3 group: X25519MLKEM768'; then
    ok=1
  fi
  report "$ok" "$desc"
  if [ "$ok" -eq 0 ]; then
    echo "  handshake output summary:"
    printf '%s\n' "$out" | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|handshake failure' | sed 's/^/    /' || true
  fi
}

wait_server_ready() {
  local i
  for ((i = 0; i < 50; i++)); do
    if docker exec "$SERVER" sh -c 'grep -q "^ACCEPT" /tmp/pq9-s_server.log 2>/dev/null' >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

start_server() {
  docker exec "$SERVER" sh -c 'rm -f /tmp/pq9-s_server.log /tmp/pq9-s_server.pid' >/dev/null 2>&1 || return 1
  docker exec -d "$SERVER" sh -c 'echo $$ > /tmp/pq9-s_server.pid; exec openssl s_server -accept 8443 -tls1_3 -www -cert /tmp/pq9-replay.crt -key /tmp/pq9-replay.key >/tmp/pq9-s_server.log 2>&1' || return 1
  wait_server_ready
}

stop_server() {
  docker exec "$SERVER" sh -c '
    kill_pid() {
      pid="$1"
      [ -n "$pid" ] || return 0
      [ -d "/proc/$pid" ] || return 0
      comm=$(cat "/proc/$pid/comm" 2>/dev/null) || return 0
      [ "$comm" = "openssl" ] || return 0
      cmd=$(tr "\0" " " < "/proc/$pid/cmdline" 2>/dev/null) || return 0
      case "$cmd" in
        *"-accept 8443"*)
          echo "killing $pid $cmd"
          kill "$pid" 2>/dev/null || true
          ;;
      esac
    }

    if [ -r /tmp/pq9-s_server.pid ]; then
      kill_pid "$(cat /tmp/pq9-s_server.pid 2>/dev/null)"
    fi

    for d in /proc/[0-9]*; do
      [ -r "$d/comm" ] || continue
      [ "$(cat "$d/comm" 2>/dev/null)" = "openssl" ] || continue
      cmd=$(tr "\0" " " < "$d/cmdline" 2>/dev/null) || continue
      case "$cmd" in
        *"-accept 8443"*)
          pid=${d#/proc/}
          echo "killing $pid $cmd"
          kill "$pid" 2>/dev/null || true
          ;;
      esac
    done

    i=0
    while [ "$i" -lt 50 ]; do
      alive=0
      for d in /proc/[0-9]*; do
        [ -r "$d/comm" ] || continue
        [ "$(cat "$d/comm" 2>/dev/null)" = "openssl" ] || continue
        cmd=$(tr "\0" " " < "$d/cmdline" 2>/dev/null) || continue
        case "$cmd" in
          *"-accept 8443"*) alive=1 ;;
        esac
      done
      [ "$alive" -eq 0 ] && return 0
      sleep 0.1
      i=$((i + 1))
    done

    for d in /proc/[0-9]*; do
      [ -r "$d/comm" ] || continue
      [ "$(cat "$d/comm" 2>/dev/null)" = "openssl" ] || continue
      cmd=$(tr "\0" " " < "$d/cmdline" 2>/dev/null) || continue
      case "$cmd" in
        *"-accept 8443"*)
          pid=${d#/proc/}
          echo "killing -9 $pid $cmd"
          kill -9 "$pid" 2>/dev/null || true
          ;;
      esac
    done
    sleep 0.2
    return 0
  '
}

run_sclient() {
  timeout 20s docker exec "$CLIENT" openssl s_client -connect "${SERVER}:8443" -tls1_3 "$@" < /dev/null 2>&1 || true
}

get_policy() {
  docker exec "$SERVER" update-crypto-policies --show 2>&1 || true
}

get_groups() {
  docker exec "$SERVER" sh -c 'grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config' 2>&1 || true
}

get_kem_list() {
  docker exec "$SERVER" sh -c 'openssl list -kem-algorithms' 2>&1 || true
}

server_log_summary() {
  docker exec "$SERVER" sh -c 'cat /tmp/pq9-s_server.log' 2>&1 || true
}

echo "=== pq9-replay: fresh isolated CentOS Stream 9 DEFAULT / DEFAULT:PQ replay ==="
echo "Network: $NETWORK"
echo "Client container:  $CLIENT ($CLIENT_IMAGE)"
echo "Server container:  $SERVER ($SERVER_IMAGE)"
echo

docker pull "$CLIENT_IMAGE" || die "failed to pull $CLIENT_IMAGE"
docker pull "$SERVER_IMAGE" || die "failed to pull $SERVER_IMAGE"

if docker network inspect "$NETWORK" >/dev/null 2>&1; then
  die "Docker network '$NETWORK' already exists; refusing to reuse it"
fi
docker network create "$NETWORK" >/dev/null || die "failed to create network $NETWORK"
CREATED_NETWORK=1

docker run -d --name "$CLIENT" --network "$NETWORK" "$CLIENT_IMAGE" sleep infinity >/dev/null || die "failed to start client container"
CREATED_CLIENT=1
docker run -d --name "$SERVER" --network "$NETWORK" "$SERVER_IMAGE" sleep infinity >/dev/null || die "failed to start server container"
CREATED_SERVER=1

echo "=== Installing OpenSSL CLI in Debian 13 client ==="
docker exec "$CLIENT" sh -c 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y openssl' || die "failed to install openssl in client"

echo
echo "=== Recorded environment ==="
client_digest=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$CLIENT_IMAGE" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//')
server_digest=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$SERVER_IMAGE" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//')
client_os=$(docker exec "$CLIENT" cat /etc/os-release 2>&1 || true)
server_os=$(docker exec "$SERVER" cat /etc/os-release 2>&1 || true)
client_openssl=$(docker exec "$CLIENT" openssl version 2>&1 || true)
server_openssl=$(docker exec "$SERVER" openssl version 2>&1 || true)
client_os_id=$(docker exec "$CLIENT" sh -c '. /etc/os-release; printf "%s" "$ID"' 2>/dev/null || true)
client_os_version_id=$(docker exec "$CLIENT" sh -c '. /etc/os-release; printf "%s" "$VERSION_ID"' 2>/dev/null || true)
client_os_pretty=$(docker exec "$CLIENT" sh -c '. /etc/os-release; printf "%s" "$PRETTY_NAME"' 2>/dev/null || true)
server_os_id=$(docker exec "$SERVER" sh -c '. /etc/os-release; printf "%s" "$ID"' 2>/dev/null || true)
server_os_version_id=$(docker exec "$SERVER" sh -c '. /etc/os-release; printf "%s" "$VERSION_ID"' 2>/dev/null || true)
server_os_pretty=$(docker exec "$SERVER" sh -c '. /etc/os-release; printf "%s" "$PRETTY_NAME"' 2>/dev/null || true)
client_policy=$(docker exec "$CLIENT" sh -c 'if command -v update-crypto-policies >/dev/null 2>&1; then update-crypto-policies --show; else echo "update-crypto-policies not installed"; fi' 2>&1 || true)
client_groups=$(docker exec "$CLIENT" sh -c 'if [ -r /etc/crypto-policies/back-ends/opensslcnf.config ]; then grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config; else echo "no OS crypto-policy group list"; fi' 2>&1 || true)
server_policy_initial=$(get_policy)
server_groups_initial=$(get_groups)
server_kem_initial=$(get_kem_list)

echo "Client image digest:  $client_digest"
echo "Server image digest:  $server_digest"
echo "Client OS: $client_os_pretty (ID=$client_os_id VERSION_ID=$client_os_version_id)"
echo "Server OS: $server_os_pretty (ID=$server_os_id VERSION_ID=$server_os_version_id)"
echo "Client OpenSSL: $client_openssl"
echo "Server OpenSSL: $server_openssl"
echo "Client policy: $client_policy"
echo "Client group list: $client_groups"
echo "Server initial policy: $server_policy_initial"
echo "Server initial group list: $server_groups_initial"
echo "Server OpenSSL KEM algorithms (ML-KEM lines):"
printf '%s\n' "$server_kem_initial" | grep -Ei 'mlkem|ml-kem' | sed 's/^/  /' || true
if printf '%s\n' "$server_kem_initial" | grep -Eq '^[[:space:]]*X25519MLKEM768[[:space:]]'; then
  echo "Server X25519MLKEM768 present in OpenSSL KEM list: yes"
else
  echo "Server X25519MLKEM768 present in OpenSSL KEM list: no"
fi
if printf '%s\n' "$server_groups_initial" | grep -Fq 'X25519MLKEM768'; then
  echo "Server X25519MLKEM768 present in initial policy Groups: yes"
else
  echo "Server X25519MLKEM768 present in initial policy Groups: no"
fi
echo

echo "=== Assertions: recorded environment and initial DEFAULT policy ==="
assert_match_regex "client image digest recorded (debian@sha256:...)" 'debian@sha256:[0-9a-f]{64}' "$client_digest"
assert_match_regex "server image digest recorded (quay.io/centos/centos@sha256:...)" 'quay\.io/centos/centos@sha256:[0-9a-f]{64}' "$server_digest"
assert_eq "client OS is Debian 13" "debian:13" "${client_os_id}:${client_os_version_id}"
assert_eq "server OS is CentOS Stream 9" "centos:9" "${server_os_id}:${server_os_version_id}"
assert_match_regex "client OpenSSL is 3.5.x" '^OpenSSL 3\.5\.' "$client_openssl"
assert_match_regex "server OpenSSL is 3.5.x" '^OpenSSL 3\.5\.' "$server_openssl"
assert_match_regex "server OpenSSL lists X25519MLKEM768 even under DEFAULT policy" '^[[:space:]]*X25519MLKEM768[[:space:]]' "$server_kem_initial"
assert_eq "initial policy is DEFAULT" "DEFAULT" "$server_policy_initial"
assert_eq "initial DEFAULT group list matches transcript" "$EXPECTED_DEFAULT_GROUPS" "$server_groups_initial"
assert_not_contains "initial DEFAULT group list does not list X25519MLKEM768" "X25519MLKEM768" "$server_groups_initial"
echo

docker exec "$SERVER" openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=pq9-replay -keyout /tmp/pq9-replay.key -out /tmp/pq9-replay.crt >/dev/null 2>&1 || die "failed to generate server certificate"

echo "=== Initial DEFAULT: start s_server and test clients ==="
stop_server >/dev/null 2>&1 || true
initial_start_ok=0
if start_server; then initial_start_ok=1; fi
initial_log=$(server_log_summary)
assert_eq "initial s_server started cleanly on TLS 8443 (log ACCEPT)" "1" "$initial_start_ok"
if [ "$initial_start_ok" -eq 1 ]; then
  assert_contains "initial s_server log contains ACCEPT" "ACCEPT" "$initial_log"
fi
assert_not_contains "initial s_server log has no bind failure" "Address already in use" "$initial_log"

default_initial=$(run_sclient)
restricted_initial=$(run_sclient -groups X25519MLKEM768)
combined_initial=$(run_sclient -groups X25519MLKEM768:X25519)

echo "Initial DEFAULT default-client summary:"
printf '%s\n' "$default_initial" | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|handshake failure' | sed 's/^/  /' || true
echo "Initial DEFAULT restricted-client summary:"
printf '%s\n' "$restricted_initial" | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|handshake failure|no peer certificate' | sed 's/^/  /' || true
echo "Initial DEFAULT combined-client summary:"
printf '%s\n' "$combined_initial" | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|handshake failure' | sed 's/^/  /' || true
echo

assert_handshake_ok "DEFAULT: default s_client handshake succeeds" "$default_initial"
assert_negotiated_x25519 "DEFAULT: default s_client negotiates X25519 (not PQ)" "$default_initial"
assert_handshake_failed "DEFAULT: X25519MLKEM768-only s_client fails handshake" "$restricted_initial"
assert_handshake_ok "DEFAULT: X25519MLKEM768:X25519 s_client handshake succeeds" "$combined_initial"
assert_negotiated_x25519 "DEFAULT: X25519MLKEM768:X25519 falls back to X25519" "$combined_initial"
echo

echo "=== Applying DEFAULT:PQ and restarting s_server ==="
set_pq_out=$(docker exec "$SERVER" update-crypto-policies --set DEFAULT:PQ 2>&1 || true)
printf '%s\n' "$set_pq_out" | sed 's/^/  /'
assert_contains "update-crypto-policies --set DEFAULT:PQ reports setting system policy" "Setting system policy to DEFAULT:PQ" "$set_pq_out"
server_policy_pq=$(get_policy)
server_groups_pq=$(get_groups)
echo "Server DEFAULT:PQ policy: $server_policy_pq"
echo "Server DEFAULT:PQ group list: $server_groups_pq"
assert_eq "policy after --set DEFAULT:PQ shows DEFAULT:PQ" "DEFAULT:PQ" "$server_policy_pq"
assert_eq "DEFAULT:PQ group list matches transcript" "$EXPECTED_PQ_GROUPS" "$server_groups_pq"
assert_contains "DEFAULT:PQ group list lists *?X25519MLKEM768" "*?X25519MLKEM768" "$server_groups_pq"

stop_pq_out=$(stop_server 2>&1 || true)
printf '%s\n' "$stop_pq_out" | sed 's/^/  /'
pq_start_ok=0
if start_server; then pq_start_ok=1; fi
pq_log=$(server_log_summary)
assert_eq "DEFAULT:PQ s_server restarted cleanly on TLS 8443 (log ACCEPT)" "1" "$pq_start_ok"
if [ "$pq_start_ok" -eq 1 ]; then
  assert_contains "DEFAULT:PQ s_server log contains ACCEPT" "ACCEPT" "$pq_log"
fi
assert_not_contains "DEFAULT:PQ s_server log has no bind failure" "Address already in use" "$pq_log"

default_pq=$(run_sclient)
restricted_pq=$(run_sclient -groups X25519MLKEM768)

echo "DEFAULT:PQ default-client summary:"
printf '%s\n' "$default_pq" | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|handshake failure' | sed 's/^/  /' || true
echo "DEFAULT:PQ restricted-client summary:"
printf '%s\n' "$restricted_pq" | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|handshake failure' | sed 's/^/  /' || true
echo

assert_handshake_ok "DEFAULT:PQ: default s_client handshake succeeds" "$default_pq"
assert_negotiated_pq "DEFAULT:PQ: default s_client negotiates X25519MLKEM768" "$default_pq"
assert_handshake_ok "DEFAULT:PQ: X25519MLKEM768-only s_client handshake succeeds" "$restricted_pq"
assert_negotiated_pq "DEFAULT:PQ: X25519MLKEM768-only s_client negotiates X25519MLKEM768" "$restricted_pq"
echo

echo "=== Reverting to DEFAULT and restarting s_server ==="
set_default_out=$(docker exec "$SERVER" update-crypto-policies --set DEFAULT 2>&1 || true)
printf '%s\n' "$set_default_out" | sed 's/^/  /'
assert_contains "update-crypto-policies --set DEFAULT reports setting system policy" "Setting system policy to DEFAULT" "$set_default_out"
server_policy_reverted=$(get_policy)
server_groups_reverted=$(get_groups)
echo "Reverted policy: $server_policy_reverted"
echo "Reverted group list: $server_groups_reverted"
assert_eq "reverted policy shows DEFAULT" "DEFAULT" "$server_policy_reverted"
assert_eq "reverted DEFAULT group list matches transcript" "$EXPECTED_DEFAULT_GROUPS" "$server_groups_reverted"
assert_not_contains "reverted DEFAULT group list does not list X25519MLKEM768" "X25519MLKEM768" "$server_groups_reverted"

stop_revert_out=$(stop_server 2>&1 || true)
printf '%s\n' "$stop_revert_out" | sed 's/^/  /'
revert_start_ok=0
if start_server; then revert_start_ok=1; fi
revert_log=$(server_log_summary)
assert_eq "reverted DEFAULT s_server restarted cleanly on TLS 8443 (log ACCEPT)" "1" "$revert_start_ok"
if [ "$revert_start_ok" -eq 1 ]; then
  assert_contains "reverted DEFAULT s_server log contains ACCEPT" "ACCEPT" "$revert_log"
fi
assert_not_contains "reverted DEFAULT s_server log has no bind failure" "Address already in use" "$revert_log"

default_reverted=$(run_sclient)
echo "Reverted DEFAULT default-client summary:"
printf '%s\n' "$default_reverted" | grep -E 'Negotiated TLS1\.3 group|Peer Temp Key|Cipher is|handshake failure' | sed 's/^/  /' || true
echo

assert_handshake_ok "reverted DEFAULT: default s_client handshake succeeds" "$default_reverted"
assert_negotiated_x25519 "reverted DEFAULT: default s_client negotiates X25519 again (not PQ)" "$default_reverted"
echo

echo "=== Results ==="
echo "Passed: $PASSES"
echo "Failed: $FAILURES"
if [ "$FAILURES" -ne 0 ]; then
  echo "OVERALL: FAIL"
  exit 1
fi
echo "OVERALL: PASS"
exit 0
```

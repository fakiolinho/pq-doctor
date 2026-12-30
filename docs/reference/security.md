# Security, network and privileges

pq-doctor is built to pass change control in locked-down environments. Its defaults follow least privilege and deny by default, as in the Security pillar of the AWS Well-Architected Framework: with no flags it contacts nothing beyond the machine it runs on, needs no root, opens no port and writes no file (unless you ask for one with `-o`). Everything more is an opt-in, and this page lists exactly what each opt-in reads, which egress rules it needs and which privileges it uses.

pq-doctor sends no telemetry and never checks for updates. Every connection it makes is one this page lists, and every run ends by saying which hosts outside the machine it contacted.

!!! tip "Approve from the real thing"
    Add `--plan` to any command. pq-doctor prints what that command would read, run and connect to (local ports, outbound host, port and protocol) and which privileges it would use, then exits 0 without doing any of it. `--plan --json` prints the same as JSON for a ticket or a policy check.

    ```bash
    pq-doctor scan --plan
    pq-doctor scan --online --plan
    pq-doctor probe --file endpoints.txt --plan
    pq-doctor k8s --plan
    pq-doctor ecs --online --plan
    pq-doctor cloud aws --online --all-regions --plan
    ```

## Defaults

| | Default | Opt in with |
|---|---|---|
| **Network** | Offline. `scan` connects only to this machine's own ports on `127.0.0.1`. The outbound rows (curl, PHP, Node.js, Python, Ruby, HTTPie, wget, Homebrew, git, nvm, PowerShell, gh) are inferred from library versions and say so. | `--online` |
| **Privileges** | An ordinary user. pq-doctor reads what that user can read and ends the scan with one line naming what it couldn't, if anything. | Run as root, or with the Linux capabilities below. Nothing else to set |
| **Ingress** | None. pq-doctor never listens on a port, except `trace-server`, which you start explicitly. | `pq-doctor trace-server` (listens only on its `--listen` address) |
| **Changes** | None. It runs version commands and config dumps, performs handshakes, and sends one `HEAD /` on HTTPS 443 to read appliance headers. `heal` only prints a plan. | `docker` copies a binary into each container and removes it (`docker --no-exec` and `image` don't) |
| **Files written** | None. Results go to stdout. | `-o/--output <file>`: created with mode 0600 on unix |

`--offline` is still accepted so old scripts keep working. It does nothing, because offline is the default.

## The network gate and air-gapped mode

All outside contact goes through one gate in the code (`src/net.rs`): every TCP connection (`tls::connect`, before any name is looked up), every UDP exchange (`net::udp_connect`, the IKE probe, likewise before any lookup) and every program pq-doctor starts to reach the network (the outbound checks' trace requests, `docker pull`). The gate applies one of two policies:

| Policy | Allows |
|---|---|
| **Default** | This machine; the targets you name (`probe`, `--domain`, `k8s`, `swarm`, `nomad`, `ecs` and `mesh` with their APIs and the targets they list, `cloud --probe`, `pcap --probe`, the `push` URL); third parties (the trace endpoint, gh's API hosts, `docker pull`) only with `--online`. `scan`'s local checks can reach nothing but this machine |
| **Air-gapped** | Only loopback and this host's own addresses, as literal IPs or `localhost`, whatever the flags. No name is looked up. `--online` is an error, and a command whose targets are elsewhere stops (exit 1) before any connection |

Air-gapped mode is on when `/etc/pq-doctor/config.toml` (`%ProgramData%\pq-doctor\config.toml` on Windows) says `network = "off"`, when `PQ_DOCTOR_NETWORK=off`, or with `--airgapped`. The config file wins over everything: an administrator sets it, and no flag or variable on the command line turns it off. See [Air-gapped and regulated networks](../guides/air-gapped.md).

### The contact line

The gate records every contact outside this machine it allowed. Every audit run ends with them on stderr, and `--json` reports carry them as `contacted: [{host, port, why}]` (left out when empty):

```
Contacted: nothing outside this machine
Contacted: pq.cloudflareresearch.com:443 (outbound checks), api.github.com:443 (gh API handshake)
```

### The closing line

Without root, `pq-doctor scan` doesn't stop, and it doesn't ask you to re-run with sudo. It checks everything it can and, only if something was unreadable, prints one line at the end, for example:

```
Not readable as this user: nginx config (nginx -T), the owners of 2 listening ports. Run as root, or grant
only CAP_DAC_READ_SEARCH (config files) and CAP_SYS_PTRACE (process-to-port mapping), to include them.
See https://fakiolinho.github.io/pq-doctor/reference/security/
```

The rows themselves say "not readable as this user" where that changed the result. There is no flag to set: what pq-doctor reads depends only on how it runs. As root there is no line. On Linux, pq-doctor reads its own capabilities, so the line names only the ones this process lacks. If it has them and a read still fails (file permissions, SELinux or AppArmor), the line says so. (`--privileged`, briefly a flag in 0.11, was removed in 0.12.)

## What sudo adds, per service

Some services keep the settings that decide their key exchange in files only root can read. Without root, pq-doctor still does the handshake and reports what it negotiated, but it can't see *why*, or the settings that apply to other ports and virtual hosts. Those rows say so, and end with "`sudo pq-doctor scan` reads it and may show more".

| Service | As your user | With `sudo pq-doctor scan` (or the Linux capability) |
|---|---|---|
| **nginx** | The HTTPS handshake on its port, and the row judged by nginx's TLS library | The full config (`nginx -T`, with includes): an `ssl_ecdh_curve` line that pins classical groups, on any server block, not only the one on the probed port. `CAP_DAC_READ_SEARCH` |
| **Apache** | The same as nginx | `SSLOpenSSLConfCmd Curves/Groups` and `SSLProtocol` in the main config and every included file (sites, conf.d). `CAP_DAC_READ_SEARCH` |
| **Asterisk, FreeSWITCH, Kamailio** | One info row saying the config isn't readable | The SIP signalling row (TLS method pinned below 1.3?) and the media row (SRTP or plain RTP), read from `pjsip.conf`, `vars.xml` and SIP profiles, or `kamailio.cfg` and `tls.cfg`. `CAP_DAC_READ_SEARCH` |
| **strongSwan, Libreswan** | The version (`swanctl --version`, `ipsec --version`); an unknown row if the config isn't readable | Each connection's IKE `proposals` / `ike=` from `swanctl.conf`, `ipsec.conf` and their include directories. `CAP_DAC_READ_SEARCH` |
| **WireGuard** | The tools' version; an unknown row if `/etc/wireguard` isn't readable | Which peers set a PresharedKey, from `wg show all preshared-keys` (root: it needs `CAP_NET_ADMIN`) or the wg-quick configs (`CAP_DAC_READ_SEARCH`). Key values are never kept |
| **Listening services** | Your own processes, plus a count of ports it couldn't attribute | Which process owns every listening port, and the TLS library in its binary, for every user's processes. Linux: `CAP_SYS_PTRACE`. macOS: root, because `lsof` lists only your own processes |

Rows that come from a handshake (HTTPS on this box, SSH, PostgreSQL, MySQL, Redis, SMTP and the rest) are the same with or without root: they report what the server actually negotiated.

## Per command

Egress is listed as destination, protocol and port. DNS means lookups through the system resolver (53/udp and 53/tcp to its name servers), only for names, never for IP addresses or `localhost`. Ingress is none for every command except `trace-server`.

| Command or flag | Reads | Egress | Privileges |
|---|---|---|---|
| `scan` (default) | Config files under `--config-root` (crypto policy, Apache, Asterisk, FreeSWITCH, Kamailio), `nginx -T`, version output of installed tools and runtimes, each JDK's `release` and `conf/security/java.security` (or `lib/security/java.security`), each `openssl` binary's `openssl.cnf` and includes (`OPENSSL_CONF`/`OPENSSL_CONF_INCLUDE`), `/proc/net/tcp{,6}` and `/proc/<pid>/…` of listening processes (Linux: `environ` for `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS`, `cmdline`, `cwd` for `@argfiles` and JVM `-D` overrides) or `lsof` and `ps` (macOS), or `Get-NetTCPConnection` and `Get-CimInstance Win32_Process` (Windows), `~/.ssh/*.pub` (never private keys) | **None.** Local only: `127.0.0.1` on the HTTPS and SSH ports (HTTPS 443 also gets one `HEAD /` for appliance headers), UDP `127.0.0.1:443` when a QUIC listener is present, 3389, 5432, 3306, 389, 636, 6380, 6379, 25, 587, 1433, 2484, 26257, 9093, 5671, 4222, 2379 and 8200, each only if open | None. Root or the capabilities below add root-only configs and other users' processes |
| `scan --online` | Also `~/.config/gh/hosts.yml` | `pq.cloudflareresearch.com` TCP 443 (HTTPS GET `/cdn-cgi/trace`, one per installed client); `api.github.com` TCP 443, or your GitHub Enterprise hosts, a TLS handshake only, if `gh` is installed; DNS for those names | As `scan` |
| `scan --trace-url <url>` (or `trace_url` in the config file) | As `scan` | The trace requests go to that URL's host and port instead of Cloudflare's. On this machine (`127.0.0.1`, `localhost`, its own address) it needs no `--online` and works air-gapped; elsewhere it needs `--online` | As `scan` |
| `--airgapped` (any command; also `PQ_DOCTOR_NETWORK=off` or the config file) | As the command | Nothing beyond this machine and no DNS. Commands whose targets are elsewhere stop with exit 1 before any connection | As the command |
| `scan --domain <name>` | As `scan` | `<name>` TCP 443 (TLS handshake, then one `HEAD /` for appliance headers) and TCP 22 (SSH key exchange); DNS | As `scan` |
| `scan` as root (or with the capabilities) | As `scan`, plus root-only configs and other users' processes | As `scan` | Root, or on Linux `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` |
| `heal` | As `scan` (it runs the same audit) | As `scan`, with the same flags | As `scan` |
| `heal --from <file>` | The saved report | None | None |
| `probe <targets>` | `--file` lists | Each target's host, TCP, its port (TLS handshake, SSH key exchange, or the protocol's STARTTLS step first; HTTPS 443 also gets one `HEAD /` for appliance headers), or UDP for `ike://` and `quic://` (QUIC Initial packets); DNS for names | None |
| `probe ike://<host>` (or `<host>:500`) | `--file` lists | The host, **UDP 500** (or the port given; 4500 adds the NAT-T marker): IKE_SA_INIT requests only, at most 4 (a COOKIE retry and one retry with the group the responder asks for), each sent at most twice. Never IKE_AUTH: no SA is set up and the responder's half-open state times out. DNS for names | None |
| `k8s` | The pod's service-account token and CA under `/var/run/secrets/kubernetes.io/serviceaccount` | The Kubernetes API (`$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT`, TCP, HTTPS, certificate verified); each Service port that looks like TLS, SSH or a database (`<svc>.<ns>.svc`, TCP, the Service port; every TCP port with `--all-ports`); each Ingress TLS host TCP 443; each Gateway API HTTPS/TLS/GRPC listener hostname/port (or attached route hostname/Gateway address); cluster DNS | RBAC `list` on `services`, `networking.k8s.io/ingresses` and `gateway.networking.k8s.io` (`gateways`, `httproutes`, `grpcroutes`, `tlsroutes`), `get` on namespace `kube-system` (the report's asset; optional); no root, no capabilities |
| `k8s` with the namespace-scoped manifest | As `k8s`, plus the service account's `namespace` file | As `k8s`, after the cluster-wide list is refused (403): the API lists of one namespace (the pod's, or each `--namespace`), and only its Services, Ingress, Gateway API and Route hosts | RBAC (a Role): `list` on `services`, `networking.k8s.io/ingresses` and Gateway API resources in that namespace only; nothing cluster-scoped |
| `cluster` (`kubectl pq-doctor`) | The kubeconfig, through `kubectl` | The context's Kubernetes API, through `kubectl` with your credentials (refused air-gapped unless the API server is on this machine): it creates a ServiceAccount, a ClusterRole and ClusterRoleBinding (read-only rules) and a Job, reads the Job's pod and logs, and deletes what it created. The probes run in the cluster, as `k8s`; the report lists them as "from the cluster" | Your kubectl user's right to create those objects; nothing on this machine |
| `k8s --services-json/--ingresses-json/--gateways-json` | The JSON files | Only the targets in the files; DNS | None |
| `probe --rate <n>`, `k8s --rate <n>` | As the command | As the command, at most n new TCP connections per second (and at most `--parallel` targets at once) | As the command |
| `k8s` on OpenShift (`deploy/k8s/pq-doctor-openshift.yaml`) | As `k8s` | As `k8s`, plus each Route host with TLS, TCP 443 (the API's `GET /apis/route.openshift.io/v1/routes`) | As `k8s`, plus RBAC `list` on `route.openshift.io/routes`; the pod runs under the `restricted-v2` SCC (no fixed UID, `runAsNonRoot`, capabilities dropped, seccomp `RuntimeDefault`, read-only root filesystem) |
| `k8s --routes-json` | The JSON file | Only the Route hosts in it; DNS | None |
| `k8s --gateways-json/--gateway-routes-json` | The JSON files | Only the Gateway listener hosts in them; DNS | None |
| `swarm` | Nothing | The swarm manager's Docker daemon through the docker CLI (`docker info`, `docker service ls`, `docker service inspect`; air-gapped, a remote daemon is refused); each published TCP port that looks like TLS, SSH or a database (`--all-ports`: every one) on `--swarm-host`, the remote daemon's host or the node's advertised address; DNS for a name | Access to a manager's Docker daemon (the `docker` group or root, or `DOCKER_HOST=ssh://…`); read-only commands |
| `swarm --services-json` | The JSON file | The published ports in it, on `--swarm-host` | None |
| `nomad` | `NOMAD_ADDR`, `NOMAD_TOKEN`, `NOMAD_CACERT`, `NOMAD_CLIENT_CERT`/`NOMAD_CLIENT_KEY` (the files), `NOMAD_TLS_SERVER_NAME`, `NOMAD_NAMESPACE`, `NOMAD_REGION` | The Nomad API (`NOMAD_ADDR`, default `127.0.0.1:4646`): `GET /v1/services` and `GET /v1/service/<name>`, HTTP or HTTPS (certificate verified against the Mozilla roots and `NOMAD_CACERT`; `NOMAD_SKIP_VERIFY` ignored), the token in `X-Nomad-Token`; each registration's address and port that looks like TLS, SSH or a database; DNS for names. A named target: air-gapped, only an API on this machine | A Nomad ACL token with `read-job` in the namespaces listed (none without ACLs); no root |
| `nomad --services-json` | The JSON files | The registrations in them | None |
| `ecs --online` | Nothing itself; the aws CLI reads your AWS credentials and config | **The aws CLI**, run by pq-doctor, calls `ecs.<region>.amazonaws.com` and `elasticloadbalancing.<region>.amazonaws.com` TCP 443 with your credentials (`ecs list-clusters`, `list-services`, `describe-services`; `elbv2 describe-target-groups`, `describe-load-balancers`, `describe-listeners`; read-only). pq-doctor can't gate inside it, so it needs `--online` and is refused air-gapped. Then each HTTPS/TLS listener at the load balancer's DNS name and port (TLS handshake), unless `--no-probe` | AWS credentials allowed those read-only actions; no root |
| `ecs --from-json` | The JSON files | The listeners in them, at the load balancers' DNS names; none with `--no-probe` (works air-gapped) | None |
| `cloud aws --online` | Nothing itself; the aws CLI reads your AWS credentials and config | **The aws CLI**, run by pq-doctor, calls `sts.<home region>.amazonaws.com`, `ec2.<home region>.amazonaws.com` (`--all-regions` only), `cloudfront.amazonaws.com`, and `elasticloadbalancing.`, `apigateway.`, `acm.`, `dynamodb.`, `elasticache.`, `api.ecr.`, `es.`, `efs.`, `kms.`, `rds.` and `redshift.<region>.amazonaws.com` for each region, TCP 443, with your credentials (`sts get-caller-identity`, `ec2 describe-regions`, `cloudfront list-distributions`, `elbv2 describe-load-balancers`, `describe-listeners`, `apigateway get-domain-names`, `acm list-certificates`, `rds describe-db-instances`/`describe-db-clusters`, `dynamodb list-tables`/`describe-table`, `redshift describe-clusters`, `elasticache describe-replication-groups`, `opensearch list-domain-names`/`describe-domains`, `ecr describe-repositories`, `efs describe-file-systems`, `ec2 describe-volumes`/`describe-snapshots --owner-ids self`/`get-ebs-encryption-by-default`, `s3api list-buckets`/`get-bucket-encryption`, `kms list-keys`/`describe-key`/`get-key-rotation-status`; read-only). Needs `--online`, refused air-gapped; the hosts are recorded as contacted (`cloud aws: AWS API, called by the aws CLI`). With `--probe`, the listeners, CloudFront and API host names (TLS handshake) | `elasticloadbalancing:DescribeLoadBalancers`, `DescribeListeners`, `cloudfront:ListDistributions`, `apigateway:GET` on `/domainnames`, `acm:ListCertificates`, `ec2:DescribeRegions`, `rds:DescribeDBInstances`/`DescribeDBClusters`, `dynamodb:ListTables`/`DescribeTable`, `redshift:DescribeClusters`, `elasticache:DescribeReplicationGroups`, `es:ListDomainNames`/`DescribeDomains`, `ecr:DescribeRepositories`, `ec2:DescribeSnapshots`, `elasticfilesystem:DescribeFileSystems`, `ec2:DescribeVolumes`/`GetEbsEncryptionByDefault`, `s3:ListAllMyBuckets`/`GetEncryptionConfiguration`, `kms:ListKeys`/`DescribeKey`/`GetKeyRotationStatus` ([IAM policy](../guides/cloud.md#aws)); no root |
| `cloud gcp --online` | `gcloud config get-value project` (local) unless `--project`; gcloud reads your credentials | **gcloud**, run by pq-doctor, calls `compute.googleapis.com`, `certificatemanager.googleapis.com`, `storage.googleapis.com`, `sqladmin.googleapis.com`, `cloudkms.googleapis.com`, `bigquery.googleapis.com`, `spanner.googleapis.com`, `file.googleapis.com`, `bigtableadmin.googleapis.com` and `firestore.googleapis.com` TCP 443 (`compute target-https-proxies`, `target-ssl-proxies`, `ssl-policies`, `forwarding-rules`, `ssl-certificates list`; `certificate-manager certificates list`; `storage buckets list`; `compute disks list`; `sql instances list`; `bigquery datasets list`; `spanner instances list`; `filestore instances list`; `bigtable instances list`; `firestore databases list`; `kms locations list`, per location `kms keyrings list`, per key ring `kms keys list`; read-only, metadata only), and may refresh its token at `oauth2.googleapis.com`. Needs `--online`, refused air-gapped. With `--probe`, the external forwarding rules' addresses | `roles/compute.viewer`, `roles/certificatemanager.viewer`, `roles/storage.buckets.list`, `roles/cloudsql.viewer`, `roles/cloudkms.viewer`, `roles/bigquery.metadataViewer`, `roles/spanner.viewer`, `roles/file.viewer`, `roles/bigtable.viewer` and `roles/datastore.viewer`, or only their list permissions ([list](../guides/cloud.md#google-cloud)); no root |
| `cloud azure --online` | Nothing itself; az reads your credentials | **az**, run by pq-doctor, calls `management.azure.com` and each `<vault>.vault.azure.net` TCP 443 (`account show`, `network application-gateway list`, `afd profile`/`endpoint`/`custom-domain list`, `webapp list`, `storage account list`, `disk list`, `cosmosdb list`, `postgres flexible-server list`, `mysql flexible-server list`, `acr list`, `sql server list`, per server `sql db list` and per user database `sql db tde show`, `keyvault list`, `keyvault certificate list`/`show`, `keyvault key list`/`show`/`rotation-policy show`; read-only, metadata only; never `keyvault secret show`), and may refresh its token at `login.microsoftonline.com`. Needs `--online`, refused air-gapped. With `--probe`, the Front Door and App Service host names | Reader on the subscription (including Storage, managed disks, Azure SQL TDE metadata, Cosmos DB, container registries and PostgreSQL/MySQL flexible servers); Key Vault Reader (or certificate/key list/get) for Key Vault metadata; no root |
| `cloud --from-json` | The JSON files and directories | None; with `--probe`, the endpoints in them (refused air-gapped) | None |
| `mesh` | The pod's service-account token and CA | The Kubernetes API: `list` of `apps/v1` deployments, daemonsets and statefulsets and `consul.hashicorp.com` meshes in `istio-system`, `linkerd`, `consul` (or each `--namespace`), `get` of namespace `kube-system`. Nothing else: the mesh's mTLS is judged, not probed | RBAC from `deploy/k8s/pq-doctor-mesh.yaml`: a separate `pq-doctor-mesh` ClusterRole (`list` only) bound by RoleBinding in each mesh namespace; the default ClusterRole isn't widened. Pod templates (env values included) are read in memory; only image tags and `COMPLIANCE_POLICY` reach the report |
| `mesh --from-json` | The JSON files; `kubectl config current-context` (local) | None | None |
| `docker --engine podman\|nerdctl` | As `docker` | As `docker`, through `podman` (rootless: the user's own containers; air-gapped, a remote `CONTAINER_HOST` is refused) or `nerdctl` (the local containerd socket) | Rootless Podman: none; rootful Podman or containerd: root or the socket's group |
| `docker --engine incus` | `--binary` (required); inside each container, what `scan` reads | None from pq-doctor (no image pull); `incus file push`, `incus exec`; air-gapped, an Incus default remote on another machine is refused | Access to Incus (the `incus-admin` group or root, root-equivalent on the host); inside containers it runs as root (`--user 0`), read-only |
| `docker` | `--binary` if given; inside each container, what `scan` reads | **None** from pq-doctor or the daemon by default: the image must already be local (`docker create --pull never`), or use `--binary`. Inside containers the scan is offline | Access to the Docker daemon (root-equivalent on the host); inside containers it runs as the container's root user, read-only |
| `docker --no-exec` | Each container's filesystem, streamed from `docker export` and read in memory (os-release, package databases, TLS libraries, runtimes, Go build info); nothing written to disk | **None** | Access to the Docker daemon (root-equivalent on the host); nothing runs inside the containers |
| `image <file\|dir\|->` | The archive or OCI layout, as a stream in memory, never extracted; limits against archive bombs ([Container images](../guides/images.md#limits-against-archive-bombs)) | **None** | None |
| `image <ref>` | The image from the local Docker daemon (`docker image inspect`, `docker image save`, streamed) | **None**: the image must be on this machine's daemon. Air-gapped, a daemon on another machine is refused | Access to the Docker daemon |
| `image <ref> --online` | As `image <ref>` | The image's registry, TCP 443, through the Docker daemon, only if the daemon doesn't have the image | Access to the Docker daemon |
| `docker --online` | As `docker` | The image's registry, TCP 443, through the Docker daemon (`ghcr.io` and its blob host `pkg-containers.githubusercontent.com` for the default image); `pq.cloudflareresearch.com` TCP 443 from inside each container | As `docker` |
| `logs`, `pcap`, `app`, `code` | The files you pass (for `code`: PHP, Composer and `openssl*.cnf` files under the directory; `vendor/`, `node_modules/`, `tests/`, `storage/` and `.env` are skipped). `code --write` writes only the matched config lines inside that directory | None | None |
| `code --online` | As `code` | `postquantumindex.org` TCP 443 (HTTPS GET `/data/v1/index.json`, the compact Post-Quantum Index dataset for Dockerfile/Compose image verdicts); DNS for that name; the host is recorded as contacted | None |
| `audit [--no-host]` | As `code` (or the repository path) and, unless `--no-host`, as `scan` | As `scan` (unless `--no-host`) plus each `--target` endpoint as `probe`, and with `--online` the Post-Quantum Index lookup as `code --online` | None |
| `index <product> [version]` | The v1 index JSON from `--source` when it is a local path | `postquantumindex.org` TCP 443 by default, or the `--source` URL's host; DNS for that name; local paths contact nothing | None |
| `bundle [--no-host]` | As `audit`, plus the signing key(s) you pass with `--sign-key`/`--sign-pq-key` (read in memory to sign the report and manifest, never printed) | As `audit` | Writes only the `-o` bundle zip, mode 0600 on unix |
| `attest [--no-host]` | As `bundle`, plus `--nonce`/`--valid-days` values written into the attestation; `--sign-key` and `--sign-pq-key` are both required (read in memory only, never printed) | As `audit` | Writes only the `-o` attestation zip, mode 0600 on unix |
| `countersign <pack>` | The pack zip in memory; the assessor's `--sign-key` and `--sign-pq-key` (read in memory, never printed) | None | Writes only the `-o` countersigned zip, mode 0600 on unix |
| `transparency <pack>` | The pack zip in memory; the log operator's `--sign-key` and `--sign-pq-key` (read in memory, never printed) | None | Writes only the `-o` statement JSON, mode 0600 on unix |
| `verify <pack> --transparency <file>` | The pack zip and the statement JSON (at most 64 KiB) in memory | None | None |
| `verify <pack> --policy <file> [--live --online]` | The pack zip, the policy JSON (at most 64 KiB), and the optional statement JSON, all in memory | With `--live --online` only: the `subject.targets` endpoints recorded in the attestation, probed as `probe` targets (refused air-gapped; no other network access) | None |
| `merge` | The reports you pass: files, every `*.json`/`*.ndjson` under the directories you pass, or stdin; at most 64 MiB each | None | None |
| `verify <pack>` | The zip, in memory only: nothing is extracted or written | None | None |
| `pcap --probe --online` | The capture | Each server the capture names for a connection that started before it, TCP on the port the capture saw (usually 443): TLS handshakes, no data; DNS for those names. `--probe` without `--online` stops with an error | None |
| `-o/--output <file>` (any command, any `--format`) | As the command | As the command | Writes only that file, mode 0600 on unix (an existing file is truncated and tightened) |
| `--redact` (any command, any `--format`) | As the command | As the command | As the command; host names, addresses, paths and user names in the output become pseudonyms ([below](#redacted-reports)) |
| `push <url>` | As `scan` (it runs the same audit), or the `--file` report; `--ca` if given; the token from `PQ_DOCTOR_TOKEN` | The URL's host, TCP on its port (443 by default): one HTTPS POST of the JSON report with the bearer token (TLS 1.3/1.2, X25519MLKEM768 first, certificate checked against the Mozilla roots and `--ca`), once more after a 429; DNS for a name. Contacts only that URL: the scan inside stays offline unless `--online`, which adds what `scan --online` contacts. Air-gapped, only a server on this machine is allowed | As `scan`; none with `--file` |
| `push-attestation <url>` | The `--file` attestation pack (at most 50 MiB), optional `--transparency` statement (at most 64 KiB), `--ca` if given, and the token from `PQ_DOCTOR_TOKEN` | The URL's host, TCP on its port (443 by default): one HTTPS POST of `multipart/form-data` (pack + optional statement) with the bearer token (TLS 1.3/1.2, X25519MLKEM768 first, certificate checked against the Mozilla roots and `--ca`), once more after a 429; DNS for a name. Air-gapped, only a server on this machine is allowed | None |
| `--otel-endpoint <URL>` (or `OTEL_EXPORTER_OTLP_*` env) | `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_METRICS_HEADERS`, `PQ_DOCTOR_OTEL_TOKEN` | One HTTPS POST to the named collector (`/v1/metrics`, JSON; gzip over 64 KiB; no redirects). `http://` only on this machine. The token, if set, is sent as `Authorization: Bearer` and never printed. Air-gapped refuses collectors elsewhere | None |
| `completions`, `man` | Nothing | None | None |
| `trace-server` | `--cert` and `--key`, if given | None. **Ingress:** HTTPS on its `--listen` address and port only (default `127.0.0.1:8443`), `GET /cdn-cgi/trace`, at most 64 connections at once, until stopped | None (a port above 1023 needs no root) |

`--plan` works with every row above and changes nothing about it: it just prints the row for your exact flags.

## Network and privilege audit

This is every place in the source that makes network contact or benefits from privilege. It's the source of truth for the tables above; if the code changes, this table changes with it.

### Network contact

| Where (`src/`) | Contact | Destination | When |
|---|---|---|---|
| `host.rs` `openssl_knows_mlkem` | `openssl s_client -groups X25519MLKEM768 -connect 127.0.0.1:9` | This machine, a closed port: tests whether the group name is accepted, no handshake | `scan`, `heal` |
| `host.rs` `audit`, `ssh.rs` | `tls::port_open`, a TLS, STARTTLS or SSH handshake, and one `HEAD /` on HTTPS 443 | `127.0.0.1` on the ports in `host::local_ports` (HTTPS and SSH ports, RDP, PostgreSQL, MySQL, Redis, SMTP, and `LOCAL_SERVICES`) | `scan`, `heal`; a closed port costs one refused connect |
| `net.rs` | The gate: `allow` before every connection and every network child process; records the contacts | | Always. Air-gapped, it refuses everything but this machine |
| `host.rs` curl, HTTPie, PHP, Node.js, Python, Ruby | One HTTPS GET of the trace URL per client, with that client's own TLS stack, after `net::trace_request` | `pq.cloudflareresearch.com:443`, or the `--trace-url` host | Only when the gate allows: `--online`, or a trace URL on this machine (`PQD_OFFLINE=1` is set for the snippets otherwise) |
| `workstation.rs` Homebrew (curl, Ruby), git over HTTPS, wget, nvm | One HTTPS GET of the trace URL per client, after `net::trace_request` | As above | As above |
| `workstation.rs` `gh_finding` | TLS handshake, no HTTP request, no credentials | `api.github.com:443`, or the hosts in `~/.config/gh/hosts.yml` | Only with `--online`, if `gh` is installed (the gate refuses it otherwise) |
| `workstation.rs` `docker_hint` | `docker ps` | The local Docker daemon | `scan`, if the `docker` CLI is installed |
| `windows.rs` | PowerShell `Invoke-WebRequest` of the trace URL | `pq.cloudflareresearch.com:443`, or the `--trace-url` host | Windows, when the gate allows (as above) |
| `outside.rs` | TLS handshake, one `HEAD /` on 443, and SSH key exchange | `--domain` names, TCP 443 and 22 | Only with `--domain` |
| `main.rs` pcap arm, `pcap::probe_targets` | TLS handshakes (as `probe`) | Servers named in the capture (DNS answers, SNI), TCP on their port, usually 443 | Only `pcap --probe --online` |
| `target.rs` `probe_all` | Handshakes | The targets named on the command line or in `--file` | `probe` |
| `ike.rs` `probe`, through `net.rs` `udp_connect` | IKEv2 IKE_SA_INIT over UDP, nothing after it | `ike://` targets, UDP 500 (or their port) | `probe ike://` |
| `k8s.rs` `InCluster` | HTTPS GET with the service-account token, certificate verified | The Kubernetes API server | `k8s` without JSON files |
| `k8s.rs` discovery, then `target.rs` | Handshakes | Services, Ingress, Gateway API and Route hosts the API lists | `k8s` |
| `docker.rs` | `docker pull`, through the daemon, after the gate | The image's registry | Only with `docker --online` (otherwise `docker create --pull never`) |
| `docker.rs` | `docker exec` of pq-doctor inside the container, with `--offline` or `--online` | What `scan` contacts, from inside the container | `docker` |
| `docker.rs` `audit_no_exec` | `docker export` (or `podman`/`nerdctl export`), read as a stream | The local engine | `docker --no-exec` |
| `docker.rs` `check_engine` | `incus remote get-default`, `incus remote list` (local config reads) | None | `docker --engine incus`, air-gapped |
| `swarm.rs` `list` | `docker info`, `docker service ls`, `docker service inspect` | The Docker daemon (a remote one refused air-gapped) | `swarm` without `--services-json` |
| `swarm.rs`, `nomad.rs`, `ecs.rs` discovery, then `target.rs` | Handshakes | Published ports, Nomad registrations, load balancer listeners | `swarm`, `nomad`, `ecs` (not with `--no-probe`) |
| `nomad.rs` `Api` | HTTP(S) GET with `X-Nomad-Token`, certificate verified for HTTPS, after the gate | `NOMAD_ADDR` | `nomad` without `--services-json` |
| `ecs.rs` `fetch` | Runs the aws CLI (read-only calls); records the AWS API hosts as contacted | `ecs.<region>.amazonaws.com`, `elasticloadbalancing.<region>.amazonaws.com`, by the aws CLI | Only `ecs --online` without `--from-json`; refused air-gapped |
| `cloud/aws.rs`, `cloud/gcp.rs`, `cloud/azure.rs` `fetch` (through `cloud/mod.rs` `run`) | Runs the aws, gcloud or az CLI (read-only calls); records the API hosts as contacted | The cloud's API hosts, by its CLI | Only `cloud --online` without `--from-json`; refused air-gapped |
| `cloud` discovery, then `target.rs` | Handshakes | Load balancer, CDN, API and app host names and addresses the CLI listed | Only `cloud --probe` |
| `mesh.rs` `discover`, via `k8s.rs` `InCluster` | HTTPS GET with the service-account token | The Kubernetes API server | `mesh` without `--from-json` |
| `image.rs` `load` | `docker image inspect`, `docker image save` (streamed); `docker pull` after the gate | The local Docker daemon (air-gapped, a remote one is refused); the image's registry only with `--online` and only if the daemon lacks the image | `image <ref>` |
| `net.rs` `pace` | Waits for a slot before each TCP connection and each IKE datagram | | Only with `--rate` (`probe`, `k8s`) |
| `tls.rs` `connect` | The gate, then `to_socket_addrs` | The system resolver, for names only: IP literals and `localhost` are never sent to it (the local checks use the literal `127.0.0.1`) | Every command that contacts a named host; never air-gapped |
| `push.rs` `send` | HTTPS POST of the JSON report with the bearer token, certificate verified, after the gate (`push`) | The `push` URL's host and port | Only `push` (a named target; air-gapped, only on this machine) |
| `traceserver.rs` | Listens and answers (the only listening code) | Clients that connect to its `--listen` address | Only `trace-server` |
| `logs.rs`, `app.rs`, `pcap.rs` (reading), `image.rs` (reading archives and directories) | None | | |

### Privileged reads

| Where (`src/`) | Read | Needs | Without it |
|---|---|---|---|
| `host.rs` | `nginx -T` (the full config with includes) | Usually root: the config and TLS keys are root-only. Linux: `CAP_DAC_READ_SEARCH` as an ambient capability, so the `nginx` child inherits it | The nginx row is judged by nginx's TLS library alone and says "config not readable as this user" |
| `apache.rs` | The Apache main config and its includes | Read access to them: root or `CAP_DAC_READ_SEARCH` | The row says which file was not readable |
| `telephony.rs` | `pjsip.conf`, `vars.xml`, `sip_profiles/*.xml`, `kamailio.cfg`, `tls.cfg` | Read access: root or `CAP_DAC_READ_SEARCH` | That PBX's rows are skipped |
| `vpn.rs` | `swanctl.conf` and `conf.d/*.conf`, `ipsec.conf` and `ipsec.d/*.conf`, `/etc/wireguard/*.conf`; `wg show all preshared-keys` | Read access: root or `CAP_DAC_READ_SEARCH`; `wg show` needs `CAP_NET_ADMIN` | The row is unknown (or judged by version alone) and says sudo shows more |
| `services.rs` (Linux) | `/proc/<pid>/fd` (which process owns each listening socket), `exe`, `maps`, `environ`, `cmdline`, `cwd`, `root` of other users' processes; each JVM's `release` and `conf/security/java.security` (or `lib/security/java.security`) and any file its `-Djava.security.properties` or `@argfile` names; each OpenSSL service's `OPENSSL_CONF`/`OPENSSL_CONF_INCLUDE` and their includes, read through `/proc/<pid>/root` and its working directory | Root or `CAP_SYS_PTRACE` (ptrace read access). `/proc/net/tcp` itself is world-readable; a runtime under your own account needs no privilege | Those ports are counted as "owned by other users' processes", and the JVM's runtime or overrides and the OpenSSL config are unknown |
| `services.rs` (macOS) | `lsof` of other users' processes; `ps` for the command line of each listening JVM | Root (macOS has no capability for it) | Only your own processes are listed |
| `docker.rs` | The Docker daemon | Membership of the `docker` group, or root | `docker` fails with "can't reach the Docker daemon" |
| `k8s.rs` | Services, Ingresses, Gateway API resources (and Routes on OpenShift); the `kube-system` namespace | RBAC `list`; `get` on namespace `kube-system` (see [Kubernetes](../guides/kubernetes.md)) | `k8s` fails, or skips Ingresses, Gateway API resources or Routes; absent CRDs are silent; without the `get`, the asset is the API server address |
| `mesh.rs` | Deployments, DaemonSets, StatefulSets, Consul meshes in the mesh namespaces | RBAC `list` there (`deploy/k8s/pq-doctor-mesh.yaml`) | A note per namespace refused; an error if all are |

pq-doctor doesn't need `CAP_NET_ADMIN` or `CAP_NET_RAW`: it reads `/proc/net/tcp` instead of using netlink socket diagnostics (`ss -p`), and it never captures packets (`pcap` reads files you captured).

### Granting only the capabilities (Linux)

Running as root is simplest. To grant only the two capabilities for one run, as your own user, without setting file capabilities on the binary (which would give them to every user who runs it):

```bash
sudo systemd-run --pty --quiet --uid="$(id -u)" --gid="$(id -g)" \
  -p AmbientCapabilities="CAP_DAC_READ_SEARCH CAP_SYS_PTRACE" \
  -p CapabilityBoundingSet="CAP_DAC_READ_SEARCH CAP_SYS_PTRACE" \
  "$(command -v pq-doctor)" scan
```

Ambient capabilities pass to the commands pq-doctor runs (`nginx -T`), which file capabilities would not.

## Egress allow-lists for the opt-in modes

The default needs no egress rule at all. These are for `--online`, `probe`, `--domain`, `pcap --probe --online`, `docker --online` and `k8s`.

### AWS security group

Security groups filter by address, not by name. `pq.cloudflareresearch.com` is served from Cloudflare's anycast ranges, published at <https://www.cloudflare.com/ips-v4> and <https://www.cloudflare.com/ips-v6>. If the instance's security group no longer has the default allow-all egress rule, add HTTPS to those ranges for `scan --online`:

```bash
SG=sg-0123456789abcdef0   # the instance's security group
for cidr in $(curl -sSf https://www.cloudflare.com/ips-v4); do
  aws ec2 authorize-security-group-egress --group-id "$SG" \
    --ip-permissions "IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=$cidr,Description=pq-doctor --online}]"
done
```

The same rule as JSON (`aws ec2 authorize-security-group-egress --group-id "$SG" --ip-permissions file://pq-doctor-egress.json`), one `IpRanges` entry per Cloudflare range:

```json
[
  {
    "IpProtocol": "tcp",
    "FromPort": 443,
    "ToPort": 443,
    "IpRanges": [
      { "CidrIp": "104.16.0.0/13", "Description": "pq-doctor --online (Cloudflare)" }
    ]
  }
]
```

Security groups don't filter DNS to the Amazon-provided resolver, so no DNS rule is needed there. For `probe`, `--domain` and `pcap --probe --online`, add TCP egress to each target's address and port instead (443 for HTTPS, 22 for SSH, 5432 for PostgreSQL, and so on: `--plan` lists them). If you'd rather allow by name, put the names below in an AWS Network Firewall domain list or your proxy.

### Kubernetes NetworkPolicy

For the CronJob in [`deploy/k8s/pq-doctor.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/k8s/pq-doctor.yaml), in the `pq-doctor` namespace. It allows cluster DNS, the API server and in-cluster Services, and nothing else. Your CNI has to enforce NetworkPolicy for it to take effect.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: pq-doctor-egress
  namespace: pq-doctor
spec:
  podSelector: {}            # every pod in the pq-doctor namespace
  policyTypes: [Ingress, Egress]
  ingress: []                # pq-doctor listens on nothing
  egress:
    # Cluster DNS
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - { protocol: UDP, port: 53 }
        - { protocol: TCP, port: 53 }
    # The API server: its endpoint address and port, from
    #   kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}:{.subsets[*].ports[*].port}'
    - to:
        - ipBlock:
            cidr: 10.0.0.1/32          # replace with the endpoint IP
      ports:
        - { protocol: TCP, port: 443 } # often 6443: use the endpoint port
    # The Services it probes, in every namespace
    - to:
        - namespaceSelector: {}
```

The last rule allows every port on every pod, because the probed ports are whatever your Services expose. To narrow it, list the ports from `pq-doctor k8s --services-json svc.json --plan` (with `kubectl get svc -A -o json > svc.json`). Ingress and Gateway API hosts usually resolve to your ingress/gateway controller's load balancer: add its address as an `ipBlock` on the listener ports, or run with `--no-ingresses`.

### Proxy allow-list

| Mode | Allow (CONNECT, TCP 443) | Through the proxy? |
|---|---|---|
| `scan --online` | `pq.cloudflareresearch.com` | curl, PHP (libcurl), Python, Ruby, HTTPie and wget honour `https_proxy`; PowerShell uses the Windows proxy settings; Node.js connects directly (unless `NODE_USE_ENV_PROXY=1` on Node.js 24+) |
| `scan --online` with `gh` | `api.github.com` (or your GitHub Enterprise hosts) | No: pq-doctor connects directly. Without a route the gh row falls back to the inferred version |
| `docker --online` | `ghcr.io`, `pkg-containers.githubusercontent.com` (or your `--image` registry) | Yes, through the Docker daemon's proxy settings |
| `probe`, `--domain`, `k8s`, `pcap --probe --online` | The targets (for `pcap`, the servers the capture names, usually on 443) | No: pq-doctor's own handshakes are direct TCP |

A Squid example for `--online`:

```
acl pqdoctor dstdomain pq.cloudflareresearch.com
acl SSL_ports port 443
http_access allow CONNECT pqdoctor SSL_ports
```

A proxy that inspects TLS terminates the client's handshake itself, so the outbound rows then report what the proxy negotiated, not your runtime. Exempt `pq.cloudflareresearch.com` from inspection.

## Redacted reports

`--redact` makes any output (table, JSON, HTML, Markdown, SARIF, CBOM, `heal`, `verify`, `verify-report`, signed attestations and their targets/evidence) safe to share outside the team: a vendor, an auditor, a public issue. It works on every command and changes only what is printed, never what is checked. Relative paths, Windows drive paths, single-label certificate CN/SAN names, JWK `kid`s and cloud account/resource names in cloud findings are redacted too. Fatal errors and output paths on stderr are redacted; other progress messages/warnings on stderr are not.

| Replaced with a pseudonym | Kept as it is |
|---|---|
| Host names (probed targets, `--domain`, Ingress hosts, the machine's own name, anything that looks like a domain), in `layer`, `detail`, `items`, `evidence`, `fix`, `asset`, `hostname`, `contacted` and the command's summary | Statuses, check ids, sections, counts and coverage |
| IP addresses (IPv4 and IPv6, with or without a port; the port stays) | Versions (`OpenSSL 3.0.13`, `go1.24`, `JDK 21`), key-exchange groups, signature schemes, protocols |
| File paths (`/etc/...`, `~/...`, `C:\...`), including the ones in fix steps | `localhost`, `127.0.0.1` and `::1` |
| User names (the current user, `user@` in URLs and SSH key comments) | The OS name and version, and `--asset-label` labels (you chose them) |
| Kubernetes namespace and Service names in `svc ns/name` labels; container names in `docker` rows | Ports |
| Certificate fingerprints (they find the certificate, and its names, in CT logs); names in certificate subjects (leaf and presented chain) | Certificate issuers (domain-like names are pseudonymized like any other), key types and validity dates |

`machine_id` is left out. The HTML report's command line (which names targets and files) is withheld, and the contact line at the end of the run is redacted too; other progress messages and warnings on stderr aren't.

A pseudonym is the kind of value and 8 hex digits of an HMAC-SHA256 of the value: `host-1a2b3c4d`, `ip-…`, `path-…`, `user-…`, `ns-…`, `container-…`. The same value always gets the same pseudonym in one report, so rows still line up. The key is random for every run, so two redacted reports can't be matched to each other, unless you give one with `--redact-key <KEY>` (or `PQ_DOCTOR_REDACT_KEY`): then the same host has the same pseudonym across runs, and reports can be compared over time. Keep that key private: anyone with it can test guesses ("is `host-1a2b3c4d` db.example.com?").

Row ids are computed from the redacted labels, so they are stable under one key, and differ from an unredacted report's. Redaction works on words: a host name that looks like an ordinary word and was never a target (a bare `web01` in a free-text detail) can survive. Check a redacted report before you publish it.

## Saving reports

Reports hold host names, addresses, ports and software versions. Without `-o` they go to stdout only. With `-o/--output <file>` (any `--format`: table, JSON, HTML), pq-doctor creates the file with mode 0600 on unix, readable only by you; an existing file is truncated and tightened to 0600:

```bash
pq-doctor scan --format html -o report.html   # -rw-------
```

`--plan` shows the file a run would write.

## AWS Well-Architected Security pillar

What pq-doctor's defaults do for each question. It covers only what the tool itself does; your account, cluster and hosts still need their own controls.

| Question | Practice | What pq-doctor does |
|---|---|---|
| **SEC03** How do you manage permissions for people and machines? | Grant least privilege | Runs as an ordinary user; root is an explicit opt-in, and the two Linux capabilities it can use instead are named. The Kubernetes manifest grants only `list` on Services, Ingresses and Gateway API resources, runs as UID 65532 with no privilege escalation, all capabilities dropped, a read-only root filesystem and the runtime-default seccomp profile. The container image runs as non-root |
| **SEC04** How do you detect and investigate security events? | Make actions reviewable before and traceable after | `--plan` shows exactly what a run would touch, for approval. Every run ends with the hosts it contacted, recorded by the network gate, and `--json` carries them as `contacted`. `--json` and `--cbom` record the pq-doctor version, the time and, for every handshake, the endpoint contacted. pq-doctor keeps no logs of its own, sends no telemetry and checks for no updates |
| **SEC05** How do you protect your network resources? | Deny by default; allow only the traffic you need | No egress beyond this machine unless `--online` or a target is given; no listening port (except `trace-server`, started explicitly). Air-gapped mode, set machine-wide in `/etc/pq-doctor/config.toml`, enforces no egress at all in code, whatever the flags. The exact egress rules for each opt-in are on this page, with security group, NetworkPolicy and proxy examples |
| **SEC08** How do you protect your data at rest? | Don't create data you don't need; protect what you keep | Writes no files unless asked: `-o` files are created with mode 0600 on unix, and `docker`'s temporary private directory (0700) is deleted after use. `keys` reads files under the paths you give it to detect private-key **headers** and parse certificate/keystore metadata, but never decodes, decrypts or prints private-key bodies; `blockchain` reads public keys and signatures in JSON/text files and never private keys; signing keys are read in memory only when you pass them with `--sign-key`/`--sign-pq-key`; SSH reads only `~/.ssh/*.pub`. Saved reports are yours to protect (see [Saving reports](#saving-reports)) |
| **SEC09** How do you protect your data in transit? | Authenticate and encrypt; send no more than needed | The Kubernetes API connection verifies the cluster CA before sending its token. Probes complete or abort a handshake and send no credentials or application data. With `--online`, each client sends one plain GET to Cloudflare's trace endpoint and nothing about your host |

The probes don't require certificate validation, by design: they have to work on `127.0.0.1`, self-signed origins and internal CAs, and they send nothing that a certificate would protect. `probe` records the presented certificate chain; `signatures` checks its links, signatures, validity and hostname without validating it against a trust anchor or revocation list.

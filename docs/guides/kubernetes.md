# Kubernetes

`pq-doctor k8s` runs as a pod. It lists every Service, Ingress, Gateway API listener (when the Gateway API CRDs are installed) and OpenShift Route through the Kubernetes API, and probes each port that looks like TLS, SSH or a database from *inside* the cluster, the way your workloads see them.

To run it once from your laptop, with the kubectl context you already use, see [From your laptop: `kubectl pq-doctor`](#kubectl-pq-doctor). To run it on a schedule, install it with Helm or kubectl.

```
pq-doctor · k8s · 6 layers checked

  + svc default/kubernetes:443  PQ ready      TLS 1.3, negotiates X25519MLKEM768
  x svc shop/cache:6379         not PQ ready  no TLS handshake on this port (plaintext redis?)
  x svc shop/pg17:5432          not PQ ready  TLS 1.3, classical only: secp256r1
  + svc shop/pg18:5432          PQ ready      TLS 1.3, negotiates X25519MLKEM768
  + svc shop/web:443            PQ ready      TLS 1.3, negotiates X25519MLKEM768
  x svc shop/web:8443           not PQ ready  TLS 1.3, classical only: secp256r1

  3 PQ ready · 3 not PQ ready
  Skipped 1 port that looks plaintext or unknown (e.g. shop/web:80); --all-ports tries TLS on them.
```

*(A real run on minikube: see [`e2e/k8s.sh`](https://github.com/fakiolinho/pq-doctor/blob/main/e2e/k8s.sh).)*

## From your laptop: `kubectl pq-doctor` { #kubectl-pq-doctor }

```bash
pq-doctor cluster --plan            # what it would create and contact, without doing it
pq-doctor cluster                   # audit the current context's cluster
pq-doctor cluster -n shop --profile cnsa2 --strict --format html -o shop.html
```

The krew plugin is in review ([#179](https://github.com/fakiolinho/pq-doctor/issues/179)). Once it lands, `kubectl krew install pq-doctor` adds the same command as `kubectl pq-doctor`; the flags and behaviour are identical.

A laptop can't reach ClusterIP services, so `kubectl pq-doctor` (the same as `pq-doctor cluster`) runs the audit in the cluster:

1. With your kubeconfig and credentials, through `kubectl`, it creates a ServiceAccount and a Job `pq-doctor-run-<id>` in the namespace `pq-doctor` (`--job-namespace`, created if it doesn't exist), and a ClusterRole and binding with the read-only rules of the manifest below: list Services, Ingresses, Gateway API resources and OpenShift Routes, get the `kube-system` namespace.
2. The Job runs `pq-doctor k8s` from the image of the same version, `ghcr.io/fakiolinho/pq-doctor:<version>`. It runs as non-root with a read-only root filesystem and no capabilities.
3. It reads the Job's report and shows it here in the format you asked for (`--format`, `-o`, `--profile`, `--strict`, `--redact`), and exits as `pq-doctor k8s` would.
4. It removes everything it created, also when something fails. Every object is labelled `app.kubernetes.io/managed-by=pq-doctor-cluster`. If a run is interrupted, `kubectl pq-doctor --cleanup` removes what it left, and the Job removes itself 10 minutes after it ends anyway.

Your kubectl user needs to be allowed to create those objects. `--plan` lists them, with the exact rules.

| Option | Default | What it does |
|---|---|---|
| `--context <name>`, `--kubeconfig <file>` | kubectl's | Which cluster. kubectl doesn't pass its own `--context` to plugins, so give it here |
| `--image <ref>` | `ghcr.io/fakiolinho/pq-doctor:<version>` | Where the cluster can't pull from ghcr.io: a copy in your registry |
| `--job-namespace <ns>` | `pq-doctor` | Where the ServiceAccount and Job go |
| `--wait <seconds>` | 300 | How long to wait for the Job |
| `--keep` | off | Leave the objects, for debugging |
| `--cleanup` | | Remove what earlier runs left, then exit |
| `-n`, `--exclude-namespace`, `--all-ports`, `--no-ingresses`, `--parallel`, `--rate`, `--timeout` | as `k8s` | Passed to the in-cluster run |

If the image can't be pulled, it stops within seconds with the reason, instead of waiting.

## Install with Helm

The chart installs the same objects as the manifests below, with the same RBAC and securityContext. It is published as an OCI artifact on ghcr.io with every release, signed with cosign:

```bash
helm install pq-doctor oci://ghcr.io/fakiolinho/charts/pq-doctor --version 0.44.0 \
  -n pq-doctor --create-namespace
```

Run it now instead of waiting for Monday, then read the report:

```bash
kubectl -n pq-doctor create job --from=cronjob/pq-doctor pq-doctor-now
kubectl -n pq-doctor wait --for=condition=Complete job/pq-doctor-now
kubectl -n pq-doctor logs job/pq-doctor-now
```

`helm test pq-doctor -n pq-doctor` runs the release's command with `--plan` (it reads and contacts nothing), which checks that the image starts and the arguments parse.

### Modes

| Values | Installs | Same as |
|---|---|---|
| (defaults) `mode: cluster` | ServiceAccount, read-only ClusterRole and binding (Services, Ingresses, Gateway API resources, `kube-system`), weekly CronJob running `k8s --json` | [`pq-doctor.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/k8s/pq-doctor.yaml) |
| `mode: namespaced` | A Role and RoleBinding in the release namespace (or in each of `namespaced.namespaces`, passed as `--namespace`), nothing cluster-wide; `--rate 10` unless `rate` is set | [`pq-doctor-namespaced.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/k8s/pq-doctor-namespaced.yaml) |
| `openshift: true` | No fixed UID or GID (restricted-v2 assigns one), and `list` on Routes | [`pq-doctor-openshift.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/k8s/pq-doctor-openshift.yaml) |
| `mesh.enabled: true` | A separate `-mesh` ClusterRole bound by RoleBinding only in `mesh.namespaces`, and a `mesh` CronJob (Mondays 06:30). The default role isn't widened | [`pq-doctor-mesh.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/k8s/pq-doctor-mesh.yaml) |
| `mode: daemonset` | A DaemonSet that scans every node once; see [Scan a fleet](fleet.md#kubernetes-nodes) | [`pq-doctor-daemonset.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/k8s/pq-doctor-daemonset.yaml) |

```bash
# One team's namespace, no cluster-wide access
helm install pq-doctor oci://ghcr.io/fakiolinho/charts/pq-doctor --version 0.44.0 \
  -n shop --set mode=namespaced

# OpenShift, plus the service-mesh audit for Istio only
helm install pq-doctor oci://ghcr.io/fakiolinho/charts/pq-doctor --version 0.44.0 \
  -n pq-doctor --create-namespace --set openshift=true \
  --set mesh.enabled=true --set 'mesh.namespaces={istio-system}'
```

Other values: `schedule`, `timeZone`, `format` (`json` or `table`), `rate`, `asset`, `assetLabels` (each one an `--asset-label`), `extraArgs` (e.g. `[--exclude-namespace, kube-system]`), `image.tag` or `image.digest`, `resources`, `nodeSelector`, `tolerations`, `affinity`, `serviceAccount.*` and `rbac.create`. Every value is documented in the chart's [`values.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/charts/pq-doctor/values.yaml) (`helm show values oci://ghcr.io/fakiolinho/charts/pq-doctor`), and `values.schema.json` rejects misspelled or invalid ones.

### Push to a fleet server

With `push.enabled`, every report goes to a fleet server that accepts pq-doctor JSON (see [Push reports to a fleet server](push.md)). The CronJob's first container writes the report to an `emptyDir`; a second runs `pq-doctor push --file`. The token is read only from a Secret into `PQ_DOCTOR_TOKEN`: it is never a chart value, so it never lands in Helm's release history.

```bash
kubectl -n pq-doctor create secret generic pq-doctor-push --from-literal=token=...
helm install pq-doctor oci://ghcr.io/fakiolinho/charts/pq-doctor --version 0.44.0 -n pq-doctor \
  --set push.enabled=true \
  --set push.url=https://control.example/api/v1/reports \
  --set push.tokenSecret.name=pq-doctor-push \
  --set assetLabels.env=prod
kubectl -n pq-doctor logs job/pq-doctor-now -c push   # Pushed ... (created)
```

A private CA for the server goes in a ConfigMap: `--set push.ca.configMap=fleet-ca` (key `ca.pem`, or `push.ca.key`). Allow the pod's egress to the server if a NetworkPolicy restricts it.

### Verify the chart

The chart is signed in the release workflow the same way as the images (keyless, recorded in Rekor):

```bash
cosign verify ghcr.io/fakiolinho/charts/pq-doctor:0.44.0 \
  --certificate-identity-regexp '^https://github.com/fakiolinho/pq-doctor/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Install with kubectl

```bash
kubectl apply -f https://raw.githubusercontent.com/fakiolinho/pq-doctor/main/deploy/k8s/pq-doctor.yaml
```

This creates:

| Object | Purpose |
|---|---|
| Namespace `pq-doctor` | Everything lives here |
| ServiceAccount `pq-doctor` | The identity the pod uses |
| ClusterRole `pq-doctor` | **`list` on `services`, `networking.k8s.io/ingresses` and `gateway.networking.k8s.io` (`gateways`, `httproutes`, `grpcroutes`, `tlsroutes`); `get` on namespace `kube-system`, for a stable cluster identity. Nothing else**: no Secrets, no Pods, no writes |
| ClusterRoleBinding | Grants that role to the ServiceAccount |
| CronJob `pq-doctor` | Weekly (Mondays 06:00), `pq-doctor k8s --json`, non-root, read-only filesystem, all capabilities dropped |

The report's `asset` (the name a fleet tool files it under) is the UID of the `kube-system` namespace: it is the same from every pod and lasts as long as the cluster. The `get` on that one namespace is all it needs. Without it (an older copy of the manifest, or a role that leaves it out) the asset is the API server address, `$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT` (usually a `10.x` ClusterIP, so not unique across clusters), and pq-doctor says so on stderr. `--asset <NAME>` overrides both, and with it the namespace isn't read. The table output doesn't show the asset, so it isn't read then either.

### One namespace, no cluster-wide access

Teams that own a namespace but not the cluster can use [`deploy/k8s/pq-doctor-namespaced.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/k8s/pq-doctor-namespaced.yaml): a **Role** and RoleBinding instead of a ClusterRole, with `list` on `services`, `networking.k8s.io/ingresses` and the Gateway API resources (`gateways`, `httproutes`, `grpcroutes`, `tlsroutes`) in that one namespace and nothing else (no cluster scope, no `get` on namespaces). Every object goes in your namespace:

```bash
curl -sL https://raw.githubusercontent.com/fakiolinho/pq-doctor/main/deploy/k8s/pq-doctor-namespaced.yaml \
  | sed 's/namespace: my-team/namespace: shop/' | kubectl apply -f -
kubectl -n shop create job --from=cronjob/pq-doctor pq-doctor-now
```

`pq-doctor k8s` needs no flag for it. It asks for the cluster-wide list first; when the API answers 403, it lists Services, Ingresses and Gateway API resources in its own namespace (from the service account's `namespace` file), or in each `--namespace` you name, and says so on stderr and under the table:

```
pq-doctor: can't list Services cluster-wide (HTTP 403: services is forbidden: ...); namespace-scoped: listing shop only
Namespace-scoped: listing Services cluster-wide was refused (403), so only shop was listed.
```

Without cluster-scoped reads the `kube-system` namespace can't be read, so the report's `asset` is the API server address, with a note; pass `--asset <cluster name>` to name it. Probes reach only what the namespace's Services, Ingresses and Gateway API resources point at.

To restrict the pod's egress to cluster DNS, the API server and your Services, apply the NetworkPolicy in [Security, network and privileges](../reference/security.md#kubernetes-networkpolicy).

Run it now instead of waiting for Monday:

```bash
kubectl -n pq-doctor create job --from=cronjob/pq-doctor pq-doctor-now
kubectl -n pq-doctor wait --for=condition=Complete job/pq-doctor-now
kubectl -n pq-doctor logs job/pq-doctor-now
```

The CronJob emits JSON for log pipelines. For a table, run a one-off pod:

```bash
kubectl -n pq-doctor run pq-doctor --rm -it --restart=Never \
  --image=ghcr.io/fakiolinho/pq-doctor:latest \
  --overrides='{"spec":{"serviceAccountName":"pq-doctor"}}' -- k8s
```

> Images are published for every release, for linux/amd64 and linux/arm64: `ghcr.io/fakiolinho/pq-doctor:<version>` and `:latest`. To try local changes, build your own: `docker build -t pq-doctor .` (or `minikube image build -t pq-doctor:dev .`).

## What gets probed

**Services:** every TCP port, addressed as `<name>.<namespace>.svc`, so it works with any cluster domain. `ExternalName` services are probed at their external name. A port is probed when its number or its name/`appProtocol` says what it is:

| Recognised as | Ports | Names containing |
|---|---|---|
| TLS | 443, 465, 636, 993, 995, 2376, 2377, 5061, 6443, 8443, 9443, 10250 | `https`, `tls`, `ssl`, `grpcs`, `wss`, `sips` |
| SSH | 22 | `ssh` |
| PostgreSQL (SSLRequest) | 5432, 5433 | `postgres` |
| MySQL/MariaDB (SSLRequest) | 3306 | `mysql`, `mariadb` |
| CockroachDB, YugabyteDB (PostgreSQL SSLRequest) | 26257 | `cockroach`; `yugabyte`, `ysql` (on 5433 too) |
| SQL Server (TDS) | 1433 | `mssql`, `sqlserver`, `sql-server` |
| NATS (INFO, then TLS) | 4222 | `nats` |
| LDAP StartTLS / LDAPS | 389 (StartTLS), 636 (TLS straight away) | `ldap`, `ldaps` |
| TLS or plaintext | 6379/6380 (Redis), 27017–27019 (MongoDB), 9200 (Elasticsearch), 5601 (Kibana), 7700 (Meilisearch), 4317/4318 (OTLP), 2484 (Oracle TCPS), 9093 (Kafka), 5671 (RabbitMQ), 8883 (MQTT), 2379/2380 (etcd), 8501/8503 (Consul), 9142/19142 (Cassandra/ScyllaDB), 9440 (ClickHouse), 7687 (Neo4j), 6984 (CouchDB), 11211 (Memcached), 6333/6334 (Qdrant), 19530 (Milvus), 8108 (Typesense) | `redis`, `valkey`, `mongo`, `elastic`, `opensearch`, `kibana`, `grafana`, `meili`, `otlp`, `kafka`, `oracle`, `tcps`, `rabbitmq`, `amqp`, `mqtt`, `etcd`, `consul`, `vault`, `cassandra`, `scylla`, `cql`, `clickhouse`, `neo4j`, `bolt`, `couchdb`, `memcache`, `qdrant`, `weaviate`, `milvus`, `chroma`, `typesense` |

Shared ports (8000, 8080, 8200, 50051) are only recognised by name: a Service port named `weaviate-grpc` on 50051 is probed as Weaviate, an unnamed one isn't. A known port number wins over the name (a `clickhouse-https` port on 8443 is plain TLS), except on 5433, where `yugabyte`/`ysql` picks YugabyteDB.

Anything else (`80`, `8080`, metrics ports, DNS) is skipped and counted in the footer. `--all-ports` tries TLS on every TCP port.

**Ingresses:** every host under `spec.tls`, probed on 443 with that host as SNI. This tests your ingress controller and whatever is in front of it, as reached from inside the cluster. Wildcard hosts are skipped.

**OpenShift Routes:** when the API serves `route.openshift.io/v1`, every Route host with TLS (edge, passthrough, re-encrypt), probed on 443 like an Ingress host. On plain Kubernetes there is no Route API, and nothing is said. See [OpenShift](orchestrators.md#openshift) for the SCC-compatible manifest.

**Gateway API:** when the API serves `gateway.networking.k8s.io/v1`, every Gateway listener whose protocol is `HTTPS`, `TLS` or `GRPC` is probed on its port: first its listener `hostname`, then the hostnames of attached `HTTPRoute`, `GRPCRoute` and `TLSRoute` resources (matching the gateway and, when set, `sectionName` or `port`), with the Gateway's `status.addresses` as the fallback when neither gives a hostname. Wildcard hosts are skipped; plaintext `HTTP`/`TCP`/`UDP` listeners are counted in the skipped footer. When the Gateway API CRDs are absent, nothing is requested and no note is printed; an old ClusterRole without the Gateway API rule gets a note and the rest of the audit continues.

## Options

| Flag | Effect |
|---|---|
| `-n, --namespace <ns>` | Only these namespaces (repeatable) |
| `--exclude-namespace <ns>` | Skip these (repeatable), e.g. `kube-system` |
| `--all-ports` | Try TLS on every TCP port |
| `--no-ingresses` | Services only (no Ingresses, Gateway API listeners or Routes) |
| `--parallel <n>` | Concurrent probes (default 16) |
| `--rate <n>` | At most n new connections per second across all probes (e.g. `10`, `0.5`); default no limit. See [Probing etiquette](probing.md#probing-etiquette) |
| `--services-json <file>`, `--ingresses-json <file>`, `--routes-json <file>`, `--gateways-json <file>`, `--gateway-routes-json <file>` | Read `kubectl get ... -o json` (or `oc get routes -A -o json`) output instead of the API (see [Outside the cluster](#outside-the-cluster)) |
| `--json`, `--fix`, `--strict`, `--brief`, `--timeout` | As everywhere else |

## Outside the cluster, without creating anything { #outside-the-cluster }

[`kubectl pq-doctor`](#kubectl-pq-doctor) runs the audit in the cluster for you. If you can't create objects in the cluster, `k8s` can read `kubectl` output instead:

```bash
kubectl get svc -A -o json > svc.json
kubectl get ingress -A -o json > ing.json
kubectl get gateways -A -o json > gw.json
kubectl get httproutes,grpcroutes,tlsroutes -A -o json > gw-routes.json
pq-doctor k8s \
  --services-json svc.json --ingresses-json ing.json \
  --gateways-json gw.json --gateway-routes-json gw-routes.json
```

`--gateway-routes-json` accepts `kubectl get httproutes,grpcroutes,tlsroutes -A -o json` (a combined List) or a single route kind's `-o json` list; it needs `--gateways-json`. The `kubectl get gateways` / `kubectl get httproutes,...` commands work when the Gateway API CRDs are installed.

The report's `asset` is then the current kubeconfig context, from `kubectl config current-context` (it reads your kubeconfig; nothing goes over the network). Without kubectl, or without a current context, it's the hostname. `--asset` overrides it.

`*.svc` names only resolve inside the cluster, so from outside this mainly helps with ExternalName services and Ingress hosts. Use `kubectl port-forward` plus `pq-doctor probe` for a single in-cluster service.

## What the results mean for Kubernetes traffic

| Path | What decides PQ | How to check |
|---|---|---|
| API server, kubelet, etcd | Go version they're built with. Go 1.24+ offers `X25519MLKEM768` by default, so Kubernetes 1.33+ is PQ out of the box. | `svc default/kubernetes:443` row; etcd/kubelet ports with `--all-ports` or `probe` |
| Pod to Service, plaintext (`http://svc`) | Nothing: it's plaintext unless a mesh or CNI encrypts it | Shows up in the "skipped" footer. Decide whether that's acceptable. |
| Pod to Service over TLS | The *server's* TLS library and config | The service's row |
| Service mesh mTLS (Istio, Linkerd, Consul) | The sidecar or ztunnel's TLS stack and mesh config | **Not visible to the probes**: the mesh wraps traffic between sidecars, and pq-doctor's pod talks to the app port. [`pq-doctor mesh`](orchestrators.md#service-meshes) judges it from the control plane's version and configuration. |
| CNI encryption (Cilium/Calico WireGuard, IPsec) | WireGuard has no PQ key exchange without a PSK | Not probed: check CNI docs |
| Ingress / Gateway API (outside to cluster) | Ingress or Gateway controller's TLS stack and config (e.g. ingress-nginx `ssl-ecdh-curve`, Envoy `ecdh_curves`), or the cloud load balancer's TLS policy | Ingress and Gateway listener rows; also `pq-doctor probe` from outside |
| Egress (cluster to the internet) | Each workload's runtime: PHP, Node, Java, ... | Check the image with `pq-doctor docker` or a CI gate, see below |

### Checking your images

See the [Docker guide](docker.md): `pq-doctor docker` audits running containers from the host, and the static binary can be copied into any image for a CI gate. [`pq-doctor image`](images.md) reads an image's layers without running it, e.g. in the pipeline that builds it.

## Limits

- Node-level audits are a separate DaemonSet (`mode: daemonset` in the chart, or [`pq-doctor-daemonset.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/k8s/pq-doctor-daemonset.yaml)); see [Scan a fleet](fleet.md#kubernetes-nodes) for what it can and can't see.
- NetworkPolicies can block the probe pod. Rows then show connection timeouts (unknown), not not PQ ready.
- Ingress probes from inside the cluster may take a different path than real users do (hairpin NAT, internal load balancers).

# Kubernetes

`pq-doctor k8s` runs as a pod. It lists every Service and Ingress through the Kubernetes API, and probes each port that looks like TLS, SSH or a database from *inside* the cluster, the way your workloads see them.

```
┌────────────────────────────┬─────────────────┐
│ Layer                      │ Status          │
├────────────────────────────┼─────────────────┤
│ svc default/kubernetes:443 │ ✅ Post-quantum │
│ svc shop/cache:6379        │ ❌ Not PQ       │   plaintext Redis
│ svc shop/pg17:5432         │ ❌ Not PQ       │   PostgreSQL 17: classical only
│ svc shop/pg18:5432         │ ✅ Post-quantum │   PostgreSQL 18 with ssl_groups
│ svc shop/web:443           │ ✅ Post-quantum │
│ svc shop/web:8443          │ ❌ Not PQ       │   nginx pinned to prime256v1
└────────────────────────────┴─────────────────┘
Skipped 1 port that looks plaintext or unknown (e.g. shop/web:80); --all-ports tries TLS on them.
```

*(A real run on minikube: see [`e2e/k8s.sh`](https://github.com/fakiolinho/pq-doctor/blob/main/e2e/k8s.sh).)*

## Install

```bash
kubectl apply -f https://raw.githubusercontent.com/fakiolinho/pq-doctor/main/deploy/k8s/pq-doctor.yaml
```

This creates:

| Object | Purpose |
|---|---|
| Namespace `pq-doctor` | Everything lives here |
| ServiceAccount `pq-doctor` | The identity the pod uses |
| ClusterRole `pq-doctor` | **`list` on `services` and `networking.k8s.io/ingresses`. Nothing else**: no Secrets, no Pods, no writes |
| ClusterRoleBinding | Grants that role to the ServiceAccount |
| CronJob `pq-doctor` | Weekly (Mondays 06:00), `pq-doctor k8s --json`, non-root, read-only filesystem, all capabilities dropped |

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
| TLS | 443, 465, 636, 993, 995, 2376, 2377, 2379, 2380, 5061, 5671, 6443, 8443, 8883, 9093, 9443, 10250 | `https`, `tls`, `ssl`, `grpcs`, `wss`, `sips` |
| SSH | 22 | `ssh` |
| PostgreSQL (SSLRequest) | 5432 | `postgres` |
| TLS or plaintext | 6379/6380 (Redis), 27017–27019 (MongoDB), 9200 (Elasticsearch), 5601 (Kibana), 7700 (Meilisearch), 4317/4318 (OTLP) | `redis`, `valkey`, `mongo`, `elastic`, `opensearch`, `kibana`, `grafana`, `meili`, `otlp`, `kafka` |
| MySQL (detected only) | 3306 | `mysql`, `mariadb` |

Anything else (`80`, `8080`, metrics ports, DNS) is skipped and counted in the footer. `--all-ports` tries TLS on every TCP port.

**Ingresses:** every host under `spec.tls`, probed on 443 with that host as SNI. This tests your ingress controller and whatever is in front of it, as reached from inside the cluster. Wildcard hosts are skipped.

## Options

| Flag | Effect |
|---|---|
| `-n, --namespace <ns>` | Only these namespaces (repeatable) |
| `--exclude-namespace <ns>` | Skip these (repeatable), e.g. `kube-system` |
| `--all-ports` | Try TLS on every TCP port |
| `--no-ingresses` | Services only |
| `--parallel <n>` | Concurrent probes (default 16) |
| `--json`, `--strict`, `--timeout` | As everywhere else |

## Outside the cluster

Discovery needs the in-cluster service account. From a laptop, feed it `kubectl` output instead:

```bash
kubectl get svc -A -o json > svc.json
kubectl get ingress -A -o json > ing.json
pq-doctor k8s --services-json svc.json --ingresses-json ing.json
```

`*.svc` names only resolve inside the cluster, so from outside this mainly helps with ExternalName services and Ingress hosts. Use `kubectl port-forward` plus `pq-doctor probe` for a single in-cluster service.

## What the results mean for Kubernetes traffic

| Path | What decides PQ | How to check |
|---|---|---|
| API server, kubelet, etcd | Go version they're built with. Go 1.24+ offers `X25519MLKEM768` by default, so Kubernetes 1.33+ is PQ out of the box. | `svc default/kubernetes:443` row; etcd/kubelet ports with `--all-ports` or `probe` |
| Pod to Service, plaintext (`http://svc`) | Nothing: it's plaintext unless a mesh or CNI encrypts it | Shows up in the "skipped" footer. Decide whether that's acceptable. |
| Pod to Service over TLS | The *server's* TLS library and config | The service's row |
| Service mesh mTLS (Istio, Linkerd, Consul) | The sidecar or ztunnel's TLS stack and mesh config | **Not visible to pq-doctor**: the mesh wraps traffic between sidecars, and pq-doctor's pod talks to the app port. See [coverage.md](../concepts/coverage.md#kubernetes). |
| CNI encryption (Cilium/Calico WireGuard, IPsec) | WireGuard has no PQ key exchange without a PSK | Not probed: check CNI docs |
| Ingress (outside to cluster) | Ingress controller's TLS stack and config (e.g. ingress-nginx `ssl-ecdh-curve`), or the cloud load balancer's TLS policy | Ingress rows; also `pq-doctor probe` from outside |
| Egress (cluster to the internet) | Each workload's runtime: PHP, Node, Java, ... | Run `pq-doctor` (host mode) *inside the image* in CI, see below |

### Checking your images

The host audit checks the runtimes it finds, so running it inside your application image shows what that image's PHP, Node or Ruby negotiates outbound:

```bash
curl -sSfL https://github.com/fakiolinho/pq-doctor/releases/latest/download/pq-doctor-x86_64-unknown-linux-musl.tar.gz | tar -xz
docker run --rm -v "$PWD/pq-doctor:/pq-doctor:ro" your-app:latest /pq-doctor --brief --fix
```

The Linux release binaries are static (musl), so this works in any image: Debian, Ubuntu, Alpine or distroless.

## Limits

- No node-level audit yet. A DaemonSet that audits each node's sshd, kubelet and OpenSSL is on the roadmap.
- NetworkPolicies can block the probe pod. Rows then show connection timeouts (❔), not ❌.
- Ingress probes from inside the cluster may take a different path than real users do (hairpin NAT, internal load balancers).

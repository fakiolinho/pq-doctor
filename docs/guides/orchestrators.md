# Other runtimes and orchestrators

Docker and Kubernetes have their own guides ([Docker](docker.md), [Kubernetes](kubernetes.md)). This page covers the rest: Podman, containerd, Incus, Docker Swarm, Nomad, OpenShift, Amazon ECS and Fargate, and the service meshes whose traffic between services no probe ever sees.

| Platform | Run | What it checks |
|---|---|---|
| Podman (rootless too) | `pq-doctor docker --engine podman` | Each running container from the inside, as `docker` does |
| containerd | `pq-doctor docker --engine nerdctl` | The same, through nerdctl |
| LXC / Incus | `pq-doctor docker --engine incus --binary <static pq-doctor>` | Each running system container from the inside |
| Docker Swarm | `pq-doctor swarm` | Every published port of every service, probed |
| Nomad | `pq-doctor nomad` | Every service in Nomad's catalog, probed at its address and port |
| OpenShift | `pq-doctor k8s` with `deploy/k8s/pq-doctor-openshift.yaml` | Services, Ingresses, Gateway API listeners and Routes, probed |
| Amazon ECS / Fargate | `pq-doctor ecs --online` | Each load balancer listener's TLS policy (PQ or not), then the listener, probed |
| Istio, Linkerd, Consul | `pq-doctor mesh` | The mesh's own mTLS between services, from its version and configuration |

Every command takes `--plan` (what it would read, run and contact, without doing it), `--json`, `--fix`, `--strict` and the other [options per command](../reference/cli.md#options-per-command). The probing commands take `--parallel` and `--rate` ([probing etiquette](probing.md#probing-etiquette)). Their targets are named targets, like `probe`'s: they need no `--online`, and air-gapped they are refused unless they are on this machine. The [security page](../reference/security.md#per-command) lists what each one reads and contacts.

## Podman, containerd and Incus

`pq-doctor docker` drives a container engine's CLI. `--engine` picks it; without it, pq-doctor uses the first of `docker`, `podman` and `nerdctl` on `PATH`.

```bash
pq-doctor docker --engine podman            # rootless: your own containers, no root
pq-doctor docker --engine podman --no-exec  # read each filesystem with `podman export`; nothing runs inside
sudo pq-doctor docker --engine nerdctl      # containerd, through nerdctl
```

Podman and nerdctl take Docker's commands with the same flags (`ps`, `inspect`, `image inspect`, `create --pull never --platform`, `cp`, `exec -u 0 -e`, `export`), so everything in the [Docker guide](docker.md) applies: the binary comes out of the pq-doctor image (pulled only with `--online`), `--binary` gives one, `--no-exec` reads each container's filesystem instead. Rootless Podman sees only your own containers, and needs no root.

Air-gapped, a Podman service on another machine (`CONTAINER_HOST=ssh://…`) is refused, as a remote Docker daemon is.

**Bare containerd without nerdctl.** `ctr` has no `exec`-and-copy workflow pq-doctor can drive, but its images can be read without running them:

```bash
ctr -n k8s.io images export app.tar registry.example/app:1.4
pq-doctor image app.tar
```

Images in Podman and nerdctl work the same way: `podman save app:1.4 | pq-doctor image -` or `nerdctl save app:1.4 | pq-doctor image -` ([Container images](images.md)).

**Incus (LXC system containers).** `--engine incus` lists running containers with `incus list`, copies the binary in with `incus file push`, and runs it with `incus exec <container> --user 0 -- /tmp/.pq-doctor --json`, then removes it. Incus has no OCI image to take the binary from, so give one with `--binary`: the static Linux binary from a release (`pq-doctor-x86_64-unknown-linux-musl.tar.gz` or the aarch64 one, for the containers' architecture). Virtual machines are left out, with a note: run `pq-doctor scan` inside them. `--no-exec` isn't available for Incus, because `incus export` writes a backup of the whole instance, not a filesystem stream. Air-gapped, an Incus default remote on another machine is refused.

## Docker Swarm

```bash
pq-doctor swarm                         # on a manager, or DOCKER_HOST=ssh://user@manager
pq-doctor swarm web api --swarm-host lb.internal
```

`swarm` reads `docker service ls` and `docker service inspect`, takes each service's published TCP ports, and probes them like `probe` does. It needs a manager: workers can't list services.

A port published in `ingress` mode (the default) is answered by every node through the routing mesh, so one address reaches them all. pq-doctor probes the address you give with `--swarm-host`, else the remote daemon's host (`DOCKER_HOST`), else the address the node advertises to the swarm. A port published in `host` mode only listens on nodes running one of the service's tasks; its row says so, and an unreachable row means the task runs elsewhere.

Ports that don't look like TLS, SSH or a database (80, 8080, metrics) are skipped and counted under the table; `--all-ports` tries TLS on every published TCP port. Services with no published port are on overlay networks only, which nothing outside the swarm reaches: they are listed under the table, and `pq-doctor docker` on each node audits their containers from the inside.

Without access to a manager, save the output and give it with the address to probe:

```bash
docker service inspect $(docker service ls -q) > services.json
pq-doctor swarm --services-json services.json --swarm-host 10.0.0.5
```

The report's `scope` is `swarm`; its `asset` is the swarm's cluster ID (`docker info`), or the probed address with `--services-json`.

## Nomad

```bash
export NOMAD_ADDR=https://nomad.internal:4646 NOMAD_TOKEN=... NOMAD_CACERT=/etc/nomad/ca.pem
pq-doctor nomad
```

`nomad` lists Nomad's service catalog through its HTTP API, read-only: `GET /v1/services` across every namespace the token can read (or `--namespace`, or `NOMAD_NAMESPACE`), then `GET /v1/service/<name>` for each service's registrations. Each registration's address and port is probed when its port or tags look like TLS, SSH or a database (`--all-ports`: every one). It reads the same environment as the nomad CLI: `NOMAD_ADDR` (default `http://127.0.0.1:4646`), `NOMAD_TOKEN` (sent as `X-Nomad-Token`), `NOMAD_CACERT`, `NOMAD_CLIENT_CERT` and `NOMAD_CLIENT_KEY` (mutual TLS), `NOMAD_TLS_SERVER_NAME`, `NOMAD_REGION`. The API certificate is always verified, against the Mozilla roots and `NOMAD_CACERT`; `NOMAD_SKIP_VERIFY` is ignored, with a note. With ACLs, the token needs `read-job` in the namespaces to list.

The API connection goes through the network gate as a named target, so a Nomad API on another machine is refused air-gapped, before any connection. Without API access, give `nomad service info -json` output instead (repeatable):

```bash
nomad service info -json web > web.json
pq-doctor nomad --services-json web.json
```

Services registered in Consul (`provider = "consul"` in the job) are in Consul's catalog, not Nomad's: list them with `consul catalog services` and probe them with `pq-doctor probe`.

The report's `scope` is `nomad`; its `asset` is `NOMAD_REGION` when set, else the API address; from files, the one datacenter they're all in.

## OpenShift

`pq-doctor k8s` on OpenShift also lists Routes (`route.openshift.io/v1`) when the API serves them, and probes each Route host with TLS (edge, passthrough or re-encrypt) on 443 with its host as SNI, like an Ingress TLS host. Routes without TLS are plaintext and counted under the table. On plain Kubernetes the Route API doesn't exist, and that's silent. `--no-ingresses` skips Ingresses, Gateway API listeners and Routes; `--routes-json` reads `oc get routes -A -o json` output instead of the API. Its ClusterRole also carries the read-only Gateway API rule (harmless if the CRDs aren't installed).

`deploy/k8s/pq-doctor-openshift.yaml` is the [Kubernetes manifest](kubernetes.md#install-with-kubectl) made to run under OpenShift's default `restricted-v2` SCC: no fixed UID or GID (OpenShift assigns one from the namespace's range), `runAsNonRoot`, every capability dropped, seccomp `RuntimeDefault`, a read-only root filesystem and no privilege escalation. Its ClusterRole adds `list` on `routes`; nothing else. With Helm, the same is `--set openshift=true` (see [Install with Helm](kubernetes.md#install-with-helm)).

```bash
oc apply -f deploy/k8s/pq-doctor-openshift.yaml
oc -n pq-doctor create job --from=cronjob/pq-doctor pq-doctor-now
oc -n pq-doctor logs job/pq-doctor-now
```

With the older manifest (no `list routes`), Routes are skipped with a note. The namespace-scoped fallback lists Routes in the namespace too, if its Role allows.

## Amazon ECS and Fargate

```bash
pq-doctor ecs --online --region eu-west-1
pq-doctor ecs --online --cluster shop --fix
```

ECS tasks (on EC2 or Fargate) are reached through their load balancers. `ecs` follows each service to its target groups, their load balancers and those load balancers' listeners. For each HTTPS (ALB) or TLS (NLB) listener it reports:

- **The listener's TLS policy**, judged by name, with no connection. AWS's post-quantum policies all have a `PQ` part: `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (the console's default for new listeners), `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`, the `-FIPS-PQ-2025-09` variants, and the CNSA 2.0 `…-CNSA2-…-FIPS-PQ-2026-07` policies (ALB). The `…-PQ-2025-09` ones offer `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` on TLS 1.3; TLS 1.2 clients still get a classical group. The CNSA 2.0 ones offer pure `MLKEM1024` and `secp384r1` ([CNSA 2.0](cnsa2.md)). Every other policy is classical, including `ELBSecurityPolicy-2016-08`, which the CLI, CloudFormation and CDK still use when none is given. Sources: [ALB security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html), [NLB security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html).
- **The listener itself**, probed at the load balancer's DNS name and port (`--no-probe` skips this). An `internal` load balancer resolves to private addresses: run pq-doctor inside the VPC for it. TCP listeners on a port that looks like TLS or a database are probed too, since an NLB may pass TLS through to the tasks.

`--fix` names the PQ policy with the same TLS floor (and FIPS if it was FIPS) and the `aws elbv2 modify-listener` command.

**No AWS SDK, and the network gate.** pq-doctor doesn't call AWS itself: it runs the aws CLI (`aws ecs list-clusters`, `list-services`, `describe-services`, `aws elbv2 describe-target-groups`, `describe-load-balancers`, `describe-listeners`, read-only), which calls the AWS APIs with your credentials and profile. pq-doctor can't see inside it, so running it needs `--online` and is refused air-gapped; the run's contact line names `ecs.<region>.amazonaws.com` and `elasticloadbalancing.<region>.amazonaws.com`. The credentials need `ecs:ListClusters`, `ecs:ListServices`, `ecs:DescribeServices`, `elasticloadbalancing:DescribeTargetGroups`, `DescribeLoadBalancers` and `DescribeListeners`.

Or run those commands anywhere and give their JSON (repeatable, any order; each file is recognised by its contents):

```bash
aws ecs describe-services --cluster shop --services web api > services.json
aws elbv2 describe-target-groups --target-group-arns ... > tgs.json
aws elbv2 describe-load-balancers --load-balancer-arns ... > lbs.json
aws elbv2 describe-listeners --load-balancer-arn ... > listeners.json
pq-doctor ecs --from-json services.json --from-json tgs.json --from-json lbs.json --from-json listeners.json --no-probe
```

With `--from-json` and `--no-probe` nothing leaves the machine, so it works air-gapped. Without the services (only load balancers and listeners), every load balancer given is checked.

Services without a load balancer aren't reachable from outside the VPC: they are listed under the table, and `pq-doctor image` reads their task images. Services behind a Classic Load Balancer are listed too; probe its DNS name with `pq-doctor probe`.

The report's `scope` is `ecs`; its `asset` is the cluster ARN when the services are in one cluster.

For every load balancer in an account (not only those in front of ECS services), CloudFront and API Gateway, see [Cloud accounts](cloud.md).

## Service meshes

A mesh encrypts traffic between pods with its own mTLS, inside the cluster, where pq-doctor's probes never go: a probe of a Service talks to the application (or the sidecar's inbound listener), not to the sidecar-to-sidecar leg. `pq-doctor mesh` judges that leg from the mesh's control plane: its version, and the setting that turns ML-KEM on. Every verdict is inferred, and PQ ready only when both say so.

| Mesh | Read from | PQ ready when | Source |
|---|---|---|---|
| Istio | istiod's image tag and its `COMPLIANCE_POLICY` env; ztunnel's (ambient) | Istio 1.27+ with `COMPLIANCE_POLICY=pqc` on istiod, and on ztunnel in ambient mode: TLS 1.3 with `X25519MLKEM768` for mesh mTLS, gateways and xDS. 1.27+ without it: unknown (the proxies' build defaults decide). `meshConfig.tlsDefaults.ecdhCurves` doesn't apply to mesh mTLS, so it isn't read | [Istio 1.27 change notes](https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/), [MeshConfig reference](https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/), [Red Hat OSSM 3.3: PQC](https://docs.redhat.com/en/documentation/red_hat_openshift_service_mesh/3.3/html/installing/ossm-pqc-install) |
| Linkerd | The proxy image tag of `linkerd-destination` | 2.19+: `edge-25.10.7` or later, or Buoyant Enterprise 2.19+. ML-KEM-768 is the default between meshed pods. 2.18 (`edge-25.4.4`) and earlier: classical. Edge releases in between: unknown | [Announcing Linkerd 2.19](https://linkerd.io/2025/10/31/announcing-linkerd-2.19/), [Linkerd releases](https://linkerd.io/releases/) |
| Consul | The server StatefulSet's image tag; the `Mesh` resource (`spec.tls.incoming/outgoing`) or the `mesh` config entry; the injector's `consul-dataplane` image | Consul 2.1+ with `X25519MLKEM768` in `ECDHCurves`, or a `TLSv1_3` minimum and no list, both ways. One way: partly ready. The dataplane's Envoy must support the group too | [Consul: post-quantum TLS](https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum) |

A meshed workload runs the proxy version it was injected with at its last restart, which can be older than the control plane: after an upgrade, restart meshed workloads (`kubectl rollout restart`). pq-doctor reads the control plane's version; it doesn't list every pod.

Envoy itself added `X25519MLKEM768` to its default curves in [v1.40.0](https://github.com/envoyproxy/envoy/releases/tag/v1.40.0). Which Envoy a given Istio or Consul release ships, and whether the mesh overrides the default, pq-doctor doesn't infer: that's why a supported version without the setting is unknown, not PQ ready.

### In the cluster

`mesh` uses the pod's service account, like `k8s`, and lists Deployments, DaemonSets and StatefulSets (and Consul's `meshes`) in `istio-system`, `linkerd` and `consul`, or in each `--namespace`. The default `pq-doctor` ClusterRole doesn't allow that, and isn't widened: `deploy/k8s/pq-doctor-mesh.yaml` adds a separate `pq-doctor-mesh` ClusterRole (`list` on those resources only), bound with a RoleBinding in each mesh namespace, and a weekly CronJob.

```bash
kubectl apply -f deploy/k8s/pq-doctor.yaml -f deploy/k8s/pq-doctor-mesh.yaml
kubectl -n pq-doctor create job --from=cronjob/pq-doctor-mesh pq-doctor-mesh-now
kubectl -n pq-doctor logs job/pq-doctor-mesh-now
```

Delete the RoleBindings for meshes you don't run, and add one per extra namespace. Pod templates can carry environment values; pq-doctor reads them in memory and reports only image tags and `COMPLIANCE_POLICY`. A namespace it may not list is a note; a missing Consul CRD is silent.

### From kubectl or consul output

```bash
kubectl get deploy,ds,sts -n istio-system -o json > istio.json
kubectl get deploy -n linkerd -o json > linkerd.json
kubectl get sts,deploy -n consul -o json > consul.json
kubectl get meshes.consul.hashicorp.com -A -o json > consul-mesh.json
pq-doctor mesh --from-json istio.json --from-json linkerd.json --from-json consul.json --from-json consul-mesh.json
```

Consul outside Kubernetes: `consul config read -kind mesh -name mesh > mesh.json` (JSON) gives the TLS settings; the server version then isn't known, so the row is unknown and says what the settings ask for.

The report's `scope` is `mesh`; its `asset` is the cluster, as for `k8s` (the `kube-system` namespace UID, or the kubectl context from files).

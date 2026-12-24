# Containers and Kubernetes

A post-quantum host can run classical containers. Each image brings its own OpenSSL, PHP, Node or Python, often older than the host's, so the host's scan doesn't speak for them. And inside a cluster, services talk to each other over connections no outside scanner sees.

| You want to | Run | Guide |
|---|---|---|
| Audit every running container from the host | `pq-doctor docker` | [Docker](../../guides/docker.md#audit-running-containers-from-the-host) |
| Use pq-doctor in Docker Desktop | `docker extension install fakiolinho/pq-doctor-extension:0.56.0` | [Docker Desktop extension](../../guides/docker.md#docker-desktop-extension) |
| The same, without exec'ing into containers | `pq-doctor docker --no-exec` | [Docker](../../guides/docker.md#without-exec-docker-no-exec) |
| Check an image without running it (CI, before deploy) | `docker save myimg \| pq-doctor image - --strict` | [Container images](../../guides/images.md) |
| Check what services offer on a Docker network | `docker run --network ... ghcr.io/fakiolinho/pq-doctor probe ...` | [Docker](../../guides/docker.md#probe-services-on-a-docker-network) |
| Fail a build when an image is classical | `COPY --from=ghcr.io/fakiolinho/pq-doctor` and `pq-doctor scan --strict` | [Docker](../../guides/docker.md#bake-it-into-your-images-ci-gates) |
| Audit a whole Kubernetes cluster, weekly | `kubectl apply -f deploy/k8s/pq-doctor.yaml` | [Kubernetes](../../guides/kubernetes.md) |
| Audit one namespace, without cluster-wide RBAC | `deploy/k8s/pq-doctor-namespaced.yaml` (a Role) | [Kubernetes](../../guides/kubernetes.md#one-namespace-no-cluster-wide-access) |
| Audit Podman, containerd (nerdctl) or Incus containers | `pq-doctor docker --engine podman` | [Other runtimes](../../guides/orchestrators.md#podman-containerd-and-incus) |
| Probe Docker Swarm services' published ports | `pq-doctor swarm` | [Other runtimes](../../guides/orchestrators.md#docker-swarm) |
| Probe Nomad's services | `pq-doctor nomad` | [Other runtimes](../../guides/orchestrators.md#nomad) |
| Audit OpenShift, Routes included | `oc apply -f deploy/k8s/pq-doctor-openshift.yaml` | [Other runtimes](../../guides/orchestrators.md#openshift) |
| Check ECS/Fargate load balancers' TLS policies | `pq-doctor ecs --online` | [Other runtimes](../../guides/orchestrators.md#amazon-ecs-and-fargate) |
| Check a service mesh's own mTLS (Istio, Linkerd, Consul) | `pq-doctor mesh` | [Other runtimes](../../guides/orchestrators.md#service-meshes) |

## Run the audit inside an image

The Linux release binary (from `install.sh`, the `.deb`/`.rpm` packages or a release `.tar.gz`) is static, so it runs in any image (Debian, Ubuntu, Alpine, distroless) without installing anything. Mount it and run the scan inside:

```bash
docker run --rm -v "$(command -v pq-doctor):/pq-doctor:ro" your-app:latest /pq-doctor scan --brief --fix
```

On macOS or Windows, `command -v pq-doctor` is a binary for your OS, not Linux: use `pq-doctor docker` on a running container instead (it fetches the Linux binary for you), or `COPY --from` the image.

## The fix plan knows it's a container

Inside a container, `heal` and `--fix` don't suggest `do-release-upgrade`: upgrading packages in a running container doesn't survive a redeploy. They tell you to rebuild on a newer base image instead: `ubuntu:26.04`, the `trixie` variants of `php`, `node` and `python`, or an EL10 UBI.

## The pq-doctor image

`ghcr.io/fakiolinho/pq-doctor` (also on Docker Hub as `fakiolinho/pq-doctor`) is a static binary on distroless, about 3 MB to download, for linux/amd64 and linux/arm64, signed with cosign. Its default command is `k8s`. Tags, the Alpine flavour and verification are in [Docker](../../guides/docker.md#the-image) and [Verify a download](../../getting-started/verify.md).

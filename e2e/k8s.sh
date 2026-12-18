#!/usr/bin/env bash
# End-to-end run on a local minikube cluster: build the image inside
# minikube, deploy test workloads, run pq-doctor as a Job, print its output.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=web.pqtest.svc \
  -keyout "$tmp/tls.key" -out "$tmp/tls.crt" 2>/dev/null
# Built with the host's Docker, then loaded: much faster than building
# inside minikube. E2E_SKIP_BUILD=1 reuses a loaded image.
if [ -z "${E2E_SKIP_BUILD:-}" ]; then
  docker build -q -t pq-doctor:dev . >/dev/null
  minikube image load pq-doctor:dev
fi
kubectl create namespace pqtest --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n pqtest create secret tls web-tls --cert "$tmp/tls.crt" --key "$tmp/tls.key" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -f e2e/k8s-fixtures.yaml >/dev/null
# Gateway API listeners are audited when the CRDs are installed; the fixture
# needs no gateway controller because its listener hostname is the web Service.
gateway_api=0
if kubectl get crd gateways.gateway.networking.k8s.io >/dev/null 2>&1; then
  kubectl apply -f e2e/k8s-gateway-api.yaml >/dev/null
  gateway_api=1
fi
kubectl -n pqtest wait --for=condition=Available deploy --all --timeout=300s >/dev/null
kubectl apply -f deploy/k8s/pq-doctor.yaml >/dev/null
kubectl -n pq-doctor delete job pq-doctor-e2e --ignore-not-found >/dev/null
kubectl -n pq-doctor create job --from=cronjob/pq-doctor pq-doctor-e2e --dry-run=client -o json \
  | sed 's#ghcr.io/fakiolinho/pq-doctor:latest#pq-doctor:dev#; s#"imagePullPolicy": *"Always"#"imagePullPolicy": "Never"#; s#"--json"#"--format","markdown","--exclude-namespace","kube-system"#' \
  | kubectl apply -f - >/dev/null
kubectl -n pq-doctor wait --for=condition=Complete job/pq-doctor-e2e --timeout=180s >/dev/null || true
out=$(kubectl -n pq-doctor logs job/pq-doctor-e2e)
echo "$out"
# The report is filed under the cluster: the kube-system namespace UID.
uid=$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')
grep -qF "Asset: $uid" <<<"$out" || { echo "e2e: asset is not the kube-system UID ($uid)" >&2; exit 1; }

# Each verdict, by row: "| | svc pqtest/web:9443 | PQ ready |".
verdict() { grep -F "| svc $1 |" <<<"$2" | awk -F'|' '{gsub(/^ +| +$/, "", $4); print $4}'; }
expect() {
  local got; got=$(verdict "$1" "$3")
  [ "$got" = "$2" ] || { echo "e2e: $1 is '$got', expected '$2' ($4)" >&2; exit 1; }
}
expect pqtest/web:443 "PQ ready" "$out" "default profile"
expect pqtest/web:8443 "not PQ ready" "$out" "default profile"
if [ "$gateway_api" = 1 ]; then
  grep -F "| gateway pqtest/web-gw web.pqtest.svc:443 |" <<<"$out" | grep -q "PQ ready" \
    || { echo "e2e: Gateway API listener was not probed as PQ ready" >&2; exit 1; }
fi

# --profile cnsa2: the listener set up as pq-doctor's CNSA 2.0 fix
# (TLS 1.3, MLKEM1024:secp384r1) is the only ready one.
kubectl -n pq-doctor delete job pq-doctor-e2e-cnsa2 --ignore-not-found >/dev/null
kubectl -n pq-doctor create job --from=cronjob/pq-doctor pq-doctor-e2e-cnsa2 --dry-run=client -o json \
  | sed 's#ghcr.io/fakiolinho/pq-doctor:latest#pq-doctor:dev#; s#"imagePullPolicy": *"Always"#"imagePullPolicy": "Never"#; s#"--json"#"--format","markdown","--exclude-namespace","kube-system","--profile","cnsa2"#' \
  | kubectl apply -f - >/dev/null
kubectl -n pq-doctor wait --for=condition=Complete job/pq-doctor-e2e-cnsa2 --timeout=180s >/dev/null || true
cnsa2=$(kubectl -n pq-doctor logs job/pq-doctor-e2e-cnsa2)
echo "$cnsa2"
grep -qF "Profile: CNSA 2.0" <<<"$cnsa2" || { echo "e2e: no CNSA 2.0 profile line" >&2; exit 1; }
expect pqtest/web:9443 "PQ ready" "$cnsa2" "cnsa2: pure ML-KEM-1024, selected"
expect pqtest/web:443 "not PQ ready" "$cnsa2" "cnsa2: ML-KEM-768 only"
expect pqtest/web:8443 "not PQ ready" "$cnsa2" "cnsa2: classical"
expect pqtest/pg18:5432 "not PQ ready" "$cnsa2" "cnsa2: ML-KEM-768 only"
# A plaintext row keeps its own fix: turn TLS on.
grep -F "| svc pqtest/cache:6379 |" <<<"$cnsa2" | grep -q "plaintext connections" \
  || { echo "e2e: cnsa2 replaced the plaintext Redis fix" >&2; exit 1; }
# From the laptop: `pq-doctor cluster` (kubectl pq-doctor) runs the same audit
# as a short-lived Job from the dev image, and removes what it created.
plugin_dir=$(mktemp -d)
cargo build -q
ln -sf "$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/debug/pq-doctor" "$plugin_dir/kubectl-pq_doctor"
laptop=$(PATH="$plugin_dir:$PATH" kubectl pq-doctor --image pq-doctor:dev -n pqtest --profile cnsa2 --format markdown)
echo "$laptop"
expect pqtest/web:9443 "PQ ready" "$laptop" "kubectl pq-doctor, cnsa2"
expect pqtest/web:443 "not PQ ready" "$laptop" "kubectl pq-doctor, cnsa2"
left=$( (kubectl get job,sa -A -l app.kubernetes.io/managed-by=pq-doctor-cluster -o name; kubectl get clusterrole,clusterrolebinding -l app.kubernetes.io/managed-by=pq-doctor-cluster -o name) | wc -l)
[ "$left" -eq 0 ] || { echo "e2e: kubectl pq-doctor left $left objects" >&2; exit 1; }
echo "e2e: ok"

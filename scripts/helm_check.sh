#!/usr/bin/env bash
# Check the Helm chart (charts/pq-doctor) with Docker only: helm and
# kubeconform run from pinned images, nothing is installed on the host.
#   1. Chart.yaml's version, appVersion and image tag equal Cargo.toml's version;
#   2. helm lint --strict, with the defaults and every ci/*-values.yaml;
#   3. helm template for every mode, validated by kubeconform -strict against
#      the oldest supported Kubernetes (Chart.yaml kubeVersion) and the newest;
#   4. values the schema or the templates must refuse are refused;
#   5. parity with deploy/k8s: RBAC rules, arguments, schedule, resources and
#      securityContext (scripts/helm_parity.py).
# Usage: scripts/helm_check.sh   (from anywhere; needs docker and python3)
set -euo pipefail

HELM_IMAGE=alpine/helm:4.3.2
KUBECONFORM_IMAGE=ghcr.io/yannh/kubeconform:v0.8.0
YQ_IMAGE=mikefarah/yq:4.54.3
# The oldest Kubernetes the chart supports (kubeVersion) and a current one.
KUBE_VERSIONS="1.25.0 1.34.0"

root=$(cd "$(dirname "$0")/.." && pwd)
chart=charts/pq-doctor
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

helm() { docker run --rm -v "$root:/w:ro" -w /w "$HELM_IMAGE" "$@"; }
to_json() { docker run --rm -i "$YQ_IMAGE" ea -o=json '[.]' -; }

echo "== Versions"
cargo=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
version=$(sed -n 's/^version: *//p' "$root/$chart/Chart.yaml")
app=$(sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\}/\1/p' "$root/$chart/Chart.yaml")
image=$(sed -n 's#^ *image: ghcr.io/fakiolinho/pq-doctor:##p' "$root/$chart/Chart.yaml")
echo "Cargo.toml $cargo, chart version $version, appVersion $app, artifacthub.io/images tag $image"
if [ "$version" != "$cargo" ] || [ "$app" != "$cargo" ] || [ "$image" != "$cargo" ]; then
  echo "charts/pq-doctor/Chart.yaml: version, appVersion and the artifacthub.io/images tag must all be $cargo (Cargo.toml)"
  exit 1
fi

echo "== helm lint"
helm lint --strict "$chart"
for f in "$root/$chart"/ci/*-values.yaml; do
  helm lint --strict --quiet "$chart" -f "$chart/ci/$(basename "$f")"
done

echo "== helm template + kubeconform"
render() { # <name> [helm args...]
  local name=$1; shift
  helm template pq-doctor "$chart" --namespace pq-doctor "$@" > "$work/chart-$name.yaml"
}
render cluster
for f in "$root/$chart"/ci/*-values.yaml; do
  name=$(basename "$f" -values.yaml)
  [ "$name" = cluster ] && continue
  render "$name" -f "$chart/ci/$(basename "$f")"
done
kubeconform() { # <render-file> <kubernetes-version>
  local f=$1 k=$2 log="$work/kubeconform-$k.log" attempt
  for attempt in 1 2 3 4; do
    if docker run --rm -i "$KUBECONFORM_IMAGE" -strict -summary -kubernetes-version "$k" < "$f" >"$log" 2>&1; then
      cat "$log"
      return 0
    fi
    if [ "$attempt" -lt 4 ] && grep -q 'failed downloading schema' "$log"; then
      echo "kubeconform: transient schema download failure (attempt $attempt); retrying..." >&2
      sleep $((attempt * 2))
      continue
    fi
    cat "$log"
    return 1
  done
}
for k in $KUBE_VERSIONS; do
  for f in "$work"/chart-*.yaml; do
    echo "-- $(basename "$f" .yaml) on Kubernetes $k"
    kubeconform "$f" "$k"
  done
done
# kubeVersion: a cluster older than 1.25 is refused.
if helm template pq-doctor "$chart" --kube-version 1.24.0 > /dev/null 2>&1; then
  echo "kubeVersion: Kubernetes 1.24 should be refused"; exit 1
fi

echo "== Values the chart refuses"
refuse() { # <why> [helm args...]
  local why=$1; shift
  if helm template pq-doctor "$chart" "$@" > /dev/null 2>"$work/err"; then
    echo "not refused: $why ($*)"; exit 1
  fi
  echo "refused: $why: $(grep -m1 -E "execution error|at '" "$work/err" | sed 's/^ *//' | cut -c1-160)"
}
refuse "unknown mode" --set mode=everything
refuse "a token as a value" --set push.enabled=true --set push.url=https://c.example/r --set push.tokenSecret.name=s --set push.token=abc
refuse "push without a URL" --set push.enabled=true --set push.tokenSecret.name=s
refuse "push without a token Secret" --set push.enabled=true --set push.url=https://c.example/r
refuse "push to a non-URL" --set push.enabled=true --set push.url=control.example --set push.tokenSecret.name=s
refuse "mesh on the DaemonSet" --set mode=daemonset --set mesh.enabled=true
refuse "unknown format" --set format=xml
refuse "a misspelled value" --set schedul=x
refuse "an invalid asset label" --set "assetLabels.bad key=x"

echo "== Parity with deploy/k8s"
for raw in "$root"/deploy/k8s/pq-doctor*.yaml; do
  name=$(basename "$raw" .yaml); name=${name#pq-doctor}; name=${name#-}
  to_json < "$raw" > "$work/raw-${name:-cluster}.json"
done
for f in "$work"/chart-*.yaml; do
  to_json < "$f" > "${f%.yaml}.json"
done
python3 "$root/scripts/helm_parity.py" "$work"

echo "== Package"
docker run --rm -v "$root:/w:ro" -v "$work:/out" -w /w "$HELM_IMAGE" package "$chart" --destination /out >/dev/null
files=$(tar -tzf "$work/pq-doctor-$version.tgz" | sort)
echo "$files"
if grep -q '/ci/' <<< "$files"; then
  echo "the package must not carry ci/"; exit 1
fi
echo "Helm chart checks passed."

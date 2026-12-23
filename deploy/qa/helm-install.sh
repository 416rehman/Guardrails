#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
#
# Installs the server chart into a kind cluster the way a cluster administrator does, with one
# Secret and a hostname, and waits for the pod to become Ready. It builds the server image, pushes
# it to a local registry so the chart can pin it by digest, and removes the cluster and the
# registry when it ends.
#
# Needs docker, kind, kubectl, helm and openssl, and the pinned images in KIND_NODE_IMAGE and
# REGISTRY_IMAGE (security/supply-chain/build-tools.toml). Run it from the repository root.

set -euo pipefail

: "${KIND_NODE_IMAGE:?set KIND_NODE_IMAGE to the pinned kind node image}"
: "${REGISTRY_IMAGE:?set REGISTRY_IMAGE to the pinned registry image}"

cluster=grdr-chart
registry=grdr-chart-registry
registry_port=5001
namespace=grdr
release=grdr
console_host=grdr.example.invalid
operator_host="${release}-operator"
pod_appears_timeout=60
ready_timeout=300s
work="$(mktemp -d)"

cleanup() {
  kind delete cluster --name "$cluster" > /dev/null 2>&1 || true
  docker rm -f "$registry" > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

issue_cert() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj "/CN=$2" -addext "subjectAltName=DNS:$2" -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
    -keyout "$work/$1.key" -out "$work/$1.crt"
}

dump_pod_state() {
  kubectl --namespace "$namespace" get pods,events --output wide || true
  kubectl --namespace "$namespace" describe pods || true
  for pod in $(kubectl --namespace "$namespace" get pods --output name); do
    kubectl --namespace "$namespace" logs "$pod" --all-containers --prefix || true
  done
}

echo "Building the server image"
docker build --platform linux/amd64 --file deploy/docker/Containerfile.server \
  --tag "localhost:${registry_port}/grdr-server:ci" .

echo "Creating the cluster and its registry"
docker run --detach --publish "127.0.0.1:${registry_port}:5000" --name "$registry" "$REGISTRY_IMAGE" > /dev/null
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 180s
docker network connect kind "$registry"
for node in $(kind get nodes --name "$cluster"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/localhost:${registry_port}"
  printf '[host."http://%s:5000"]\n' "$registry" |
    docker exec --interactive "$node" sh -c "cat > /etc/containerd/certs.d/localhost:${registry_port}/hosts.toml"
done

timeout 30 bash -c "until curl -fsS http://127.0.0.1:${registry_port}/v2/ > /dev/null; do sleep 1; done"
docker push "localhost:${registry_port}/grdr-server:ci" > /dev/null
image_ref="$(docker inspect --format '{{index .RepoDigests 0}}' "localhost:${registry_port}/grdr-server:ci")"
digest="${image_ref#*@}"
echo "Pushed grdr-server at ${digest}"

echo "Creating the Secrets"
issue_cert console "$console_host"
issue_cert operator "$operator_host"
(
  umask 077
  for key in api-token enroll-token operator-token; do
    openssl rand -hex 32 | tr -d '\n' > "$work/$key"
  done
)
kubectl create namespace "$namespace"
kubectl --namespace "$namespace" create secret generic "$release" \
  --from-file=api-token="$work/api-token" \
  --from-file=enroll-token="$work/enroll-token" \
  --from-file=operator-token="$work/operator-token"
for plane in console operator; do
  kubectl --namespace "$namespace" create secret tls "${release}-${plane}-tls" \
    --cert "$work/${plane}.crt" --key "$work/${plane}.key"
done

echo "Rendering and installing the chart"
rendered="$work/rendered"
cargo run --locked --quiet -p grdr-interface-gen -- --render-packaging "$rendered"
helm install "$release" "$rendered/deploy/helm/grdr-server" --namespace "$namespace" \
  --set fullnameOverride="$release" \
  --set global.imageRegistry="localhost:${registry_port}" \
  --set image.digest="$digest" \
  --set publicUrl="https://${console_host}" \
  --set existingSecret="$release" \
  --set secrets.tlsExistingSecret="${release}-console-tls" \
  --set operator.tlsExistingSecret="${release}-operator-tls"

echo "Waiting for the pod to become Ready"
list_pods="kubectl --namespace $namespace get pods --selector app.kubernetes.io/instance=$release --output name"
timeout "$pod_appears_timeout" bash -c "until [ -n \"\$($list_pods)\" ]; do sleep 2; done"
if ! kubectl --namespace "$namespace" wait --for=condition=Ready pod \
  --selector "app.kubernetes.io/instance=${release}" --timeout "$ready_timeout"; then
  dump_pod_state
  exit 1
fi
echo "The server pod is Ready"

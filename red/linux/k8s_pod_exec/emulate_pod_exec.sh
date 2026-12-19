#!/usr/bin/env bash
# RASD-Red · T1609 · commands run inside a pod through the API server, as an intruder holding a cluster credential does.
# Creates a namespace named after the run marker with one pod, a service account that may exec into pods and one that
# may only read them; runs `id` in the pod as the cluster admin over WebSocket (kubectl's default since 1.31, audited as verb get)
# and over SPDY (verb create), runs it again with the first service account's ten-minute token, lets the second one try
# and be refused (403), adds an ephemeral debug container to the pod (kubectl debug), then deletes the namespace. The
# API server's audit log records each request; the four commands that ran and the debug container must fire the rule,
# the refused one must not. Nothing that existed before the run is touched.
# Lab use only, with kubectl pointed at the lab cluster named in RASD_K8S_LAB_CONTEXT.
set -euo pipefail
marker=""; confirmed=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --marker) marker="${2:-}"; shift 2 ;;
    --lab-confirmed) confirmed=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
[[ $confirmed -eq 1 ]] || { echo "Refusing to run without --lab-confirmed." >&2; exit 2; }
# shellcheck source=../lab_guard.sh
source "$(dirname "$0")/../lab_guard.sh"; rasd_assert_lab
for tool in kubectl base64; do
  command -v "$tool" >/dev/null || { echo "$tool is needed on this lab host" >&2; exit 2; }
done
lab="${RASD_K8S_LAB_CONTEXT:-}"
[[ -n "$lab" ]] || { echo "set RASD_K8S_LAB_CONTEXT to the kubectl context of the lab cluster" >&2; exit 2; }
context=$(kubectl config current-context)
[[ "$context" == "$lab" ]] || { echo "Refusing: kubectl points at context $context, not the lab context $lab" >&2; exit 2; }
image="${RASD_K8S_IMAGE:-registry.k8s.io/e2e-test-images/busybox:1.36.1-1}"
ns="rasd-${marker#rasd_}"
if kubectl get namespace "$ns" >/dev/null 2>&1; then
  echo "Refusing: a namespace named $ns already exists" >&2; exit 2
fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
kubectl create namespace "$ns" >/dev/null
kubectl label namespace "$ns" rasd-run="$marker" >/dev/null
kubectl -n "$ns" run "$ns" --image="$image" --image-pull-policy=IfNotPresent --restart=Never --labels="rasd-run=$marker" \
  -- sleep 600 >/dev/null
kubectl -n "$ns" create serviceaccount "$ns" >/dev/null
kubectl -n "$ns" create serviceaccount "$ns-denied" >/dev/null
kubectl -n "$ns" apply -f - >/dev/null <<YAML
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: $ns, namespace: $ns}
rules:
  - {apiGroups: [""], resources: [pods], verbs: [get]}
  - {apiGroups: [""], resources: [pods/exec], verbs: [get, create]}
YAML
kubectl -n "$ns" create rolebinding "$ns" --role="$ns" --serviceaccount="$ns:$ns" >/dev/null
kubectl -n "$ns" create role "$ns-denied" --verb=get --resource=pods >/dev/null
kubectl -n "$ns" create rolebinding "$ns-denied" --role="$ns-denied" --serviceaccount="$ns:$ns-denied" >/dev/null
kubectl -n "$ns" wait --for=condition=Ready "pod/$ns" --timeout=180s >/dev/null
echo "created namespace $ns with a running pod, a service account that may exec into pods and one that may only read them"
KUBECTL_REMOTE_COMMAND_WEBSOCKETS=true kubectl -n "$ns" exec "$ns" -- id >/dev/null
echo "ran id in pod $ns as the cluster admin over WebSocket"
KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false kubectl -n "$ns" exec "$ns" -- id >/dev/null
echo "ran id in pod $ns as the cluster admin over SPDY"
server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$tmp/ca.crt"
as_token() { local who="$1"; shift
  kubectl --kubeconfig=/dev/null --server="$server" --certificate-authority="$tmp/ca.crt" \
    --token="$(kubectl -n "$ns" create token "$who" --duration=10m)" -n "$ns" "$@"; }
as_token "$ns" exec "$ns" -- id >/dev/null
echo "ran id in pod $ns with the service account's token"
if as_token "$ns-denied" exec "$ns" -- id >/dev/null 2>&1; then
  echo "the service account without the right was let in" >&2; exit 1
fi
echo "the service account without the right was refused"
kubectl -n "$ns" debug "$ns" --image="$image" --image-pull-policy=IfNotPresent -- true >/dev/null 2>&1
echo "added an ephemeral debug container to pod $ns"
sleep 2
kubectl delete namespace "$ns" --wait=false >/dev/null
echo "deleting namespace $ns"

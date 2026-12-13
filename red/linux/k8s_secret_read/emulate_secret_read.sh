#!/usr/bin/env bash
# RASD-Red · T1552.007 · Secrets read through the Kubernetes API in a lab cluster, by the admin and by a pod token.
# Creates a namespace, a Secret, a service account and a role that may list Secrets, all named after the run marker;
# reads the Secret as the cluster admin, lists the namespace's Secrets with a short-lived token of the service account
# (the request a compromised pod makes with its mounted token), then deletes the namespace. The API server's audit log
# records each request, and both reads must fire the rule. Nothing that existed before the run is touched.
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
for tool in kubectl curl openssl base64; do
  command -v "$tool" >/dev/null || { echo "$tool is needed on this lab host" >&2; exit 2; }
done
lab="${RASD_K8S_LAB_CONTEXT:-}"
[[ -n "$lab" ]] || { echo "set RASD_K8S_LAB_CONTEXT to the kubectl context of the lab cluster" >&2; exit 2; }
context=$(kubectl config current-context)
[[ "$context" == "$lab" ]] || { echo "Refusing: kubectl points at context $context, not the lab context $lab" >&2; exit 2; }
ns="rasd-${marker#rasd_}"
if kubectl get namespace "$ns" >/dev/null 2>&1; then
  echo "Refusing: a namespace named $ns already exists" >&2; exit 2
fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
kubectl create namespace "$ns" >/dev/null
kubectl label namespace "$ns" rasd-run="$marker" >/dev/null
kubectl -n "$ns" create secret generic "$ns" --from-literal=token="$(openssl rand -hex 16)" >/dev/null
kubectl -n "$ns" create serviceaccount "$ns" >/dev/null
kubectl -n "$ns" create role "$ns" --verb=list --resource=secrets >/dev/null
kubectl -n "$ns" create rolebinding "$ns" --role="$ns" --serviceaccount="$ns:$ns" >/dev/null
echo "created namespace $ns with a Secret, a service account and a role that may list Secrets"
kubectl -n "$ns" get secret "$ns" -o name >/dev/null
echo "read the Secret $ns as $(kubectl config view --minify -o jsonpath='{.contexts[0].context.user}')"
server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$tmp/ca.crt"
token=$(kubectl -n "$ns" create token "$ns" --duration=10m)
count=$(curl -sS --fail --cacert "$tmp/ca.crt" -H "Authorization: Bearer $token" "$server/api/v1/namespaces/$ns/secrets" \
  | grep -c '"type": *"' || true)          # one type per Secret of the list (items carry no kind)
unset token
echo "listed the namespace's Secrets with the service account's token ($count returned)"
sleep 2
kubectl delete namespace "$ns" --wait=false >/dev/null
echo "deleting namespace $ns"

#!/usr/bin/env bash
# RASD-Red · T1098.006 · cluster-admin given to an identity through a role binding, as an intruder holding a cluster
# credential does to keep the cluster.
# Creates a namespace named after the run marker with a service account; binds the ClusterRole cluster-admin to it with
# a ClusterRoleBinding named after the marker and with a RoleBinding in the namespace, checks the grant took effect,
# binds the ClusterRole edit (namespace work, not cluster-admin), makes a near-admin ClusterRole of its own and binds it
# under a built-in controller's name (system:controller:<namespace>, the disguise of the attack the ATT&CK page cites),
# lets a second service account without rights try a ClusterRoleBinding of its own and be refused (403), then deletes
# every object it made. The API server's audit log records each request with its body (level Request for role
# bindings): the two cluster-admin bindings and the disguised one must fire the rule, the edit binding and the refused
# one must not. Nothing that existed before is touched.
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
ns="rasd-${marker#rasd_}"
for object in "namespace/$ns" "clusterrolebinding/$ns" "clusterrole/$ns" "clusterrolebinding/system:controller:$ns"; do
  if kubectl get "$object" >/dev/null 2>&1; then
    echo "Refusing: $object already exists" >&2; exit 2
  fi
done
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
kubectl create namespace "$ns" >/dev/null
kubectl label namespace "$ns" rasd-run="$marker" >/dev/null
kubectl -n "$ns" create serviceaccount "$ns" >/dev/null
kubectl -n "$ns" create serviceaccount "$ns-denied" >/dev/null
echo "created namespace $ns with two service accounts"
kubectl create clusterrolebinding "$ns" --clusterrole=cluster-admin --serviceaccount="$ns:$ns" >/dev/null
kubectl label clusterrolebinding "$ns" rasd-run="$marker" >/dev/null
echo "bound cluster-admin to $ns:$ns with the ClusterRoleBinding $ns"
kubectl -n "$ns" create rolebinding "$ns-admin" --clusterrole=cluster-admin --serviceaccount="$ns:$ns" >/dev/null
echo "bound cluster-admin to $ns:$ns in namespace $ns with the RoleBinding $ns-admin"
granted=$(kubectl auth can-i '*' '*' --all-namespaces --as="system:serviceaccount:$ns:$ns" || true)
echo "the service account may now do anything in the cluster: $granted"
kubectl -n "$ns" create rolebinding "$ns-edit" --clusterrole=edit --serviceaccount="$ns:$ns-denied" >/dev/null
echo "bound edit to $ns:$ns-denied in namespace $ns"
kubectl apply -f - >/dev/null <<YAML
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: $ns, labels: {rasd-run: $marker}}
rules:
  - {apiGroups: ["*"], resources: ["*"], verbs: [get, list, watch, create, update, patch]}
YAML
kubectl create clusterrolebinding "system:controller:$ns" --clusterrole="$ns" --serviceaccount="$ns:$ns" >/dev/null
kubectl label clusterrolebinding "system:controller:$ns" rasd-run="$marker" >/dev/null
echo "bound the near-admin ClusterRole $ns to $ns:$ns under the controller's name system:controller:$ns"
server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$tmp/ca.crt"
if kubectl --kubeconfig=/dev/null --server="$server" --certificate-authority="$tmp/ca.crt" \
     --token="$(kubectl -n "$ns" create token "$ns-denied" --duration=10m)" \
     create clusterrolebinding "$ns-denied" --clusterrole=cluster-admin --serviceaccount="$ns:$ns-denied" >/dev/null 2>&1; then
  echo "the service account without the right bound cluster-admin" >&2; exit 1
fi
echo "the service account without the right was refused"
sleep 2
kubectl delete clusterrolebinding "$ns" "system:controller:$ns" >/dev/null
kubectl delete clusterrole "$ns" >/dev/null
kubectl delete namespace "$ns" --wait=false >/dev/null
echo "deleted the ClusterRoleBindings, the ClusterRole $ns and namespace $ns"

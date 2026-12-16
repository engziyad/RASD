#!/usr/bin/env bash
# RASD-Red cleanup · k8s_cluster_admin_binding. Deletes the two ClusterRoleBindings, the ClusterRole and the namespace
# named after the marker (service accounts and role bindings are in the namespace), each only when it carries the run's
# label, and waits until they are gone. Exit code 0 only when all are verified absent.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
command -v kubectl >/dev/null || { echo "[cleanup] verified: kubectl is not on this host, so the run created nothing from it"; exit 0; }
lab="${RASD_K8S_LAB_CONTEXT:-}"
[[ -n "$lab" ]] || { echo "[cleanup] set RASD_K8S_LAB_CONTEXT to the lab context the run used" >&2; exit 1; }
context=$(kubectl config current-context)
[[ "$context" == "$lab" ]] || { echo "[cleanup] kubectl points at context $context, not the lab context $lab" >&2; exit 1; }
ns="rasd-${marker#rasd_}"
for object in "clusterrolebinding/$ns" "clusterrolebinding/system:controller:$ns" "clusterrole/$ns" "namespace/$ns"; do
  if kubectl get "$object" >/dev/null 2>&1; then
    [[ "$(kubectl get "$object" -o jsonpath='{.metadata.labels.rasd-run}')" == "$marker" ]] \
      || { echo "[cleanup] $object does not carry the label rasd-run=$marker: left alone" >&2; exit 1; }
    kubectl delete "$object" --wait=true --timeout=120s >/dev/null
  fi
  if kubectl get "$object" >/dev/null 2>&1; then
    echo "[cleanup] $object is still there" >&2; exit 1
  fi
done
echo "[cleanup] verified: no ClusterRoleBinding, ClusterRole or namespace of the run ($ns)"

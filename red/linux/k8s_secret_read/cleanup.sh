#!/usr/bin/env bash
# RASD-Red cleanup · k8s_secret_read. Deletes the namespace named after the marker, which holds everything the run made
# (Secret, service account, role, role binding), and waits until it is gone. Exit code 0 only when it is verified absent.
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
if kubectl get namespace "$ns" >/dev/null 2>&1; then
  [[ "$(kubectl get namespace "$ns" -o jsonpath='{.metadata.labels.rasd-run}')" == "$marker" ]] \
    || { echo "[cleanup] namespace $ns does not carry the label rasd-run=$marker: left alone" >&2; exit 1; }
  kubectl delete namespace "$ns" --wait=true --timeout=120s >/dev/null
fi
if kubectl get namespace "$ns" >/dev/null 2>&1; then
  echo "[cleanup] the namespace $ns is still there" >&2; exit 1
fi
echo "[cleanup] verified: no namespace named $ns"

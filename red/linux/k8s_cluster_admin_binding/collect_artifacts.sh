#!/usr/bin/env bash
# RASD-Red collect · k8s_cluster_admin_binding. Saves the API server audit records that name the run's namespace to $RASD_OUT_DIR
# and prints the file path. The audit log is read from RASD_K8S_AUDIT_LOG (a file this host can read) or, on a kind
# cluster, from the control-plane container named in RASD_KIND_NODE.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
ns="rasd-${marker#rasd_}"
out="${RASD_OUT_DIR:-.}/k8s-audit-$marker.jsonl"
mkdir -p "$(dirname "$out")"
if [[ -n "${RASD_K8S_AUDIT_LOG:-}" ]]; then
  grep -F "\"$ns\"" "$RASD_K8S_AUDIT_LOG" > "$out" || true
elif [[ -n "${RASD_KIND_NODE:-}" ]]; then
  docker exec "$RASD_KIND_NODE" cat /var/log/kubernetes/kube-apiserver-audit.log | grep -F "\"$ns\"" > "$out" || true
else
  echo "set RASD_K8S_AUDIT_LOG or RASD_KIND_NODE to read the audit log" >&2; exit 2
fi
echo "$out"

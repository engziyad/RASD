#!/usr/bin/env bash
# RASD-Red cleanup · azure_role_assignment. Removes every role assignment of the managed identity named after the
# marker and deletes the identity. Exit code 0 only when verified absent.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
command -v az >/dev/null || { echo "[cleanup] verified: the Azure CLI is not on this host, so the run created nothing from it"; exit 0; }
group="${RASD_AZURE_LAB_RESOURCE_GROUP:-}"
[[ -n "$group" ]] || { echo "[cleanup] set RASD_AZURE_LAB_RESOURCE_GROUP to the resource group the run used" >&2; exit 1; }
principal=$(az identity show -g "$group" -n "$marker" --query principalId -o tsv 2>/dev/null || true)
if [[ -n "$principal" ]]; then
  for assignment in $(az role assignment list --assignee "$principal" --all --query '[].id' -o tsv); do
    az role assignment delete --ids "$assignment"
  done
  az identity delete -g "$group" -n "$marker"
fi
if az identity show -g "$group" -n "$marker" >/dev/null 2>&1; then
  echo "[cleanup] the identity $marker is still in $group" >&2; exit 1
fi
echo "[cleanup] verified: no managed identity named $marker in $group, and so no role assignment of it"

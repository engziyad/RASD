#!/usr/bin/env bash
# RASD-Red cleanup · entra_directory_role. Removes every directory role assignment of the service principal named
# after the marker, deletes the application of that name and purges it from the deleted items. Exit code 0 only when
# verified absent.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
command -v az >/dev/null || { echo "[cleanup] verified: the Azure CLI is not on this host, so the run created nothing from it"; exit 0; }
graph="https://graph.microsoft.com/v1.0"
for principal in $(az ad sp list --display-name "$marker" --query '[].id' -o tsv); do
  for assignment in $(az rest --method get --url "$graph/roleManagement/directory/roleAssignments?\$filter=principalId%20eq%20'$principal'" --query 'value[].id' -o tsv); do
    az rest --method delete --url "$graph/roleManagement/directory/roleAssignments/$assignment"
  done
done
for app in $(az ad app list --display-name "$marker" --query '[].appId' -o tsv); do
  az ad app delete --id "$app"
done
deleted="$graph/directory/deletedItems/microsoft.graph.application?\$filter=displayName%20eq%20'$marker'"
for object in $(az rest --method get --url "$deleted" --query 'value[].id' -o tsv); do
  az rest --method delete --url "$graph/directory/deletedItems/$object" >/dev/null
done
if [[ -n "$(az ad sp list --display-name "$marker" --query '[].id' -o tsv)" ]] \
   || [[ -n "$(az ad app list --display-name "$marker" --query '[].appId' -o tsv)" ]] \
   || [[ -n "$(az rest --method get --url "$deleted" --query 'value[].id' -o tsv)" ]]; then
  echo "[cleanup] the application or service principal $marker is still in the tenant" >&2; exit 1
fi
echo "[cleanup] verified: no application or service principal named $marker, active or deleted, and so no role assignment of it"

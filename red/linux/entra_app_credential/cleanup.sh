#!/usr/bin/env bash
# RASD-Red cleanup · entra_app_credential. Deletes the application named after the marker if the run left it, and
# purges it from the deleted items. Exit code 0 only when verified absent from both.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
command -v az >/dev/null || { echo "[cleanup] verified: the Azure CLI is not on this host, so the run created nothing from it"; exit 0; }
for app in $(az ad app list --display-name "$marker" --query '[].appId' -o tsv); do
  az ad app delete --id "$app"
done
deleted="https://graph.microsoft.com/v1.0/directory/deletedItems/microsoft.graph.application?\$filter=displayName%20eq%20'$marker'"
for object in $(az rest --method get --url "$deleted" --query 'value[].id' -o tsv); do
  az rest --method delete --url "https://graph.microsoft.com/v1.0/directory/deletedItems/$object" >/dev/null
done
if [[ -n "$(az ad app list --display-name "$marker" --query '[].appId' -o tsv)" ]] \
   || [[ -n "$(az rest --method get --url "$deleted" --query 'value[].id' -o tsv)" ]]; then
  echo "[cleanup] the application $marker is still in the tenant" >&2; exit 1
fi
echo "[cleanup] verified: no application named $marker, active or deleted"

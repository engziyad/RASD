#!/usr/bin/env bash
# RASD-Red · T1098.003 · a privileged Azure role given to an identity the run creates, then everything removed.
# Creates a user-assigned managed identity named after the run marker in the lab resource group, gives it Contributor
# on that resource group, removes the assignment and deletes the identity: the activity log records each operation.
# Nothing that existed before the run is touched. cleanup.sh removes the assignment and the identity by the marker if
# the run left them. Lab use only, with az logged in to the lab subscription.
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
command -v az >/dev/null || { echo "the Azure CLI (az) is not installed on this lab host" >&2; exit 2; }
subscription="${RASD_AZURE_LAB_SUBSCRIPTION:-}"; group="${RASD_AZURE_LAB_RESOURCE_GROUP:-}"
[[ "$subscription" =~ ^[0-9a-fA-F-]{36}$ ]] || { echo "set RASD_AZURE_LAB_SUBSCRIPTION to the lab subscription's id" >&2; exit 2; }
[[ -n "$group" ]] || { echo "set RASD_AZURE_LAB_RESOURCE_GROUP to the lab resource group" >&2; exit 2; }
current=$(az account show --query id -o tsv)
[[ "${current,,}" == "${subscription,,}" ]] || { echo "Refusing: az is on subscription $current, not the lab subscription" >&2; exit 2; }
if az identity show -g "$group" -n "$marker" >/dev/null 2>&1; then
  echo "Refusing: an identity named $marker already exists in $group" >&2; exit 2
fi
scope="/subscriptions/$subscription/resourceGroups/$group"
principal=$(az identity create -g "$group" -n "$marker" --tags "rasd-run=$marker" --query principalId -o tsv)
echo "created managed identity $marker in $group"
sleep 20     # the new identity's service principal reaches the directory before a role can name it
assignment=$(az role assignment create --assignee-object-id "$principal" --assignee-principal-type ServicePrincipal \
  --role Contributor --scope "$scope" --description "$marker" --query id -o tsv)
echo "gave $marker the Contributor role on $group"
sleep 5
az role assignment delete --ids "$assignment"
echo "removed the role assignment"
az identity delete -g "$group" -n "$marker"
echo "deleted managed identity $marker"

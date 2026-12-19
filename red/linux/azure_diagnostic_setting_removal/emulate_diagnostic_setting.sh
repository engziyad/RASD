#!/usr/bin/env bash
# RASD-Red · T1685.002 · a diagnostic setting the run creates on a lab resource, then deletes.
# Writes one diagnostic setting named after the run marker on the resource in RASD_AZURE_RESOURCE_ID, sending its
# logs to the workspace in RASD_AZURE_WORKSPACE_ID, and deletes it: the activity log records the write and the delete.
# Nothing that existed before the run is touched. cleanup.sh deletes the setting by its name if it is still there.
# Lab use only, with az logged in to the lab subscription (a managed identity or az login).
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
resource="${RASD_AZURE_RESOURCE_ID:-}"; workspace="${RASD_AZURE_WORKSPACE_ID:-}"
[[ "$resource" == /subscriptions/* ]] || { echo "set RASD_AZURE_RESOURCE_ID to the lab resource the setting goes on" >&2; exit 2; }
[[ "$workspace" == /subscriptions/* ]] || { echo "set RASD_AZURE_WORKSPACE_ID to the lab Log Analytics workspace" >&2; exit 2; }
if az monitor diagnostic-settings show --name "$marker" --resource "$resource" >/dev/null 2>&1; then
  echo "Refusing: a diagnostic setting named $marker already exists on the resource" >&2; exit 2
fi
category=$(az monitor diagnostic-settings categories list --resource "$resource" --query "value[?categoryType=='Logs'] | [0].name" -o tsv)
[[ -n "$category" ]] || { echo "the resource offers no log category to export" >&2; exit 2; }
az monitor diagnostic-settings create --name "$marker" --resource "$resource" --workspace "$workspace" \
  --logs "[{\"category\": \"$category\", \"enabled\": true}]" -o none
echo "created diagnostic setting $marker ($category to the lab workspace)"
sleep 5
az monitor diagnostic-settings delete --name "$marker" --resource "$resource"
echo "deleted diagnostic setting $marker"

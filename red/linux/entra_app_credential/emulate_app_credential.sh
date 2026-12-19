#!/usr/bin/env bash
# RASD-Red · T1098.001 · a client secret added to an application registration the run creates, then everything removed.
# Registers an application named after the run marker in the lab tenant, adds a client secret to it (the value is
# never printed or written), deletes the application and purges it from the deleted items: Entra ID's audit log
# records each step. Nothing that existed before the run is touched. cleanup.sh removes the application by its name
# if it is still there. Lab use only, with az logged in to the lab tenant.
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
tenant="${RASD_ENTRA_LAB_TENANT:-}"
[[ "$tenant" =~ ^[0-9a-fA-F-]{36}$ ]] || { echo "set RASD_ENTRA_LAB_TENANT to the lab tenant's id" >&2; exit 2; }
current=$(az account show --query tenantId -o tsv)
[[ "${current,,}" == "${tenant,,}" ]] || { echo "Refusing: az is logged in to tenant $current, not the lab tenant $tenant" >&2; exit 2; }
if [[ -n "$(az ad app list --display-name "$marker" --query '[].appId' -o tsv)" ]]; then
  echo "Refusing: an application named $marker already exists in the tenant" >&2; exit 2
fi
app=$(az ad app create --display-name "$marker" --query appId -o tsv)
object=$(az ad app show --id "$app" --query id -o tsv)
echo "registered application $marker ($app)"
az ad app credential reset --id "$app" --append --display-name "$marker" --years 1 --query appId -o tsv >/dev/null
echo "added a client secret named $marker to the application (value not shown)"
sleep 5
az ad app delete --id "$app"
az rest --method delete --url "https://graph.microsoft.com/v1.0/directory/deletedItems/$object" >/dev/null
echo "deleted and purged application $marker"

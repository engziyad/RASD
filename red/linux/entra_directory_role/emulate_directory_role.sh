#!/usr/bin/env bash
# RASD-Red · T1098.003 · a directory role given to a service principal the run creates, then everything removed.
# Registers an application named after the run marker in the lab tenant, creates its service principal, assigns it
# the Directory Readers role (read-only), removes the assignment, then deletes the application and purges it from
# the deleted items: Entra ID's audit log records each step. Nothing that existed before the run is touched.
# cleanup.sh removes the role assignment and the application by the marker if the run left them. Lab use only, with
# az logged in to the lab tenant as an account that may assign roles.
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
readers="88d8e3e3-8f55-4a1e-953a-9b9898b8876b"     # the Directory Readers role template
app=$(az ad app create --display-name "$marker" --query appId -o tsv)
object=$(az ad app show --id "$app" --query id -o tsv)
principal=$(az ad sp create --id "$app" --query id -o tsv)
echo "registered application $marker ($app) and its service principal"
assignment=$(az rest --method post --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments" \
  --body "{\"principalId\": \"$principal\", \"roleDefinitionId\": \"$readers\", \"directoryScopeId\": \"/\"}" --query id -o tsv)
echo "assigned the Directory Readers role to the service principal $marker"
sleep 5
az rest --method delete --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments/$assignment"
echo "removed the role assignment"
az ad app delete --id "$app"
az rest --method delete --url "https://graph.microsoft.com/v1.0/directory/deletedItems/$object" >/dev/null
echo "deleted and purged application $marker"

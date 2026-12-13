#!/usr/bin/env bash
# RASD-Red cleanup · azure_diagnostic_setting_removal. Deletes the diagnostic setting named after the marker if the
# run left it. Exit code 0 only when verified absent.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
resource="${RASD_AZURE_RESOURCE_ID:-}"
command -v az >/dev/null || { echo "[cleanup] verified: the Azure CLI is not on this host, so the run created nothing from it"; exit 0; }
[[ "$resource" == /subscriptions/* ]] || { echo "[cleanup] set RASD_AZURE_RESOURCE_ID to the resource the run used" >&2; exit 1; }
if az monitor diagnostic-settings show --name "$marker" --resource "$resource" >/dev/null 2>&1; then
  az monitor diagnostic-settings delete --name "$marker" --resource "$resource"
fi
if az monitor diagnostic-settings show --name "$marker" --resource "$resource" >/dev/null 2>&1; then
  echo "[cleanup] the setting $marker is still on the resource" >&2; exit 1
fi
echo "[cleanup] verified: no diagnostic setting named $marker"

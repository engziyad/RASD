#!/usr/bin/env bash
# RASD-Red collect · entra_directory_role. Saves Entra ID's audit records of the run's role assignment (the
# RoleManagement records of the last hour, read through Microsoft Graph, whose target is named after the marker) to
# $RASD_OUT_DIR and prints the file path.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
out="${RASD_OUT_DIR:-.}/entra-audit-$marker.json"
mkdir -p "$(dirname "$out")"
az rest --method get -o json \
  --url "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?\$filter=category%20eq%20'RoleManagement'%20and%20activityDateTime%20ge%20$(date -u -d '-1 hour' +%FT%TZ)" \
  | jq --arg m "$marker" '{value: [.value[] | select(tostring | contains($m))]}' > "$out"
echo "$out"

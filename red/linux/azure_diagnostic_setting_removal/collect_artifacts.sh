#!/usr/bin/env bash
# RASD-Red collect · azure_diagnostic_setting_removal. Saves the activity log records of the run's own setting (the
# operations on the diagnosticSettings resource named after the marker) to $RASD_OUT_DIR and prints the file path.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
out="${RASD_OUT_DIR:-.}/activity-$marker.json"
mkdir -p "$(dirname "$out")"
az monitor activity-log list --offset 1h --query "[?contains(resourceId, '$marker')]" -o json > "$out"
echo "$out"

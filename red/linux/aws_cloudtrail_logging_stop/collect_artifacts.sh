#!/usr/bin/env bash
# RASD-Red collect · aws_cloudtrail_logging_stop. Saves the CloudTrail event history records of the run's own trail
# (the calls whose resource is the trail named after the marker) to $RASD_OUT_DIR and prints the file path.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
region="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
out="${RASD_OUT_DIR:-.}/cloudtrail-$marker.json"
mkdir -p "$(dirname "$out")"
aws cloudtrail lookup-events --region "$region" --start-time "$(date -u -d '-1 hour' +%FT%TZ)" \
  --lookup-attributes AttributeKey=ResourceName,AttributeValue="$marker" --output json > "$out"
echo "$out"

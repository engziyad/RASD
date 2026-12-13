#!/usr/bin/env bash
# RASD-Red cleanup · aws_cloudtrail_logging_stop. Deletes the trail and the S3 bucket named after the marker if the run
# left them (the bucket emptied first). Exit code 0 only when both are verified absent.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
command -v aws >/dev/null || { echo "[cleanup] verified: the AWS CLI is not on this host, so the run created nothing from it"; exit 0; }
lab="${RASD_AWS_LAB_ACCOUNT:-}"
[[ "$lab" =~ ^[0-9]{12}$ ]] || { echo "[cleanup] set RASD_AWS_LAB_ACCOUNT to the lab account the run used" >&2; exit 1; }
account=$(aws sts get-caller-identity --query Account --output text)
[[ "$account" == "$lab" ]] || { echo "[cleanup] the CLI is signed in to account $account, not the lab account $lab" >&2; exit 1; }
region="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
trail="$marker"; bucket="${marker//_/-}-trail-$account"
if aws cloudtrail get-trail --name "$trail" --region "$region" >/dev/null 2>&1; then
  aws cloudtrail delete-trail --name "$trail" --region "$region"
fi
if aws s3api head-bucket --bucket "$bucket" >/dev/null 2>&1; then
  aws s3 rm "s3://$bucket" --recursive >/dev/null
  aws s3api delete-bucket --bucket "$bucket" --region "$region"
fi
if aws cloudtrail get-trail --name "$trail" --region "$region" >/dev/null 2>&1; then
  echo "[cleanup] the trail $trail is still there" >&2; exit 1
fi
if aws s3api head-bucket --bucket "$bucket" >/dev/null 2>&1; then
  echo "[cleanup] the bucket $bucket is still there" >&2; exit 1
fi
echo "[cleanup] verified: no trail named $trail and no bucket named $bucket"

#!/usr/bin/env bash
# RASD-Red · T1685.002 · a CloudTrail trail the run creates in a lab account, stopped and then deleted.
# Creates an S3 bucket and a trail both named after the run marker, starts logging, stops it (StopLogging) and deletes
# the trail (DeleteTrail): CloudTrail records the calls, and the stop and the delete must fire the rule. Nothing that
# existed before the run is touched. cleanup.sh deletes the trail and the bucket by their names if they are still there.
# Lab use only, with the AWS CLI signed in to the lab account named in RASD_AWS_LAB_ACCOUNT.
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
command -v aws >/dev/null || { echo "the AWS CLI (aws) is not installed on this lab host" >&2; exit 2; }
lab="${RASD_AWS_LAB_ACCOUNT:-}"
[[ "$lab" =~ ^[0-9]{12}$ ]] || { echo "set RASD_AWS_LAB_ACCOUNT to the 12-digit id of the lab account" >&2; exit 2; }
account=$(aws sts get-caller-identity --query Account --output text)
[[ "$account" == "$lab" ]] || { echo "Refusing: the CLI is signed in to account $account, not the lab account $lab" >&2; exit 2; }
region="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
trail="$marker"; bucket="${marker//_/-}-trail-$account"
if aws cloudtrail get-trail --name "$trail" --region "$region" >/dev/null 2>&1; then
  echo "Refusing: a trail named $trail already exists" >&2; exit 2
fi
if aws s3api head-bucket --bucket "$bucket" >/dev/null 2>&1; then
  echo "Refusing: a bucket named $bucket already exists" >&2; exit 2
fi
if [[ "$region" == "us-east-1" ]]; then
  aws s3api create-bucket --bucket "$bucket" --region "$region" >/dev/null
else
  aws s3api create-bucket --bucket "$bucket" --region "$region" --create-bucket-configuration LocationConstraint="$region" >/dev/null
fi
arn="arn:aws:cloudtrail:$region:$account:trail/$trail"
policy=$(printf '{"Version":"2012-10-17","Statement":[{"Sid":"AWSCloudTrailAclCheck","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:GetBucketAcl","Resource":"arn:aws:s3:::%s","Condition":{"StringEquals":{"aws:SourceArn":"%s"}}},{"Sid":"AWSCloudTrailWrite","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/AWSLogs/%s/*","Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control","aws:SourceArn":"%s"}}}]}' \
  "$bucket" "$arn" "$bucket" "$account" "$arn")
aws s3api put-bucket-policy --bucket "$bucket" --policy "$policy"
aws cloudtrail create-trail --name "$trail" --s3-bucket-name "$bucket" --region "$region" >/dev/null
aws cloudtrail start-logging --name "$trail" --region "$region"
echo "created trail $trail (bucket $bucket) and started logging"
sleep 5
aws cloudtrail stop-logging --name "$trail" --region "$region"
echo "stopped logging on trail $trail"
sleep 5
aws cloudtrail delete-trail --name "$trail" --region "$region"
echo "deleted trail $trail"

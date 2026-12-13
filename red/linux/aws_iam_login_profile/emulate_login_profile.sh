#!/usr/bin/env bash
# RASD-Red · T1098.001 · a console password given to an IAM user the run creates in a lab account, then removed.
# Creates an IAM user named after the run marker, gives it a console password (CreateLoginProfile) made on the spot and
# never written anywhere, then deletes the password and the user: CloudTrail records the calls, and CreateLoginProfile
# must fire the rule. Nothing that existed before the run is touched. cleanup.sh removes the user by its name.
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
command -v openssl >/dev/null || { echo "openssl is needed to make the throwaway password" >&2; exit 2; }
lab="${RASD_AWS_LAB_ACCOUNT:-}"
[[ "$lab" =~ ^[0-9]{12}$ ]] || { echo "set RASD_AWS_LAB_ACCOUNT to the 12-digit id of the lab account" >&2; exit 2; }
account=$(aws sts get-caller-identity --query Account --output text)
[[ "$account" == "$lab" ]] || { echo "Refusing: the CLI is signed in to account $account, not the lab account $lab" >&2; exit 2; }
user="$marker"
if aws iam get-user --user-name "$user" >/dev/null 2>&1; then
  echo "Refusing: an IAM user named $user already exists" >&2; exit 2
fi
aws iam create-user --user-name "$user" --tags Key=rasd-run,Value="$marker" >/dev/null
aws iam create-login-profile --user-name "$user" --no-password-reset-required \
  --password "Rasd-$(openssl rand -hex 16)-Aa1!" >/dev/null
echo "created IAM user $user and gave it a console password"
sleep 5
aws iam delete-login-profile --user-name "$user"
aws iam delete-user --user-name "$user"
echo "deleted the console password and the IAM user $user"

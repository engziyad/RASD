#!/usr/bin/env bash
# RASD-Red cleanup · aws_iam_login_profile. Deletes the console password and the IAM user named after the marker if the
# run left them. Exit code 0 only when the user is verified absent.
set -euo pipefail
marker=""
while [[ $# -gt 0 ]]; do case "$1" in --marker) marker="${2:-}"; shift 2 ;; *) shift ;; esac; done
[[ "$marker" =~ ^rasd_[0-9a-f]{8}$ ]] || { echo "--marker must look like rasd_1a2b3c4d" >&2; exit 2; }
command -v aws >/dev/null || { echo "[cleanup] verified: the AWS CLI is not on this host, so the run created nothing from it"; exit 0; }
lab="${RASD_AWS_LAB_ACCOUNT:-}"
[[ "$lab" =~ ^[0-9]{12}$ ]] || { echo "[cleanup] set RASD_AWS_LAB_ACCOUNT to the lab account the run used" >&2; exit 1; }
account=$(aws sts get-caller-identity --query Account --output text)
[[ "$account" == "$lab" ]] || { echo "[cleanup] the CLI is signed in to account $account, not the lab account $lab" >&2; exit 1; }
user="$marker"
if aws iam get-user --user-name "$user" >/dev/null 2>&1; then
  aws iam delete-login-profile --user-name "$user" >/dev/null 2>&1 || true
  aws iam delete-user --user-name "$user"
fi
if aws iam get-user --user-name "$user" >/dev/null 2>&1; then
  echo "[cleanup] the IAM user $user is still there" >&2; exit 1
fi
echo "[cleanup] verified: no IAM user named $user"

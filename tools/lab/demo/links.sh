#!/usr/bin/env bash
# Prints a direct, tappable download link for each delivered file. Run in your own Cloud Shell.
# Links are read-only, signed under your login, valid ~12h. No account key, nothing stored.
set -uo pipefail
ACC="${RASD_LAB_STORAGE:?the lab storage account name}"; CT=ops
EXP=$(date -u -d '+12 hours' '+%Y-%m-%dT%H:%MZ')
for f in ${RASD_FILES:-RASD-executive.mp4 RASD-demonstration.mp4 RASD-deliverables.tgz}; do
  url=$(az storage blob generate-sas --account-name "$ACC" -c "$CT" -n "rec/$f" \
        --permissions r --expiry "$EXP" --auth-mode login --as-user --full-uri -o tsv) \
    || { echo "!! failed for $f"; continue; }
  printf '\n=== %s ===\n%s\n' "$f" "$url"
done
echo
echo ">> tap each link above to download (valid ~12h)"

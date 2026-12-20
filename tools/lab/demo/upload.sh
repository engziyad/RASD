#!/usr/bin/env bash
# Upload the three final deliverables to the ops container with a short-lived SAS that is read
# from a file and never printed. The script echoes only an HTTP status and the blob name per
# file, so the token is never exposed in output. Usage: upload.sh <envfile>
# <envfile> holds two lines:  BASE=https://<lab storage account>.blob.core.windows.net/ops
#                             SAS=sv=...&...&sig=...        (unquoted & — parsed with sed, not sourced)
set -uo pipefail
ROOT=/var/lib/rasd-demo
ENVF=${1:?usage: upload.sh <envfile>}
BASE=$(sed -n 's/^BASE=//p' "$ENVF")
SAS=$(sed -n 's/^SAS=//p' "$ENVF")
[ -n "$BASE" ] && [ -n "$SAS" ] || { echo "ERR: BASE/SAS missing from env file"; exit 2; }

FILES="RASD-demonstration.mp4 RASD-executive.mp4 RASD-deliverables.tgz"
echo "--- upload (PUT) ---"
for f in $FILES; do
  [ -f "$ROOT/$f" ] || { echo "MISSING $f"; continue; }
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 600 -X PUT \
    -H 'x-ms-blob-type: BlockBlob' --data-binary @"$ROOT/$f" "$BASE/rec/$f?$SAS")
  printf 'PUT  rec/%-28s -> %s  (%s bytes)\n' "$f" "$code" "$(stat -c %s "$ROOT/$f")"
done
echo "--- verify (HEAD) ---"
for f in $FILES; do
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 60 -I "$BASE/rec/$f?$SAS")
  printf 'HEAD rec/%-28s -> %s\n' "$f" "$code"
done
echo UPLOAD_DONE

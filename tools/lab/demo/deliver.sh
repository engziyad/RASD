#!/usr/bin/env bash
# Run this once in your own Azure Cloud Shell (Bash). It acts under your login, needs no account
# key, and stores nothing. It mints a short-lived (2h) least-privilege user-delegation SAS on the
# ops container and has the recording VM upload the three final deliverables to ops/rec/. If the VM
# is off it is started for the upload and deallocated again afterwards.
# Afterwards download them from: portal -> Storage browser -> containers -> ops -> rec/.
#
#   export RASD_LAB_STORAGE=<the lab storage account>
#   export RASD_FILM=2026-12-19      # optional: a film's parts and manifest instead of the 6 December files
#   curl -s https://raw.githubusercontent.com/engziyad/rasd/<branch>/tools/lab/demo/deliver.sh | bash
set -uo pipefail
ACC="${RASD_LAB_STORAGE:?the lab storage account name}"; CT=ops; RG=rasd-lab; VM=lab-splunk
EXP=$(date -u -d '+2 hours' '+%Y-%m-%dT%H:%MZ')

echo ">> minting a short-lived least-privilege user-delegation SAS (expires $EXP, no account key)"
SAS=$(az storage container generate-sas --account-name "$ACC" -n "$CT" \
      --permissions rcwl --expiry "$EXP" --auth-mode login --as-user -o tsv) \
  || { echo "!! SAS mint failed (see the error above)"; exit 1; }
BASE="https://$ACC.blob.core.windows.net/$CT"

state=$(az vm get-instance-view -g "$RG" -n "$VM" \
        --query "instanceView.statuses[?starts_with(code,'PowerState/')].code | [0]" -o tsv)
started=no
if [ "$state" != "PowerState/running" ]; then
  echo ">> $VM is ${state#PowerState/}: starting it for the upload (about two minutes)"
  az vm start -g "$RG" -n "$VM" -o none || { echo "!! could not start $VM"; exit 1; }
  started=yes
fi

if [ -n "${RASD_FILM:-}" ]; then
  SRC="/var/lib/rasd-demo/$RASD_FILM/parts"; DEST="rec/$RASD_FILM"; FILES='$(ls)'
else
  SRC="/var/lib/rasd-demo"; DEST="rec"; FILES='RASD-demonstration.mp4 RASD-executive.mp4 RASD-deliverables.tgz'
fi
echo ">> uploading from $VM:$SRC to $CT/$DEST/ ..."
REMOTE=$(cat <<REOF
set -u
BASE='$BASE'
SAS='$SAS'
cd '$SRC' || { echo "no $SRC"; exit 1; }
for f in $FILES; do
  [ -f "\$f" ] || { echo "MISSING \$f"; continue; }
  code=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 600 -X PUT \
    -H 'x-ms-blob-type: BlockBlob' --data-binary @"\$f" "\$BASE/$DEST/\$f?\$SAS")
  echo "PUT $DEST/\$f -> \$code  (\$(stat -c %s "\$f") bytes)"
done
REOF
)
out=$(az vm run-command invoke -g "$RG" -n "$VM" --command-id RunShellScript \
      --scripts "$REMOTE" --query 'value[0].message' -o tsv)
echo "$out"
if [ "$started" = yes ]; then
  echo ">> deallocating $VM again"
  az vm deallocate -g "$RG" -n "$VM" --no-wait -o none
fi

if echo "$out" | grep -q ' -> 201'; then
  echo
  echo ">> done. download the uploaded files from:"
  echo "   portal -> Storage browser -> containers -> ops -> rec/"
  echo "   RASD-demonstration.mp4   RASD-executive.mp4   RASD-deliverables.tgz"
elif echo "$out" | grep -q ' -> 403'; then
  echo
  echo "!! 403: your login mints the SAS but lacks DATA-plane write on the account. Pick one, then re-run:"
  echo "   A) portal -> $ACC -> Access Control (IAM) -> Add role assignment ->"
  echo "      'Storage Blob Data Contributor' -> assign to yourself -> wait ~3 min -> re-run."
fi

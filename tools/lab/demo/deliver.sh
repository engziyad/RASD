#!/usr/bin/env bash
# Run this once in your own Azure Cloud Shell (Bash). It acts under your login, needs no account
# key, and stores nothing. It mints a short-lived (2h) least-privilege user-delegation SAS on the
# ops container and has the recording VM upload the three final deliverables to ops/rec/. If the VM
# is off it is started for the upload and deallocated again afterwards.
# Afterwards download them from: portal -> Storage browser -> containers -> ops -> rec/.
#
#   export RASD_LAB_STORAGE=<the lab storage account>
#   export RASD_FILM=2026-12-19      # optional: a film's cuts, evidence and parts instead of the 6 December files
#
# The parts go first and the cuts last, so the cuts' lines are the ones the VM agent's output keeps
# (it shows only its last 4 KB). With RASD_FILM it ends by printing a read-only link (12h, signed under your login) to each cut,
# which opens the film directly on a phone.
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
  PAIRS="/var/lib/rasd-demo/$RASD_FILM/parts:rec/$RASD_FILM/parts /var/lib/rasd-demo/$RASD_FILM/out:rec/$RASD_FILM"
  FILES='$(ls)'
else
  PAIRS="/var/lib/rasd-demo:rec"; FILES='RASD-demonstration.mp4 RASD-executive.mp4 RASD-deliverables.tgz'
fi
echo ">> uploading from $VM to $CT/rec/ ..."
REMOTE=$(cat <<REOF
set -u
BASE='$BASE'
SAS='$SAS'
for pair in $PAIRS; do
  src=\${pair%%:*}; dest=\${pair#*:}
  cd "\$src" || { echo "no \$src"; continue; }
  for f in $FILES; do
    [ -f "\$f" ] || { echo "MISSING \$f"; continue; }
    code=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 900 -X PUT \
      -H 'x-ms-blob-type: BlockBlob' -H 'x-ms-blob-content-type: '\$(case "\$f" in *.mp4) echo video/mp4;; *) echo application/octet-stream;; esac) \
      --data-binary @"\$f" "\$BASE/\$dest/\$f?\$SAS")
    echo "PUT \$dest/\$f -> \$code  (\$(stat -c %s "\$f") bytes)"
  done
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

if [ -n "${RASD_FILM:-}" ] && echo "$out" | grep -q ' -> 201'; then
  LEXP=$(date -u -d '+12 hours' '+%Y-%m-%dT%H:%MZ')
  echo
  for f in $(echo "$out" | sed -n "s#^PUT rec/$RASD_FILM/\([^/ ]*\.mp4\) -> 201.*#\1#p"); do
    url=$(az storage blob generate-sas --account-name "$ACC" -c "$CT" -n "rec/$RASD_FILM/$f" \
          --permissions r --expiry "$LEXP" --auth-mode login --as-user --full-uri -o tsv) || continue
    printf '%s\n%s\n\n' "$f" "$url"
  done
  echo ">> tap a link above to watch or save the film (valid until $LEXP)"
elif echo "$out" | grep -q ' -> 201'; then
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

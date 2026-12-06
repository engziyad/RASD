#!/usr/bin/env bash
# Run this once in your own Azure Cloud Shell (Bash). It acts under your login, so it needs no
# account key and nothing is stored. It mints a short-lived (2h) least-privilege user-delegation
# SAS on the ops container and has the recording VM upload the three final deliverables straight
# to ops/rec/. Afterwards download them from: portal -> Storage browser -> containers -> ops -> rec/.
#
#   curl -s https://raw.githubusercontent.com/engziyad/RASD/demo-live/tools/lab/demo/deliver.sh | bash
set -uo pipefail
ACC=rasdlabf0b64c; CT=ops; RG=rasd-lab; VM=lab-splunk
EXP=$(date -u -d '+2 hours' '+%Y-%m-%dT%H:%MZ')

echo ">> minting a short-lived least-privilege user-delegation SAS (expires $EXP, no account key)"
SAS=$(az storage container generate-sas --account-name "$ACC" -n "$CT" \
      --permissions rcwl --expiry "$EXP" --auth-mode login --as-user -o tsv) \
  || { echo "!! SAS mint failed (see the error above)"; exit 1; }
BASE="https://$ACC.blob.core.windows.net/$CT"

echo ">> uploading the three deliverables from $VM to $CT/rec/ ..."
REMOTE=$(cat <<REOF
set -u
BASE='$BASE'
SAS='$SAS'
cd /var/lib/rasd-demo || { echo "no /var/lib/rasd-demo"; exit 1; }
for f in RASD-demonstration.mp4 RASD-executive.mp4 RASD-deliverables.tgz; do
  [ -f "\$f" ] || { echo "MISSING \$f"; continue; }
  code=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 600 -X PUT \
    -H 'x-ms-blob-type: BlockBlob' --data-binary @"\$f" "\$BASE/rec/\$f?\$SAS")
  echo "PUT rec/\$f -> \$code  (\$(stat -c %s "\$f") bytes)"
done
REOF
)
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunShellScript \
  --scripts "$REMOTE" --query 'value[0].message' -o tsv

echo
echo ">> done. the three files are now in ops/rec/ :"
echo "   RASD-demonstration.mp4   RASD-executive.mp4   RASD-deliverables.tgz"
echo ">> download them from: portal -> Storage browser -> containers -> ops -> rec/"

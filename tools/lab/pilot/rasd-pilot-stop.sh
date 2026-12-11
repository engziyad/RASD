#!/bin/sh
# Lab SIEM host: the pilot's end. On or after the date in /var/lib/rasd-lab/pilot/end-date (YYYY-MM-DD, UTC)
# it deallocates the pilot's machines through the host's own managed identity, this host last, so the pilot
# stops being billed whether or not anyone is watching. Installed by /etc/cron.d/rasd-pilot (hourly).
set -eu
STATE=${RASD_PILOT_STATE:-/var/lib/rasd-lab/pilot}
[ -f "$STATE/end-date" ] || exit 0
[ "$(date -u +%Y-%m-%d)" \< "$(cat "$STATE/end-date")" ] && exit 0
META=http://169.254.169.254/metadata
TOKEN=$(curl -s -H Metadata:true "$META/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
SUB=$(curl -s -H Metadata:true "$META/instance/compute/subscriptionId?api-version=2021-02-01&format=text")
RG=$(curl -s -H Metadata:true "$META/instance/compute/resourceGroupName?api-version=2021-02-01&format=text")
ME=$(curl -s -H Metadata:true "$META/instance/compute/name?api-version=2021-02-01&format=text")
echo "$(date -u +%FT%TZ) pilot end date reached: deallocating" >> "$STATE/pilot.log"
for VM in $(cat "$STATE/machines") "$ME"; do
  [ "$VM" = "$ME" ] && sleep 60
  curl -s -o /dev/null -w "$VM %{http_code}\n" -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Length: 0" \
    "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Compute/virtualMachines/$VM/deallocate?api-version=2023-09-01" >> "$STATE/pilot.log"
done

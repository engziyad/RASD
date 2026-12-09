#!/usr/bin/env bash
# pilot.sh - run from Azure Cloud Shell: bring a RASD lab up as a pilot and keep it read every hour.
#
#   tools/lab/pilot/pilot.sh up              start the pilot's machines in order, the router first
#   tools/lab/pilot/pilot.sh activity        pilot users on the domain controller, their activity on the file server
#   tools/lab/pilot/pilot.sh hourly          this branch on the SIEM host and an hourly reading from cron
#   tools/lab/pilot/pilot.sh first           one reading now, from the last 30 minutes
#   tools/lab/pilot/pilot.sh prove [RUN]     make each rare record once on the Windows hosts and let it lift "prove first"
#   tools/lab/pilot/pilot.sh pulse [off]     a beat every 20 minutes on the channels that are otherwise written only now and then
#   tools/lab/pilot/pilot.sh day [EARLIEST]  the pilot's day read by silence, replay, blindpath and infer
#   tools/lab/pilot/pilot.sh stop-on DATE    the SIEM host deallocates every pilot machine on DATE (UTC), itself last
#   tools/lab/pilot/pilot.sh status          power states, the last readings, spend since SINCE
#   tools/lab/pilot/pilot.sh down            deallocate now
#
# Names come from the environment: RG (rasd-lab), ROUTER, DC, FS, SIEM, WEB, BRANCH, WEBIP, DECOY. A lab pilot, not
# production: every machine here exists for testing, and the readings are labelled as a pilot wherever they go.
set -euo pipefail
RG=${RG:-rasd-lab}; ROUTER=${ROUTER:-lab-ndr}; DC=${DC:-lab-dc01}; FS=${FS:-lab-fs01}; SIEM=${SIEM:-lab-splunk}; WEB=${WEB:-lab-web01}
BRANCH=${BRANCH:-assurance-model}; WEBIP=${WEBIP:-192.168.56.130}; SINCE=${SINCE:-2026-11-01}; DECOY=${DECOY:-http://192.168.56.131}
here=$(cd "$(dirname "$0")" && pwd)
run_ps() { az vm run-command invoke -g "$RG" -n "$1" --command-id RunPowerShellScript --scripts @"$2" --parameters "${@:3}" --query "value[].message" -o tsv | tail -n 25; }
run_sh() { az vm run-command invoke -g "$RG" -n "$1" --command-id RunShellScript --scripts "$2" --query "value[0].message" -o tsv | tail -n 25; }

case "${1:-}" in
  up)
    az vm start -g "$RG" -n "$ROUTER" -o none; echo "$ROUTER started"
    az vm start --ids $(az vm list -g "$RG" --query "[?name=='$DC'||name=='$FS'||name=='$SIEM'||name=='$WEB'].id" -o tsv) -o none
    for vm in "$DC" "$FS" "$SIEM" "$WEB" "$ROUTER"; do az vm auto-shutdown -g "$RG" -n "$vm" --off -o none 2>/dev/null || true; done
    az vm list -g "$RG" -d --query "[].[name,powerState]" -o tsv ;;
  activity)
    secret="$(openssl rand -base64 18)aA1!"
    run_ps "$DC" "$here/Install-RasdPilotActivity.ps1" "Mode=users" "Password=$secret"
    run_ps "$FS" "$here/Install-RasdPilotActivity.ps1" "Mode=install" "Password=$secret" "WebHost=$WEBIP"
    unset secret ;;
  hourly)
    run_sh "$SIEM" "set -e; rm -rf /opt/rasd-pilot; git clone -q -b $BRANCH --depth 1 https://github.com/engziyad/RASD /opt/rasd-pilot; chmod +x /opt/rasd-pilot/tools/lab/pilot/*.sh; mkdir -p /var/lib/rasd-lab/pilot; printf '7 * * * * root /opt/rasd-pilot/tools/lab/pilot/rasd-pilot-hourly.sh >/dev/null 2>&1\n37 * * * * root /opt/rasd-pilot/tools/lab/pilot/rasd-pilot-stop.sh >/dev/null 2>&1\n' > /etc/cron.d/rasd-pilot; git -C /opt/rasd-pilot log --oneline -1; docker ps --format '{{.Names}} {{.Status}}'" ;;
  first)
    run_sh "$SIEM" "/opt/rasd-pilot/tools/lab/pilot/rasd-pilot-hourly.sh --earliest=-30m@m --latest=now; cd /opt/rasd-pilot; python3 rasd.py adopt /var/lib/rasd-lab/pilot/last-hour.jsonl --out /var/lib/rasd-lab/pilot/adopt-first.md | tail -n 12" ;;
  prove)
    run=${2:-pilot-$(date -u +%Y%m%d%H%M)}
    python3 tools/canary.py emit --rare --decoy "$DECOY" --run "$run" --rg "$RG" --host "$FS:windows" --host "$DC:windows"
    sleep 150
    run_sh "$SIEM" "RASD_PILOT_DECOY=$DECOY /opt/rasd-pilot/tools/lab/pilot/rasd-pilot-prove.sh $run $FS:windows $DC:windows" ;;
  pulse)
    python3 tools/canary.py pulse --run pilot-pulse --decoy "$DECOY" --rg "$RG" --host "$FS:windows" --host "$DC:windows" ${2:+--remove} ;;
  day)
    run_sh "$SIEM" "/opt/rasd-pilot/tools/lab/pilot/rasd-pilot-day.sh ${2:--24h@h}" ;;
  stop-on)
    date=${2:?give the end date, YYYY-MM-DD (UTC)}
    principal=$(az vm identity assign -g "$RG" -n "$SIEM" --query systemAssignedIdentity -o tsv)
    scope=$(az group show -n "$RG" --query id -o tsv)
    az role assignment create --assignee-object-id "$principal" --assignee-principal-type ServicePrincipal --role "Virtual Machine Contributor" --scope "$scope" -o none
    run_sh "$SIEM" "echo $date > /var/lib/rasd-lab/pilot/end-date; echo $ROUTER $DC $FS $WEB > /var/lib/rasd-lab/pilot/machines; cat /var/lib/rasd-lab/pilot/end-date /var/lib/rasd-lab/pilot/machines" ;;
  status)
    az vm list -g "$RG" -d --query "[].[name,powerState]" -o tsv
    run_sh "$SIEM" "cd /opt/rasd-pilot && python3 tools/pilot.py report --state /var/lib/rasd-lab/pilot | tail -n 30; tail -n 3 /var/lib/rasd-lab/pilot/pilot.log"
    az rest --method post --url "https://management.azure.com/subscriptions/$(az account show --query id -o tsv)/providers/Microsoft.CostManagement/query?api-version=2023-03-01" \
      --body "{\"type\":\"ActualCost\",\"timeframe\":\"Custom\",\"timePeriod\":{\"from\":\"$SINCE\",\"to\":\"$(date -u +%F)\"},\"dataset\":{\"granularity\":\"None\",\"aggregation\":{\"totalCost\":{\"name\":\"Cost\",\"function\":\"Sum\"}}}}" --query "properties.rows[0][0]" -o tsv ;;
  down)
    az vm deallocate --no-wait --ids $(az vm list -g "$RG" --query "[].id" -o tsv); echo "deallocation requested" ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac

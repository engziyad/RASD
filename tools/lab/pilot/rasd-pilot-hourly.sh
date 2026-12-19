#!/bin/sh
# Lab SIEM host: one pilot reading. Takes the last closed hour from the lab Splunk and gives it to
# tools/pilot.py, which keeps the hour, appends the reading and saves the baseline after the first day.
# Installed by /etc/cron.d/rasd-pilot (hourly). A lab pilot, not production.
set -eu
REPO=${RASD_PILOT_REPO:-/opt/rasd-pilot}
STATE=${RASD_PILOT_STATE:-/var/lib/rasd-lab/pilot}
mkdir -p "$STATE"
SP=$(docker ps --filter name=splunk --format '{{.Names}}' | head -1)
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SP")
SPLUNK_PASSWORD=$(docker exec "$SP" printenv SPLUNK_PASSWORD)
export SPLUNK_PASSWORD
cd "$REPO"
{
  python3 tools/pilot.py export --url "https://$IP:8089" --out "$STATE/last-hour.jsonl" "$@"
  python3 tools/pilot.py read "$STATE/last-hour.jsonl" --state "$STATE"
} >> "$STATE/pilot.log" 2>&1
tail -n 2 "$STATE/pilot.log"

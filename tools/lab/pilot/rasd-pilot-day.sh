#!/bin/sh
# Lab SIEM host: the pilot's day read by the techniques that read an export.
#
#   rasd-pilot-day.sh [EARLIEST]        default EARLIEST: -24h@h (Splunk time)
#
# Exports everything the pilot's machines sent since EARLIEST and gives the same file to `rasd silence`
# (where was the record broken, and is each quiet attested), `rasd replay` (what fired), `rasd blindpath`
# (can a route be walked with no alert) and `rasd infer` (what each alert implies). Writes day.jsonl and
# one JSON per tool under the pilot's state directory, and prints each tool's last lines.
# A lab pilot, not production.
set -eu
REPO=${RASD_PILOT_REPO:-/opt/rasd-pilot}
STATE=${RASD_PILOT_STATE:-/var/lib/rasd-lab/pilot}
since=${1:--24h@h}
mkdir -p "$STATE/day"
SP=$(docker ps --filter name=splunk --format '{{.Names}}' | head -1)
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SP")
SPLUNK_PASSWORD=$(docker exec "$SP" printenv SPLUNK_PASSWORD)
export SPLUNK_PASSWORD
cd "$REPO"
python3 tools/pilot.py export --url "https://$IP:8089" --out "$STATE/day/day.jsonl" "--earliest=$since" --latest=now | tail -n 1
for tool in silence replay blindpath infer; do
  echo "== $tool"
  python3 rasd.py "$tool" "$STATE/day/day.jsonl" --json "$STATE/day/$tool.json" > "$STATE/day/$tool.txt" 2>&1 || echo "$tool exited $?"
  grep -v '^\[+\]' "$STATE/day/$tool.txt" | grep -v '^[[:space:]]*$' | tail -n 4 | cut -c1-230
done

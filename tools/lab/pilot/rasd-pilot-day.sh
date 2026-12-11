#!/bin/sh
# Lab SIEM host: the pilot's day read by the techniques that read an export.
#
#   rasd-pilot-day.sh [EARLIEST]        default EARLIEST: -24h@h (Splunk time)
#
# Exports everything the pilot's machines sent since EARLIEST and gives the same file to `rasd silence`
# (where was the record broken, and is each quiet attested), `rasd replay` (what fired), `rasd blindpath`
# (can a route be walked with no alert), `rasd infer` (what each alert implies) and `rasd shadow ops price`
# (what each shadow rule would cost in noise on this day). Writes day.jsonl and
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
python3 tools/pilot.py export --url "https://$IP:8089" --out "$STATE/day/day.jsonl" --arrived "--earliest=$since" --latest=now | tail -n 1
# the route that matters in this lab: from the member server its users work on to the domain controller. Without
# it the walk guesses its ends from who sends what, and takes the decoy host for a target
origin=${RASD_PILOT_ORIGIN:-FS01.lab.local}; target=${RASD_PILOT_TARGET:-LAB-DC01.lab.local}
# the export takes what arrived in the window, so it also holds records stamped days earlier (a shutdown's tail,
# written at the next start). They are there for the record numbers; the stretch that is judged starts at the window
hours=$(printf '%s' "$since" | sed -n 's/^-\([0-9][0-9]*\)h@h$/\1/p')
from=""; [ -n "$hours" ] && from="--from $(date -u -d "$hours hours ago" +%Y-%m-%dT%H:00:00)"
for tool in silence replay blindpath infer; do
  echo "== $tool"
  ends=""
  case "$tool" in
    silence) ends="$from" ;;
    blindpath) ends="--origin $origin --target $target $from" ;;
    infer) ends="--origin $origin --target $target" ;;
  esac
  # shellcheck disable=SC2086
  python3 rasd.py "$tool" "$STATE/day/day.jsonl" $ends --json "$STATE/day/$tool.json" > "$STATE/day/$tool.txt" 2>&1 || echo "$tool exited $?"
  grep -v '^\[+\]' "$STATE/day/$tool.txt" | grep -v '^[[:space:]]*$' | tail -n 4 | cut -c1-230
done
echo "== shadow ops price"
python3 rasd.py shadow ops price --export "$STATE/day/day.jsonl" > "$STATE/day/shadow-price.txt" 2>&1 || echo "price exited $?"
grep -v '^[[:space:]]*$' "$STATE/day/shadow-price.txt" | tail -n 6 | cut -c1-230

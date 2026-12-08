#!/bin/sh
# Lab SIEM host: read which rare canaries arrived and let them lift "prove first".
#
#   rasd-pilot-prove.sh RUN HOST:windows [HOST:windows ...]
#
# The canaries were made by `rasd canary emit --rare` under the same RUN. This asks the lab Splunk for their
# tokens, exports the last 30 minutes and runs `rasd adopt` on them twice: without the proof and with it.
# Writes canary-RUN.json, adopt-before.json and adopt-proved.{md,json} in the pilot's state directory.
# A lab pilot, not production.
set -eu
REPO=${RASD_PILOT_REPO:-/opt/rasd-pilot}
STATE=${RASD_PILOT_STATE:-/var/lib/rasd-lab/pilot}
run=${1:?give the run name}; shift
hosts=""; for h in "$@"; do hosts="$hosts --host $h"; done
SP=$(docker ps --filter name=splunk --format '{{.Names}}' | head -1)
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SP")
SPLUNK_PASSWORD=$(docker exec "$SP" printenv SPLUNK_PASSWORD)
export SPLUNK_PASSWORD
cd "$REPO"
# shellcheck disable=SC2086
python3 tools/canary.py verify --rare ${RASD_PILOT_DECOY:+--decoy "$RASD_PILOT_DECOY"} --run "$run" $hosts --url "https://$IP:8089" --out "$STATE/canary-$run.json" || true
python3 tools/pilot.py export --url "https://$IP:8089" --out "$STATE/prove-export.jsonl" --earliest=-30m@m --latest=now | tail -n 1
python3 rasd.py adopt "$STATE/prove-export.jsonl" --json "$STATE/adopt-before.json" | tail -n 1
python3 rasd.py adopt "$STATE/prove-export.jsonl" --proved "$STATE/canary-$run.json" \
  --out "$STATE/adopt-proved.md" --json "$STATE/adopt-proved.json" | tail -n 1

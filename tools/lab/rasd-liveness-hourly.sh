#!/bin/sh
# Lab SIEM host: one liveness check of every deployed detection, appended to the health history that the
# 90-day blind-window ledger reads. Installed by /etc/cron.d/rasd-liveness (hourly).
set -eu
REPO=/opt/rasd
STATE=/var/lib/rasd-lab
SP=$(docker ps --filter name=splunk --format '{{.Names}}' | head -1)
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SP")
SPLUNK_PASSWORD=$(docker exec "$SP" printenv SPLUNK_PASSWORD)
export SPLUNK_PASSWORD
cd "$REPO"
python3 tools/liveness.py check --url "https://$IP:8089" --record "$STATE/health-history.jsonl" --out "$STATE/liveness-latest.json" >> "$STATE/liveness-hourly.log" 2>&1

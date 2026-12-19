#!/bin/bash
# siem-profile.sh - what a shell on the lab's Splunk host needs to run RASD's live checks.
#
#   . tools/lab/siem-profile.sh
#
# Finds the Splunk container, exports SPLUNK_URL (its REST port) and SPLUNK_PASSWORD (read from the
# container, never written anywhere), and defines:
#   rasd ...          this checkout's rasd
#   spl '<search>'    one search through the REST API, its rows as a table
# Lab use only.

_sp=$(docker ps --filter name=splunk --format '{{.Names}}' | head -1)
SPLUNK_PASSWORD=$(docker exec "$_sp" printenv SPLUNK_PASSWORD)
SPLUNK_URL=https://$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$_sp"):8089
export SPLUNK_PASSWORD SPLUNK_URL
unset _sp

rasd() { python3 /opt/rasd/rasd.py "$@"; }

spl() {
    curl -sk -u "admin:$SPLUNK_PASSWORD" "$SPLUNK_URL/services/search/jobs/export" \
        -d output_mode=csv --data-urlencode "search=search $1" | tr -d '"' | column -s, -t
}

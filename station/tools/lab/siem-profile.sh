#!/bin/bash
# siem-profile.sh - what a shell on the lab's Splunk host needs to run RASD's live checks.
#
#   . tools/lab/siem-profile.sh
#
# Finds the Splunk container, exports SPLUNK_URL (its REST port) and SPLUNK_PASSWORD (read from the
# container, never written anywhere), and defines:
#   rasd ...              this checkout's rasd
#   spl '<search>'        one search through the REST API, its rows as a table
#   export-window ...     one window of the SIEM's records as the JSONL RASD reads (--since=-30m --out FILE)
#   siem-alerts ...       the alerts the SIEM raised during a run (--results FILE --out FILE)
#   atomic-run ...        a run of Atomic Red Team tests as the steps file `rasd evidence --steps` reads
#   server-console HOST   the server's own screen over Remote Desktop, as its administrator
# Lab use only.

_sp=$(docker ps --filter name=splunk --format '{{.Names}}' | head -1)
SPLUNK_PASSWORD=$(docker exec "$_sp" printenv SPLUNK_PASSWORD)
SPLUNK_URL=https://$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$_sp"):8089
export SPLUNK_PASSWORD SPLUNK_URL
unset _sp

rasd() { python3 /opt/rasd/rasd.py "$@"; }
alias grep='grep --color=never'          # its red marks the words asked for, and on "healthy" it says the opposite

spl() {
    curl -sk -u "admin:$SPLUNK_PASSWORD" "$SPLUNK_URL/services/search/jobs/export" \
        -d output_mode=csv --data-urlencode "search=search $1" | tr -d '"' | column -s, -t
}

# the lab's Kali reports to the same SIEM; it is the intruder's machine in the films, so no export holds it
export RASD_LEAVE_OUT="${RASD_LEAVE_OUT-kali}"

export-window() { python3 /opt/rasd/tools/lab/demo/export-window.py "$@"; }
siem-alerts() { python3 /opt/rasd/red/lab/splunk_lab.py export --url "$SPLUNK_URL" "$@"; }
atomic-run() { python3 /opt/rasd/tools/lab/demo/atomic_run.py "$@"; }

# the password is read from the lab's Kali when the window opens and is written nowhere here
server-console() {
    (xfreerdp "/v:${1:?host}" /u:itadmin "/p:$(ssh -o BatchMode=yes kali@192.168.56.128 cat .loot/fs01)" /cert:ignore \
        /size:1600x840 "/t:SOC console - $1" >/dev/null 2>&1 &)
}

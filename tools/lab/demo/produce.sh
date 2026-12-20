#!/bin/bash
# produce.sh '<blob base>' '<sas>' - the whole demonstration, end to end, on the station (lab only).
#
# Runs detached. Brings up the recording display, records the signature and the Kali intrusion, waits
# for the SIEM's scheduled alerts, exports the incident window, validates every capability, records the
# defensive acts, then uploads every artifact to the ops container under rec/. A short status log is
# re-uploaded after each step (rec/produce.log) and a rec/DONE marker is written at the end, so progress
# can be followed without holding a run-command open.
set -u
BASE="$1"; SAS="$2"
cd /opt/rasd || exit 1
export STAGE_OUT=/var/lib/rasd-demo/rec STAGE_KALI=kali@192.168.56.128
mkdir -p "$STAGE_OUT" "$HOME/case"
LOG=/var/lib/rasd-demo/produce.log
: > "$LOG"

put() {
    local f="$1" n
    n=$(basename "$f")
    curl -s -X PUT -H 'x-ms-blob-type: BlockBlob' --data-binary @"$f" "${BASE}/rec/${n}?${SAS}" \
        -o /dev/null -w "up ${n} %{http_code}" >> "$LOG" 2>&1
    echo >> "$LOG"
}
status() {
    echo "$(date -u +%H:%M:%SZ)  $*" >> "$LOG"
    curl -s -X PUT -H 'x-ms-blob-type: BlockBlob' --data-binary @"$LOG" "${BASE}/rec/produce.log?${SAS}" -o /dev/null
}
record() {
    local name="$1" scene="$2"
    status "record $name : start"
    if [ "$name" = signature ]; then
        timeout 200 python3 tools/lab/demo/stage.py signature signature >> "$LOG" 2>&1
    else
        timeout 700 python3 tools/lab/demo/stage.py shot "$name" "$scene" >> "$LOG" 2>&1
    fi
    [ -f "$STAGE_OUT/$name.mp4" ] && python3 tools/lab/demo/stage.py check "$STAGE_OUT/$name.mp4" >> "$LOG" 2>&1
    for f in "$STAGE_OUT/$name".mp4 "$STAGE_OUT/$name".timeline.json "$STAGE_OUT/$name".transcript.txt "$STAGE_OUT/$name".*.raw; do
        [ -f "$f" ] && put "$f"
    done
    status "record $name : done"
}

. tools/lab/siem-profile.sh >/dev/null 2>&1
cp tools/lab/demo/scenes/assets.csv tools/lab/demo/scenes/users.csv "$HOME/case/" 2>/dev/null
status "stage up"
python3 tools/lab/demo/stage.py up >> "$LOG" 2>&1

record signature ""
record s1-intrusion tools/lab/demo/scenes/s1-intrusion.json

status "waiting 18 min for the SIEM's scheduled alerts to fire"
sleep 1080

status "export incident window"
python3 tools/lab/demo/export-window.py --since -80m --out "$HOME/case/incident.jsonl" >> "$LOG" 2>&1
put "$HOME/case/incident.jsonl"

status "capability validation matrix"
python3 tools/lab/demo/matrix.py --incident "$HOME/case/incident.jsonl" --out "$HOME/case/matrix" >> "$LOG" 2>&1
tar -C "$HOME/case" -czf /var/lib/rasd-demo/matrix.tgz matrix 2>/dev/null && put /var/lib/rasd-demo/matrix.tgz

record s2-triage tools/lab/demo/scenes/s2-triage.json
record s3-assurance tools/lab/demo/scenes/s3-assurance.json
record s4-blindspots tools/lab/demo/scenes/s4-blindspots.json
record s5-decision tools/lab/demo/scenes/s5-decision.json

python3 tools/lab/demo/stage.py down >> "$LOG" 2>&1
status "ALL DONE"
echo "done $(date -u +%FT%TZ)" > /tmp/produce.done
curl -s -X PUT -H 'x-ms-blob-type: BlockBlob' --data-binary @/tmp/produce.done "${BASE}/rec/DONE?${SAS}" -o /dev/null

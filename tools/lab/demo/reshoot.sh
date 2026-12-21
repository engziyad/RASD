#!/bin/bash
# reshoot.sh - re-record two chapters of the 2026-12-22 film and re-cut it, entirely on the
# recording station. Meant to be invoked on lab-splunk through `az vm run-command` from Cloud
# Shell, so no portal session is needed. It brings the desktop up, signs the browser in to the
# lab SIEM, re-records the chapters passed in RESHOOT_ACTS (default the Certify and Infer
# chapters), and re-cuts the full and executive films from the recorded acts already on disk.
set -uo pipefail
D=/var/lib/rasd-demo/2026-12-22
LOG=$D/reshoot.log
ACTS="${RESHOOT_ACTS:-c-prep c3-certify c7-infer}"
mkdir -p "$D/rec" "$D/out" /var/lib/rasd-demo/inbox
chown -R analyst:analyst "$D" /var/lib/rasd-demo/inbox 2>/dev/null
echo "$(date -u +%H:%M:%SZ) RESHOOT START acts=[$ACTS]" > "$LOG"

sudo -u analyst bash -lc 'cd /opt/rasd && git fetch -q origin assurance-model && git reset -q --hard FETCH_HEAD && git log --oneline -1' >> "$LOG" 2>&1

pkill -x xfce4-panel 2>/dev/null
sudo -u analyst DISPLAY=:3 bash -lc 'python3 /opt/rasd/tools/lab/demo/desk.py up' >> "$LOG" 2>&1
sudo -u analyst DISPLAY=:3 bash -lc 'wmctrl -l | grep -q "Google Chrome" || (python3 /opt/rasd/tools/lab/demo/desk.py chrome >/dev/null 2>&1 &)'
sleep 10
sudo -u analyst DISPLAY=:3 bash -lc 'wmctrl -l | grep -q "analyst@soc" || python3 /opt/rasd/tools/lab/demo/desk.py terminal "analyst@soc - RASD" analyst 132x34+60+70'
sudo -u analyst DISPLAY=:3 bash -lc 'wmctrl -l | grep -q "kali - attacker" || python3 /opt/rasd/tools/lab/demo/desk.py terminal "kali - attacker console" kali 120x30+420+160'
sleep 3
pkill -x xfce4-panel 2>/dev/null

sudo -u analyst DISPLAY=:3 bash -lc '. /opt/rasd/tools/lab/siem-profile.sh >/dev/null 2>&1; SPLUNK_PASSWORD="$SPLUNK_PASSWORD" python3 /opt/rasd/tools/lab/demo/splogin.py' >> "$LOG" 2>&1
sudo -u analyst DISPLAY=:3 python3 /opt/rasd/tools/lab/demo/desk.py run analyst '. /opt/rasd/tools/lab/siem-profile.sh >/dev/null 2>&1; cd ~/case; clear' >> "$LOG" 2>&1
sudo -u analyst DISPLAY=:3 python3 /opt/rasd/tools/lab/demo/desk.py run kali 'cd ~/RASD 2>/dev/null; clear' >> "$LOG" 2>&1
pgrep -f 'arrive.py serve' >/dev/null || sudo -u analyst bash -c 'nohup python3 /opt/rasd/tools/lab/demo/arrive.py serve --inbox /var/lib/rasd-demo/inbox --bind 192.168.57.5 --port 8765 >/var/lib/rasd-demo/inbox.log 2>&1 &'

for act in $ACTS; do
    echo "$(date -u +%H:%M:%SZ) play $act" >> "$LOG"
    if sudo -u analyst DISPLAY=:3 DESK_OUT="$D/rec" python3 /opt/rasd/tools/lab/demo/desk.py play "/opt/rasd/tools/lab/demo/films/2026-12-22/$act.json" "$act" >> "$D/$act.log" 2>&1; then
        echo "$(date -u +%H:%M:%SZ) OK $act" >> "$LOG"
    else
        echo "$(date -u +%H:%M:%SZ) FAIL $act (see $act.log)" >> "$LOG"
    fi
done

chown -R analyst:analyst "$D/out"
sudo -u analyst bash -lc "cd /opt/rasd && python3 tools/lab/demo/desk_edit.py --film tools/lab/demo/films/2026-12-22/film.json --rec $D/rec --out $D/out/rasd-2026-12-22-full.mp4 --fast --long 40" >> "$LOG" 2>&1 \
    && echo "$(date -u +%H:%M:%SZ) FULL done" >> "$LOG" || echo "$(date -u +%H:%M:%SZ) FULL FAIL" >> "$LOG"
sudo -u analyst bash -lc "cd /opt/rasd && python3 tools/lab/demo/desk_edit.py --film tools/lab/demo/films/2026-12-22/film.json --rec $D/rec --out $D/out/rasd-2026-12-22-executive.mp4 --fast --long 10" >> "$LOG" 2>&1 \
    && echo "$(date -u +%H:%M:%SZ) EXEC done" >> "$LOG" || echo "$(date -u +%H:%M:%SZ) EXEC FAIL" >> "$LOG"

echo "$(date -u +%H:%M:%SZ) RESHOOT DONE" >> "$LOG"
ls -la "$D"/out/*.mp4 >> "$LOG" 2>&1
tail -40 "$LOG"

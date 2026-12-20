#!/bin/bash
# film-desk.sh <film> [act ...] - record a film's acts on the recording station's desktop (lab only).
#
#   sudo -u analyst bash /opt/rasd/tools/lab/demo/film-desk.sh 2026-12-20
#   sudo -u analyst bash /opt/rasd/tools/lab/demo/film-desk.sh 2026-12-20 a4-break a5-fix
#
# Brings the desktop up (desk.py up), opens the browser and the two terminals if they are not open,
# sets each shell up off camera (the SIEM's address and password in the analyst's environment), keeps
# the station's inbox open for the file server's run, then plays each act of films/<film>/ in order,
# each into its own recording in /var/lib/rasd-demo/<film>/rec. Progress is one line per step in
# film.log there. An act that fails stops the film; the acts already recorded are kept.
set -u
FILM="${1:?film id}"; shift
D=/opt/rasd/tools/lab/demo
F="$D/films/$FILM"
OUT="/var/lib/rasd-demo/$FILM"
export DESK_OUT="$OUT/rec"
export DISPLAY="${DESK_DISPLAY:-:3}"
mkdir -p "$DESK_OUT" /var/lib/rasd-demo/inbox
LOG="$OUT/film.log"
status() { echo "$(date -u +%H:%M:%SZ)  $*" >> "$LOG"; }
cd /opt/rasd || exit 1
P="python3 $D/desk.py"
ACTS="${*:-prep a1-plant a2-ransom a3-find a4-break a5-fix a6-decide}"

$P up >> "$LOG" 2>&1 || { status "FAILED desktop"; exit 1; }
wmctrl -l | grep -q "Google Chrome" || { $P chrome; sleep 8; }
wmctrl -l | grep -q "analyst@soc" || $P terminal "analyst@soc - RASD" analyst 132x34+60+70
wmctrl -l | grep -q "kali - attacker" || $P terminal "kali - attacker console" kali 120x30+420+160
sleep 3
$P run analyst '. /opt/rasd/tools/lab/siem-profile.sh >/dev/null 2>&1; cd ~/case; clear' >> "$LOG" 2>&1
$P run kali 'cd ~/RASD; clear' >> "$LOG" 2>&1
if ! pgrep -f "arrive.py serve" >/dev/null; then
    nohup python3 "$D/arrive.py" serve --inbox /var/lib/rasd-demo/inbox --bind 192.168.57.5 --port 8765 \
        >> "$OUT/inbox.log" 2>&1 &
fi
for act in $ACTS; do
    if [ "$act" = a1-plant ]; then
        ssh -o BatchMode=yes kali@192.168.56.128 'pkill -x xfreerdp' 2>/dev/null
        sleep 2
    fi
    status "play $act"
    if $P play "$F/$act.json" "$act" >> "$OUT/$act.log" 2>&1; then
        status "recorded $act"
    else
        status "FAILED $act (see $act.log)"
        [ "$act" = prep ] || exit 1
    fi
done
status "DONE $ACTS"

#!/bin/bash
# film-station.sh - record a desktop film's chapters on the recording station and cut it, start to finish.
#
#   RASD_FILM=2026-12-23 bash film-station.sh                 every chapter, then both cuts
#   RASD_FILM=2026-12-23 ACTS="c4-shadow" bash film-station.sh   one chapter again, then both cuts
#   RASD_FILM=2026-12-23 ACTS=none bash film-station.sh       the cuts alone
#   CUT=no ...                                                the chapters without the cuts
#
# Runs as root on lab-splunk. A chapter whose attack does not reach the SIEM, or whose command fails
# on screen, is recorded again up to three times; if it still fails nothing is cut, so a film can
# only be made of chapters that did what they show. State: $D/film.log, one line per event.
set -uo pipefail
FILM="${RASD_FILM:?the film folder}"
D=/var/lib/rasd-demo/$FILM
T=/opt/rasd/tools/lab/demo
F=$T/films/$FILM
LOG=$D/film.log
mkdir -p "$D/rec" "$D/out" /var/lib/rasd-demo/inbox
chown -R analyst:analyst "$D" /var/lib/rasd-demo/inbox
say() { echo "$(date -u +%H:%M:%SZ) $*" >> "$LOG"; }
as() { sudo -u analyst DISPLAY=:3 DESK_OUT="$D/rec" bash -lc "$1"; }
desk() { as "python3 $T/desk.py $1"; }
profile=". /opt/rasd/tools/lab/siem-profile.sh >/dev/null 2>&1"
KALI_DIR='~/RASD'; ANALYST_BOX=70,102,1322,750; KALI_BOX=420,160,1202,662
[ -f "$F/stage.sh" ] && . "$F/stage.sh"

login() { as "$profile; SPLUNK_PASSWORD=\"\$SPLUNK_PASSWORD\" python3 $T/splogin.py" >> "$LOG" 2>&1; }

stage() {
    pkill -x xfce4-panel
    desk up >> "$LOG" 2>&1
    as 'wmctrl -l | grep -q "Google Chrome"' || { as "nohup python3 $T/desk.py chrome >/dev/null 2>&1 &"; sleep 12; }
    as 'wmctrl -l | grep -q "analyst@soc"' || desk 'terminal "analyst@soc - RASD" analyst 132x34+60+70'
    as 'wmctrl -l | grep -q "kali - attacker"' || desk 'terminal "kali - attacker console" kali 120x30+420+160'
    sleep 3
    as 'wmctrl -r "Google Chrome" -b remove,maximized_vert,maximized_horz; wmctrl -r "Google Chrome" -e 0,0,0,1920,944'
    as "wmctrl -r 'analyst@soc' -e 0,$ANALYST_BOX; wmctrl -r 'kali - attacker' -e 0,$KALI_BOX"
    pkill -x xfce4-panel
    pgrep -f 'arrive.py serve' >/dev/null || as "nohup python3 $T/arrive.py serve --inbox /var/lib/rasd-demo/inbox --bind 192.168.57.5 --port 8765 >/var/lib/rasd-demo/inbox.log 2>&1 &"
    login
    desk "run analyst '$profile; cd ~/case; clear'" >> "$LOG" 2>&1
    desk "run kali 'mkdir -p $KALI_DIR; cd $KALI_DIR; clear'" >> "$LOG" 2>&1
}

forget_shadow() {
    as "$profile; curl -sk -o /dev/null -w '%{http_code}' -u admin:\$SPLUNK_PASSWORD -X DELETE \"\$SPLUNK_URL/servicesNS/admin/search/saved/searches/RASD%20Shadow%20-%20T1490%20quoted%20recovery%20words\"" >> "$LOG" 2>&1
    echo " shadow search removed" >> "$LOG"
}

if [ -z "${ACTS:-}" ] && [ ! -f "$F/c-prep.json" ]; then ACTS=$(cd "$F" && ls s[0-9][0-9]-*.json | sed 's/.json$//' | tr '\n' ' '); fi
ACTS="${ACTS:-c-prep c0-open c1-deceive c2-evidence c3-certify c4-shadow c5-blindpath c6-silence c7-infer c8-health c9-close}"
say "START acts=[$ACTS]"
if [ "$ACTS" != none ]; then
    stage
    for act in $ACTS; do
        [[ "$act" = *-prep ]] && as 'wmctrl -c FreeRDP' && sleep 3
        ok=no
        for try in 1 2 3; do
            case "$act" in c4-shadow|s11-again) forget_shadow ;; esac
            login
            say "play $act (take $try)"
            if desk "play $F/$act.json $act" > "$D/$act.log" 2>&1; then ok=yes; say "OK $act"; break; fi
            say "FAIL $act: $(grep '"failed"' "$D/$act.log" | tail -1 | cut -c1-260)"
        done
        if [ "$ok" = no ]; then say "STOPPED at $act"; exit 1; fi
    done
fi

[ "${CUT:-yes}" = no ] && { say "RECORDED"; exit 0; }

if [ -f "$F/ledger_build.py" ]; then                 # the film's pages of results, read from this run's own files
    if as "python3 $F/ledger_build.py ~/case $D/rec" >> "$LOG" 2>&1; then say "PAGES"; else say "PAGES FAILED"; exit 1; fi
fi

cut() {
    as "cd /opt/rasd && python3 $T/desk_edit.py --film $F/film.json --rec $D/rec --out $D/out/rasd-$FILM-$1.mp4 --fast $2" >> "$LOG" 2>&1 \
        && say "CUT $1" || { say "CUT FAILED $1"; exit 1; }
}
cut full "--long 40"
cut executive "--long 3.5 --keep 1.2 --pages 0.55 --typing 6 --wait-for 1.5 --target 595 --max-pace 1.45"
say "DONE"

#!/bin/bash
# produce-film.sh <film> - record, cut and check one film on the recording station (lab only).
#
#   sudo -u analyst bash /opt/rasd/tools/lab/demo/produce-film.sh 2026-12-19
#   sudo -u analyst env RETAKE="r1-foothold" bash /opt/rasd/tools/lab/demo/produce-film.sh 2026-12-19
#
# RETAKE names the scenes to record again; every other scene keeps the take already in rec/, and the
# cuts, the quality gate and the parts are built again from the whole set.
#
# Reads tools/lab/demo/films/<film>.json: records the signature and every scene in its order, builds
# the full cut (real time) and the executive cut (long waits compressed, each marked FAST-FORWARD on
# screen), runs the quality gate (qa.py) on both, and cuts the deliverables into parts of at most 8 MB
# with a manifest of SHA-256 hashes. Everything lands in /var/lib/rasd-demo/<film>/; progress is one
# line per step in produce.log there, so it can be followed through a VM agent's short output.
#
# A scene that waits for a headless lab host (arrive.py wait) blocks until that host sends its run;
# the run is started on that host by the operator, through the lab's VM agent, once produce.log says
# "waiting for the run". Nothing here touches any host but this station and, over SSH, lab-kali.
set -u
FILM="${1:?film id, e.g. 2026-12-19}"
cd /opt/rasd || exit 1
test -f /etc/rasd-lab-host || test -d /var/lib/rasd-demo || { echo "not the lab's recording station"; exit 1; }
DEF="tools/lab/demo/films/$FILM.json"
test -f "$DEF" || { echo "no film definition $DEF"; exit 1; }
WORK="/var/lib/rasd-demo/$FILM"
export STAGE_OUT="$WORK/rec"
mkdir -p "$STAGE_OUT" "$WORK/out" "$HOME/case" /var/lib/rasd-demo/inbox
LOG="$WORK/produce.log"
status() { echo "$(date -u +%H:%M:%SZ)  $*" >> "$LOG"; }

. tools/lab/siem-profile.sh >/dev/null 2>&1
cp tools/lab/demo/scenes/assets.csv tools/lab/demo/scenes/users.csv "$HOME/case/"
DIR=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['scenes_dir'])" "$DEF")
ORDER=$(python3 -c "import json,sys; print(' '.join(json.load(open(sys.argv[1]))['order']))" "$DEF")
if grep -q '"session": "kali"' tools/lab/demo/"$DIR"/*.json 2>/dev/null; then
    export STAGE_KALI=kali@192.168.56.128
fi

LAB_IP=$(ip -4 -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -E '^192\.168\.' | head -1)
if [ -n "$LAB_IP" ] && ! pgrep -f "arrive.py serve" >/dev/null; then
    nohup python3 tools/lab/demo/arrive.py serve --inbox /var/lib/rasd-demo/inbox --bind "$LAB_IP" --port 8765 \
        >> "$WORK/inbox.log" 2>&1 &
    status "inbox listening on $LAB_IP:8765"
fi

status "film $FILM: stage up ($(git rev-parse --short HEAD))"
python3 tools/lab/demo/stage.py up >> "$LOG" 2>&1 || { status "FAILED stage up"; exit 1; }
RETAKE="${RETAKE:-}"
for scene in $ORDER; do
    if [ -n "$RETAKE" ] && ! printf ' %s ' "$RETAKE" | grep -q " $scene "; then
        if [ -f "$STAGE_OUT/$scene.mp4" ]; then status "kept $scene"; continue; fi
        status "FAILED $scene: no earlier take to keep"; continue
    fi
    status "record $scene"
    if [ "$scene" = signature ]; then
        timeout 300 python3 tools/lab/demo/stage.py signature signature >> "$LOG" 2>&1
    else
        grep -q "arrive.py wait" "tools/lab/demo/$DIR/$scene.json" && status "$scene: waiting for the run from the lab server"
        timeout 3600 python3 tools/lab/demo/stage.py shot "$scene" "tools/lab/demo/$DIR/$scene.json" >> "$LOG" 2>&1
    fi
    if [ -f "$STAGE_OUT/$scene.mp4" ]; then
        python3 tools/lab/demo/stage.py check "$STAGE_OUT/$scene.mp4" >> "$LOG" 2>&1
        status "recorded $scene"
    else
        status "FAILED $scene: no video"
    fi
done
python3 tools/lab/demo/stage.py down >> "$LOG" 2>&1

status "cut: full"
python3 tools/lab/demo/build_filmscript.py --film "$DEF" --rec "$STAGE_OUT" --out "$WORK/filmscript.json" --strict >> "$LOG" 2>&1 \
    || status "WARNING a caption or a scene was not placed (see the log)"
FULL="$WORK/out/RASD-film-$FILM-full.mp4"
EXEC="$WORK/out/RASD-film-$FILM-executive.mp4"
python3 tools/lab/demo/edit.py --script "$WORK/filmscript.json" --rec "$STAGE_OUT" --out "$FULL" >> "$LOG" 2>&1
status "cut: executive"
python3 tools/lab/demo/exec_cut.py --rec "$STAGE_OUT" --script "$WORK/filmscript.json" \
    --fast-rec "$WORK/fast" --fast-script "$WORK/fast.json" >> "$LOG" 2>&1
python3 tools/lab/demo/edit.py --script "$WORK/fast.json" --rec "$WORK/fast" --out "$EXEC" >> "$LOG" 2>&1

status "quality gate"
QA=(--rec "$STAGE_OUT" --film "$FULL" --film "$EXEC" --script "$WORK/filmscript.json" --script "$WORK/fast.json" --out "$WORK/qa")
[ -f "$HOME/case/run/siem-alerts.csv" ] && QA+=(--siem-scene r3-siem --alerts "$HOME/case/run/siem-alerts.csv")
[ -f "$WORK/deny.txt" ] && QA+=(--deny "$WORK/deny.txt")
python3 tools/lab/demo/qa.py "${QA[@]}" >> "$LOG" 2>&1
verdict=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['verdict'])" "$WORK/qa/qa.json" 2>/dev/null || echo "NO VERDICT")
status "quality gate: $verdict"

tar -C "$WORK" -czf "$WORK/out/RASD-film-$FILM-evidence.tgz" rec filmscript.json fast.json qa \
    -C "$HOME/case" run 2>/dev/null
python3 tools/lab/demo/parts.py split "$FULL" "$EXEC" "$WORK/out/RASD-film-$FILM-evidence.tgz" \
    --size 8M --out "$WORK/parts" >> "$LOG" 2>&1
status "DONE $FILM: $verdict; parts in $WORK/parts"

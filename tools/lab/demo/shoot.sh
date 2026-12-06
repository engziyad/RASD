#!/bin/bash
# shoot.sh '<ops base url>' '<sas>' scene [scene ...] - record scenes and upload their artifacts (lab only).
#
# Runs on the recording station. For each scene it records with stage.py (the signature, or a
# scenes/<name>.json), then uploads every artifact (mp4, timeline, transcript, raw session logs) to
# the ops container under rec/, and prints the frame check. The SAS is the user's own short-lived
# read/write token for that container; nothing here is printed.
set -u
BASE="$1"; SAS="$2"; shift 2
cd /opt/rasd || exit 1
export STAGE_OUT="${STAGE_OUT:-/var/lib/rasd-demo/rec}"
python3 tools/lab/demo/stage.py up >/dev/null 2>&1 || { echo "stage up failed"; exit 1; }

put() {
    local f="$1" n
    n=$(basename "$f")
    curl -s -X PUT -H 'x-ms-blob-type: BlockBlob' --data-binary @"$f" "${BASE}/rec/${n}?${SAS}" \
        -o /dev/null -w "  up ${n} %{http_code}\n"
}

for s in "$@"; do
    echo "=== $s  $(date -u +%H:%M:%SZ)"
    if [ "$s" = "signature" ]; then
        python3 tools/lab/demo/stage.py signature signature
        name=signature
    else
        python3 tools/lab/demo/stage.py shot "$s" "tools/lab/demo/scenes/${s}.json"
        name="$s"
    fi
    [ -f "$STAGE_OUT/$name.mp4" ] && python3 tools/lab/demo/stage.py check "$STAGE_OUT/$name.mp4" 2>&1 | tail -2
    for f in "$STAGE_OUT/$name".mp4 "$STAGE_OUT/$name".timeline.json "$STAGE_OUT/$name".transcript.txt "$STAGE_OUT/$name".*.raw; do
        [ -f "$f" ] && put "$f"
    done
done
echo "done $(date -u +%H:%M:%SZ)"

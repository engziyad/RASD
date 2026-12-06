#!/usr/bin/env bash
# Assemble the complete RASD demonstration deliverables on the recording station:
# a supporting-artifacts tree (raw recordings, capability matrix + evidence, logs, reports,
# chapter indices) plus a checksummed manifest that also covers the two final videos, which
# are delivered as their own files. No re-recording, no lab rerun — this only gathers what is
# already on disk.
set -uo pipefail
ROOT=/var/lib/rasd-demo
CASE=/home/analyst/case
OUT=$ROOT/deliver
rm -rf "$OUT"; mkdir -p "$OUT/recordings" "$OUT/matrix"

# raw recordings: the six scene clips with their timelines and transcripts
cp -f "$ROOT"/rec/*.mp4            "$OUT/recordings/" 2>/dev/null
cp -f "$ROOT"/rec/*.timeline.json "$OUT/recordings/" 2>/dev/null
cp -f "$ROOT"/rec/*.transcript.txt "$OUT/recordings/" 2>/dev/null

# capability validation matrix + per-capability evidence logs
cp -rf "$CASE"/matrix/* "$OUT/matrix/" 2>/dev/null

# chapter indices for both films, plus the scripts that drove the edit
cp -f "$ROOT"/RASD-demonstration.timestamp_index.* "$OUT/" 2>/dev/null
cp -f "$ROOT"/RASD-executive.timestamp_index.*     "$OUT/" 2>/dev/null

# supporting evidence, logs and data, taken from whichever directory holds each
for f in incident.jsonl report.html blindpath.html assets.csv users.csv filmscript.json fast.json; do
  for d in "$ROOT" "$CASE"; do [ -f "$d/$f" ] && cp -f "$d/$f" "$OUT/" && break; done
done

# manifest: sizes then sha256 for every file, the two final videos included
{
  echo "RASD Continuous Detection Assurance Framework - demonstration deliverables"
  echo "assembled $(date -u +%Y-%m-%dT%H:%M:%SZ) on the isolated lab recording station"
  echo
  echo "final videos (delivered as separate files):"
  for v in RASD-demonstration.mp4 RASD-executive.mp4; do
    [ -f "$ROOT/$v" ] && printf '  %10s  %s\n' "$(stat -c %s "$ROOT/$v")" "$v"
  done
  echo
  echo "supporting bundle (RASD-deliverables.tgz):"
  ( cd "$OUT" && find . -type f -printf '  %10s  %p\n' | sort -k2 )
  echo
  echo "sha256:"
  for v in RASD-demonstration.mp4 RASD-executive.mp4; do
    [ -f "$ROOT/$v" ] && ( cd "$ROOT" && sha256sum "$v" )
  done
  ( cd "$OUT" && find . -type f -exec sha256sum {} \; | sort -k2 )
} > "$OUT/MANIFEST.txt"

# supporting-artifacts archive (the two big final videos stay out of it, shipped on their own)
( cd "$OUT" && tar czf "$ROOT/RASD-deliverables.tgz" . )

echo "== deliver tree =="; ( cd "$OUT" && find . -type f | sort )
echo "== sizes =="
ls -la "$ROOT/RASD-demonstration.mp4" "$ROOT/RASD-executive.mp4" "$ROOT/RASD-deliverables.tgz"
echo "BUNDLE_DONE"

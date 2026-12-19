#!/usr/bin/env python3
"""summarize.py <emulation-results.json> - one line per emulation step: status, test, detections.

A dependency-free view of a red run's results (no jq needed), for the demonstration.
"""
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    rows = json.load(fh)
print(f"{'STATUS':9} {'TEST':34} DETECTIONS")
for r in rows:
    dets = ", ".join(r.get("detections", []))
    print(f"{r.get('status',''):9} {r.get('test',''):34} {dets}")
print(f"\n{sum(r.get('status') == 'executed' for r in rows)} executed, "
      f"{sum(r.get('status') == 'skipped' for r in rows)} skipped of {len(rows)} steps")

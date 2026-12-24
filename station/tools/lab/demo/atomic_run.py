#!/usr/bin/env python3
"""atomic_run.py - a run of Atomic Red Team tests as the steps file `rasd evidence --steps` reads (lab only).

Invoke-AtomicTest keeps a log of its own (Invoke-AtomicTest-ExecutionLog.csv: the time, the technique and the
number of every test it started). This puts the time each test really started beside what was expected of it in
a predictions file written before the run, and changes nothing in either: a prediction without a run is said to
be missing, and a run without a prediction is left out and named.

  atomic_run.py --log atomic.zip --predictions predictions.yml --since 2026-12-23T15:00:00Z --out run.yml

A step typed outside Atomic (--extra) is counted apart and marked "by hand".

Beside run.yml it writes run.results.json, the window that red/lab/splunk_lab.py export asks the SIEM about.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml


def started(path: Path, since: datetime) -> dict[tuple[str, str], datetime]:
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            text = z.read(z.namelist()[0]).decode("utf-8-sig")
    else:
        text = path.read_text(encoding="utf-8-sig")
    out: dict[tuple[str, str], datetime] = {}
    for row in csv.DictReader(io.StringIO(text)):
        t = datetime.fromisoformat(row["Execution Time (UTC)"].replace("Z", "+00:00")).astimezone(timezone.utc)
        if t >= since:
            out[(row["Technique"], row["Test Number"])] = t
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", required=True)
    ap.add_argument("--predictions", required=True)
    ap.add_argument("--since", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--extra", help="a folder of <technique>-<number>.at files: the UTC start of a step run outside Atomic")
    args = ap.parse_args()
    since = datetime.fromisoformat(args.since.replace("Z", "+00:00"))
    ran = started(Path(args.log), since)
    by_hand: set[tuple[str, str]] = set()
    if args.extra and Path(args.extra).is_dir():
        for f in Path(args.extra).glob("*.at"):
            technique, _, number = f.stem.rpartition("-")
            try:
                tt = datetime.fromisoformat(f.read_text().strip().replace("Z", "+00:00")).astimezone(timezone.utc)
            except ValueError:
                continue
            if tt >= since:
                ran[(technique, number)] = tt
                by_hand.add((technique, number))
    steps, missing, hands = [], [], 0
    for p in yaml.safe_load(Path(args.predictions).read_text(encoding="utf-8"))["steps"]:
        technique, number = str(p["test"]).split("-")
        t = ran.pop((technique, number), None)
        if t is None:
            missing.append(p["test"])
            continue
        steps.append({"id": p["id"], "host": p["host"], "start": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "end": (t + timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "marker": p["marker"], "expect": p["expect"]})
        hand = (technique, number) in by_hand
        hands += hand
        print(f"  {t:%H:%M:%S}  {p['test']:<13} {p['id']}{'  (by hand)' if hand else ''}")
    out = Path(args.out)
    out.write_text(yaml.safe_dump({"steps": steps}, sort_keys=False), encoding="utf-8")
    out.with_suffix(".results.json").write_text(json.dumps({"steps": [
        {"status": "executed", "utc_start": s["start"], "utc_end": s["end"]} for s in steps]}), encoding="utf-8")
    print(f"{len(steps)} steps ran: {len(steps) - hands} by Atomic Red Team's own log, {hands} by hand")
    for m in missing:
        print(f"  not in the log: {m}")
    for technique, number in ran:
        print(f"  ran without a prediction: {technique}-{number}")
    return 1 if missing or not steps else 0


if __name__ == "__main__":
    sys.exit(main())

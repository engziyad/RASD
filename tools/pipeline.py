#!/usr/bin/env python3
"""
pipeline.py - the SIEM pipeline, measured: how long an event takes to become an alert, as a distribution over many
runs of one step, and what a forwarder outage does to the same step.

red/lab/Invoke-RasdPipelineRun.ps1 runs the encoded-command step many times on a lab host, a minute apart, then
again while the host's forwarder is stopped; red/lab/pipeline_lab.py finds each step's event and alert on the lab's
Splunk and runs the `RASD Health - delay` watchdog. Each kept run lives in purple/pipeline/<run>/: run.json (the lab
host's record), result.json (the Splunk host's) and about.json (where it ran).

From these this computes, and nothing else:

  pipeline   event to alert, per measured step: minimum, median, 95th percentile (nearest rank), maximum
  indexing   event to indexed, the same way
  bound      what the alert's schedule allows: a search every `cron` minutes over a window that ends `lag`
             minutes before it runs, so an event waits at least `lag` and at most `lag + cron` minutes, plus the
             search's own run time; a measured value outside that is named
  outage     for each step run while the forwarder was down: indexed when, alerted or not; and the watchdog's rows

  --check    CI: every kept run recomputes (the same steps on both sides, every number from the times kept), and
             purple/pipeline/README.md is up to date
  --write    write purple/pipeline/README.md

Usage
  rasd pipeline
  rasd pipeline --check
  rasd pipeline --write
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNS = ROOT / "purple" / "pipeline"
PAGE = RUNS / "README.md"
APP = ROOT / "queries" / "splunk_app" / "rasd" / "default" / "savedsearches.conf"


def when(text: str) -> datetime:
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?", text)
    if not m:
        raise ValueError(f"not a time: {text}")
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return base + timedelta(microseconds=int((m.group(2) or "0")[:6].ljust(6, "0")))


def nearest_rank(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def summary(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    return {"n": len(values), "min": round(min(values), 1), "p50": round(nearest_rank(values, 0.50), 1),
            "p95": round(nearest_rank(values, 0.95), 1), "max": round(max(values), 1)}


def schedule(detection: str, app: Path = APP) -> dict:
    """The cron step and the window of the detection's saved search, as the Splunk app ships it."""
    text = app.read_text(encoding="utf-8")
    block = text.split(f"[RASD - {detection}]", 1)[1].split("\n[", 1)[0]
    cron = re.search(r"^cron_schedule = \*/(\d+) ", block, re.M)
    earliest = re.search(r"^dispatch\.earliest_time = -(\d+)m@m", block, re.M)
    latest = re.search(r"^dispatch\.latest_time = -(\d+)m@m", block, re.M)
    if not (cron and earliest and latest):
        raise ValueError(f"{detection}: the saved search's schedule is not of the form this reads")
    step, lag = int(cron.group(1)), int(latest.group(1))
    return {"cron_minutes": step, "window": [int(earliest.group(1)), lag], "low": lag * 60, "high": (lag + step) * 60}


def load(folder: Path) -> dict:
    return {"name": folder.name,
            "run": json.loads((folder / "run.json").read_text(encoding="utf-8-sig")),
            "result": json.loads((folder / "result.json").read_text(encoding="utf-8")),
            "about": json.loads((folder / "about.json").read_text(encoding="utf-8"))}


def runs(root: Path = RUNS) -> list[dict]:
    return [load(p) for p in sorted(root.iterdir()) if p.is_dir() and (p / "run.json").is_file()] if root.is_dir() else []


def measure(r: dict, app: Path = APP) -> dict:
    steps = r["result"]["steps"]
    measured = [s for s in steps if s["phase"] == "measure"]
    pipeline = [s["alert"] - s["event"] for s in measured if s["event"] is not None and s["alert"] is not None]
    indexing = [s["indexed"] - s["event"] for s in measured if s["event"] is not None and s["indexed"] is not None]
    bound = schedule(r["result"]["detection"], app)
    outside = [s["n"] for s in measured if s["event"] is not None and s["alert"] is not None
               and not bound["low"] <= s["alert"] - s["event"] <= bound["high"] + 120]
    outage = r["run"].get("outage") or {}
    down = [s for s in steps if s["phase"] == "outage"]
    return {"steps": len(measured), "indexed": sum(1 for s in measured if s["event"] is not None),
            "alerted": len(pipeline), "pipeline": summary(pipeline), "indexing": summary(indexing),
            "bound": bound, "outside": outside, "outage": outage,
            "down": [{"n": s["n"], "indexed_after": None if s["event"] is None or s["indexed"] is None
                      else round(s["indexed"] - s["event"], 1), "alerted": s["alert"] is not None} for s in down]}


def problems(items: list[dict]) -> list[str]:
    out: list[str] = []
    for r in items:
        ran = [(s["phase"], s["n"]) for s in r["run"]["steps"]]
        got = [(s["phase"], s["n"]) for s in r["result"]["steps"]]
        if ran != got:
            out.append(f"{r['name']}: run.json and result.json do not list the same steps in the same order")
            continue
        for s, g in zip(r["run"]["steps"], r["result"]["steps"], strict=True):
            if s["utc"] != g["ran_utc"]:
                out.append(f"{r['name']}: {g['phase']} {g['n']} - the time the lab host wrote is not the one Splunk was asked about")
            if g["event"] is not None and abs(g["event"] - when(s["utc"]).timestamp()) > 120:
                out.append(f"{r['name']}: {g['phase']} {g['n']} - the event Splunk returned is not within two minutes of the step")
            if g["alert"] is not None and g["event"] is not None and g["alert"] < g["event"]:
                out.append(f"{r['name']}: {g['phase']} {g['n']} - an alert before its event")
        try:
            schedule(r["result"]["detection"])
        except (ValueError, IndexError) as exc:
            out.append(f"{r['name']}: {exc}")
    return out


def seconds(value: float) -> str:
    if abs(value) < 10:
        return f"{value:.1f} s"
    return f"{value:.0f} s" if value < 120 else f"{value / 60:.1f} min"


def page(items: list[dict], app: Path = APP) -> str:
    lines = ["# The SIEM pipeline, measured", "",
             "How long one detection's alert takes, measured many times over, and what a forwarder outage does to it. "
             "Each step is a real process on a lab host, and each time is what the lab's Splunk recorded: when the event "
             "happened, when it was indexed, and when the scheduled search triggered the alert that holds it. Written by "
             "`rasd pipeline --write`.", ""]
    for r in items:
        m, about = measure(r, app), r["about"]
        b = m["bound"]
        p, ix = m["pipeline"], m["indexing"]
        lines += [f"## {r['name']}", "",
                  f"{about['date']} · {about['host']} · {about['siem']} · `{r['result']['detection']}`. {about['how']}.", "",
                  "### Event to alert", "",
                  f"{m['steps']} steps, {r['run']['interval_seconds']} s apart: {m['indexed']} indexed, {m['alerted']} alerted.", "",
                  "| | n | min | median | 95th | max |", "|---|---|---|---|---|---|"]
        for label, s in (("Event to alert", p), ("Event to indexed", ix)):
            lines.append(f"| {label} | {s['n']} | " + (" | ".join(seconds(s[k]) for k in ("min", "p50", "p95", "max"))
                                                     if s["n"] else "- | - | - | -") + " |")
        lines += ["", f"The search runs every {b['cron_minutes']} minutes over the window from {b['window'][0]} to "
                  f"{b['window'][1]} minutes before it starts, so an event can wait from {b['low'] // 60} to "
                  f"{b['high'] // 60} minutes for it, plus the search's own run time. "
                  + ("Every measured step fell inside that." if not m["outside"]
                     else f"Outside it: steps {', '.join(map(str, m['outside']))}."), ""]
        o = m["outage"]
        if m["down"]:
            stopped, started = when(o["stopped_utc"]), when(o["started_utc"])
            mins = (started - stopped).total_seconds() / 60
            lines += ["### Forwarder stopped", "",
                      f"The forwarder was stopped at {stopped:%H:%M:%S} UTC and started again {mins:.1f} minutes later; the "
                      "sensor and its log were left running.", "", "| Step | Indexed after | Alert |", "|---|---|---|"]
            for d in m["down"]:
                lines.append(f"| outage {d['n']} | {'never' if d['indexed_after'] is None else seconds(d['indexed_after'])} "
                             f"| {'raised' if d['alerted'] else 'none'} |")
            lost = [d for d in m["down"] if d["indexed_after"] is not None and not d["alerted"]]
            if lost and len(lost) == len(m["down"]):
                lines += ["", f"All {len(lost)} reached Splunk once the forwarder was back, and none raised an alert: by then the "
                          "scheduled searches whose windows held them had already run, over an index that did not have them yet."]
            w = r["result"]["watchdog"]
            rows = w.get("rows") or []
            lines += ["", f"`RASD Health - delay`, run {about.get('watchdog_after', 'after the forwarder came back')}: "
                      f"{w['results']} row(s).", ""]
            if rows:
                keys = [k for k in ("carrier", "host", "events", "late", "p95_lag") if any(k in x for x in rows)]
                lines += ["| " + " | ".join(keys) + " |", "|" + "---|" * len(keys)]
                lines += ["| " + " | ".join(str(x.get(k, "")) for k in keys) + " |" for x in rows]
                lines.append("")
        for note in about.get("notes", []):
            lines.append(f"- {note}")
        if about.get("notes"):
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="CI: every kept run recomputes and the page is current")
    ap.add_argument("--write", action="store_true", help="write purple/pipeline/README.md")
    args = ap.parse_args()
    items = runs()
    if args.write:
        PAGE.write_text(page(items), encoding="utf-8", newline="\n")
        print(f"wrote {PAGE.relative_to(ROOT)}")
        return 0
    if args.check:
        bad = problems(items)
        if not PAGE.is_file() or PAGE.read_text(encoding="utf-8") != page(items):
            bad.append(f"{PAGE.relative_to(ROOT)} is out of date (run: rasd pipeline --write)")
        for line in bad:
            print(f"✗ {line}")
        if bad:
            return 1
        print(f"✓ pipeline · {len(items)} kept run(s) recompute")
        return 0
    for r in items:
        m = measure(r)
        print(f"{r['name']}: event to alert {m['pipeline']}, event to indexed {m['indexing']}, outage {m['down']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

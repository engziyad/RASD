#!/usr/bin/env python3
"""pipeline_lab.py - set a pipeline run beside what the lab's Splunk holds for it.

red/lab/Invoke-RasdPipelineRun.ps1 runs the encoded-command step many times on a lab host and then again while the
host's forwarder is stopped. For every step this finds, on the lab's Splunk, the process event (by its exact command
line, on the step's host): when it happened, when it was indexed, and the alert of `RASD - <detection>` whose
first and last event enclose it, with the time Splunk triggered it. It then runs the `RASD Health - delay` watchdog
once and keeps its rows. Nothing is estimated: a step with no event, or no alert, is written as such.

Usage
  SPLUNK_PASSWORD=... python3 red/lab/pipeline_lab.py --url https://172.17.0.3:8089 --run run.json --out result.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from splunk_lab import Splunk

DETECTION = "T1059.001_powershell_encoded_command"
WATCHDOG = "RASD Health - delay"


def when(text: str) -> datetime:
    """A UTC time as PowerShell's 'o' format writes it (seven fractional digits, Z), timezone-aware."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?", text)
    if not m:
        raise ValueError(f"not a time: {text}")
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return base + timedelta(microseconds=int((m.group(2) or "0")[:6].ljust(6, "0")))


def norm(text: str) -> str:
    return " ".join(str(text).replace("&quot;", '"').split()).lower()


def number(value: object) -> float | None:
    try:
        return float(str(value))
    except ValueError:
        return None


def match(run: dict, events: list[dict], alerts: list[dict]) -> list[dict]:
    host = run["host"].split(".")[0].lower()
    seen: dict[str, dict] = {}
    for e in events:
        if str(e.get("host", "")).split(".")[0].lower() == host:
            seen.setdefault(norm(e.get("CommandLine", "")), e)
    mine = [a for a in alerts if str(a.get("alert_host", "")).split(".")[0].lower() == host]
    out = []
    for step in run["steps"]:
        hit = seen.get(norm(step["command_line"]))
        row = {"phase": step["phase"], "n": step["n"], "ran_utc": step["utc"], "event": None, "indexed": None, "alert": None}
        if hit:
            t, it = number(hit.get("rasd_time")), number(hit.get("rasd_indextime"))
            row["event"], row["indexed"] = t, it
            if t is not None:
                hits = [a for a in mine if (number(a.get("first_event")) or 0) - 1 <= t <= (number(a.get("last_event")) or 0) + 1]
                fired = sorted(x for x in (number(a.get("trigger_time")) for a in hits) if x is not None)
                row["alert"] = fired[0] if fired else None
        out.append(row)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--run", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    run = json.loads(Path(args.run).read_text(encoding="utf-8-sig"))
    splunk = Splunk(args.url, args.user, os.environ["SPLUNK_PASSWORD"])
    start = min(when(s["utc"]) for s in run["steps"]) - timedelta(minutes=2)
    earliest = str(int(start.timestamp()))
    events = splunk.search('index=sysmon source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1 "-enc"'
                           " | eval rasd_time=_time, rasd_indextime=_indextime | table rasd_time rasd_indextime host CommandLine",
                           earliest, "now")
    alerts = splunk.search(f'index=rasd_alerts sourcetype="rasd:alert" detection="{DETECTION}"'
                           " | table trigger_time first_event last_event result_count alert_host", earliest, "now")
    steps = match(run, events, alerts)
    watchdog = splunk.dispatch(WATCHDOG, "-8d@h", "now", rows=50)
    now = datetime.now(timezone.utc).isoformat()
    Path(args.out).write_text(json.dumps({"detection": DETECTION, "asked_utc": now, "events_seen": len(events),
                                          "alerts_seen": len(alerts), "steps": steps, "watchdog": watchdog}, indent=1) + "\n",
                              encoding="utf-8", newline="\n")
    alerted = sum(1 for s in steps if s["alert"] is not None)
    print(f"{len(steps)} step(s): {sum(1 for s in steps if s['event'] is not None)} indexed, {alerted} alerted; "
          f"{WATCHDOG}: {watchdog['results']} row(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

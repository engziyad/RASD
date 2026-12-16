#!/usr/bin/env python3
"""
pilot.py - a lab kept running under ordinary activity, read every hour.

A lab run shows the Delivered link held once. A pilot shows whether it keeps holding: the lab's hosts stay
on, a generator makes the activity ordinary users make, and every hour the last hour of telemetry is taken
from the lab SIEM and given to `rasd health`. It is still a lab. Nothing here is a production reading, and
every file this tool writes says "pilot".

  export   the last closed hour (or --earliest=/--latest=) of every index the library reads, from the lab
           Splunk, as the JSON lines `rasd health`, `rasd doctor` and `rasd adopt` read
  read     one hourly reading: before a baseline exists, what `rasd doctor` says of the hour; once the
           first day is in, `rasd health` against the baseline that day gave. Appends one line to the
           history and saves the baseline when the first --baseline-hours exports are there
  report   the history as a table: for each detection, the hours read, the hours healthy, and whether it
           has reached standing in the pilot

Standing in the pilot, for one detection: hourly readings across --days days (default 7) after the baseline
day, at least 95% of those hours read, healthy in at least 95% of the hours read, and healthy in every one of
the last 24. Until then it is "watched, day N of 7".

  SPLUNK_PASSWORD=... python3 tools/pilot.py export --url https://127.0.0.1:8089 --out hour.jsonl
  python3 tools/pilot.py read hour.jsonl --state /var/lib/rasd-lab/pilot
  python3 tools/pilot.py report --state /var/lib/rasd-lab/pilot [--json FILE]
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from livediff import Splunk, SplunkRefused

ROOT = Path(__file__).resolve().parent.parent
TOOLS = Path(__file__).resolve().parent
USER_DATA = re.compile(r"<([A-Za-z0-9_]+)>([^<]+)</\1>")
DATA = re.compile(r"""<Data Name=['"]([^'"]+)['"]>([^<]*)</Data>""")
INDEXES = ("sysmon", "wineventlog", "web", "deception", "linux")
WEB = {"clientip": "c-ip", "uri_path": "cs-uri-stem", "uri_query": "cs-uri-query", "method": "cs-method",
       "status": "sc-status", "useragent": "cs-user-agent", "referer": "cs-referer", "user": "cs-username"}
DROP = ("punct", "linecount", "splunk_server", "eventtype", "tag", "timestartpos", "timeendpos", "date_",
        "source", "sourcetype", "index", "rasd_epoch", "rasd_indexed")
SECURITY_PROCESS = 4688   # the deployed process rules read Sysmon event 1; the Security copy would count as half-empty
READ_SHARE, HEALTHY_SHARE, LAST_HOURS = 0.95, 0.95, 24


def now() -> datetime:
    return datetime.now(timezone.utc)


def stamp(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def row_of(result: dict) -> dict:
    """One Splunk result as the event the engine reads: EventData fields from the record itself where the SIEM
    extracted none, web access fields under their W3C names, the event time and the time it was indexed.
    Splunk's own source, sourcetype and index are left out: a rule routes an event by its channel, and a file
    path in `source` would be read as one."""
    row = {k: v for k, v in result.items()
           if not k.startswith("_") and v not in ("", None) and not k.startswith(DROP)}
    raw = str(result.get("_raw") or "")
    for name, value in DATA.findall(raw):
        row.setdefault(name, html.unescape(value))
    for source, target in WEB.items():
        if source in row and result.get("index") == "web":
            row.setdefault(target, row[source])
    system, _, rest = raw.partition("</System>")
    channel = re.search(r"<Channel>([^<]+)</Channel>", system)
    if channel:
        row.setdefault("Channel", channel.group(1))
    number = re.search(r"<EventRecordID>(\d+)</EventRecordID>", system)
    if number:
        row["EventRecordID"] = int(number.group(1))     # what `rasd silence` counts to show that nothing is missing
    user_data = re.search(r"<UserData>(.*)</UserData>", rest, re.S)
    for name, value in USER_DATA.findall(user_data.group(1)) if user_data else ():
        # a 104 names the log that was cleared in UserData; without it a clear reads as a clear of every log
        row.setdefault("Channel_Cleared" if name == "Channel" else f"{name}_UserData" if name in row else name,
                       html.unescape(value))
    code = row.get("EventID") or row.get("EventCode")
    if code is not None and str(code).isdigit():
        row["EventID"] = int(code)
    row["Computer"] = row.get("Computer") or row.get("node_id") or result.get("host")
    row["TimeCreated"] = stamp(float(result["rasd_epoch"])) if result.get("rasd_epoch") else None
    if result.get("rasd_indexed"):
        row["IngestionTime"] = stamp(float(result["rasd_indexed"]))
    return {k: v for k, v in row.items() if v is not None}


def export_search(earliest: str, latest: str, arrived: bool = False) -> str:
    """The search an export runs. `arrived` takes what the SIEM indexed in the window, whatever time each record
    carries. A host that restarts writes the last records of its shutdown at the next boot, numbered after the
    boot's own and stamped days back: taken by their own time they fall outside the window, and their numbers
    read as records missing."""
    where = " OR ".join(f"index={i}" for i in INDEXES)
    window = f"earliest=-30d _index_earliest={earliest} _index_latest={latest}" if arrived else f"earliest={earliest} latest={latest}"
    return f"search ({where}) {window} | eval rasd_epoch=_time, rasd_indexed=_indextime | fields * | sort 0 _time"


def export(args: argparse.Namespace) -> int:
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", ""))
    spl = export_search(args.earliest, args.latest, args.arrived)
    try:
        raw = splunk.call("/services/search/jobs/export", {"search": spl, "output_mode": "json"})
    except SplunkRefused as e:
        # no file and no reading: an hour the SIEM would not search is an hour not read, never an empty one
        print(f"the SIEM refused the search, nothing written: {e}", file=sys.stderr)
        return 3
    count, by_index = 0, dict.fromkeys(INDEXES, 0)
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        for line in raw.decode("utf-8", "replace").splitlines():
            result = json.loads(line).get("result") if line.strip() else None
            if not result:
                continue
            row = row_of(result)
            if row.get("EventID") == SECURITY_PROCESS and str(row.get("Channel", "")).lower() == "security":
                continue
            handle.write(json.dumps(row, sort_keys=True) + "\n")
            count += 1
            by_index[result.get("index", "")] = by_index.get(result.get("index", ""), 0) + 1
    print(f"{count} events written to {args.out}: " + ", ".join(f"{i} {n}" for i, n in by_index.items()))
    return 0


def tool(script: str, argv: list[str], out: Path) -> object:
    subprocess.run([sys.executable, str(TOOLS / script), *argv, "--json", str(out)], capture_output=True,
                   text=True, encoding="utf-8", errors="replace", check=False)
    return json.loads(out.read_text(encoding="utf-8")) if out.exists() else None


def read(args: argparse.Namespace) -> int:
    state = Path(args.state)
    hours = state / "hours"
    hours.mkdir(parents=True, exist_ok=True)
    taken = now()
    kept = hours / f"hour-{taken.strftime('%Y%m%dT%H')}.jsonl"
    kept.write_bytes(Path(args.export).read_bytes())
    events = sum(1 for _ in kept.open(encoding="utf-8"))
    baseline = state / "baseline.json"
    entry: dict = {"pilot": True, "read_at": taken.strftime("%Y-%m-%dT%H:%M:%SZ"), "events": events}
    with tempfile.TemporaryDirectory() as tmp:
        if baseline.is_file():
            doc = tool("health.py", [str(kept), "--baseline", str(baseline)], Path(tmp) / "health.json")
            entry["kind"] = "health"
            entry["verdicts"] = {r["detection"]: r["verdict"] for r in (doc or {}).get("detections", [])} if isinstance(doc, dict) else {}
        else:
            seen = tool("doctor.py", [str(kept)], Path(tmp) / "doctor.json")
            entry["kind"] = "baseline day"
            entry["verdicts"] = {r["detection"]: r["verdict"] for r in seen} if isinstance(seen, list) else {}
    with (state / "readings.jsonl").open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")
    files = sorted(hours.glob("hour-*.jsonl"))
    if not baseline.is_file() and len(files) >= args.baseline_hours:
        subprocess.run([sys.executable, str(TOOLS / "health.py"), *map(str, files), "--save-baseline", str(baseline)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        print(f"baseline saved from the first {len(files)} hours: {baseline}")
    tally: dict[str, int] = {}
    for verdict in entry["verdicts"].values():
        tally[verdict] = tally.get(verdict, 0) + 1
    print(f"pilot reading {entry['read_at']} ({entry['kind']}): {events} events; "
          + ", ".join(f"{n} {v}" for v, n in sorted(tally.items())))
    return 0


def summarise(readings: list[dict], days: int) -> dict:
    """Each detection's record across the health readings, and whether it has reached standing in the pilot."""
    every = [r for r in readings if r.get("kind") == "health"]
    # a reading of no record at all is an hour the SIEM gave nothing for: the pilot's SIEM refused every search
    # for 97 hours (12-16 December 2026) and the export, before it could tell, wrote those hours as empty readings
    health = [r for r in every if r.get("events", 1)]
    wanted = days * 24
    detections = sorted({d for r in health for d in r.get("verdicts", {})})
    rows = []
    for det in detections:
        verdicts = [r["verdicts"].get(det) for r in health if det in r.get("verdicts", {})]
        healthy = sum(1 for v in verdicts if v == "healthy")
        last = verdicts[-LAST_HOURS:]
        standing = (len(verdicts) >= READ_SHARE * wanted and healthy >= HEALTHY_SHARE * len(verdicts)
                    and len(last) == LAST_HOURS and all(v == "healthy" for v in last))
        rows.append({"detection": det, "hours_read": len(verdicts), "hours_healthy": healthy,
                     "latest": verdicts[-1] if verdicts else None, "standing_in_pilot": standing,
                     "day": min(days, len(verdicts) // 24 + 1)})
    return {"rasd_pilot": 1, "environment": "lab pilot, not production", "days": days,
            "baseline_hours": sum(1 for r in readings if r.get("kind") == "baseline day"),
            "health_hours": len(health), "empty_hours": len(every) - len(health),
            "empty_from": next((r["read_at"] for r in every if not r.get("events", 1)), None),
            "first": readings[0]["read_at"] if readings else None,
            "last": readings[-1]["read_at"] if readings else None,
            "standing_in_pilot": sum(1 for r in rows if r["standing_in_pilot"]), "detections": rows}


def report(args: argparse.Namespace) -> int:
    path = Path(args.state) / "readings.jsonl"
    readings = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()] if path.is_file() else []
    doc = summarise(readings, args.days)
    print(f"lab pilot, not production: {doc['baseline_hours']} baseline hours, {doc['health_hours']} health hours, "
          f"{doc['first']} to {doc['last']}")
    if doc["empty_hours"]:
        print(f"  {doc['empty_hours']} reading(s) held no record at all, the first at {doc['empty_from']}: hours the SIEM "
              "gave nothing for, left out of every count below")
    for row in doc["detections"]:
        state = "standing" if row["standing_in_pilot"] else f"watched, day {row['day']} of {args.days}"
        print(f"  {row['detection']:<52} {row['hours_healthy']:>4}/{row['hours_read']:<4} healthy  latest {row['latest']:<9} {state}")
    if not doc["detections"] and readings:
        latest = readings[-1]
        for det, verdict in sorted(latest.get("verdicts", {}).items()):
            print(f"  {det:<52} {verdict}")
    print(f"{doc['standing_in_pilot']} of {len(doc['detections'])} standing in the pilot")
    if args.json:
        Path(args.json).write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    e = sub.add_parser("export")
    e.add_argument("--url", required=True)
    e.add_argument("--earliest", default="-65m@m")
    e.add_argument("--latest", default="-5m@m")
    e.add_argument("--arrived", action="store_true", help="the window is when the SIEM indexed a record, not the time it carries")
    e.add_argument("--out", required=True)
    r = sub.add_parser("read")
    r.add_argument("export")
    r.add_argument("--state", required=True)
    r.add_argument("--baseline-hours", type=int, default=24)
    p = sub.add_parser("report")
    p.add_argument("--state", required=True)
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--json")
    args = ap.parse_args()
    return {"export": export, "read": read, "report": report}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())

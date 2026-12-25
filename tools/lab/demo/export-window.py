#!/usr/bin/env python3
"""export-window.py - one window of the lab's telemetry, out of Splunk, as the JSONL RASD reads (lab only).

What an analyst does before running RASD on an incident: take every record the SIEM holds for the
time of the incident, from every source the detections read, and keep each record whole. Windows
records (Security, System, Sysmon, PowerShell) and Sysmon for Linux arrive as XML: each keeps its
channel, event id, record id, computer and time, and every EventData field is read from the record
itself, so the export does not depend on which add-ons the Splunk has. Decoy records (OpenCanary)
arrive as JSON and are kept as the decoy wrote them.

  python3 export-window.py --since -45m --out incident.jsonl
  python3 export-window.py --from 2026-12-06T10:20:00Z --to 2026-12-06T11:05:00Z --out incident.jsonl

A host given with --leave-out, or named in RASD_LEAVE_OUT, is not exported. The lab's Kali reports to the
same Splunk for other work; in a story where it is the intruder's own machine, a company would hold no
records of it, so the films' profile leaves it out.

Reads SPLUNK_URL and SPLUNK_PASSWORD from the environment (tools/lab/siem-profile.sh), never from
the command line. It runs one search and changes nothing in Splunk.
"""
from __future__ import annotations

import argparse
import collections
import html
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from livediff import Splunk

INDEXES = ("wineventlog", "sysmon", "linux", "deception")
HOST = re.compile(r"[A-Za-z0-9._*-]+")
SYSTEM = {
    "Provider_Name": re.compile(r"<Provider\s+Name=['\"]([^'\"]+)['\"]"),
    "EventID": re.compile(r"<EventID(?:\s[^>]*)?>(\d+)</EventID>"),
    "Channel": re.compile(r"<Channel>([^<]+)</Channel>"),
    "Computer": re.compile(r"<Computer>([^<]+)</Computer>"),
    "EventRecordID": re.compile(r"<EventRecordID>(\d+)</EventRecordID>"),
    "SystemTime": re.compile(r"SystemTime=['\"]([^'\"]+)['\"]"),
}
DATA = re.compile(r"""<Data Name=['"]([^'"]+)['"]>([^<]*)</Data>""")


def record(r: dict) -> dict | None:
    raw = str(r.get("_raw") or "")
    if raw.lstrip().startswith("{"):                     # a decoy's JSON record, as it wrote it
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            return None
        doc.setdefault("host", r.get("host"))
        return doc
    if "<Event" not in raw:
        return None
    row: dict = {}
    for name, rx in SYSTEM.items():
        m = rx.search(raw)
        if m:
            row[name] = m.group(1)
    for name, value in DATA.findall(raw):
        row.setdefault(name, html.unescape(value))
    if "EventID" in row:
        row["EventID"] = int(row["EventID"])
    if "EventRecordID" in row:
        row["EventRecordID"] = int(row["EventRecordID"])
    if "SystemTime" in row:
        row["TimeCreated"] = row.pop("SystemTime")
    row["host"] = r.get("host")
    return row


def search(leave_out: list[str]) -> str:
    """The one search: every record of the indexes the rules read, but those of the hosts left out."""
    for h in leave_out:
        if not HOST.fullmatch(h):
            raise SystemExit(f"not a host name: {h!r}")
    out = "".join(f' NOT host="{h}"' for h in leave_out)
    return f"search ({' OR '.join(f'index={i}' for i in INDEXES)}){out} | fields _raw host index sourcetype | sort 0 _time"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--since", help="Splunk relative time, e.g. -45m")
    ap.add_argument("--from", dest="start", help="UTC start, e.g. 2026-12-06T10:20:00Z")
    ap.add_argument("--to", dest="end", help="UTC end")
    ap.add_argument("--out", required=True)
    ap.add_argument("--leave-out", action="append", default=[], metavar="HOST", help="a host whose records are not exported")
    ap.add_argument("--url", default=os.environ.get("SPLUNK_URL", "https://localhost:8089"))
    # Accept leading-dash values (e.g. "--since -80m"): argparse would read "-80m" as an option,
    # so splice "--opt value" into "--opt=value" for the relative-time flags before parsing.
    raw_argv, argv = sys.argv[1:], []
    i = 0
    while i < len(raw_argv):
        a = raw_argv[i]
        if a in ("--since", "--from", "--to") and i + 1 < len(raw_argv) and raw_argv[i + 1].startswith("-"):
            argv.append(f"{a}={raw_argv[i + 1]}")
            i += 2
        else:
            argv.append(a)
            i += 1
    args = ap.parse_args(argv)
    if not (args.since or args.start):
        ap.error("give --since or --from")
    iso = lambda t: t.replace("Z", "+00:00")
    earliest = args.since or iso(args.start)
    latest = iso(args.end) if args.end else "now"
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", ""))
    spl = search([*args.leave_out, *(h.strip() for h in os.environ.get("RASD_LEAVE_OUT", "").split(",") if h.strip())])
    raw = splunk.call("/services/search/jobs/export", {"search": spl, "output_mode": "json",
                                                       "earliest_time": earliest, "latest_time": latest})
    per: collections.Counter[tuple[str, str]] = collections.Counter()
    n = 0
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        for line in raw.decode("utf-8", "replace").splitlines():
            if not line.strip():
                continue
            doc = json.loads(line)
            r = doc.get("result")
            if not r:
                continue
            row = record(r)
            if not row:
                continue
            f.write(json.dumps(row, sort_keys=True) + "\n")
            per[(r.get("index"), r.get("host"))] += 1
            n += 1
    for (index, host), count in sorted(per.items(), key=lambda kv: (-kv[1], str(kv[0]))):
        print(f"  {count:>7}  {index:<12} {host}")
    print(f"{n} records written to {args.out}")
    return 0 if n else 1


if __name__ == "__main__":
    sys.exit(main())

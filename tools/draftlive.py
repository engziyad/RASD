#!/usr/bin/env python3
"""
draftlive.py - the evidence a planned decoy class needs before it joins the inventory (item 2.10).

`rasd decoylab drafts` proves a draft rule against its own test events and the engine. That says the rule is
well formed, not that Windows writes the event it reads. This runs a draft rule as a search on a live Splunk
over two windows: the one in which the decoy was touched for real in the lab, where it must find the touch,
and a quiet control window before it, where it must find nothing. A class needs both before it leaves
`planned`.

  python3 tools/draftlive.py spl                              the Splunk search of every draft
  SPLUNK_PASSWORD=... python3 tools/draftlive.py run --url https://h:8089 --kinds share,directory_object \\
        --touch FROM TO --control FROM TO --out evidence.json

Times are epoch seconds. Nothing here touches a decoy: it only reads what the SIEM holds.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from convert import convert
from livediff import Splunk
from liveness import rows_of

ROOT = Path(__file__).resolve().parent.parent
DRAFTS = ROOT / "deceive" / "drafts.yml"
TAIL = ("| stats count earliest(_time) as first_epoch values(host) as host values(SubjectUserName) as who "
        "values(EventCode) as event_codes values(ObjectName) as object values(ShareName) as share values(TargetName) as target")


def load() -> list[dict]:
    return yaml.safe_load(DRAFTS.read_text(encoding="utf-8")).get("drafts") or []


def search_of(draft: dict, bind: dict | None = None) -> str | None:
    rule = {"id": "draft-" + draft["kind"], **draft["rule"]}
    if bind:
        text = json.dumps(rule)
        for token, value in bind.items():
            text = text.replace(token, value)
        rule = json.loads(text)
    try:
        spl = convert(rule, "spl")
    except Exception:       # a logsource RASD has no Splunk mapping for (cloud audit logs)
        return None
    return " ".join(line.strip() for line in spl.splitlines() if line.strip())


def hits(splunk: Splunk, spl: str, start: int, end: int) -> dict:
    raw = splunk.call("/services/search/jobs/export", {"search": "search " + spl + " " + TAIL, "output_mode": "json",
                                                       "earliest_time": str(start), "latest_time": str(end)})
    rows = rows_of(raw)
    row = rows[0] if rows else {}
    return {"count": int(row.get("count", 0) or 0), "first_epoch": row.get("first_epoch"), "host": row.get("host"),
            "who": row.get("who"), "event_codes": row.get("event_codes")}


def cmd_spl(_args: argparse.Namespace) -> int:
    for d in load():
        spl = search_of(d)
        print(f"## {d['kind']}\n{spl or 'no Splunk mapping for this logsource'}\n")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", ""))
    wanted = set(args.kinds.split(",")) if args.kinds else None
    bind = dict(b.split("=", 1) for b in args.bind)
    rows = []
    for d in load():
        if wanted and d["kind"] not in wanted:
            continue
        spl = search_of(d, bind)
        if spl is None:
            rows.append({"kind": d["kind"], "state": "not run: no Splunk mapping for this logsource"})
            continue
        touch = hits(splunk, spl, int(args.touch[0]), int(args.touch[1]))
        control = hits(splunk, spl, int(args.control[0]), int(args.control[1]))
        ok = touch["count"] > 0 and control["count"] == 0
        rows.append({"kind": d["kind"], "search": spl, "touch": touch, "control": control,
                     "state": "evidence: found the touch, quiet in the control" if ok else
                              "NO EVIDENCE: nothing found in the touch window" if not touch["count"] else
                              "NOISY: the rule also fires in the control window"})
    report = {"siem": splunk.about(), "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "touch_window": args.touch, "control_window": args.control, "classes": rows}
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    for r in rows:
        extra = f"  touch {r['touch']['count']} (by {r['touch']['who']}), control {r['control']['count']}" if "touch" in r else ""
        print(f"{r['state']:<52} {r['kind']}{extra}")
    return 0 if all(r["state"].startswith("evidence") for r in rows) else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("spl").set_defaults(fn=cmd_spl)
    r = sub.add_parser("run")
    r.add_argument("--url", required=True)
    r.add_argument("--kinds")
    r.add_argument("--touch", nargs=2, required=True)
    r.add_argument("--control", nargs=2, required=True)
    r.add_argument("--bind", action="append", default=[], metavar="TOKEN=VALUE",
                   help="a deployment value for a token in a rule, such as the objectGUID of a decoy")
    r.add_argument("--out", default="draft-evidence.json")
    r.set_defaults(fn=cmd_run)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
liveness.py - is each deployed detection alive right now, one by one (item 6.3).

The heartbeat and the canary prove that events reach the SIEM. Neither proves that the search that
should alert on them still exists, is enabled, is the search RASD generated, is being run, and still
fires on the event it was built for. A detection can be dead while the pipe is healthy: a saved search
disabled during an incident and never turned back on, an edited `where`, a scheduler that skips it.

For every RASD saved search this asks the SIEM itself (no write into any index, so nothing to isolate):

  state      the saved search exists, is enabled, is scheduled
  drift      the deployed `search` text equals the one in queries/splunk_app (hash of both shown)
  scheduler  the scheduler ran it in the window and did not skip or fail it
  replay     the DEPLOYED text, fed the detection's witness event instead of an index, fires on the
             malicious witness and stays quiet on the benign one (| makeresults, the same trick as
             livediff.py: the events never touch an index)

A detection is `alive` only if all four pass. `unreplayable` (a search that reads several indexes or
sourcetypes at once) is reported, never counted as alive.

Usage
  python3 tools/liveness.py plan                       what would be replayed, offline
  SPLUNK_PASSWORD=... python3 tools/liveness.py check --url https://host:8089 --out liveness.json
Schedule `check` hourly (cron or a Splunk scripted input) and alert on any state other than alive.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT
from livediff import Splunk, build_plan, siem_event, spl_string

CONF = ROOT / "queries" / "splunk_app" / "rasd" / "default" / "savedsearches.conf"
PREFIX = re.compile(r'^index=(?P<index>\w+)\s+(?P<key>source|sourcetype)=(?P<val>"[^"]+"|\S+)(?P<rest>[^|]*)$')
WINDOW_MIN = 30


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def expected_searches(path: Path = CONF) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    name = None
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\[(RASD - .+)\]$", line)
        if m:
            name = m.group(1)
            out[name] = {}
        elif name and "=" in line:
            key, _, value = line.partition("=")
            out[name][key.strip()] = value.strip()
    return out


def split_search(text: str) -> tuple[dict[str, str] | None, str, str]:
    """The `index=.. source=".." filters` head and the tail from `| where` on; head is None if not replayable."""
    head, sep, tail = text.partition(" | where ")
    if not sep:
        return None, "", "no | where in the search"
    m = PREFIX.match(head.strip())
    if not m:
        return None, "", "reads more than one index or sourcetype"
    return m.groupdict(), "| where " + tail, ""


def replay_spl(deployed: str, event: dict | list[dict]) -> tuple[str | None, str]:
    """The deployed search with its index replaced by these events (one, or a group a correlation counts)."""
    head, tail, why = split_search(deployed)
    if head is None:
        return None, why
    events = event if isinstance(event, list) else [event]
    rows = ", ".join(spl_string(json.dumps(siem_event(e), sort_keys=True)) for e in events)
    rest = head["rest"].strip()
    # one event is set as _raw directly: mvexpand over a single value returned nothing on Splunk 10.6.2.5 after a restart
    # (seen 2026-12-06, every detection reported dead), while a group still needs it to become one row per event
    make = f"| makeresults | eval _raw={rows} | spath " if len(events) == 1 else \
        f"| makeresults | eval data=mvappend({rows}) | mvexpand data | eval _raw=data | spath "
    spl = (make +
           '| eval _time=coalesce(strptime(TimeCreated, "%Y-%m-%dT%H:%M:%S.%3NZ"), _time) '
           f"| eval index={spl_string(head['index'])}, {head['key']}={spl_string(head['val'].strip(chr(34)))}")
    if rest:                      # the corpus names the id EventCode on every platform, a real Linux log says EventID
        spl += " | eval EventID=coalesce(EventID, EventCode), EventCode=coalesce(EventCode, EventID)"
        spl += f" | search {rest}"
    return spl + " " + tail + " | table rasd_detection, result_count", ""


def witnesses(plan_item: dict) -> tuple[dict | None, dict | None]:
    pos = next((i["event"] for i in plan_item["items"] if i["engine"]), None)
    neg = next((i["event"] for i in plan_item["items"] if not i["engine"]), None)
    return pos, neg


def rows_of(raw: bytes) -> list[dict]:
    out = []
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.strip():
            doc = json.loads(line)
            if "result" in doc:
                out.append(doc["result"])
    return out


def fires(splunk: Splunk, spl: str) -> bool:
    raw = splunk.call("/services/search/jobs/export", {"search": spl, "output_mode": "json",
                                                       "earliest_time": "-5m", "latest_time": "now"})
    return bool(rows_of(raw))


def check(args: argparse.Namespace) -> int:
    password = os.environ.get("SPLUNK_PASSWORD", "")
    if not password:
        print("SPLUNK_PASSWORD is not set", file=sys.stderr)
        return 2
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), password)
    want = expected_searches()
    plan = {p["id"]: p for f in (args.filter.split(",") if args.filter else [None]) for p in build_plan(f)}
    sched = {r["savedsearch_name"]: r for r in rows_of(splunk.call("/services/search/jobs/export", {
        "search": (f'search index=_internal sourcetype=scheduler savedsearch_name="RASD - *" earliest=-{WINDOW_MIN}m '
                   "| stats count latest(_time) as last values(status) as statuses by savedsearch_name"),
        "output_mode": "json"}))}
    result = []
    for det_id, item in plan.items():
        name = f"RASD - {det_id}"
        row = {"detection": det_id, "search_name": name, "checks": {}}
        exp = want.get(name)
        got = None
        try:
            doc = json.loads(splunk.call("/servicesNS/-/-/saved/searches/" + urllib.parse.quote(name, safe="")
                                         + "?output_mode=json"))
            got = doc["entry"][0]["content"]
        except Exception as e:                           # 404: the search is gone
            row["checks"]["state"] = f"missing ({getattr(e, 'code', type(e).__name__)})"
        if got is not None:
            off = str(got.get("disabled")) not in ("0", "False", "false")
            row["checks"]["state"] = "disabled" if off else "not scheduled" if str(got.get("is_scheduled")) not in ("1", "True", "true") else "ok"
            same = exp is not None and got.get("search", "").strip() == exp.get("search", "").strip()
            row["checks"]["drift"] = "same" if same else "ALTERED"
            row["deployed_hash"], row["expected_hash"] = sha(got.get("search", "")), sha((exp or {}).get("search", ""))
            s = sched.get(name)
            statuses = (s or {}).get("statuses")
            statuses = [statuses] if isinstance(statuses, str) else (statuses or [])
            bad = [x for x in statuses if x not in ("success", "continued")]
            row["checks"]["scheduler"] = "no run in window" if not s else f"bad status {bad}" if bad else f"ran {s['count']}x"
            pos, neg = witnesses(item)
            spl_pos, why = replay_spl(got.get("search", ""), pos) if pos else (None, "no malicious witness")
            if spl_pos is None:
                row["checks"]["replay"] = f"unreplayable: {why}"
            else:
                hit = fires(splunk, spl_pos)
                spl_neg, _ = replay_spl(got.get("search", ""), neg) if neg else (None, "")
                quiet = not fires(splunk, spl_neg) if spl_neg else None
                row["checks"]["replay"] = ("fires on witness" if hit else "DEAD: does not fire on witness") + (
                    "" if quiet is None else ", quiet on benign" if quiet else ", NOISY: fires on benign")
        c = row["checks"]
        row["state"] = "alive" if (c.get("state") == "ok" and c.get("drift") == "same"
                                   and str(c.get("scheduler", "")).startswith("ran")
                                   and c.get("replay") == "fires on witness, quiet on benign") else "not alive"
        result.append(row)
    if getattr(args, "record", None):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with open(args.record, "a", encoding="utf-8", newline="\n") as f:
            for r in result:
                c = r["checks"]
                verdict = ("healthy" if r["state"] == "alive" else
                           "degraded" if "NOISY" in str(c.get("replay")) and c.get("state") == "ok" and c.get("drift") == "same" else "blind")
                f.write(json.dumps({"time": stamp, "detection": r["detection"], "verdict": verdict, "source": "liveness"}, sort_keys=True) + "\n")
    report = {"siem": splunk.about(), "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "window_minutes": WINDOW_MIN, "detections": result}
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    for r in result:
        print(f"{r['state']:<9} {r['detection']:<46} " + " | ".join(f"{k}: {v}" for k, v in r["checks"].items()))
    alive = sum(r["state"] == "alive" for r in result)
    print(f"{alive} of {len(result)} detections alive")
    return 0 if alive == len(result) else 1


def control(args: argparse.Namespace) -> int:
    """Prove the check can fail: disable one search, rewrite another, run the check, then restore both."""
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", ""))
    want = expected_searches()

    def where(name: str) -> str:
        doc = json.loads(splunk.call("/servicesNS/-/-/saved/searches/" + urllib.parse.quote(name, safe="") + "?output_mode=json"))
        acl = doc["entry"][0]["acl"]
        return f"/servicesNS/{acl['owner']}/{acl['app']}/saved/searches/" + urllib.parse.quote(name, safe="")

    off, alt = f"RASD - {args.disable}", f"RASD - {args.alter}"
    both = f"{args.disable},{args.alter}"
    if args.record:
        check(argparse.Namespace(url=args.url, out=args.out, filter=both, record=args.record))
    paths = {off: where(off), alt: where(alt)}
    ok = True
    try:
        splunk.call(paths[off], {"disabled": "1"})
        splunk.call(paths[alt], {"search": want[alt]["search"] + " | where 1=0"})
        ns = argparse.Namespace(url=args.url, out=args.out, filter=both, record=args.record)
        check(ns)
        report = json.loads(Path(args.out).read_text(encoding="utf-8"))
        states = {r["detection"]: r for r in report["detections"]}
        ok = (states[args.disable]["state"] == "not alive" and states[args.disable]["checks"]["state"] == "disabled"
              and states[args.alter]["state"] == "not alive" and states[args.alter]["checks"]["drift"] == "ALTERED")
    finally:
        splunk.call(paths[off], {"disabled": "0"})
        splunk.call(paths[alt], {"search": want[alt]["search"]})
    if args.record:
        check(argparse.Namespace(url=args.url, out=args.out + ".after", filter=both, record=args.record))
    print("control: " + ("both breaks were caught, both searches restored" if ok else "A BREAK WAS NOT CAUGHT"))
    return 0 if ok else 1


CHANNEL = {"Microsoft-Windows-Sysmon/Operational": ("sysmon", "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"),
           "Security": ("wineventlog", "XmlWinEventLog:Security"), "System": ("wineventlog", "XmlWinEventLog:System"),
           "Microsoft-Windows-PowerShell/Operational": ("wineventlog", "XmlWinEventLog:Microsoft-Windows-PowerShell/Operational")}


def reads(search: str, ev: dict) -> bool:
    """Could this deployed search see this event at all: same index, source and event id."""
    head, _tail, _why = split_search(search)
    if head is None or head["key"] != "source":
        return False
    idx_src = CHANNEL.get(str(ev.get("Channel")))
    if idx_src != (head["index"], head["val"].strip('"')):
        return False
    m = re.search(r"Event(?:Code|ID)=(\d+)", head["rest"])
    return m is None or str(ev.get("EventID")) == m.group(1)


def witnesses_cmd(args: argparse.Namespace) -> int:
    """Run every blindpath witness through the DEPLOYED searches that read its event: a witness the model
    calls unseen must raise no alert in the SIEM. One that does means the model's claim is wrong."""
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", ""))
    searches = {}
    for name in expected_searches():
        got = json.loads(splunk.call("/servicesNS/-/-/saved/searches/" + urllib.parse.quote(name, safe="") + "?output_mode=json"))
        searches[name] = got["entry"][0]["content"].get("search", "")
    events = [json.loads(line) for line in Path(args.file).read_text(encoding="utf-8").splitlines() if line.strip()]
    groups: dict[tuple, list[dict]] = {}
    for ev in events:
        groups.setdefault((ev.get("_witness"), ev.get("_step"), ev.get("_rule")), []).append(ev)
    rows = []
    for (wid, step, rule), evs in groups.items():
        clean = [{k: v for k, v in e.items() if not k.startswith("_") and k != "Channel"} for e in evs]
        readers = [n for n, text in searches.items() if any(reads(text, e) for e in evs)]
        fired = []
        for n in readers:
            mine = [c for c, e in zip(clean, evs, strict=True) if reads(searches[n], e)]
            spl, _ = replay_spl(searches[n], mine)
            if spl and fires(splunk, spl):
                fired.append(n.removeprefix("RASD - "))
        rows.append({"witness": wid, "step": step, "slips_past": rule, "events": len(evs),
                     "searches_that_read_it": [n.removeprefix("RASD - ") for n in readers], "fired": fired,
                     "state": "confirmed unseen" if not fired else "WRONG: the SIEM alerts"})
    Path(args.out).write_text(json.dumps({"siem": splunk.about(), "witnesses": rows}, indent=2) + "\n", encoding="utf-8", newline="\n")
    for r in rows:
        print(f"{r['state']:<18} {r['witness']:<4} {r['step']!s:<30} {r['events']:>2} ev, read by {len(r['searches_that_read_it'])}, fired {r['fired']}")
    ok = sum(r["state"] == "confirmed unseen" for r in rows)
    print(f"{ok} of {len(rows)} witnesses confirmed unseen on the live SIEM")
    return 0 if ok == len(rows) else 1


def show_plan(args: argparse.Namespace) -> int:
    want = expected_searches()
    plan = build_plan(args.filter)
    bad = 0
    for item in plan:
        name = f"RASD - {item['id']}"
        pos, _neg = witnesses(item)
        if name not in want:
            print(f"MISSING in conf  {item['id']}")
            bad += 1
            continue
        spl, why = replay_spl(want[name]["search"], pos) if pos else (None, "no malicious witness")
        print(f"{'replayable ' if spl else 'UNREPLAYABLE'} {item['id']:<46} {'' if spl else why}")
        bad += spl is None
    print(f"{len(plan) - bad} of {len(plan)} replayable")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("plan", show_plan), ("check", check)):
        p = sub.add_parser(name)
        p.add_argument("--filter")
        if name == "check":
            p.add_argument("--url", required=True)
            p.add_argument("--out", default="liveness.json")
            p.add_argument("--record", help="append each verdict to this health history file (the 6.10 ledger reads it)")
        p.set_defaults(fn=fn)
    w = sub.add_parser("witnesses")
    w.add_argument("--url", required=True)
    w.add_argument("--file", required=True, help="the JSONL `rasd blindpath --witnesses` writes")
    w.add_argument("--out", default="witnesses-live.json")
    w.set_defaults(fn=witnesses_cmd)
    c = sub.add_parser("control")
    c.add_argument("--url", required=True)
    c.add_argument("--out", default="liveness-control.json")
    c.add_argument("--disable", required=True)
    c.add_argument("--alter", required=True)
    c.add_argument("--record")
    c.set_defaults(fn=control)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
health_audit.py - `rasd health audit`: prove the watch works, and keep the record of how long it was blind.

`rasd health` compares today's telemetry with a baseline and says which detections are blind. The audit
adds what makes that watch trustworthy and accountable:

  chaos        break a healthy day on purpose (silence a host, drop a log, rename a field, cut command
               lines, delay a forwarder) and check that health reports it, and raises nothing on the same day unbroken
  drift        a field that keeps its name and changes its shape (a hexadecimal mask turned decimal, a host
               name that gained a domain) is the failure a rule cannot survive and a field check cannot see
  peers        a host that sends a fraction of what hosts of the same kind send, with no baseline at all
  calendar     holidays and shutdowns: a quiet stretch on a day the calendar says is quiet is a note, not an alert
  heartbeat    a marked record written on each host that must reach the index within a lag you set: the
               forwarder and the index are proven alive every hour, whatever the hosts do (the sensor is
               not: a heartbeat does not pass through it)
  liveness     for every detection the event that must make it alert and the red test that produces it, and
               the check that the alert came: the whole chain, end to end, at the cost of one lab host
  hints        a silence that began minutes after a configuration changed is probably that change
  cause        why a host's feed went silent, from its own state records (event 7101 written by
               queries/health/host_state/Write-RasdHostState.ps1): the records stopped too (the way out of
               the host broke), a service not running, a Sysmon configuration or audit policy that changed
  routing      who is told, how fast, by how much the blinded detection matters
  record       append today's verdicts to purple/health/history.jsonl
  slo          each detection's availability over a window against a target, and the error budget left
  ledger       the blind-window ledger: the share of the last 90 days each detection could not see, and when

  --check      CI: every chaos scenario is reported and a clean day raises nothing; the calendar, routing and shape
               tables are valid

Usage
  rasd health audit chaos
  rasd health audit peers --export today.jsonl
  rasd health audit drift --baseline last-week.jsonl --export today.jsonl
  rasd health audit heartbeat plan --hosts hosts.csv
  rasd health audit record --health health.json
  rasd health audit slo --target 0.99
  rasd health audit ledger --days 90
  rasd health audit --check
"""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import os
import random
import re
import sys
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "samples" / "health"))
import generate
import health
import red
from common import BOLD, DIM, GREEN, PURPLE, RED, RESET, ROOT, YELLOW, load_detections, load_jsonl
from correlation_engine import load_correlations

HEALTH_DIR = PURPLE / "health"
CALENDAR = HEALTH_DIR / "calendar.yml"
ROUTING = HEALTH_DIR / "routing.yml"
HISTORY = Path(os.environ.get("RASD_HEALTH_HISTORY") or HEALTH_DIR / "history.jsonl")
SLO = HEALTH_DIR / "slo.yml"
HOST_STATE = HEALTH_DIR / "host_state.yml"
VERDICTS = ("healthy", "degraded", "blind", "unknown")
DRIFT_POINTS = 50.0
PEER_RATIO = 0.25
MIN_PEERS = 3
WINDOW_DAYS = 90


class PlusError(Exception):
    pass


def to_time(text: str) -> datetime:
    t = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def healthy_world(seed: int = 5):
    base = generate.day(random.Random(seed), generate.START, generate.TODAY, False)  # noqa: S311 - seeded synthetic telemetry
    today = generate.day(random.Random(seed + 1), generate.TODAY, generate.END, False)  # noqa: S311
    return base, today, health.needs()


def verdicts_for(base_events: list[dict], today_events: list[dict], wanted: list[health.Need], until=generate.END):
    base = health.measure(base_events, wanted, until=generate.TODAY)
    cur = health.measure(today_events, wanted, until=until)
    return health.assess(base, cur, wanted), base, cur


def when_of(ev: dict) -> datetime:
    return to_time(ev["TimeCreated"]).replace(tzinfo=None)


def silence_host(events: list[dict], host: str, after: datetime) -> list[dict]:
    return [e for e in events if not (e.get("Computer") == host and when_of(e) >= after)]


def drop_event_id(events: list[dict], event_id: int, channel: str | None = None) -> list[dict]:
    return [e for e in events if not (e.get("EventID") == event_id and (channel is None or e.get("Channel") == channel))]


def rename_field(events: list[dict], old: str, new: str, host_prefix: str) -> list[dict]:
    out = []
    for e in events:
        e = dict(e)
        if old in e and str(e.get("Computer", "")).lower().startswith(host_prefix.lower()):
            e[new] = e.pop(old)
        out.append(e)
    return out


def cut_command_lines(events: list[dict], host: str, length: int = 1024) -> list[dict]:
    out = []
    for e in events:
        e = dict(e)
        if e.get("Computer") == host and isinstance(e.get("CommandLine"), str):
            e["CommandLine"] = e["CommandLine"][:length]
        out.append(e)
    return out


def delay_host(events: list[dict], host: str, channel: str, start: datetime, end: datetime, minutes: float) -> list[dict]:
    out = []
    for e in events:
        e = dict(e)
        if e.get("Computer") == host and e.get("Channel") == channel and start <= when_of(e) < end:
            e["IngestionTime"] = generate.iso(when_of(e) + timedelta(minutes=minutes))
        out.append(e)
    return out


def chaos_cases(today: list[dict]) -> list[dict]:
    day = generate.TODAY
    long_cmd = [e for e in today if isinstance(e.get("CommandLine"), str) and len(e["CommandLine"]) > 1100]
    creations = sum(1 for e in today if e.get("EventID") in (1, "1") and "CommandLine" in e)
    per_host = Counter(e["Computer"] for e in long_cmd)
    top = per_host.most_common(1)[0][1] if per_host else 0
    enough = top >= max(3, 0.02 * creations) + 1
    long_cmd.sort(key=lambda e: -per_host[e["Computer"]])
    return [
        {"name": "a workstation stops sending its Sysmon log", "expect": "silent",
         "mutate": lambda ev: [e for e in ev if not (e.get("Computer") == generate.WS[2] and e.get("Channel") == generate.SYSMON
                                                     and when_of(e) >= day + timedelta(hours=4, minutes=30))]},
        {"name": "the Sysmon configuration loses process access", "expect": "silent",
         "mutate": lambda ev: drop_event_id(ev, 10, generate.SYSMON)},
        {"name": "a pipeline renames CommandLine on the Linux host", "expect": "fields",
         "mutate": lambda ev: rename_field(ev, "CommandLine", "command_line", "lnx")},
        {"name": "a forwarder cuts command lines at 1024", "expect": "truncation",
         "mutate": lambda ev: cut_command_lines(ev, long_cmd[0]["Computer"]), "needs_long": enough},
        {"name": "the domain controller's forwarder falls behind", "expect": "delay",
         "mutate": lambda ev: delay_host(ev, generate.DC, generate.SECURITY, day + timedelta(hours=7), day + timedelta(hours=10), 35)},
    ]


def chaos(seed: int = 5) -> list[dict]:
    base, today, wanted = healthy_world(seed)
    clean, _b, _c = verdicts_for(base, today, wanted)
    clean_bad = {v.detection for v in clean if v.verdict in ("blind", "degraded")}
    rows = []
    for case in chaos_cases(today):
        if case.get("needs_long") is False:
            rows.append({"case": case["name"], "expected_check": case["expect"], "applicable": False, "detected": None, "detections": [],
                         "collateral": [], "false_alarms_on_clean_day": sorted(clean_bad)})
            continue
        verdicts, _b, _c = verdicts_for(base, case["mutate"](copy.deepcopy(today)), wanted)
        hit = [v for v in verdicts if v.verdict in ("blind", "degraded") and any(f.check == case["expect"] and f.level != "note" for f in v.findings)]
        other = [v for v in verdicts if v.verdict in ("blind", "degraded") and v.detection not in {h.detection for h in hit}]
        rows.append({"case": case["name"], "expected_check": case["expect"], "applicable": True, "detected": len(hit) > 0,
                     "detections": sorted(v.detection for v in hit), "collateral": sorted(v.detection for v in other),
                     "false_alarms_on_clean_day": sorted(clean_bad)})
    return rows


def shape_class(value) -> str:
    s = str(value)
    if s == "":
        return "empty"
    if re.fullmatch(r"0x[0-9a-fA-F]+", s):
        return "hex"
    if re.fullmatch(r"\d+", s):
        return "decimal"
    if re.fullmatch(r"\{?[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}?", s):
        return "guid"
    if re.fullmatch(r"[A-Za-z]:\\.*", s) or s.startswith("\\\\"):
        return "windows_path"
    if s.startswith("/"):
        return "posix_path"
    if re.fullmatch(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+", s) and not re.fullmatch(r"\d+(\.\d+){3}", s):
        return "dotted_name"
    if re.fullmatch(r"\d+(\.\d+){3}", s):
        return "ipv4"
    if re.fullmatch(r"[A-Za-z0-9_$-]+", s):
        return "word"
    return "text"


def shape_profile(events: list[dict], fields: list[str]) -> dict[str, Counter]:
    out: dict[str, Counter] = {f: Counter() for f in fields}
    for ev in events:
        for f in fields:
            if f in ev:
                out[f][shape_class(ev[f])] += 1
    return out


def drift(base: dict[str, Counter], cur: dict[str, Counter], points: float = DRIFT_POINTS, minimum: int = 20) -> list[dict]:
    out = []
    for f in sorted(set(base) & set(cur)):
        nb, nc = sum(base[f].values()), sum(cur[f].values())
        if nb < minimum or nc < minimum:
            continue
        for cls in sorted(set(base[f]) | set(cur[f])):
            before, after = 100 * base[f][cls] / nb, 100 * cur[f][cls] / nc
            if abs(after - before) >= points:
                out.append({"field": f, "shape": cls, "before_percent": round(before, 1), "after_percent": round(after, 1),
                            "reading": f"{f}: {cls} values went from {before:.0f}% to {after:.0f}% of the events: the field kept its name and changed its shape",
                            "fix": f"normalize {f} at ingest to the shape the rules were proven on, or map it in a profile"})
    return out


def watched_fields(wanted: list[health.Need]) -> list[str]:
    return sorted({f for n in wanted for f in n.fields})


def peer_gaps(events: list[dict], wanted: list[health.Need], ratio: float = PEER_RATIO, min_peers: int = MIN_PEERS) -> list[dict]:
    m = health.measure(events, wanted)
    out = []
    for feed, f in sorted(m.feeds.items()):
        rates = {h: fl.events for h, fl in f.hosts.items()}
        if len(rates) < min_peers + 1:
            continue
        for host, n in sorted(rates.items()):
            others = sorted(v for h, v in rates.items() if h != host)
            median = others[len(others) // 2] if len(others) % 2 else (others[len(others) // 2 - 1] + others[len(others) // 2]) / 2
            if median >= 20 and n < ratio * median:
                out.append({"feed": feed, "host": host, "events": n, "peer_median": median,
                            "reading": f"{host} sent {n} {feed} events where its peers sent {median:g} (median)"})
    return out


def load_calendar(path: Path = CALENDAR) -> list[dict]:
    if not path.exists():
        raise PlusError(f"{lbl(path)} is missing")
    rows = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("quiet_days") or []
    for r in rows:
        if not r.get("name") or not isinstance(r.get("factor"), (int, float)) or not 0 <= r["factor"] <= 1 or not (r.get("date") or (r.get("from") and r.get("to"))):
            raise PlusError(f"{lbl(path)}: every quiet day needs a name, a factor from 0 to 1 and a date or from/to")
    return rows


def lbl(path: Path) -> str:
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)


def quiet_factor(day: date, calendar: list[dict]) -> tuple[float, str | None]:
    for r in calendar:
        lo = date.fromisoformat(str(r.get("date") or r["from"]))
        hi = date.fromisoformat(str(r.get("date") or r["to"]))
        if lo <= day <= hi:
            return float(r["factor"]), str(r["name"])
    return 1.0, None


def with_calendar(verdicts: list[health.Verdict], start: datetime, end: datetime, calendar: list[dict], ceiling: float = 0.3) -> list[health.Verdict]:
    days, d = [], start.date()
    while d <= end.date():
        days.append(d)
        d += timedelta(days=1)
    factors = [quiet_factor(x, calendar) for x in days]
    quiet = all(f <= ceiling for f, _n in factors)
    name = next((n for f, n in factors if n), None)
    out = []
    for v in verdicts:
        findings = []
        for f in v.findings:
            if quiet and f.check in ("silent", "volume") and f.level != "note":
                findings.append(health.Finding(f.check, "note", f"{f.text} (the whole stretch falls on {name}, which the calendar expects quiet)", f.fix))
            else:
                findings.append(f)
        verdict = v.verdict
        if v.verdict in ("blind", "degraded"):
            verdict = "blind" if any(f.level == "blind" for f in findings) else "degraded" if any(f.level == "degraded" for f in findings) else "healthy"
        out.append(health.Verdict(v.detection, verdict, v.feeds, findings))
    return out


def heartbeat_plan(hosts: list[dict], day: str, salt: str = "") -> list[dict]:
    out = []
    for h in hosts:
        name, os_ = str(h["host"]), str(h.get("os", "windows")).lower()
        token = hashlib.sha256(f"{salt}|{name}|{day}".encode()).hexdigest()[:12]
        msg = f"RASD-HEARTBEAT {token}"
        cmd = (f'eventcreate /L APPLICATION /T INFORMATION /ID 901 /SO RASD /D "{msg}"' if os_ == "windows"
               else f'logger -t rasd-heartbeat "{msg}"')
        out.append({"host": name, "os": os_, "token": token, "command": cmd, "proves": "forwarder and index, not the sensor"})
    return out


def heartbeat_verify(events: list[dict], plan: list[dict], emitted: datetime, max_lag_seconds: float) -> list[dict]:
    rows = []
    for p in plan:
        hit = None
        for ev in events:
            if p["token"] in json.dumps(ev, default=str):
                hit = ev
                break
        if hit is None:
            rows.append({"host": p["host"], "state": "missing", "lag_seconds": None})
            continue
        arrived = hit.get("IngestionTime") or hit.get("_indextime")
        lag = (to_time(arrived) - emitted).total_seconds() if arrived else None
        late = lag is not None and lag > max_lag_seconds
        rows.append({"host": p["host"], "state": "late" if late else "alive", "lag_seconds": lag})
    return rows


def liveness_plan() -> list[dict]:
    by_det: dict[str, list[str]] = defaultdict(list)
    for t in red.load_tests():
        for d in red.covers(t):
            by_det[d].append(str(t.get("id")))
    rows = []
    for det in load_detections():
        tp = det.tests("true_positive")
        rows.append({"detection": det.id, "event": tp[0] if tp else None, "red_tests": sorted(by_det.get(det.id, [])),
                     "alert_within_seconds": 900, "needs": "one lab host sending to the SIEM"})
    return rows


def liveness_verify(plan: list[dict], emitted: dict[str, str], alerts: list[dict]) -> list[dict]:
    rows = []
    for p in plan:
        t0 = emitted.get(p["detection"])
        if t0 is None:
            rows.append({"detection": p["detection"], "state": "not emitted"})
            continue
        start = to_time(t0)
        hit = next((a for a in alerts if a.get("rule") == p["detection"] and 0 <= (to_time(a["time"]) - start).total_seconds() <= p["alert_within_seconds"]), None)
        rows.append({"detection": p["detection"], "state": "alive" if hit else "no alert",
                     "after_seconds": (to_time(hit["time"]) - start).total_seconds() if hit else None})
    return rows


def hint(silent_since: datetime, changes: list[dict], within_hours: float = 6.0) -> dict | None:
    best = None
    for c in changes:
        gap = (silent_since - to_time(c["time"])).total_seconds() / 3600
        if 0 <= gap <= within_hours and (best is None or gap < best[0]):
            best = (gap, c)
    if best is None:
        return None
    return {"change": best[1], "minutes_before": round(best[0] * 60, 1), "reading": f"the silence began {best[0] * 60:.0f} minutes after: {best[1].get('what')}"}


def host_states(events: list[dict]) -> dict[str, list[dict]]:
    """host -> its RASD-HostState records (event 7101), oldest first, each with its time and its JSON fields."""
    out: dict[str, list[dict]] = defaultdict(list)
    for ev in events:
        provider = str(ev.get("Provider_Name") or ev.get("SourceName") or "")
        if str(ev.get("EventID") or ev.get("EventCode")) != "7101" or provider != "RASD-HostState":
            continue
        try:
            body = json.loads(str(ev.get("Message") or ev.get("Data") or ""))
        except ValueError:
            continue
        if not isinstance(body, dict) or body.get("rasd_host_state") != 1:
            continue
        host = str(ev.get("Computer") or ev.get("host") or "").lower()
        out[host].append({"time": to_time(str(ev.get("TimeCreated") or ev.get("_time"))), **body})
    for rows in out.values():
        rows.sort(key=lambda r: r["time"])
    return out


def cause(events: list[dict], host: str, silent_since: datetime, settings: dict | None = None) -> list[dict]:
    """Why a feed of `host` went silent at `silent_since`, from the host's own state records: whether the records
    themselves stopped (the way out of the host broke, not one sensor), a service that is not running, a Sysmon
    configuration or an audit policy that changed shortly before. Most specific first."""
    settings = settings or (yaml.safe_load(HOST_STATE.read_text(encoding="utf-8")) if HOST_STATE.exists() else {}) or {}
    every = timedelta(minutes=float(settings.get("interval_minutes", 15)))
    defaults = set((settings.get("known_default") or {}).get("sysmon_config_sha256") or [])
    rows = host_states(events).get(host.lower(), [])
    if not rows:
        return [{"cause": "no_state", "reading": f"no host state record from {host} at all: register Write-RasdHostState.ps1 there "
                 "to tell a stopped pipeline from a stopped sensor"}]
    before = [r for r in rows if r["time"] <= silent_since]
    after = [r for r in rows if r["time"] > silent_since]
    out = []
    if not after:
        last = rows[-1]["time"]
        out.append({"cause": "pipeline", "reading": f"the host state records from {host} stopped too (last at "
                    f"{last:%Y-%m-%d %H:%M}Z, one is due every {every.total_seconds() / 60:g} minutes): the way out of the host broke "
                    "(forwarder, network or index), not one sensor", "since": last.strftime("%Y-%m-%dT%H:%M:%SZ")})
        if before and before[-1].get("forwarder_service") not in ("Running", None):
            out.append({"cause": "forwarder", "reading": f"the last record already showed the forwarder {before[-1]['forwarder_service']}"})
        return out
    now = after[-1]
    if now.get("forwarder_service") not in ("Running", "absent"):
        out.append({"cause": "forwarder", "reading": f"the forwarder service is {now['forwarder_service']}"})
    if now.get("sysmon_service") != "Running":
        out.append({"cause": "sysmon_service", "reading": f"the Sysmon service is {now.get('sysmon_service')}"})
    ref = before[-1] if before else rows[0]
    for key, name in (("sysmon_config_sha256", "Sysmon configuration"), ("audit_policy_sha256", "audit policy")):
        changed = next((r for r in rows if r["time"] > ref["time"] and r.get(key) != ref.get(key)), None)
        if changed is None and before:
            earlier = [r for r in before if r.get(key) != before[-1].get(key)]
            if earlier and before[-1]["time"] - earlier[-1]["time"] <= 6 * every:
                changed = before[-1]
                ref = earlier[-1]
        if changed is not None:
            to = str(changed.get(key) or "")
            fell = key == "sysmon_config_sha256" and to in defaults
            out.append({"cause": key.replace("_sha256", ""), "at": changed["time"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "reading": f"the {name} changed by {changed['time']:%Y-%m-%d %H:%M}Z ({str(ref.get(key) or '-')[:12]} -> {to[:12]})"
                        + (", to Sysmon's default configuration" if fell else "")})
    if not out:
        out.append({"cause": "none_on_host", "reading": f"{host} kept sending its state and nothing in it changed: the sensors are as "
                    "they were, so look at the feed itself (a field or a volume finding)"})
    return out


def load_routing(path: Path = ROUTING) -> dict:
    if not path.exists():
        raise PlusError(f"{lbl(path)} is missing")
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    routes = doc.get("routes") or {}
    for k in ("critical", "high", "medium", "low", "default"):
        r = routes.get(k)
        if not r or r.get("notify") not in ("page", "ticket", "digest") or not isinstance(r.get("within_hours"), (int, float)):
            raise PlusError(f"{lbl(path)}: routes.{k} needs notify (page, ticket or digest) and within_hours")
    return routes


def levels() -> dict[str, str]:
    out = {d.id: str(d.level) for d in load_detections()}
    out.update({c.id: str(getattr(c, "level", "high")) for c in load_correlations()})
    return out


def route(verdicts: list[health.Verdict], routing: dict, level_of: dict[str, str]) -> list[dict]:
    rows = []
    for v in verdicts:
        if v.verdict not in ("blind", "degraded"):
            continue
        lvl = level_of.get(v.detection, "default")
        r = routing.get(lvl, routing["default"])
        notify = r["notify"] if v.verdict == "blind" else ("ticket" if r["notify"] == "page" else r["notify"])
        rows.append({"detection": v.detection, "verdict": v.verdict, "level": lvl, "notify": notify, "within_hours": r["within_hours"]})
    order = {"page": 0, "ticket": 1, "digest": 2}
    return sorted(rows, key=lambda r: (order[r["notify"]], r["within_hours"], r["detection"]))


def record_rows(verdicts: list[health.Verdict], stamp: datetime) -> list[dict]:
    return [{"time": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"), "detection": v.detection, "verdict": v.verdict} for v in verdicts]


def read_history(path: Path = HISTORY) -> list[dict]:
    rows = load_jsonl(path) if path.exists() else []
    for r in rows:
        if r.get("verdict") not in VERDICTS or not r.get("detection") or not r.get("time"):
            raise PlusError(f"{lbl(path)}: a row needs time, detection and a verdict of {', '.join(VERDICTS)}")
    return rows


def append_history(rows: list[dict], path: Path = HISTORY) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    return len(rows)


def intervals(history: list[dict], now: datetime, days: int) -> dict[str, list[tuple[datetime, datetime, str]]]:
    lo = now - timedelta(days=days)
    by: dict[str, list[dict]] = defaultdict(list)
    for r in sorted(history, key=lambda r: r["time"]):
        by[r["detection"]].append(r)
    out: dict[str, list[tuple[datetime, datetime, str]]] = {}
    for det, rows in by.items():
        spans = []
        for i, r in enumerate(rows):
            start = to_time(r["time"])
            end = to_time(rows[i + 1]["time"]) if i + 1 < len(rows) else now
            start, end = max(start, lo), min(end, now)
            if end > start:
                spans.append((start, end, r["verdict"]))
        out[det] = spans
    return out


def blind_ledger(history: list[dict], now: datetime, days: int = WINDOW_DAYS) -> list[dict]:
    rows = []
    for det, spans in sorted(intervals(history, now, days).items()):
        known = sum((e - s).total_seconds() for s, e, _v in spans)
        blind = [(s, e) for s, e, v in spans if v == "blind"]
        total = sum((e - s).total_seconds() for s, e in blind)
        degraded = sum((e - s).total_seconds() for s, e, v in spans if v == "degraded")
        rows.append({"detection": det, "window_days": days, "observed_hours": round(known / 3600, 1), "blind_hours": round(total / 3600, 2),
                     "blind_percent": round(100 * total / (days * 86400), 3), "degraded_hours": round(degraded / 3600, 2),
                     "unobserved_percent": round(100 * max(0.0, days * 86400 - known) / (days * 86400), 1),
                     "windows": [{"from": s.strftime("%Y-%m-%dT%H:%MZ"), "to": e.strftime("%Y-%m-%dT%H:%MZ")} for s, e in blind]})
    return rows


def slo(history: list[dict], now: datetime, target: float = 0.99, days: int = 30) -> list[dict]:
    out = []
    for r in blind_ledger(history, now, days):
        budget = (1 - target) * days * 24
        out.append({"detection": r["detection"], "availability": round(1 - r["blind_hours"] / (days * 24), 5), "target": target,
                    "budget_hours": round(budget, 2), "spent_hours": r["blind_hours"], "left_hours": round(budget - r["blind_hours"], 2),
                    "met": r["blind_hours"] <= budget, "unobserved_percent": r["unobserved_percent"]})
    return sorted(out, key=lambda r: (r["met"], r["left_hours"]))


def check() -> int:
    print(f"{BOLD}Health audit · chaos, calendar, routing{RESET}")
    errs: list[str] = []
    try:
        calendar = load_calendar()
        routing = load_routing()
        read_history()
    except PlusError as e:
        print(f"  {RED}✗{RESET} {e}")
        return 1
    rows = chaos()
    for r in rows:
        if r["applicable"] and not r["detected"]:
            errs.append(f"chaos: '{r['case']}' was not reported as a {r['expected_check']} finding")
        if r["false_alarms_on_clean_day"]:
            errs.append(f"chaos: health raised {r['false_alarms_on_clean_day']} on a day nothing broke")
    unmapped = [d for d in levels().values() if d not in routing and d != "default"]
    if unmapped:
        errs.append(f"routing.yml: no route for level {sorted(set(unmapped))}")
    plan = liveness_plan()
    if any(p["event"] is None for p in plan):
        errs.append("liveness: a detection has no true positive to replay")
    for msg in errs:
        print(f"  {RED}✗{RESET} {msg}")
    if errs:
        return 1
    print(f"{GREEN}✓{RESET} {len(rows)} chaos scenarios each reported, no alarm on a clean day; {len(calendar)} quiet day(s), {len(routing)} routes, "
          f"{len(plan)} liveness checks planned")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("chaos")
    p = sub.add_parser("drift")
    p.add_argument("--baseline", required=True)
    p.add_argument("--export", required=True)
    p = sub.add_parser("peers")
    p.add_argument("--export", required=True)
    p = sub.add_parser("heartbeat")
    p.add_argument("action", choices=("plan", "verify"))
    p.add_argument("--hosts")
    p.add_argument("--day", default=date.today().isoformat())
    p.add_argument("--export")
    p.add_argument("--emitted")
    p.add_argument("--max-lag", type=float, default=300)
    sub.add_parser("liveness")
    p = sub.add_parser("route")
    p.add_argument("--health", required=True)
    p = sub.add_parser("record")
    p.add_argument("--health", required=True)
    p = sub.add_parser("slo")
    p.add_argument("--target", type=float, default=0.99)
    p.add_argument("--days", type=int, default=30)
    p = sub.add_parser("ledger")
    p.add_argument("--days", type=int, default=WINDOW_DAYS)
    p = sub.add_parser("cause")
    p.add_argument("--export", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--since", required=True)
    p = sub.add_parser("calendar")
    p.add_argument("--day")
    p = sub.add_parser("hints")
    p.add_argument("--since", required=True)
    p.add_argument("--changes", required=True)
    p.add_argument("--within-hours", type=float, default=6.0)
    args = ap.parse_args()
    try:
        return dispatch(args)
    except PlusError as e:
        print(f"{RED}✗{RESET} {e}")
        return 1


def verdicts_from_json(path: str) -> list[health.Verdict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    return [health.Verdict(d["detection"], d["verdict"], tuple(d["feeds"]), []) for d in doc["detections"]]


def dispatch(args) -> int:
    now = datetime.now(timezone.utc)
    if args.check:
        return check()
    if args.cmd == "cause":
        for c in cause(load_jsonl(Path(args.export)), args.host, to_time(args.since)):
            print(f"  {c['cause']}: {c['reading']}")
        return 0
    if args.cmd == "calendar":
        cal = load_calendar()
        if args.day:
            factor, name = quiet_factor(date.fromisoformat(args.day), cal)
            print(f"  {args.day}: " + (f"{name}, expected at {factor:g} of a usual day" if name else "a usual day"))
            return 0
        for r in cal:
            span = r.get("date") or f"{r['from']} to {r['to']}"
            print(f"  {span}  {r['name']}  factor {r['factor']:g}")
        return 0
    if args.cmd == "hints":
        h = hint(to_time(args.since), load_jsonl(Path(args.changes)), args.within_hours)
        print(f"  {h['reading']}" if h else f"  no recorded change in the {args.within_hours:g} hours before the silence")
        return 0
    if args.cmd == "chaos":
        for r in chaos():
            if not r["applicable"]:
                print(f"  {DIM}- {r['case']}: this day holds no command line long enough to cut{RESET}")
                continue
            mark = GREEN + "✓" if r["detected"] else RED + "✗"
            print(f"  {mark}{RESET} {r['case']}: {r['expected_check']} finding on {len(r['detections'])} detection(s)"
                  + (f"; also {len(r['collateral'])} other" if r["collateral"] else ""))
        return 0
    if args.cmd == "drift":
        wanted = health.needs()
        fields = watched_fields(wanted)
        rows = drift(shape_profile(load_jsonl(Path(args.baseline)), fields), shape_profile(load_jsonl(Path(args.export)), fields))
        for r in rows:
            print(f"  {YELLOW}!{RESET} {r['reading']}\n      {DIM}-> {r['fix']}{RESET}")
        return 1 if rows else 0
    if args.cmd == "peers":
        rows = peer_gaps(load_jsonl(Path(args.export)), health.needs())
        for r in rows:
            print(f"  {YELLOW}!{RESET} {r['reading']}")
        return 1 if rows else 0
    if args.cmd == "heartbeat":
        if args.action == "plan":
            with open(args.hosts, encoding="utf-8", newline="") as f:
                plan = heartbeat_plan(list(csv.DictReader(f)), args.day)
            for p in plan:
                print(f"  {p['host']}: {p['command']}")
            return 0
        with open(args.hosts, encoding="utf-8", newline="") as f:
            plan = heartbeat_plan(list(csv.DictReader(f)), args.day)
        rows = heartbeat_verify(load_jsonl(Path(args.export)), plan, to_time(args.emitted), args.max_lag)
        for r in rows:
            print(f"  {r['state']:<8} {r['host']}  {r['lag_seconds']}")
        return 0 if all(r["state"] == "alive" for r in rows) else 1
    if args.cmd == "liveness":
        for p in liveness_plan():
            print(f"  {p['detection']:<46} red tests: {', '.join(p['red_tests']) or 'none'}")
        return 0
    if args.cmd == "route":
        for r in route(verdicts_from_json(args.health), load_routing(), levels()):
            print(f"  {r['notify']:<7} within {r['within_hours']}h  {r['detection']} ({r['verdict']}, {r['level']})")
        return 0
    if args.cmd == "record":
        n = append_history(record_rows(verdicts_from_json(args.health), now))
        print(f"recorded {n} verdict(s) in {lbl(HISTORY)}")
        return 0
    if args.cmd == "slo":
        for r in slo(read_history(), now, args.target, args.days):
            mark = GREEN + "met" if r["met"] else RED + "BREACHED"
            print(f"  {mark}{RESET} {r['detection']:<46} {r['availability'] * 100:.3f}%  budget left {r['left_hours']}h of {r['budget_hours']}h")
        return 0
    if args.cmd == "ledger":
        for r in blind_ledger(read_history(), now, args.days):
            print(f"  {r['blind_percent']:>7}% blind  {r['detection']:<46} {r['blind_hours']}h in {len(r['windows'])} window(s); {r['unobserved_percent']}% of the window unobserved")
        return 0
    return check()


if __name__ == "__main__":
    sys.exit(main())

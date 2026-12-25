#!/usr/bin/env python3
"""
ownrun.py - a run of your own, read step by step: was each step recorded, which rule read it, did the SIEM raise it.

`rasd evidence --run` reads a run made with RASD's lab kit against RASD's own tests. This reads a run you made
yourself: the things you ran, where and when, beside the export of the logs of that time. For every step it says

  seen      how many records of the export belong to the step, and in which logs: written on its host, inside its
            time, and carrying its command line or its marker when the step names one
  matched   every rule that fires on those records: the library's rules, its shadow rules, and your own (--rules)
  raised    with --siem-alerts: whether the SIEM raised an alert of a rule that fired, and how long after the step

and, where the step says what it expects, whether that is what happened. A rule that was expected and stayed
quiet is given its reason: no record of the step, records of another log, records written in other field names
(and the --profile that reads them), or the selection that did not match.

A process start is written twice where process creation is audited: into Sysmon's log and into the Security log
(4688). A rule that fired on the Security log's copy alone says so, since the step was then proven by the log
that was still being written and not by the rule's own sensor. --profile windows-security-4688 reads that copy.

The steps file is a list (JSON, JSON lines, YAML or CSV). A step has

  id            a name of your choice
  host          the host it ran on, or a list: every host that records it
  start, end    UTC times; without an end the step is given a minute
  command_line  the exact command line, when the step is a process: its record must carry it. Sysmon's record
                holds each percent sign of it twice and is read back (tools/sensor.py)
  marker        a text only this step's records carry (a task name, a file name, a token), or a list of them when
                the step leaves records that share no text (the command, and the event it makes Windows write)
  expect        the rules that should fire: ids of the library, DETECTION.SHADOW for a shadow rule, the id, title
                or file name of a rule of your own; `none` for a harmless twin that should fire nothing
  quiet         rules that should stay quiet on it

The board file red/lab/Invoke-RasdEvasionBoard.ps1 writes is read as it is. Each of its steps says what it expects
by its kind: a core step its rule, an evasion step the shadow it names while the rule stays quiet, and a harmless
twin that its rule and every shadow of that rule stay quiet. Another rule may still read a twin, and that is
shown and not counted against it: an encoded command with harmless text is still an encoded command.

Nothing is written into the library: the answer is yours (--out REPORT.md, --json FILE). A step with neither a
command line nor a marker takes every record of its host in its own time, and is said to be bound by time alone.
Correlations are not read here: they count over the whole export (rasd replay).

Usage
  rasd evidence --steps my-run.yml --logs export.jsonl
  rasd evidence --steps my-run.yml --logs export.jsonl --rules my-rules/ --siem-alerts alerts.csv --out run.md
"""
from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import profiles
import sensor
from common import BOLD, DIM, GREEN, RED, RESET, VERSION, YELLOW, load_detections, load_jsonl, md_text, read_text
from convert import logsource_key
from doctor import CARRIER, log_of
from replay import CANARY, HOST_FIELDS, first, parse_time, route
from sigma_engine import SigmaError, compile_rule, explain

FORMAT = 1
EARLY = timedelta(seconds=5)                       # two clocks: a record may be stamped a little before its step
MINUTE = timedelta(seconds=60)
SIEM_TIME = ("_time", "TimeGenerated", "time", "timestamp", "StartTime", "trigger_time", "@timestamp")
SIEM_NAME = ("search_name", "savedsearch_name", "ss_name", "AlertName", "alert_name", "rule", "rule_name", "title", "name",
             "DisplayName")
SIEM_HOST = ("host", "alert_host", "dest", "Computer", "CompromisedEntity", "hostname", "DeviceName")
KEYS = {"id": ("id", "name", "step"), "host": ("host", "hosts", "computer"), "start": ("start", "start_utc", "time"),
        "end": ("end", "end_utc"), "command_line": ("command_line", "command", "commandline"), "marker": ("marker",),
        "token": ("token",), "expect": ("expect", "expects", "detections"), "quiet": ("quiet",)}


class RunError(Exception):
    """The steps file or an input cannot be read as a run."""


def short(host: object) -> str:
    return str(host or "").split(".")[0].strip().lower()


def norm(text: object) -> str:
    """A command line as it is compared: blanks folded, case left out, and the XML entities put back that a SIEM
    leaves in a field it read out of the event XML by a pattern (&amp; for &, &gt;, &lt;, &quot;, &apos;)."""
    return " ".join(sensor.decoded(str(text or "")).split()).lower()


def when(value: object, what: str, step: str) -> datetime:
    if isinstance(value, datetime):                 # YAML reads an unquoted time as one
        return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value
    t = parse_time({"TimeCreated": str(value)}) if value not in (None, "") else None
    if t is None:
        raise RunError(f"step '{step}': {what} is not a time this tool can read ({value!r}); write it as 2026-12-09T15:41:57Z")
    return t


def names(value: object) -> list[str]:
    if value in (None, "", []):
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.replace(";", ",").split(",") if v.strip()]
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value)]


def read_steps(path: Path) -> list[dict]:
    """The steps as the file gives them, each a dict with this tool's own key names."""
    text = read_text(path)
    try:
        if path.suffix.lower() == ".csv":
            rows: Any = list(csv.DictReader(text.splitlines()))
        elif path.suffix.lower() in (".yml", ".yaml"):
            rows = yaml.safe_load(text)
        elif text.lstrip().startswith(("[", "{")) and path.suffix.lower() != ".jsonl":
            rows = json.loads(text)
        else:
            rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    except (ValueError, yaml.YAMLError) as e:
        raise RunError(f"{path}: {str(e).splitlines()[0]}") from e
    if isinstance(rows, dict):
        rows = rows.get("steps")
    if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) for r in rows):
        raise RunError(f"{path}: a run is a list of steps, each with a host and a start")
    out = []
    for n, raw in enumerate(rows, 1):
        low = {str(k).strip().lower(): v for k, v in raw.items()}
        step: dict[str, Any] = {key: next((low[a] for a in aliases if low.get(a) not in (None, "")), None) for key, aliases in KEYS.items()}
        ident = str(step["id"] or f"step {n}")
        hosts = [short(h) for h in names(step["host"])]
        if not hosts:
            raise RunError(f"step '{ident}': no host; a step says where it ran")
        start = when(step["start"], "its start", ident)
        end = when(step["end"], "its end", ident) if step["end"] not in (None, "") else start + MINUTE
        if end < start:
            raise RunError(f"step '{ident}': it ends before it starts")
        expect, quiet = names(step["expect"]), names(step["quiet"])
        # a board step says what it expects by its kind: the rule it names, that rule's shadow, or neither of the
        # rule and its shadows (its family)
        kind, rule, shadow = str(low.get("kind") or ""), str(low.get("rule") or ""), str(low.get("shadow") or "")
        family = None
        if not expect and not quiet and rule and kind in ("core", "evasion", "benign"):
            expect = [rule] if kind == "core" else [f"{rule}.{shadow}"] if kind == "evasion" and shadow else []
            quiet = [rule] if kind == "evasion" else []
            family = rule if kind == "benign" else None
        nothing = [e.lower() for e in expect] == ["none"]
        # a board's marker is the whole run's, written on every step; its token is the step's own
        board = bool(rule) and kind in ("core", "evasion", "benign")
        own_markers = [] if board else step["marker"] if isinstance(step["marker"], list) else [step["marker"]]
        out.append({"id": ident, "hosts": hosts, "start": start, "end": end,
                    "command_line": str(step["command_line"]) if step["command_line"] else None,
                    "markers": [str(m) for m in (step["token"], *own_markers) if m],
                    "expect": [] if nothing else expect, "quiet": quiet, "nothing": nothing, "family": family})
    if len({s["id"] for s in out}) != len(out):
        raise RunError(f"{path}: two steps share one id")
    return out


def library_rules() -> list[dict]:
    import shadow
    rows = [{"key": d.id, "kind": "library", "title": d.title, "rule": d.rule, "names": {d.id.lower()}} for d in load_detections()]
    for d in shadow.load():
        for sh in d["doc"].get("shadows") or []:
            ident = f"{d['id']}.{sh['name']}"
            rows.append({"key": ident, "kind": "shadow", "title": sh["title"], "rule": shadow.compose(d["rule"], sh, d["id"]),
                         "names": {ident.lower(), str(sh.get("id", "")).lower()}})
    return rows


def own_rules(paths: list[str]) -> list[dict]:
    import certify
    rows = []
    for p in certify.rule_files(paths):
        try:
            rule = yaml.safe_load(Path(p).read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as e:
            raise RunError(f"{p}: {str(e).splitlines()[0]}") from e
        if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
            raise RunError(f"{p}: not a Sigma rule")
        stem = Path(p).stem
        rows.append({"key": stem, "kind": "yours", "title": str(rule.get("title") or stem), "rule": rule, "file": p,
                     "names": {stem.lower(), Path(p).name.lower(), str(rule.get("id") or "").lower(), str(rule.get("title") or "").lower()} - {""}})
    return rows


def compiled(rows: list[dict]) -> list[dict]:
    """Each rule with its log source and its matcher; a rule the engine cannot read is kept, and says why."""
    out = []
    for r in rows:
        try:
            out.append({**r, "source": logsource_key(r["rule"]), "match": compile_rule(r["rule"]), "unread": None})
        except (SigmaError, KeyError, TypeError, ValueError) as e:
            out.append({**r, "source": None, "match": None, "unread": str(e).splitlines()[0]})
    return out


def belongs(ev: dict, step: dict) -> bool:
    """The record carries what the step names: its command line, or one of its markers. The command line is the
    one the process received: Sysmon writes each percent sign of it twice (tools/sensor.py)."""
    if step["command_line"] and norm(step["command_line"]) in (norm(ev.get("CommandLine")), norm(sensor.received(ev))):
        return True
    return any(m.lower() in str(v).lower() for m in step["markers"] for k, v in ev.items() if not str(k).startswith("_"))


def names_it_reads(rule: dict, read: list[dict]) -> str | None:
    """The telemetry profile under which the rule fires on one of these records, when their own field names hide it
    from the rule; the narrowest such profile."""
    found = []
    for name in profiles.names():
        prof = profiles.load(name)
        if prof is None or rule["source"] not in (prof.get("covers") or []):
            continue
        if any(rule["match"](profiles.normalize(ev, prof)) for ev in read):
            found.append((len(prof["covers"]), name))
    return min(found)[1] if found else None


def log_name(ev: dict) -> str:
    """The log a record is from, by the name a person gives it: Security, Sysmon, PowerShell."""
    known = log_of(ev)
    if known:
        return known.capitalize()
    channel = str(ev.get("Channel") or ev.get("channel") or "")
    return channel.removeprefix("Microsoft-Windows-").split("/")[0] or str(route(ev) or "unnamed")


def read_in(source: str | None, hits: list[dict]) -> str | None:
    """The log a rule was proven by, when it is not the log the rule's own sensor writes."""
    own = CARRIER.get(str(source))
    logs = {log_of(ev) for ev in hits}
    if own is None or own in logs or None in logs:
        return None
    return " and ".join(sorted(str(log).capitalize() for log in logs))


def why_quiet(rule: dict, mine: list[dict], sources: dict[int, str | None]) -> str:
    """Why a rule that was expected did not fire on the step's records."""
    if rule["unread"]:
        return f"RASD cannot read the rule: {rule['unread']}"
    if not mine:
        return "no record of the step is in the export"
    read = [ev for ev in mine if sources[id(ev)] == rule["source"]]
    if not read:
        got = sorted({str(sources[id(ev)]) for ev in mine})
        return f"the step's records are of {', '.join(got)}; the rule reads {rule['source']}"
    for ev in read:
        if sensor.sysmon_process(ev) and "%%" in str(ev.get("CommandLine")) and rule["match"]({**ev, "CommandLine": sensor.received(ev)}):
            return ("Sysmon wrote each percent sign of the command line twice, and the rule matches the command line as the "
                    "process received it, not as this record holds it")
        logged, undone = sensor.logged(ev)
        if undone.get("entities") and rule["match"](logged):
            return (f"the export holds {', '.join(undone['entities'])} with XML entities (&amp; for &), and the rule matches the "
                    "value Windows logged, not the text this record holds")
    profile = names_it_reads(rule, read)
    if profile:
        logs = sorted({str(ev.get("Channel")) for ev in read if ev.get("Channel")})
        return (f"its record{f' in the {logs[0]} log' if len(logs) == 1 else ''} holds other field names than the rule reads: "
                f"--profile {profile} reads it, and the rule fires on it then")
    best: tuple[int, list[str]] | None = None
    for ev in read:
        sels = explain(rule["rule"], ev)["selections"]
        failed = [name for name, s in sels.items() if not s["result"] and not name.startswith(("filter", "exclude"))]
        held = [name for name, s in sels.items() if s["result"] and name.startswith(("filter", "exclude"))]
        score = sum(1 for s in sels.values() if s["result"])
        if best is None or score > best[0]:
            best = (score, [*failed, *(f"{h} (an exclusion that held)" for h in held)])
    parts = best[1] if best else []
    return ("its record was read and the rule did not match: " + ", ".join(parts)) if parts else "its record was read and the condition did not hold"


def siem_time(row: dict) -> datetime | None:
    for f in SIEM_TIME:
        raw = row.get(f)
        if raw in (None, ""):
            continue
        try:
            if str(raw).replace(".", "", 1).isdigit():
                return datetime.fromtimestamp(float(raw), timezone.utc).replace(tzinfo=None)
            return parse_time({"TimeCreated": raw})
        except (ValueError, OverflowError, OSError):
            continue
    return None


def raised(step: dict, fired: list[dict], alerts: list[dict], siem_grace: int) -> list[dict]:
    """The SIEM's alerts that name a rule which fired on the step, on its host, from its start to the grace after it."""
    out = []
    for a in alerts:
        t = siem_time(a)
        name = str(next((a[f] for f in SIEM_NAME if a.get(f)), "")).lower()
        host = short(next((a[f] for f in SIEM_HOST if a.get(f)), ""))
        if t is None or not name or not (step["start"] - EARLY <= t <= step["end"] + timedelta(seconds=siem_grace)):
            continue
        if host and host not in step["hosts"]:
            continue
        for f in fired:
            if any(n and n in name for n in (f["key"].lower(), f["title"].lower())):
                out.append({"rule": f["key"], "alert": name, "at": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "seconds": round((t - step["start"]).total_seconds(), 1)})
                break
    return out


def assess(steps: list[dict], events: list[dict], rules: list[dict], *, alerts: list[dict] | None = None, grace: int = 120,
           siem_grace: int = 900) -> dict:
    """Every step against the export: its records, the rules that fire on them, what was expected, what the SIEM raised."""
    rules = compiled(rules)
    by_name: dict[str, dict] = {}
    for r in rules:
        for n in r["names"]:
            by_name.setdefault(n, r)
    by_host: dict[str, list[tuple[datetime, dict]]] = {}
    undated = 0
    for ev in events:
        t = parse_time(ev)
        if t is None:
            undated += 1
            continue
        by_host.setdefault(short(first(ev, HOST_FIELDS)), []).append((t, ev))
    rows = []
    for step in steps:
        named = bool(step["command_line"] or step["markers"])
        lo, hi = step["start"] - EARLY, step["end"] + (timedelta(seconds=grace) if named else EARLY)
        window = [ev for h in step["hosts"] for t, ev in by_host.get(h, []) if lo <= t <= hi]
        mine = [ev for ev in window if belongs(ev, step)] if named else window
        sources = {id(ev): route(ev) for ev in mine}
        fired = []
        for r in rules:
            if r["match"] is None:
                continue
            hits = []
            for ev in mine:
                if sources[id(ev)] != r["source"]:
                    continue
                try:
                    if r["match"](ev):
                        hits.append(ev)
                except SigmaError:
                    continue
            if hits:
                sample = hits[0]
                fired.append({"key": r["key"], "kind": r["kind"], "title": r["title"], "records": len(hits),
                              "read_in": read_in(r["source"], hits),
                              "canary": sum(1 for ev in hits if any(isinstance(v, str) and CANARY.search(v) for v in ev.values())),
                              "record": str(sample.get("CommandLine") or sample.get("TargetObject") or sample.get("ObjectName")
                                            or sample.get("EventID") or "")[:300]})
        fired_keys = {f["key"] for f in fired}
        family = step.get("family")
        kin = sorted(r["key"] for r in rules if family and (r["key"] == family or r["key"].startswith(family + ".")))
        quiet = [*step["quiet"], *kin]
        unknown = [n for n in [*step["expect"], *step["quiet"]] if n.lower() not in by_name] + ([family] if family and not kin else [])
        missed = [{"rule": by_name[n.lower()]["key"], "why": why_quiet(by_name[n.lower()], mine, sources)}
                  for n in step["expect"] if n.lower() in by_name and by_name[n.lower()]["key"] not in fired_keys]
        loud = [by_name[n.lower()]["key"] for n in step["quiet"] if n.lower() in by_name and by_name[n.lower()]["key"] in fired_keys]
        loud += [k for k in kin if k in fired_keys]
        if step["nothing"]:
            loud = sorted(fired_keys)
        asked = bool(step["expect"] or quiet or step["nothing"])
        if unknown:
            verdict = "not judged"
        elif not asked:
            verdict = "fired" if fired else "quiet"
        else:
            verdict = "as expected" if not missed and not loud else "not as expected"
        if not mine:
            there = len(window)
            seen = (f"{there} record(s) of {', '.join(step['hosts'])} are in its time and none carries its command line or marker"
                    if named and there else f"no record of {', '.join(step['hosts'])} in its time is in the export")
        else:
            seen = f"{len(mine)} record(s)" + ("" if named else ", bound by time alone")
        row = {"id": step["id"], "hosts": step["hosts"], "start": step["start"].strftime("%Y-%m-%dT%H:%M:%SZ"),
               "end": step["end"].strftime("%Y-%m-%dT%H:%M:%SZ"), "bound_by": "command line or marker" if named else "time alone",
               "command_line": step["command_line"], "records": len(mine), "seen": seen,
               "logs": sorted({log_name(ev) for ev in mine}), "fired": fired,
               "expect": step["expect"], "expect_nothing": step["nothing"], "quiet": quiet, "missed": missed,
               "fired_unexpectedly": loud, "unknown_rules": unknown, "verdict": verdict}
        if alerts is not None:
            row["raised"] = raised(step, fired, alerts, siem_grace)
        rows.append(row)
    counts = {v: sum(1 for r in rows if r["verdict"] == v) for v in ("as expected", "not as expected", "fired", "quiet", "not judged")}
    return {"rasd_own_run": FORMAT, "rasd": VERSION, "steps": rows, "counts": counts, "records": len(events), "undated": undated,
            "rules": {k: sum(1 for r in rules if r["kind"] == k) for k in ("library", "shadow", "yours")},
            "unread_rules": [{"rule": r["key"], "why": r["unread"]} for r in rules if r["unread"]],
            "siem_alerts": None if alerts is None else len(alerts),
            "limits": ["A step with neither a command line nor a marker is bound by time alone: every record of its host in its own "
                       "time is taken as its own.",
                       "Correlations are not read here: they count over the whole export (rasd replay).",
                       "An export shows what was recorded and delivered to it; whether the SIEM raised an alert is read only "
                       "from --siem-alerts."]}


def fired_text(row: dict) -> str:
    return ", ".join(f"{f['key']}" + (" (shadow)" if f["kind"] == "shadow" else " (yours)" if f["kind"] == "yours" else "")
                     + (f" (read in the {f['read_in']} log)" if f.get("read_in") else "")
                     for f in row["fired"]) or "nothing"


def show(doc: dict) -> None:
    c = doc["counts"]
    print(f"{BOLD}RASD-Evidence · a run of your own{RESET}  {len(doc['steps'])} steps · {doc['records']} records · rules: "
          f"{doc['rules']['library']} of the library, {doc['rules']['shadow']} shadows, {doc['rules']['yours']} of yours\n")
    for r in doc["steps"]:
        colour = GREEN if r["verdict"] in ("as expected", "fired") else YELLOW if r["verdict"] in ("quiet", "not judged") else RED
        print(f"  {colour}{r['verdict']:<15}{RESET} {r['id']:<28} seen: {r['seen']}" + (f" · {', '.join(r['logs'])}" if r["logs"] else ""))
        print(f"  {'':<15} {DIM}fired: {fired_text(r)}{RESET}")
        for m in r["missed"]:
            print(f"  {'':<15} {RED}expected and quiet{RESET}: {m['rule']} - {m['why']}")
        for k in r["fired_unexpectedly"]:
            print(f"  {'':<15} {RED}fired and should not have{RESET}: {k}")
        for n in r["unknown_rules"]:
            print(f"  {'':<15} {YELLOW}no rule is named{RESET} {n}: give your own with --rules, or the library's id")
        for a in r.get("raised") or []:
            print(f"  {'':<15} raised by the SIEM: {a['alert']} {a['seconds']:g} s after the step began")
        if "raised" in r and r["fired"] and not r["raised"]:
            print(f"  {'':<15} {YELLOW}no alert of the SIEM{RESET} names a rule that fired on it")
    print(f"\n{BOLD}{c['as expected']} as expected · {c['not as expected']} not as expected · {c['fired']} fired · {c['quiet']} quiet"
          + (f" · {c['not judged']} not judged" if c["not judged"] else "") + f"{RESET}")
    for u in doc["unread_rules"]:
        print(f"{YELLOW}not read{RESET}  {u['rule']}: {u['why']}")


def report(doc: dict, inputs: list[str]) -> str:
    c = doc["counts"]
    lines = ["# A run of your own, read by RASD-Evidence", "",
             f"{len(doc['steps'])} steps against {doc['records']} records of {', '.join(f'`{i}`' for i in inputs)}. Rules read: "
             f"{doc['rules']['library']} of the library, {doc['rules']['shadow']} shadow rules, {doc['rules']['yours']} of your own.", "",
             f"**{c['as expected']} as expected, {c['not as expected']} not as expected, {c['fired']} fired, {c['quiet']} quiet"
             + (f", {c['not judged']} not judged" if c["not judged"] else "") + ".**", "",
             "| Step | Host | Start (UTC) | Seen | Fired | Verdict |", "|---|---|---|---|---|---|"]
    for r in doc["steps"]:
        lines.append(f"| {md_text(r['id'])} | {', '.join(r['hosts'])} | {r['start']} | {md_text(r['seen'])} | "
                     f"{md_text(fired_text(r))} | {r['verdict']} |")
    notes = []
    for r in doc["steps"]:
        notes += [f"- **{md_text(r['id'])}**: `{m['rule']}` was expected and stayed quiet: {md_text(m['why'])}." for m in r["missed"]]
        notes += [f"- **{md_text(r['id'])}**: `{k}` fired and should not have." for k in r["fired_unexpectedly"]]
        notes += [f"- **{md_text(r['id'])}**: no rule is named `{md_text(n)}`." for n in r["unknown_rules"]]
        notes += [f"- **{md_text(r['id'])}**: the SIEM raised `{md_text(a['alert'])}` {a['seconds']:g} s after the step began."
                  for a in r.get("raised") or []]
        if "raised" in r and r["fired"] and not r["raised"]:
            notes.append(f"- **{md_text(r['id'])}**: no alert of the SIEM names a rule that fired on it.")
    if notes:
        lines += ["", "## What stands out", "", *notes]
    lines += ["", "## What this does not say", "", *(f"- {md_text(x)}" for x in doc["limits"])]
    for u in doc["unread_rules"]:
        lines.append(f"- `{md_text(u['rule'])}` was not read: {md_text(u['why'])}")
    return "\n".join(lines) + "\n"


def run(steps_file: str, logs: list[str], *, rules: list[str] | None = None, siem_alerts: list[str] | None = None,
        profile: str | None = None, grace: int = 120, siem_grace: int = 900) -> dict:
    import evidence
    for p in [steps_file, *logs, *(siem_alerts or [])]:
        if not Path(p).exists():
            raise RunError(f"{p}: no such file")
    steps = read_steps(Path(steps_file))
    raw = [e for p in logs for e in load_jsonl(Path(p))]
    events, _used = profiles.apply(raw, profile)
    alerts = [a for p in siem_alerts for a in evidence.load_siem(Path(p))] if siem_alerts else None
    return assess(steps, events, [*library_rules(), *own_rules(rules or [])], alerts=alerts, grace=grace, siem_grace=siem_grace)

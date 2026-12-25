#!/usr/bin/env python3
"""
infer.py - RASD-Infer: the steps an alert implies, and how each one that raised no alert passed unseen.

An alert is read as one event. It is also a statement about the past: an intruder who is erasing a
host's record ran code on that host first, and one who runs code on a server got in, took a credential
and moved there. The route of RASD-Blindpath writes those steps down. This tool reads an export, takes
every alert the rules raise on it, and for each step the route puts before the alert answers one
question: was it seen?

  seen       an alert for a step of that stage fired on that host in the hours before
  not seen   then, on each host it could have been taken from, in order of what is proven:
               the record has a break there in the window (cleared, stopped, records missing)
               the export holds no record of the sensor its rules read (dark)
               a documented variant passes every rule there, with its replayed witness - and, where a
               shadow rule closes that variant, whether the shadow fires on the export in the window
               no way past the rules is known there (the step should have raised an alert)
               no rule of this set watches that stage there

So one alert becomes a short list of things to look for, each with its proof, and the alert that is
not there becomes a finding of its own.

  rasd infer EXPORT.jsonl [--assets assets.csv]     every alert of the export and what it implies
  rasd infer EXPORT.jsonl --rule T1685.005 --host WS03
  rasd infer EXPORT.jsonl --json answer.json
  rasd infer --check      the model against the route, and the results page of the sample fleet
  rasd infer --write      render the results block of purple/inference/README.md

The claim and its limits are in purple/inference/model.yml and are printed with every answer. Nothing
here is estimated: the alerts are the engine's, the breaks are RASD-Silence's, the ways are
RASD-Blindpath's with their witnesses, and the shadows are RASD-Shadow's rules replayed on the export.
"""
from __future__ import annotations

import argparse
import functools
import json
import sys
from datetime import datetime, timedelta
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import blindpath
import profiles
import shadow
import silence
from common import BOLD, DIM, GREEN, PURPLE, RED, RESET, ROOT, VERSION, YELLOW, load_jsonl, md_text
from convert import logsource_key
from replay import HOST_FIELDS, canary_of, first, hit_text, load_assets, parse_time, route
from sigma_engine import compile_rule
import techniques

MODEL = PURPLE / "inference" / "model.yml"
README = PURPLE / "inference" / "README.md"
START, END = "<!-- rasd:infer:start -->", "<!-- rasd:infer:end -->"
FORMAT = 1
STAMP = "%Y-%m-%d %H:%M:%S"


class InferError(SystemExit):
    pass


# --------------------------------------------------------------------------- #
# The model
# --------------------------------------------------------------------------- #
def load_model(path: Path = MODEL) -> dict:
    if not path.exists():
        raise InferError(f"{path.relative_to(ROOT)} is missing")
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {"claim": " ".join(str(doc.get("claim") or "").split()), "after": dict(doc.get("after") or {}),
            "window_hours": doc.get("window_hours"), "limits": [str(x) for x in doc.get("limits") or []]}


def check(m: dict, route_model: blindpath.Model) -> list[str]:
    """The model against the route it reads."""
    where, errs = str(MODEL.relative_to(ROOT)), []
    if len(m["claim"].split()) < 12:
        errs.append(f"{where}: the claim is one full sentence")
    if not isinstance(m["window_hours"], (int, float)) or not 0 < m["window_hours"] <= 24 * 30:
        errs.append(f"{where}: window_hours is a number of hours between 0 and 720")
    if len(m["limits"]) < 4:
        errs.append(f"{where}: the limits are written out")
    on_route = {leg.stage for leg in route_model.route}
    for stage, base in m["after"].items():
        if stage not in route_model.stages:
            errs.append(f"{where}: after: '{stage}' is not a stage of the route model")
        elif stage in on_route:
            errs.append(f"{where}: after: '{stage}' is a leg of the route itself; the route already orders it")
        if base not in on_route:
            errs.append(f"{where}: after: '{stage}' is tied to '{base}', which is not a leg of the route")
    return errs


# --------------------------------------------------------------------------- #
# Inference
# --------------------------------------------------------------------------- #
def stages_of(route_model: blindpath.Model) -> dict[str, str]:
    """Each rule and the stage of the step it watches (a decoy with no stage of its own is left out)."""
    out: dict[str, str] = {}
    for s in route_model.steps:
        for o in s.observers:
            out[o] = s.stage
    for tw in route_model.tripwires:
        if tw.stage:
            out[tw.detection] = tw.stage
    return out


def acting_host(alert: dict, book: blindpath.Book, hosts: list[str]) -> str | None:
    """The host the step was taken on: the alert's own host for a record written there, the client the
    record names for a record a domain controller or a decoy writes about others."""
    rule = str(alert["rule"])
    local = rule not in book.targets or book.local(rule)
    name = str((alert.get("host") if local else alert.get("entity")) or "").lower()
    by_name = {h.lower(): h for h in hosts}
    by_short = {h.lower().split(".")[0]: h for h in hosts}
    return by_name.get(name) or by_short.get(name.split(".")[0]) if name else None


def implied(stage: str, host: str, res: dict, m: dict) -> list[dict]:
    """The legs that come before an alert of this stage on this host, each with the hosts it is looked for on."""
    roles = {"origin": host in res["origins"], "target": host in res["targets"]}
    base = m["after"].get(stage, stage)
    here = [leg for leg in res["legs"] if leg["stage"] == base and roles[leg["at"]]]
    if not here:
        return []
    at = min(here, key=lambda leg: leg["n"])                 # the earliest reading asks for the least
    before = [leg for leg in res["legs"] if leg["n"] < at["n"]] + ([at] if base != stage else [])
    out = []
    for leg in before:
        on = [host] if leg["at"] == at["at"] else [h for h in res["origins"] if h != host] or list(res["origins"])
        out.append({**leg, "hosts": on})
    return out


SHADOWS_ALSO = (ROOT / "intel" / "mappings" / "attack_enterprise.json",)     # `rasd shadow` holds each shadow's tags against it


def proven_shadows() -> list[dict]:
    """The shadow rules `rasd shadow` proves, each with the known gaps it closes. Proving them reads no export."""
    return [{"detection": row["detection"], "name": row["name"], "title": row["title"], "rule": row["rule"], "closes": list(row["closes"])}
            for row in shadow.run()["shadows"] if not row["problems"]]


@functools.lru_cache(maxsize=1)
def shadow_rules() -> dict[tuple[str, str], dict]:
    """The composed shadow rules, by the rule and the known gap each closes. They are kept between runs as the
    library's certificate is: proving them again was most of this tool's time."""
    out = {}
    for row in blindpath.kept("shadows", proven_shadows, SHADOWS_ALSO):
        entry = {"name": row["name"], "title": row["title"], "rule": row["rule"],
                 "match": compile_rule(row["rule"]), "source": logsource_key(row["rule"])}
        out.update({(row["detection"], gap): entry for gap in row["closes"]})
    return out


class Records:
    """The records of an export by log source and host, each with its time, read once."""

    def __init__(self, events: list[dict]):
        self.by: dict[tuple[str, str], list[tuple[datetime, dict]]] = {}
        for ev in events:
            source, t = route(ev), parse_time(ev)
            if source and t:
                self.by.setdefault((source, str(first(ev, HOST_FIELDS)).lower()), []).append((t, ev))

    def at(self, source: str, host: str) -> list[tuple[datetime, dict]]:
        return self.by.get((source, host.lower()), [])


def shadow_reads(sh: dict, events: list[dict] | Records, host: str, lo: datetime, hi: datetime) -> tuple[list[dict], int]:
    """The records of a host a shadow fires on in a window, and beside them the number it fires on that are a
    canary's own: a test's record is no trace of a step taken, so it is counted and not shown as one."""
    rows = (events if isinstance(events, Records) else Records(events)).at(sh["source"], host)
    fired = [(t, ev) for t, ev in rows if lo <= t <= hi and sh["match"](ev)]
    ours = sum(1 for _t, ev in fired if canary_of({"_event": ev}))
    return ([{"time": t.strftime(STAMP), "record": hit_text(sh.get("rule") or {}, ev)} for t, ev in fired
             if not canary_of({"_event": ev})], ours)


def shadow_hits(sh: dict, events: list[dict] | Records, host: str, lo: datetime, hi: datetime) -> list[dict]:
    return shadow_reads(sh, events, host, lo, hi)[0]


def explain(leg: dict, host: str, lo: datetime, hi: datetime, res: dict, quiet: dict, events: list[dict] | Records) -> dict:
    """What is proven about one unseen step on one host."""
    cell = next((c for c in res["cells"] if c["host"] == host and c["stage"] == leg["stage"]), None)
    ways = {w["id"]: w for w in res["ways"]}
    out: dict[str, Any] = {"host": host, "verdict": cell["verdict"] if cell else "unwatched", "breaks": [], "dark": [], "ways": []}
    for b in quiet.get("breaks") or []:
        start, end = datetime.strptime(b["start"], STAMP), datetime.strptime(b["end"], STAMP)
        if b["host"] == host and start <= hi and end >= lo:
            out["breaks"].append({"kind": b["kind"], "channels": list(b["channels"]), "start": b["start"], "end": b["end"], "detail": b["detail"]})
    for step in (cell or {}).get("steps") or []:
        if step["verdict"] != "unseen":
            continue
        for d in step["dark"]:
            out["dark"].append({"step": step["step"], "rule": d["rule"], "why": d["why"], "enable": d["enable"]})
        for wid in step["ways"]:
            w = ways[wid]
            sh = shadow_rules().get((w["rule"], w["variant"]))
            hits, ours = shadow_reads(sh, events, host, lo, hi) if sh else ([], 0)
            out["ways"].append({"step": step["step"], "rule": w["rule"], "variant": w["variant"], "kind": w["kind"], "label": w["label"],
                                "needs": w["needs"], "fix": w["fix"],
                                "shadow": {"name": sh["name"], "title": sh["title"], "hits": hits, "canary_hits": ours} if sh else None})
    return out


def assess(events: list[dict], quiet: dict, res: dict, m: dict | None = None, route_model: blindpath.Model | None = None,
           *, rule: str | None = None, host: str | None = None, window_hours: float | None = None, extra: Sequence[Any] = ()) -> dict:
    """`quiet` is the answer of rasd silence for the export and `res` that of rasd blindpath. `extra` are rules from
    outside the library, when both answers were made with them: an alert of one implies the steps before the
    behaviour it is seen to watch."""
    m, route_model = m or load_model(), route_model or blindpath.load_model()
    book = blindpath.book()
    if extra:
        book = blindpath.book_with(extra)
        route_model, _joined = blindpath.watching(route_model, book, extra)
    stage_of = stages_of(route_model)
    decoys = {tw.detection for tw in route_model.tripwires}
    hours = float(window_hours if window_hours is not None else m["window_hours"])
    alerts = []
    canaries = sum(1 for a in quiet.get("alerts") or [] if a.get("canary"))
    for a in quiet.get("alerts") or []:
        if a.get("canary"):
            continue                    # a rule that fired on `rasd canary`'s own record is no step of an intrusion
        on = acting_host(a, book, res["hosts"])
        alerts.append({"rule": a["rule"], "time": datetime.strptime(a["time"], STAMP), "host": on, "seen_on": a.get("host"),
                       "client": str(a.get("entity") or "").removeprefix("::ffff:"),
                       "stage": stage_of.get(a["rule"]), "summary": a.get("summary", ""), "yours": bool(a.get("yours"))})
    titles = {s["id"]: s["title"] for s in res["stages"]}
    records = Records(events)
    out = []
    for a in alerts:
        if (rule and rule.lower() not in a["rule"].lower()) or (host and host.lower() not in str(a["host"] or a["seen_on"]).lower()):
            continue
        row: dict[str, Any] = {"rule": a["rule"], "time": a["time"].strftime(STAMP), "host": a["host"] or a["seen_on"],
                               "stage": a["stage"], "stage_title": titles.get(a["stage"] or "", ""), "summary": a["summary"], "before": []}
        if a["yours"]:
            row["yours"] = True
        if a["stage"] is None:
            row["note"] = ("a rule of yours that fires on no act the route walks: it implies no earlier step" if a["yours"] else
                           "a decoy with no stage on the route: it implies no earlier step" if a["rule"] in decoys else
                           "an act past the end of the route: the model ties no earlier step to it")
        elif a["host"] is None:
            row["note"] = (f"the step was taken on {a['client']}, which is not a host of this export" if a["client"] not in ("", "-") else
                           "the host the step was taken on is not a host of this export")
        else:
            lo = a["time"] - timedelta(hours=hours)
            for leg in implied(a["stage"], a["host"], res, m):
                sight = [x for x in alerts if x is not a and x["stage"] == leg["stage"] and x["host"] in leg["hosts"]
                         and lo <= x["time"] <= a["time"]]
                step: dict[str, Any] = {"leg": leg["n"], "title": leg["title"], "stage": leg["stage"], "at": leg["at"],
                                        "hosts": leg["hosts"], "seen": bool(sight)}
                if sight:
                    step["by"] = [{"rule": x["rule"], "time": x["time"].strftime(STAMP), "host": x["host"]} for x in sight[:5]]
                else:
                    step["on"] = [explain(leg, h, lo, a["time"], res, quiet, records) for h in leg["hosts"]]
                row["before"].append(step)
        out.append(row)
    steps = [s for r in out for s in r["before"]]
    unseen = [s for s in steps if not s["seen"]]
    places = [p for s in unseen for p in s["on"]]
    return {
        "format": FORMAT, "rasd": VERSION, "claim": m["claim"], "limits": m["limits"], "window_hours": hours,
        "window": res["window"], "records": res["records"], "hosts": res["hosts"], "alerts": out,
        "counts": {
            "alerts": len(out), "canary_alerts": canaries, "implying": sum(1 for r in out if r["before"]), "steps": len(steps),
            "seen": len(steps) - len(unseen), "unseen": len(unseen),
            "with_break": sum(1 for s in unseen if any(p["breaks"] for p in s["on"])),
            "with_way": sum(1 for s in unseen if any(p["ways"] or p["dark"] for p in s["on"])),
            "no_way_known": sum(1 for s in unseen if all(p["verdict"] == "held" and not p["breaks"] for p in s["on"])),
            "unwatched": sum(1 for s in unseen if all(p["verdict"] == "unwatched" for p in s["on"])),
            "shadow_hits": sum(len(w["shadow"]["hits"]) for p in places for w in p["ways"] if w["shadow"]),
            "shadow_canary_hits": sum(w["shadow"].get("canary_hits", 0) for p in places for w in p["ways"] if w["shadow"]),
        },
    }


# --------------------------------------------------------------------------- #
# Text
# --------------------------------------------------------------------------- #
def _short(host: str) -> str:
    return host.split(".")[0]


def _hosts(names: list[str], most: int = 4) -> str:
    shown = ", ".join(_short(h) for h in names[:most])
    return shown + (f" and {len(names) - most} more" if len(names) > most else "")


def place_groups(step: dict) -> list[tuple[dict, list[str]]]:
    """Hosts on which the same things are proven, said once."""
    groups: list[tuple[dict, list[str]]] = []
    for p in step["on"]:
        key = json.dumps({k: v for k, v in p.items() if k != "host"}, sort_keys=True, default=str)
        for g, hosts in groups:
            if json.dumps({k: v for k, v in g.items() if k != "host"}, sort_keys=True, default=str) == key:
                hosts.append(p["host"])
                break
        else:
            groups.append((p, [p["host"]]))
    return groups


def place_lines(p: dict) -> list[str]:
    lines = []
    for b in p["breaks"]:
        lines.append(f"the record has a break: {', '.join(b['channels'])} {b['kind']}, {b['start'][5:16]} to {b['end'][5:16]} ({b['detail']})")
    for d in p["dark"]:
        lines.append(f"dark: the export holds no record `{d['rule']}` reads from there ({d['why']})")
    for w in p["ways"]:
        # a paced witness is named by its pace: its variant is the rule's own true positive, which the rule reads
        what = w["label"] if w.get("kind") == "pace" and w.get("label") else w["variant"]
        text = f"passes unseen: {what} (`{w['rule']}`)" + (f", needs {w['needs']}" if w["needs"] else "")
        if w["shadow"]:
            hits, ours = w["shadow"]["hits"], w["shadow"].get("canary_hits", 0)
            text += (f" · shadow `{w['shadow']['name']}` FIRES on {len(hits)} record(s) in the window, first {hits[0]['time'][5:]}: {hits[0]['record']}"
                     if hits else f" · shadow `{w['shadow']['name']}` is quiet there in the window")
            text += f" ({ours} more on a canary's own records, left out)" if ours else ""
        else:
            text += " · no shadow closes it"
        lines.append(text)
    if not lines:
        lines.append({"held": "no way past the rules is known there: the step should have raised an alert",
                      "unwatched": "no rule of this set watches that stage there"}.get(p["verdict"], "the stage is open there with no proof recorded"))
    elif p["verdict"] == "held":
        lines.append("apart from the break, no way past the rules is known there")
    return lines


def summary_line(res: dict) -> str:
    c = res["counts"]
    one = {True: ("alert", "implies", "step"), False: ("alerts", "imply", "steps")}
    return (f"{c['alerts']} {one[c['alerts'] == 1][0]} · {c['implying']} {one[c['implying'] == 1][1]} earlier steps · "
            f"{c['steps']} implied {one[c['steps'] == 1][2]}: {c['seen']} seen, {c['unseen']} not seen "
            f"({c['with_break']} with a break in the record, {c['with_way']} with a proven way past the rules, {c['no_way_known']} with no way known, "
            f"{c['unwatched']} unwatched) · {c['shadow_hits']} shadow hit(s)"
            + (f" · {c['shadow_canary_hits']} shadow hit(s) on canary records left out" if c.get("shadow_canary_hits") else "")
            + (f" · {c['canary_alerts']} alert(s) on canary records left out" if c.get("canary_alerts") else ""))


def render(res: dict) -> str:
    """The results block of purple/inference/README.md."""
    lines = [START, "", f"The sample fleet of this build ({res['records']} records, {len(res['hosts'])} hosts, "
             f"{res['window']['start']} to {res['window']['end']} UTC): " + summary_line(res) + ".", "",
             "| Alert | It implies | Seen? | What is proven where it was not seen |", "|---|---|---|---|"]
    for r in res["alerts"]:
        head = f"{r['time'][5:16]} · {_short(str(r['host']))}<br>`{r['rule']}`<br>{r['stage_title']}"
        if not r["before"]:
            lines.append(f"| {head} | {r.get('note') or 'nothing: it is the first leg of the route'} | - | - |")
            continue
        for s in r["before"]:
            if s["seen"]:
                by = s["by"][0]
                lines.append(f"| {head} | {s['title']} ({_hosts(s['hosts'])}) | seen · {by['time'][11:16]} `{by['rule']}` | - |")
            else:
                cells = []
                for p, hosts in place_groups(s):
                    cells.append(f"**{_hosts(hosts)}**: " + "<br>".join(md_text(x) for x in place_lines(p)))
                lines.append(f"| {head} | {s['title']} ({_hosts(s['hosts'])}) | **no alert** in the {res['window_hours']:g} h before | " + "<br>".join(cells).replace("|", "\\|") + " |")
            head = ""
    lines += ["", "<sub>Generated by tools/infer.py from samples/silence · RASD-Infer</sub>", END]
    return "\n".join(lines)


def with_block(text: str, block: str) -> str:
    if START not in text or END not in text:
        raise InferError(f"{README.relative_to(ROOT)}: the markers {START} ... {END} are missing")
    return text.split(START)[0] + block + text.split(END, 1)[1]


def told(r: dict) -> list[str]:
    """What is printed under one alert: the steps it implies, seen or not, or why it implies none."""
    if not r["before"]:
        return [f"    {DIM}{r.get('note') or 'implies nothing earlier: it is the first leg of the route'}{RESET}"]
    out = []
    for s in r["before"]:
        if s["seen"]:
            by = s["by"][0]
            out.append(f"    {GREEN}seen{RESET}      {s['title']} ({_hosts(s['hosts'])}) · {by['time'][11:]} {by['rule']}")
            continue
        out.append(f"    {RED}no alert{RESET}  {s['title']} ({_hosts(s['hosts'])})")
        for p, hosts in place_groups(s):
            out.append(f"              {YELLOW}{_hosts(hosts)}{RESET}")
            out += [f"                - {line}" for line in place_lines(p)]
    return out


def print_report(res: dict) -> None:
    print(f"{BOLD}RASD-Infer · the steps an alert implies, and how each unseen one passed{RESET}")
    print(f"{DIM}{res['records']} records · {len(res['hosts'])} hosts · {res['window']['start']} to {res['window']['end']} UTC · "
          f"an earlier alert counts for {res['window_hours']:g} h{RESET}\n")
    # one act can raise its rule several times in a row (a ticket for every service): told once, with how many
    groups: list[tuple[dict, list[str], list[dict]]] = []
    for r in res["alerts"]:
        body = told(r)
        if groups and body == groups[-1][1] and (r["rule"], r["host"]) == (groups[-1][0]["rule"], groups[-1][0]["host"]):
            groups[-1][2].append(r)
        else:
            groups.append((r, body, [r]))
    for r, body, same in groups:
        more = f"  {DIM}· {len(same)} alerts, the last at {same[-1]['time'][11:]}{RESET}" if len(same) > 1 else ""
        print(f"{BOLD}{r['time'][5:]}  {_short(str(r['host']))}  {r['rule']}{' (yours)' if r.get('yours') else ''}{RESET}  {DIM}{r['stage_title']}{RESET}{more}")
        print("\n".join(body))
    print(f"\n{summary_line(res)}")
    y = res.get("yours")
    if y:
        print(f"of the alerts, {y['alerts']} came from your own rules" + (f"; on the route: {', '.join(y['on_route'])}" if y["on_route"] else
                                                                          "; none of them fires on an act the route walks"))
        for u in y["not_read"]:
            print(f"  {DIM}not read  {u['detection']} (yours): {u['why']}{RESET}")
    print(f"\n{DIM}{res['claim']}.{RESET}")
    for limit in res["limits"]:
        print(f"{DIM}  - {limit}{RESET}")


# --------------------------------------------------------------------------- #
# The sample fleet, and the CLI
# --------------------------------------------------------------------------- #
def load(paths: list[str], profile: str | None, assets_path: str | None, origins: list[str], targets: list[str],
         extra: Sequence[Any] = (), start: str | None = None, end: str | None = None) -> tuple[list[dict], dict, dict]:
    raw = []
    for p in paths:
        if not Path(p).exists():
            raise InferError(f"{p}: no such file")
        raw += load_jsonl(Path(p))
    events, used = profiles.apply(raw, profile)
    if assets_path and not Path(assets_path).exists():
        raise InferError(f"{assets_path}: no such file")
    assets = load_assets(assets_path)
    try:
        quiet = silence.assess(events, assets=assets, profile=used, extra=extra, start=silence.when(start, "from"),
                               end=silence.when(end, "to"))
    except silence.SilenceError as err:
        raise InferError(str(err)) from err
    return events, quiet, blindpath.assess(quiet, assets=assets, origins=origins, targets=targets, extra=extra)


def sample_result() -> dict:
    events, quiet, res = load([str(silence.SAMPLE_EXPORT)], None, str(silence.SAMPLE_ASSETS) if silence.SAMPLE_ASSETS.exists() else None, [], [])
    return assess(events, quiet, res)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="*", help="JSONL exports")
    ap.add_argument("--profile", help="telemetry profile from profiles/ (or 'auto') the export is written in")
    ap.add_argument("--assets", help="CSV ip,host,role: the roles that start and end a route")
    ap.add_argument("--origin", action="append", default=[], help="a host a route starts from (repeatable)")
    ap.add_argument("--target", action="append", default=[], help="a host a route ends on (repeatable)")
    ap.add_argument("--rule", help="only alerts of rules whose id contains this text")
    ap.add_argument("--host", help="only alerts on hosts whose name contains this text")
    ap.add_argument("--hours", type=float, help="how far back an earlier alert counts as sight (default: the model's window_hours)")
    ap.add_argument("--from", dest="start", help="start of the window (UTC), default the first record")
    ap.add_argument("--to", dest="end", help="end of the window (UTC), default the last record")
    ap.add_argument("--rules", nargs="+", default=[], metavar="PATH",
                    help="Sigma rules of your own, files or folders: their alerts are read with the library's")
    ap.add_argument("--json", help="write the answer as JSON to this file")
    ap.add_argument("--strict", action="store_true", help="exit 1 when an implied step was not seen")
    ap.add_argument("--check", action="store_true", help="the model against the route; the results page of the sample fleet current")
    ap.add_argument("--write", action="store_true", help="render the results block of purple/inference/README.md from the sample fleet")
    args = ap.parse_args()
    m, route_model = load_model(), blindpath.load_model()
    if args.check or args.write:
        errs = check(m, route_model)
        if errs:
            for err in errs:
                print(f"  {RED}✗{RESET} {err}")
            print(f"{RED}{len(errs)} problem(s) in the inference model{RESET}")
            return 1
        res = sample_result()
        text = README.read_text(encoding="utf-8") if README.exists() else ""
        new = with_block(text, render(res))
        if args.write:
            README.write_text(new, encoding="utf-8", newline="\n")
            print(f"wrote {README.relative_to(ROOT)}")
            return 0
        if new != text:
            print(f"{RED}{README.relative_to(ROOT)} is stale (run: rasd build){RESET}")
            return 1
        print(f"{GREEN}inference model consistent{RESET} · {summary_line(res)} · results page current")
        return 0
    if not args.logs:
        raise InferError("no export given: rasd infer EXPORT.jsonl [--assets assets.csv]")
    if args.hours is not None and not 0 < args.hours <= 24 * 30:
        raise InferError("--hours is between 0 and 720")
    own: list[Any] = []
    unread: list[dict] = []
    if args.rules:
        import ownrules
        try:
            own, unread = ownrules.load(args.rules)
        except ownrules.OwnRulesError as err:
            raise InferError(str(err)) from err
    events, quiet, res = load(args.logs, args.profile, args.assets, args.origin, args.target, own, args.start, args.end)
    answer = assess(events, quiet, res, m, route_model, rule=args.rule, host=args.host, window_hours=args.hours, extra=own)
    if args.rules:
        answer["yours"] = {"rules": [d.id for d in own], "alerts": sum(1 for r in answer["alerts"] if r.get("yours")),
                           "on_route": sorted({r["rule"] for r in answer["alerts"] if r.get("yours") and r["stage"]}), "not_read": unread}
    print_report(answer)
    if args.json:
        Path(args.json).write_text(json.dumps(answer, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {args.json}")
    print(techniques.after("infer", answer, " ".join([*args.logs, *(["--rules", *args.rules] if args.rules else [])])))
    return 1 if args.strict and answer["counts"]["unseen"] else 0


if __name__ == "__main__":
    sys.exit(main())

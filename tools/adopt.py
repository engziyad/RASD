#!/usr/bin/env python3
"""
adopt.py - your own export against the library: one decision per detection.

A lab witness of a detection travels with this repository: the rule matched its attack step, the query
carried the rule, a live SIEM raised the alert. Two links do not travel. Whether the behaviour is Seen on
your hosts and whether its record is Delivered to your SIEM can only be read from your own telemetry
(docs/MODEL.md). `rasd adopt` reads an export of it and gives every detection one of five decisions:

  deploy          the record is there, the library's chain is witnessed, and the export raised no alert
  deploy silent   schedule it to record results only: it alerted in the export, or a link of its chain is
                  not witnessed yet
  prove first     its log arrives, and nothing of the kind the rule reads happened in the export: a cleared
                  log, a new service, a decoy opened. Its silence there proves nothing until the record is
                  seen written once
  fix first       the source is there but a field the rule reads is missing or cut short, or health says
                  its events stopped arriving
  hold            the source the rule reads is not in the export at all

  rasd adopt EXPORT.jsonl [...]         JSON lines exported from the SIEM
    --profile NAME|auto                 the schema the export is written in (ECS, CIM, ASIM ...)
    --assets FILE --users FILE          as for `rasd replay`
    --health FILE                       the JSON of `rasd health --json`: reads Delivered from production
    --proved FILE                       the report of `rasd canary verify --rare`: a rare record seen written and
                                        delivered once lifts "prove first" for the rules that read it
    --rules PATH [PATH ...]             Sigma rules of your own, files or folders: each gets a decision beside the
                                        library's, from the fields it reads and what it did on the export
    --witnessed FILE                    the JSON of `rasd evidence --steps --json`: a rule of yours that fired on a
                                        step that expected it has been seen to work, which the export alone cannot show
    --noisy N                           alerts in the export above which a rule is deployed silent (default 20)
    --out FILE.md                       write the adoption report
    --json FILE                         write the decisions as JSON
  rasd adopt --sample                   run on the bundled sample day

Nothing leaves the machine: the export is read by `rasd doctor` and `rasd replay` in place.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import model as chain_model
import techniques

ROOT = Path(__file__).resolve().parent.parent
TOOLS = Path(__file__).resolve().parent
SAMPLE = ROOT / "samples" / "replay"
PROOF_AGE = timedelta(days=7)
ORDER = ["deploy", "deploy silent", "prove first", "fix first", "hold"]
MEANING = {
    "deploy": "turn alerting on, starting with the highest severity",
    "deploy silent": "schedule it to record results only, read what it returns, then decide",
    "prove first": "make the thing it watches happen once on a test host and see the record arrive",
    "fix first": "repair the telemetry it names, then run `rasd adopt` again",
    "hold": "bring the source into the SIEM before this detection can mean anything",
}


def run_tool(script: str, argv: list[str], out: Path) -> object:
    """Run one sibling tool with `--json out` and return what it wrote; its own text goes to stderr only
    when it fails."""
    done = subprocess.run([sys.executable, str(TOOLS / script), *argv, "--json", str(out)],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    if not out.exists():
        sys.stderr.write(done.stdout[-2000:] + done.stderr[-2000:])
        raise SystemExit(f"rasd adopt: {script.removesuffix('.py')} could not read the export")
    return json.loads(out.read_text(encoding="utf-8"))


def read_health(path: Path) -> dict[str, dict]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"rasd adopt: cannot read {path}: {exc}") from exc
    if not isinstance(doc, dict) or "rasd_health" not in doc:
        raise SystemExit(f"rasd adopt: {path} is not the JSON of `rasd health --json`")
    return {str(r["detection"]): r for r in doc.get("detections") or [] if isinstance(r, dict) and r.get("detection")}


def read_proofs(path: Path) -> list[dict]:
    """The rare canaries of a `rasd canary verify --rare` report that arrived through the right log."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    try:
        made = datetime.strptime(str(doc.get("generated_utc")), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return []
    if datetime.now(timezone.utc) - made > PROOF_AGE:
        return []                                  # a record seen written last season says nothing about today
    return [{"run": doc.get("run"), "host": c["host"], "seen_host": c.get("seen_host"), "at": c.get("event_time"), "state": c["state"],
             **c["proves"]}
            for c in doc.get("canaries") or [] if c.get("proves") and c.get("state") in ("alive", "late")]


def proof_of(seen: dict, proofs: list[dict]) -> list[dict]:
    lacks = seen.get("lacks") or {}
    ids = set(lacks.get("event_ids") or [])
    return [p for p in proofs if p["logsource"] == lacks.get("logsource") and (p["event_id"] is None or p["event_id"] in ids)]


def decide(seen: dict, forecast: dict | None, chain: dict, health: dict | None, noisy: float,
           proofs: list[dict] | None = None) -> dict:
    """One detection's decision from what the export shows (Seen), what health says (Delivered), what the
    library has witnessed (its chain) and how often the rule fired on the export."""
    canaries = int((forecast or {}).get("canary") or 0)
    alerts = int((forecast or {}).get("alerts") or 0) - canaries     # a canary is our own record, not a case to read
    rate = (forecast or {}).get("per_day")
    volume = float(rate) if rate is not None and not canaries else float(alerts)
    issue = "; ".join(seen.get("issues") or []) or "its source is not in the export"
    fix = "; ".join(seen.get("fixes") or [])
    verdict = str((health or {}).get("verdict") or "")
    # a source with no record at all is lifted too when its own canary arrived: a decoy writes only when touched
    proved = proof_of(seen, proofs or []) if seen["verdict"] == "QUIET" or (seen["verdict"] == "BLIND" and not seen.get("events")) else []
    if proved:
        hosts = ", ".join(sorted({p["host"] for p in proved}))
        seen = {**seen, "verdict": "PROVED", "issues": []}
        note = f"its record was made once by a canary and arrived (run {proved[0]['run']}, {hosts}); the export itself holds none"
    if seen["verdict"] == "BLIND":
        decision, why = "hold", issue
    elif seen["verdict"] == "DEGRADED":
        decision, why = "fix first", issue + (f" ({fix})" if fix else "")
    elif verdict in ("blind", "degraded"):
        # health compared with a baseline in which the record did arrive: that is a break to repair, and it
        # outweighs an export that merely holds none of the kind
        finding = next((f.get("text", "") for f in (health or {}).get("findings") or []), "")
        decision, why = "fix first", f"health reads it as {verdict}" + (f": {finding}" if finding else "")
    elif seen["verdict"] == "QUIET":
        decision, why = "prove first", issue
    elif chain["weakest"] is not None:
        link = chain["links"][chain["weakest"]]
        decision = "deploy silent"
        why = f"the library has not witnessed its chain: {chain['weakest'].capitalize()} is {link['grade']}; prove it in a lab of your own"
    elif volume > noisy:
        decision = "deploy silent"
        why = f"{alerts} alerts in the export" + (f" (about {rate:g} a day)" if rate is not None else "") + ": tune it through tuning.yml first"
    elif alerts:
        decision, why = "deploy silent", f"{alerts} alert{'' if alerts == 1 else 's'} in the export: read each one, it is an intrusion or a tuning case"
    else:
        decision, why = "deploy", "every field it reads is in the export, its chain is witnessed, and it stayed quiet"
    if proved:
        why = note + ("" if decision == "deploy" else f"; {why}")
    if canaries:
        why += f"; it fired {canaries} time{'' if canaries == 1 else 's'} on a canary record, which is Matched seen on your own data"
    if verdict == "healthy":
        delivered = "standing"
    elif verdict in ("blind", "degraded"):
        delivered = "broken"
    else:
        delivered = "open"
    return {"detection": seen["detection"], "decision": decision, "why": why, "alerts": alerts, "canary_alerts": canaries, "per_day": rate,
            "seen": {"READY": "standing", "DEGRADED": "broken", "QUIET": "open", "BLIND": "open", "PROVED": "witnessed"}[seen["verdict"]],
            "delivered": delivered, "events": seen.get("events", 0), "logsource": seen.get("logsource", ""),
            "library": chain["verdict"], "library_weakest": chain["weakest"]}


def read_witnessed(path: Path) -> list[dict]:
    """The steps of a run of one's own (the JSON of `rasd evidence --steps --json`) on which a rule of one's own fired."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"rasd adopt: cannot read {path}: {exc}") from exc
    if not isinstance(doc, dict) or "rasd_own_run" not in doc:
        raise SystemExit(f"rasd adopt: {path} is not the JSON of `rasd evidence --steps --json`")
    stamp = lambda text: datetime.strptime(str(text), "%Y-%m-%dT%H:%M:%SZ")
    steps = []
    for step in doc.get("steps") or []:
        fired = {str(h["key"]) for h in step.get("fired") or [] if h.get("kind") == "yours"}
        if fired:
            steps.append({"id": str(step.get("id")), "hosts": {str(h).lower() for h in step.get("hosts") or []},
                          "start": stamp(step["start"]), "end": stamp(step["end"]), "fired": fired,
                          "expected": fired - {str(k) for k in step.get("fired_unexpectedly") or []} if step.get("expect") else set()})
    return steps


def of_the_run(alert: dict, steps: list[dict]) -> dict | None:
    """The step of one's own run this alert of the export belongs to: the rule fired on that step, on its host, in its time."""
    try:
        at = datetime.strptime(str(alert.get("time"))[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    host = str(alert.get("host") or "").lower()
    for step in steps:
        if (alert.get("rule") in step["fired"] and (not step["hosts"] or host in step["hosts"] or host.split(".")[0] in step["hosts"])
                and step["start"] - timedelta(seconds=5) <= at <= step["end"] + timedelta(seconds=120)):
            return step
    return None


def decide_own(seen: dict, forecast: dict | None, noisy: float, proofs: list[dict] | None = None, shown: str | None = None,
               run_alerts: int = 0) -> dict:
    """The decision for a rule from outside the library. No lab of the library has run it, so `deploy` is given only
    where the rule was seen to fire on a record made for it: a canary's in the export, or a step of a run of one's own.
    `run_alerts` of its alerts in the export are that run's own records, and are not cases to read."""
    canaries = int((forecast or {}).get("canary") or 0)
    alerts = max(0, int((forecast or {}).get("alerts") or 0) - canaries - run_alerts)
    rate = (forecast or {}).get("per_day")
    volume = float(rate) if rate is not None and not canaries and not run_alerts else float(alerts)
    issue = "; ".join(seen.get("issues") or []) or "its source is not in the export"
    fix = "; ".join(seen.get("fixes") or [])
    proved = proof_of(seen, proofs or []) if seen["verdict"] == "QUIET" or (seen["verdict"] == "BLIND" and not seen.get("events")) else []
    verdict = "PROVED" if proved else seen["verdict"]
    if verdict == "BLIND":
        decision, why = "hold", issue
    elif verdict == "DEGRADED":
        decision, why = "fix first", issue + (f" ({fix})" if fix else "")
    elif verdict == "QUIET":
        decision, why = "prove first", issue
    elif volume > noisy:
        decision = "deploy silent"
        why = f"{alerts} alerts in the export" + (f" (about {rate:g} a day)" if rate is not None else "") + ": tune it before it alerts anyone"
    elif alerts:
        decision, why = "deploy silent", f"{alerts} alert{'' if alerts == 1 else 's'} in the export: read each one, it is an intrusion or a tuning case"
    elif shown or canaries:
        decision = "deploy"
        why = "every field it reads is in the export, it raised nothing else there, and it was seen to fire on " + (
            f"the step '{shown}' of your own run" if shown else f"{canaries} canary record{'' if canaries == 1 else 's'} in the export")
    else:
        decision = "deploy silent"
        why = ("every field it reads is in the export and it stayed quiet, which does not show that it fires: make what it watches "
               "happen once and give the run to `rasd evidence --steps`, then pass its JSON here with --witnessed")
    if proved:
        hosts = ", ".join(sorted({str(p["host"]) for p in proved}))
        why = f"its record was made once by a canary and arrived (run {proved[0]['run']}, {hosts}); the export itself holds none; {why}"
    return {"detection": seen["detection"], "decision": decision, "why": why, "alerts": alerts, "canary_alerts": canaries, "per_day": rate,
            "seen": {"READY": "standing", "DEGRADED": "broken", "QUIET": "open", "BLIND": "open", "PROVED": "witnessed"}[verdict],
            "delivered": "open", "events": seen.get("events", 0), "logsource": seen.get("logsource", ""),
            "library": "yours", "library_weakest": None, "yours": True, "witnessed": bool(shown or canaries), "run_alerts": run_alerts}


def assess(logs: list[str], profile: str | None, assets: str | None, users: str | None,
           health_file: str | None, noisy: float, proved_file: str | None = None, rules: list[str] | None = None,
           witnessed_file: str | None = None) -> dict:
    extra = ["--profile", profile] if profile else []
    own = ["--rules", *rules] if rules else []
    with tempfile.TemporaryDirectory() as tmp:
        seen_rows = run_tool("doctor.py", [*logs, *extra, *own], Path(tmp) / "doctor.json")
        replay_argv = [*logs, *extra, *(["--assets", assets] if assets else []), *(["--users", users] if users else [])]
        replay = run_tool("replay.py", [*replay_argv, *own], Path(tmp) / "replay.json")
    if not isinstance(seen_rows, list) or not isinstance(replay, dict):
        raise SystemExit("rasd adopt: doctor or replay wrote something this version cannot read")
    forecast = {r["rule"]: dict(r) for r in replay.get("forecast") or []}
    # replay counts a canary's alerts apart; a row here carries every alert of its rule, with how many were a canary's
    for row in forecast.values():
        row["alerts"] = int(row.get("alerts") or 0) + int(row.get("canary") or 0)
    for rule, made in Counter(a["rule"] for a in replay.get("alerts") or [] if a.get("canary")).items():
        forecast.setdefault(rule, {"alerts": made, "per_day": None})["canary"] = made
    health = read_health(Path(health_file)) if health_file else {}
    library = {row["id"]: row for row in chain_model.chains(chain_model.load_model())["detections"]}
    proofs = read_proofs(Path(proved_file)) if proved_file else []
    rows = [decide(seen, forecast.get(seen["detection"]), library[seen["detection"]], health.get(seen["detection"]), noisy, proofs)
            for seen in seen_rows if seen["detection"] in library]
    steps = read_witnessed(Path(witnessed_file)) if witnessed_file else []
    shown = {rule: step["id"] for step in reversed(steps) for rule in step["expected"]}
    mine_in_run = Counter(str(a["rule"]) for a in replay.get("alerts") or [] if a.get("yours") and not a.get("canary") and of_the_run(a, steps))
    rows += [decide_own(seen, forecast.get(seen["detection"]), noisy, proofs, shown.get(seen["detection"]), mine_in_run[seen["detection"]])
             for seen in seen_rows if seen.get("yours")]
    rows.sort(key=lambda r: (ORDER.index(r["decision"]), bool(r.get("yours")), r["detection"]))
    counts = {d: sum(1 for r in rows if r["decision"] == d) for d in ORDER}
    doc = {"rasd_adopt": 1, "export": {**(replay.get("stats") or {}), "files": [Path(p).name for p in logs], "profile": profile},
           "health_read": bool(health_file), "noisy": noisy, "counts": counts, "detections": rows,
           "storylines": len(replay.get("storylines") or [])}
    if rules:
        mine = [r for r in rows if r.get("yours")]
        doc["yours"] = {"rules": len(mine), "counts": {d: sum(1 for r in mine if r["decision"] == d) for d in ORDER},
                        "not_read": replay.get("not_read") or []}
    return doc


def report(doc: dict) -> str:
    ex, counts = doc["export"], doc["counts"]
    out = ["# Adoption report", "",
           f"Export: {', '.join(ex['files'])} · {ex.get('events', 0)} events · {str(ex.get('start', ''))[:16]} to "
           f"{str(ex.get('end', ''))[:16]}" + (f" · profile {ex['profile']}" if ex.get("profile") else ""), "",
           "| Decision | Detections | What to do |", "|---|---:|---|"]
    out += [f"| **{d}** | {counts[d]} | {MEANING[d]} |" for d in ORDER]
    out += ["", "## Each detection", "",
            "Seen and Delivered are read from this export and from health; the library column is the verdict the "
            "repository's own lab evidence gives the detection (the model: docs/MODEL.md in the repository).", "",
            "| Detection | Decision | Seen here | Delivered here | Library | Alerts | Why |", "|---|---|---|---|---|---:|---|"]
    out += [f"| `{r['detection']}` | {r['decision']} | {r['seen']} | {r['delivered']} | {r['library']} | {r['alerts']} | {r['why']} |"
            for r in doc["detections"]]
    mine = doc.get("yours")
    if mine:
        out += ["", "## Your own rules", "",
                f"{mine['rules']} rule{'' if mine['rules'] == 1 else 's'} of yours got a decision above (the Library column reads `yours`): "
                + ", ".join(f"{mine['counts'][d]} {d}" for d in ORDER) + ". The fields each needs are read from the rule itself. No lab "
                "of the library has run them, so `deploy` is given only to a rule that was seen to fire on a record made for it."]
        if mine["not_read"]:
            out += ["", "Not read, and so without a decision:", "", *(f"- `{u['detection']}`: {u['why']}" for u in mine["not_read"])]
    out += ["", "## What this report cannot say", "",
            "- An export shows that a record was written on the days it covers. It does not show the record will keep "
            "arriving: that is Delivered, and it is `open` for every detection until `rasd health` reads the SIEM against "
            "a baseline" + (" (read here from the health file given)." if doc["health_read"] else
                            " (`rasd health EXPORT --save-baseline baseline.json`, then `rasd health` each day)."),
            "- A detection that stayed quiet on the export has not been shown to fire on your hosts. Run its attack step "
            "in a lab of your own and give the run to `rasd evidence --run`.",
            "- Alert counts are what the rules return on this export, before any tuning of yours.", "",
            "## The first thirty days", "",
            f"1. Week 1: bring in the sources of the {counts['hold']} held detection{'' if counts['hold'] == 1 else 's'} and repair "
            f"the {counts['fix first']} marked fix first. For the {counts['prove first']} marked prove first, make each one's "
            "event happen once on a test host and find the record in the SIEM. Save a health baseline from a normal week.",
            f"2. Week 2: schedule the {counts['deploy silent']} silent detection{'' if counts['deploy silent'] == 1 else 's'} to record "
            "results only. Read every result; close each as an intrusion or as a true-negative test added to the rule.",
            f"3. Week 3: turn alerting on for the {counts['deploy']} marked deploy, highest severity first. Name each SIEM "
            "search after its detection id.",
            "4. Week 4: run the attack steps in a lab of your own, keep the run with `rasd evidence --keep`, and read "
            "`rasd status --health` daily. Run `rasd adopt` again and compare the counts.", ""]
    return "\n".join(out)


def show(doc: dict) -> None:
    width = max((len(r["detection"]) + (8 if r.get("yours") else 0) for r in doc["detections"]), default=20)
    ex = doc["export"]
    print(f"{ex.get('events', 0)} events, {str(ex.get('start', ''))[:16]} to {str(ex.get('end', ''))[:16]}\n")
    last = None
    for r in doc["detections"]:
        if r["decision"] != last:
            last = r["decision"]
            print(f"  {last.upper()}  ({doc['counts'][last]})  {MEANING[last]}")
        print(f"    {(r['detection'] + (' (yours)' if r.get('yours') else '')):<{width}}  {r['why']}")
    print("\n  " + " · ".join(f"{doc['counts'][d]} {d}" for d in ORDER))
    mine = doc.get("yours")
    if mine:
        print(f"  of them yours: {mine['rules']} ("
              + ", ".join(f"{n} {d}" for d, n in mine["counts"].items() if n) + ")")
        for u in mine["not_read"]:
            print(f"  not read  {u['detection']} (yours): {u['why']}")
    if not doc["health_read"]:
        print("  Delivered is open for all of them until health reads your SIEM: "
              "rasd health EXPORT --save-baseline baseline.json")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="*")
    ap.add_argument("--profile")
    ap.add_argument("--assets")
    ap.add_argument("--users")
    ap.add_argument("--health")
    ap.add_argument("--proved")
    ap.add_argument("--rules", nargs="+", default=[], metavar="PATH")
    ap.add_argument("--witnessed", metavar="FILE")
    ap.add_argument("--noisy", type=float, default=20)
    ap.add_argument("--out")
    ap.add_argument("--json")
    ap.add_argument("--sample", action="store_true")
    args = ap.parse_args()
    if args.sample:
        args.logs = [str(SAMPLE / "lab-day.jsonl")]
        args.assets, args.users = str(SAMPLE / "assets.csv"), str(SAMPLE / "users.csv")
    if not args.logs:
        ap.error("give an export (JSON lines), or --sample")
    missing = [p for p in args.logs if not Path(p).is_file()]
    if missing:
        raise SystemExit(f"rasd adopt: no such file: {', '.join(missing)}")
    if args.witnessed and not args.rules:
        ap.error("--witnessed speaks for rules of your own: give them with --rules")
    for given in args.rules:
        if not Path(given).exists():
            raise SystemExit(f"rasd adopt: no such file or folder: {given}")
    doc = assess(args.logs, args.profile, args.assets, args.users, args.health, args.noisy, args.proved, args.rules, args.witnessed)
    show(doc)
    if args.out:
        Path(args.out).write_text(report(doc), encoding="utf-8", newline="\n")
        print(f"[+] report: {args.out}")
    if args.json:
        Path(args.json).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        print(f"[+] JSON: {args.json}")
    print(techniques.after("adopt", doc, " ".join([*args.logs, *(["--rules", *args.rules] if args.rules else [])])))
    return 0


if __name__ == "__main__":
    sys.exit(main())

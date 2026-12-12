#!/usr/bin/env python3
"""
campaign.py - multi-step attack campaigns built from the offensive tests, with the chain each one must raise.

A campaign (purple/campaigns/<id>.yml) is an ordered list of stages. A stage runs either one step of an
offensive test in red/ (its script, opt-in, parameters and cleanup come from that test) or a campaign stage
in red/campaigns/<stage>/ (stage.yml + emulate.ps1 + cleanup.ps1) for what no single test does: a shadow
copy removed, files encrypted with the key kept, an archive staged, a process started through WMI.

For every stage the tool takes the events that stage leaves - the true positives its test names as sample
output, or the event shapes the campaign stage writes down - and runs the WHOLE library on them. So the
detection chain printed for a campaign is what the rules return, not what was hoped:

  - a stage that names detections must raise each of them (and the chain shows anything else it raises);
  - a stage that names none is a gap, and must stay quiet: if a rule starts to fire on it, the campaign
    file is stale and CI says so.

Every campaign runs only through red/Invoke-RasdCampaign.ps1, which needs -LabConfirmed, passes the lab
guard, gives the whole chain ONE run marker and cleans up by that marker alone, in reverse order.

Usage
  rasd campaign                      # list the campaigns
  rasd campaign show ransomware      # stages, expected telemetry, the chain, the gaps
  rasd campaign show apt --json
  rasd campaign --write              # purple/campaigns/README.md and campaigns.json (read by the runner)
  rasd campaign --check              # CI: every reference resolves, every chain holds, files are current
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DETECTIONS, DIM, GREEN, PURPLE, RED, RESET, ROOT, TECHNIQUE_NAMES, load_detections
from sigma_engine import matches

CAMPAIGNS = PURPLE / "campaigns"
STAGES = ROOT / "red" / "campaigns"
RED_DIR = ROOT / "red"
MACHINE = CAMPAIGNS / "campaigns.json"
README = CAMPAIGNS / "README.md"
STAGE_TECHNIQUES = {"T1490": "Inhibit System Recovery", "T1486": "Data Encrypted for Impact",
                    "T1560.001": "Archive Collected Data: Archive via Utility",
                    "T1047": "Windows Management Instrumentation"}


def _yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def load_tests() -> dict[str, dict]:
    tests = {}
    for path in sorted(RED_DIR.glob("*/*/test.yml")):
        doc = _yaml(path)
        doc["_folder"] = path.parent
        tests[doc.get("id", path.parent.name)] = doc
    return tests


def load_stages() -> dict[str, dict]:
    out = {}
    for path in sorted(STAGES.glob("*/stage.yml")):
        doc = _yaml(path)
        doc["_folder"] = path.parent
        out[doc.get("id", path.parent.name)] = doc
    return out


def load_campaigns() -> list[dict]:
    return [_yaml(p) for p in sorted(CAMPAIGNS.glob("*.yml"))]


def _tp_case(det, case: str) -> dict | None:
    for ev in det.tests("true_positive"):
        if ev.get("_case") == case:
            return {k: v for k, v in ev.items() if k != "_case"}
    return None


def resolve(camp: dict, tests: dict, stages: dict, dets: dict) -> tuple[list[dict], list[str]]:
    """Each stage of a campaign with what it runs, the events it leaves and what it must raise."""
    out, errs = [], []
    for n, st in enumerate(camp.get("stages") or [], 1):
        run = st.get("run") or {}
        rec: dict = {"n": n, "id": st.get("id"), "phase": st.get("phase", "")}
        if "test" in run:
            test = tests.get(run["test"])
            step = next((s for s in (test or {}).get("steps", []) if s.get("id") == run.get("step")), None)
            if not test or not step:
                errs.append(f"{camp['id']}/{st.get('id')}: no step {run.get('step')} in test {run['test']}")
                continue
            expected = list(step.get("detections") or [])
            cases = st.get("cases") or [e["case"] for e in test["sample_output"].get("events") or []
                                        if e["detection"] in expected]
            events = []
            for ref in test["sample_output"].get("events") or []:
                if ref["case"] in cases:
                    ev = _tp_case(dets[ref["detection"]], ref["case"]) if ref["detection"] in dets else None
                    if ev is None:
                        errs.append(f"{camp['id']}/{st['id']}: case '{ref['case']}' is not a true positive of {ref['detection']}")
                    else:
                        events.append(ev)
            folder = test["_folder"]
            rec.update(kind="test", ref=f"{run['test']}/{step['id']}", test=run["test"], step=step["id"], name=step.get("name", step["id"]),
                       technique=test["mitre"]["technique"], technique_name=test["mitre"]["technique_name"],
                       expected=expected, correlations=list(step.get("correlations") or []),
                       telemetry=[f"{t['source']} {t['event']}" for t in test.get("telemetry") or []
                                  if t.get("used_by") is None or set(t["used_by"]) & set(expected + list(step.get("correlations") or []))],
                       events=events, gap=None, folder=folder.relative_to(ROOT).as_posix(), script=step["script"],
                       cleanup=(test.get("scripts") or {}).get("cleanup"), collect=(test.get("scripts") or {}).get("collect"),
                       needs_admin=bool(step.get("needs_admin")), opt_in=step.get("opt_in"),
                       parameters=list(step.get("parameters") or []), bind=step.get("bind"))
            if not events and not rec["correlations"]:
                errs.append(f"{camp['id']}/{st['id']}: no sample event to replay")
        elif "stage" in run:
            sd = stages.get(run["stage"])
            if not sd:
                errs.append(f"{camp['id']}/{st.get('id')}: no campaign stage {run['stage']}")
                continue
            folder = sd["_folder"]
            for key in ("script", "cleanup"):
                if not (folder / sd.get(key, "")).is_file():
                    errs.append(f"red/campaigns/{sd['id']}: {key} {sd.get(key)} is missing")
            if sd["technique"] not in STAGE_TECHNIQUES and sd["technique"] not in TECHNIQUE_NAMES:
                errs.append(f"red/campaigns/{sd['id']}: unknown technique {sd['technique']}")
            rec.update(kind="stage", ref=f"campaigns/{sd['id']}", test=sd["id"], step=sd["id"], name=sd["name"], technique=sd["technique"],
                       technique_name=sd["technique_name"], expected=list(sd.get("detections") or []), correlations=[],
                       telemetry=[f"{t['source']} {t['event']}" for t in sd.get("telemetry") or []],
                       events=list(sd.get("events") or []), gap=" ".join(str(sd.get("gap", "")).split()) or None,
                       folder=folder.relative_to(ROOT).as_posix(), script=sd["script"], cleanup=sd["cleanup"],
                       collect=None, needs_admin=bool(sd.get("needs_admin")), opt_in=None, parameters=[], bind=None)
            if not rec["expected"] and not rec["gap"]:
                errs.append(f"red/campaigns/{sd['id']}: no detection and no gap written down")
            if not rec["events"]:
                errs.append(f"red/campaigns/{sd['id']}: no event shape to replay")
        else:
            errs.append(f"{camp['id']}/{st.get('id')}: run names neither a test nor a stage")
            continue
        for d in rec["expected"]:
            if d not in dets:
                errs.append(f"{camp['id']}/{st['id']}: unknown detection {d}")
        out.append(rec)
    return out, errs


def evidence_front_of(det_id: str) -> dict | None:
    from score import evidence_front
    return evidence_front(DETECTIONS / det_id)


def verified(det_id: str) -> bool:
    """A kept lab run fired the detection (rasd evidence): the Verified rule, read the same way readiness reads it."""
    lab = evidence_front_of(det_id)
    return bool(lab and lab.get("result") == "fired")


def chain(stages: list[dict], dets: dict) -> list[str]:
    """Run every rule on every stage's events; fill each stage's `fired` and `verified` and return what does not hold."""
    errs = []
    for st in stages:
        fired = sorted({d.id for ev in st["events"] for d in dets.values() if matches(d.rule, ev)})
        st["fired"] = fired
        st["verified"] = [d for d in fired if verified(d)]
        missing = [d for d in st["expected"] if d not in fired]
        if missing:
            errs.append(f"stage {st['id']}: expected {', '.join(missing)}, the rules returned {', '.join(fired) or 'nothing'}")
        if st["gap"] and fired:
            errs.append(f"stage {st['id']} is written down as a gap but {', '.join(fired)} fire(s) on it: update the stage")
    return errs


def build() -> tuple[list[dict], list[str]]:
    tests, stages, dets = load_tests(), load_stages(), {d.id: d for d in load_detections()}
    out, errs = [], []
    seen = set()
    for camp in load_campaigns():
        if camp.get("id") in seen:
            errs.append(f"campaign id {camp.get('id')} is used twice")
        seen.add(camp.get("id"))
        st, e = resolve(camp, tests, stages, dets)
        errs += e + [f"{camp['id']}: {x}" for x in chain(st, dets)]
        out.append({**{k: v for k, v in camp.items() if k != "stages"}, "stages": st})
    return out, errs


def machine(camps: list[dict]) -> str:
    keep = ("n", "id", "phase", "kind", "ref", "test", "step", "name", "technique", "expected", "correlations", "fired", "verified", "gap",
            "folder", "script", "cleanup", "collect", "needs_admin", "opt_in", "parameters", "bind")
    doc = [{"id": c["id"], "name": c["name"], "noisy": bool(c.get("noisy")),
            "stages": [{k: s.get(k) for k in keep} for s in c["stages"]]} for c in camps]
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def _cell(v) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ")


def render(camps: list[dict]) -> str:
    lines = ["# Attack campaigns", "",
             "Generated by `rasd campaign --write` from `purple/campaigns/*.yml`; do not edit by hand.", "",
             "Each campaign is one run of `red/Invoke-RasdCampaign.ps1`: it needs `-LabConfirmed`, passes the lab guard, "
             "gives every stage the same run marker and cleans up by that marker alone, last stage first. "
             "The detection chain below is what the library's rules return on each stage's events (run by "
             "`rasd campaign --check` in CI); a stage with no detection is a gap, and CI proves it stays quiet.", "",
             "A stage is Verified only when a detection that fires on it also fired in a kept lab run (`rasd evidence`); "
             "a chain the rules return on recorded events is a code proof, not a lab one.", "",
             "| Campaign | Stages | Raised | Verified in the lab | Gaps | Noisy |", "|---|---|---|---|---|---|"]
    for c in camps:
        raised = sum(1 for s in c["stages"] if s["fired"])
        proven = sum(1 for s in c["stages"] if s["verified"])
        gaps = sum(1 for s in c["stages"] if not s["fired"] and not s["correlations"])
        slug = re.sub(r"[^a-z0-9 -]", "", c["name"].lower()).replace(" ", "-")
        lines.append(f"| [{c['name']}](#{slug}) | {len(c['stages'])} | {raised} | {proven} | {gaps} | {'yes' if c.get('noisy') else 'no'} |")
    for c in camps:
        lines += ["", f"## {c['name']}", "", " ".join(c["summary"].split()), "",
                  f"Host: {c['host']}. Run: `.\\red\\Invoke-RasdCampaign.ps1 -Campaign {c['id']} -LabConfirmed`"
                  f" (plan only: add `-DryRun`).", "",
                  "| # | Phase | Stage | ATT&CK | Expected telemetry | Detection chain | Needs |", "|---|---|---|---|---|---|---|"]
        for s in c["stages"]:
            needs = ((["admin"] if s["needs_admin"] else []) + ([f"-{s['opt_in']}"] if s["opt_in"] else [])
                     + [f"-{p}" for p in s["parameters"]])
            got = ", ".join(f"`{d}`" + (" (Verified)" if d in s["verified"] else "") for d in s["fired"]) or (
                "correlation " + ", ".join(f"`{x}`" for x in s["correlations"]) if s["correlations"] else "**gap**: nothing fires")
            lines.append(f"| {s['n']} | {_cell(s['phase'])} | {_cell(s['name'])} (`{s['ref']}`) | {s['technique']} "
                         f"{_cell(s['technique_name'])} | {_cell('; '.join(s['telemetry']))} | {got} | {', '.join(needs) or '-'} |")
        quiet = [s for s in c["stages"] if s["gap"]]
        if quiet:
            lines += ["", "Gaps, proven quiet:", ""] + [f"- **{s['technique']} {s['name']}**: {s['gap']}" for s in quiet]
    return "\n".join(lines) + "\n"


def show(c: dict) -> None:
    print(f"{BOLD}{c['name']}{RESET} {DIM}({c['id']}, {len(c['stages'])} stages){RESET}")
    print(f"  {' '.join(c['summary'].split())}\n  host: {c['host']}")
    for s in c["stages"]:
        mark = f"{GREEN}raised{RESET}" if s["fired"] else (f"{DIM}correlation{RESET}" if s["correlations"] else f"{RED}gap{RESET}")
        print(f"\n  {s['n']}. [{s['phase']}] {s['technique']} {s['name']}  {mark}")
        for t in s["telemetry"]:
            print(f"     telemetry: {t}")
        for d in s["fired"] or s["correlations"]:
            print(f"     -> {d}")
        if s["gap"]:
            print(f"     gap: {s['gap']}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", nargs="?", choices=["list", "show"], default="list")
    ap.add_argument("name", nargs="?")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    camps, errs = build()
    if args.check or args.write:
        for e in errs:
            print(f"{RED}[FAIL]{RESET} {e}")
        if errs:
            return 1
        files = {README: render(camps), MACHINE: machine(camps)}
        if args.check:
            stale = [p for p, body in files.items() if not p.exists() or p.read_text(encoding="utf-8") != body]
            for p in stale:
                print(f"{RED}[STALE]{RESET} {p.relative_to(ROOT).as_posix()} (run: rasd campaign --write)")
            print(f"{len(camps)} campaigns, {sum(len(c['stages']) for c in camps)} stages, chains hold")
            return 1 if stale else 0
        for p, body in files.items():
            p.write_text(body, encoding="utf-8", newline="\n")
        print(f"wrote {README.relative_to(ROOT).as_posix()} and {MACHINE.relative_to(ROOT).as_posix()}")
        return 0
    if args.action == "show":
        c = next((x for x in camps if x["id"] == args.name), None)
        if not c:
            print(f"no campaign '{args.name}' (choose: {', '.join(x['id'] for x in camps)})")
            return 2
        if args.json:
            print(json.dumps({**c, "stages": [{k: v for k, v in s.items() if k != "events"} for s in c["stages"]]},
                             indent=2, ensure_ascii=False))
        else:
            show(c)
        return 1 if errs else 0
    for c in camps:
        raised = sum(1 for s in c["stages"] if s["fired"])
        print(f"{c['id']:<11} {len(c['stages'])} stages, {raised} raised, "
              f"{sum(1 for s in c['stages'] if s['gap'])} gap(s)  {DIM}{c['name']}{RESET}")
    for e in errs:
        print(f"{RED}[FAIL]{RESET} {e}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())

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
  rasd campaign proof [--write|--check]  # the kept lab runs of each campaign: what fired at each stage, docs/ATTACK_PROOF.md
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import sys
import tempfile
from datetime import date, timedelta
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
PROOF = ROOT / "docs" / "ATTACK_PROOF.md"
LIFECYCLE_RUNS = PURPLE / "lifecycle_runs"     # runs of red/lab/Invoke-RasdDecoyLifecycleRun.ps1: manifest, exports, console
TAIL = 60      # seconds after a run's last stage in which an event can still be that run's: another run may follow
AS_USERS = {None: "the account the runner runs as", "lab_user": "a temporary local user named after the run marker"}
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
        rec: dict = {"n": n, "id": st.get("id"), "phase": st.get("phase", ""),
                     "note": " ".join(str(st.get("note", "")).split()) or None,   # what a lab run must know of the stage
                     "as_user": st.get("as")}   # lab_user: the runner runs the step as a temporary user named after the marker
        if rec["as_user"] not in AS_USERS:
            errs.append(f"{camp['id']}/{st.get('id')}: as '{rec['as_user']}' is none of {', '.join(sorted(k for k in AS_USERS if k))}")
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
                       isolated_lab_only=bool(step.get("isolated_lab_only")),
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
                       collect=None, needs_admin=bool(sd.get("needs_admin")), opt_in=None,
                       isolated_lab_only=bool(sd.get("isolated_lab_only")), parameters=[], bind=None)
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
    folder = DETECTIONS / det_id
    return evidence_front(folder if folder.is_dir() else ROOT / "detect" / "correlations" / det_id)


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
            "folder", "script", "cleanup", "collect", "needs_admin", "opt_in", "isolated_lab_only", "parameters", "bind", "as_user")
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
             "a chain the rules return on recorded events is a code proof, not a lab one. What each campaign's kept lab "
             "run fired, stage by stage, is in [docs/ATTACK_PROOF.md](../../docs/ATTACK_PROOF.md) (`rasd campaign proof`).", "",
             "| Campaign | Stages | Raised | Verified in the lab | Gaps | Noisy |", "|---|---|---|---|---|---|"]
    for c in camps:
        raised = sum(1 for s in c["stages"] if s["fired"] or s["correlations"])   # a correlation stage: its scenario fires it (red --check)
        proven = sum(1 for s in c["stages"] if s["verified"] or any(verified(x) for x in s["correlations"]))
        gaps = sum(1 for s in c["stages"] if not s["fired"] and not s["correlations"])
        slug = re.sub(r"[^a-z0-9 -]", "", c["name"].lower()).replace(" ", "-")
        lines.append(f"| [{c['name']}](#{slug}) | {len(c['stages'])} | {raised} | {proven} | {gaps} | {'yes' if c.get('noisy') else 'no'} |")
    for c in camps:
        lines += ["", f"## {c['name']}", "", " ".join(c["summary"].split()), "",
                  f"Host: {c['host']}. Run: `.\\red\\Invoke-RasdCampaign.ps1 -Campaign {c['id']} -LabConfirmed`"
                  f" (plan only: add `-DryRun`).", "",
                  "| # | Phase | Stage | ATT&CK | Expected telemetry | Detection chain | Needs |", "|---|---|---|---|---|---|---|"]
        for s in c["stages"]:
            needs = ((["admin"] if s["needs_admin"] or s.get("as_user") else []) + ([f"-{s['opt_in']}"] if s["opt_in"] else [])
                     + [f"-{p}" for p in s["parameters"]] + (["runs as a temporary lab user"] if s.get("as_user") else [])
                     + (["the isolated lab only"] if s.get("isolated_lab_only") else []))
            got = ", ".join(f"`{d}`" + (" (Verified)" if d in s["verified"] else "") for d in s["fired"]) or (
                "correlation " + ", ".join(f"`{x}`" + (" (Verified)" if verified(x) else "") for x in s["correlations"])
                if s["correlations"] else "**gap**: nothing fires")
            lines.append(f"| {s['n']} | {_cell(s['phase'])} | {_cell(s['name'])} (`{s['ref']}`) | {s['technique']} "
                         f"{_cell(s['technique_name'])} | {_cell('; '.join(s['telemetry']))} | {got} | {', '.join(needs) or '-'} |")
        quiet = [s for s in c["stages"] if s["gap"]]
        if quiet:
            lines += ["", "Gaps, proven quiet:", ""] + [f"- **{s['technique']} {s['name']}**: {s['gap']}" for s in quiet]
    return "\n".join(lines) + "\n"


def _day(value) -> date | None:
    """A rule's `date` as a day (YAML reads 2026-12-18 as a date, a quoted one as text)."""
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _since(rule: str, stage: dict, before: str, after: str = "") -> str:
    """How a rule came to be read on a stage the run's own catalog did not name it for."""
    if rule in stage.get("later", []):
        return f"{before}rule written after the run{after}"
    if rule in stage.get("unlisted", []):
        return f"{before}not in the catalog the run's host ran with{after}"
    return ""


def named_today() -> dict[tuple[str, str], list[str]]:
    """(campaign, stage) -> the detections and correlations each stage of each campaign names today."""
    tests, stages, dets = load_tests(), load_stages(), {d.id: d for d in load_detections()}
    out: dict[tuple[str, str], list[str]] = {}
    for camp in load_campaigns():
        recs, _errs = resolve(camp, tests, stages, dets)
        for rec in recs:
            out[(camp["id"], rec["id"])] = list(rec.get("expected") or []) + list(rec.get("correlations") or [])
    return out


def live_runs(store: Path | None = None) -> list[dict]:
    """Every kept lab run (purple/lab_runs) made by the campaign runner, read again with today's rules: for each stage
    the detections whose events the stage left (bound to it as `rasd evidence` binds them), and anything else that
    fired in the stage's own window. A stage's window ends where the next stage begins, and the run's last stage
    TAIL seconds after it ended, so a run that followed in the lab is not read into this one."""
    import evidence as ev
    import profiles
    from common import load_jsonl
    from convert import logsource_key
    from correlation_engine import load_correlations
    from replay import route

    dets, corrs = load_detections(), load_correlations()
    reads = {d.id: logsource_key(d.rule) for d in dets} | {c.id: logsource_key(c.base) for c in corrs}
    written = {d.id: _day(d.rule.get("date")) for d in dets} | {c.id: _day(c.base.get("date")) for c in corrs}
    parts, notes, _problems = ev.kept_parts(store or ev.STORE)
    today = named_today()
    out = []
    for part in parts:
        steps = [s for s in ev.part_results(part) if s.get("campaign")]
        if not steps:
            continue
        with tempfile.TemporaryDirectory(prefix="rasd-proof-") as tmp, contextlib.redirect_stdout(io.StringIO()):
            run = ev.discover(part.paths, Path(tmp), strict=part.strict)
            events = [e for p in run.logs for e in load_jsonl(p)]
            events, profile = profiles.apply(events, part.options.get("profile"))
        held = {route(e) for e in events}        # the log sources the run's exports hold a record of
        grace = int(part.options.get("grace", ev.DEFAULT_GRACE))
        starts = [ev.step_time(s, "utc_start") for s in steps]
        stages = []
        for i, step in enumerate(steps):
            start, end = starts[i], ev.step_time(step, "utc_end")
            expected: list[str] = list(step.get("detections") or [])
            counted: list[str] = list(step.get("correlations") or [])
            # every stage is read with the detections and correlations the campaign names for it today as well as the
            # ones the run recorded: a rule its own catalog did not name is judged on the run's own records, and the page
            # says whether the rule was written after the run or only missing from the catalog the host ran with
            added = [d for d in today.get((str(step.get("campaign")), str(step.get("stage"))), [])
                     if d in reads and d not in expected and d not in counted]
            run_day = start.date() if start else None
            later: list[str] = [d for d in added if run_day is None or (written.get(d) or date.max) > run_day]
            unlisted: list[str] = [d for d in added if d not in later]
            expected = expected + [d for d in added if any(x.id == d for x in dets)]
            counted = counted + [d for d in added if any(c.id == d for c in corrs)]
            fired: list[dict] = []
            other: list[dict] = []
            row = {"stage": step.get("stage"), "technique": step.get("technique"), "name": step.get("name"), "user": step.get("user"),
                   "status": step.get("status"), "error": step.get("error") or step.get("reason"),
                   "cleanup": step.get("cleanup"), "utc_start": step.get("utc_start"), "expected": expected + counted, "later": later,
                   "unlisted": unlisted,
                   "fired": fired, "other": other,
                   # what the stage expects that the run's exports hold no record of the log source of: nothing to fire on
                   "unrecorded": [d for d in expected + counted if reads.get(d) not in held]}
            if start and step.get("status") == "executed":
                nxt = next((t for t in starts[i + 1:] if t), None)
                stop = min(nxt, (end or start) + timedelta(seconds=grace)) if nxt else (end or start) + timedelta(seconds=TAIL)
                bound = dict(step, utc_end=stop.isoformat().replace("+00:00", "Z"))
                for det in dets:
                    hits = [h for h in ev.find_hits(det, bound, events, 0) if h[0] < stop]
                    if det.id not in expected:
                        # rasd evidence lets a step reach back a few seconds for a clock that runs behind; another rule's
                        # event from there is the stage before's, not this stage's
                        hits = [h for h in hits if ev.own(h[0], start)]
                    if hits:
                        took = max(0.0, (hits[0][0] - start).total_seconds())
                        (fired if det.id in expected else other).append(
                            {"detection": det.id, "events": len(hits), "seconds": round(took, 1), "first": hits[0][0].strftime("%H:%M:%S")})
                for corr in corrs:
                    if corr.id in counted:
                        _bound, crossed = ev.correlation_hits(corr, bound, events, 0)
                        if crossed:
                            fired.append({"detection": corr.id, "events": crossed[0]["event_count"], "seconds": round(max(
                                0.0, (crossed[0]["crossed_at"] - start).total_seconds()), 1), "first": crossed[0]["crossed_at"].strftime("%H:%M:%S")})
            stages.append(row)
        out.append({"campaign": steps[0]["campaign"], "part": part.label, "files": [_shown(p) for p in part.paths],
                    "note": notes.get(part.run, ""), "marker": steps[0].get("marker"), "host": steps[0].get("host"),
                    "user": steps[0].get("user"), "profile": profile, "events": len(events), "stages": stages})
    return sorted(out, key=lambda r: (r["campaign"], r["stages"][0]["utc_start"] or ""))


def lifecycle_runs(root: Path = LIFECYCLE_RUNS) -> list[dict]:
    """Each kept run of the per-run decoys: what was planted, every touch a watching detection fired on, and what the
    run's own console says of the removal."""
    import zipfile

    import evidence as ev
    import profiles
    from common import load_jsonl
    from decoy_lifecycle import read_manifest, touches
    out = []
    for folder in sorted(p for p in root.iterdir() if p.is_dir()) if root.is_dir() else []:
        doc = _yaml(folder / "run.yml")
        digest, _compared = ev.zip_digest(folder / doc["zip"])      # a zip that differs from its .sha256 is refused
        for name in doc.get("exports") or []:
            ev.zip_digest(folder / name)                             # the same sha256sum line, for an export
        with tempfile.TemporaryDirectory(prefix="rasd-life-") as tmp:
            with zipfile.ZipFile(folder / doc["zip"]) as z:
                for info in z.infolist():
                    target = Path(tmp) / info.filename.replace("\\", "/").split("/")[-1]
                    target.write_bytes(z.read(info))
            manifest = read_manifest(Path(tmp) / "manifest.json")
            logs = [Path(tmp) / "lab-export.jsonl", *(folder / w for w in doc.get("exports") or [])]
            events, _profile = profiles.apply([e for f in logs for e in load_jsonl(f)], None)
            console = (Path(tmp) / "console.txt").read_text(encoding="utf-8-sig", errors="replace") if (Path(tmp) / "console.txt").exists() else ""
        said = [" ".join(line.split()) for line in console.splitlines()
                if re.search(r"^(touch \d|run marker .*(planted|removed)|after cleanup|lifecycle run)", line.strip())]
        out.append({"folder": _shown(folder), "note": doc.get("note", ""), "manifest": manifest,
                    "zip": doc["zip"], "sha256": digest,
                    "touches": sorted(touches(manifest, events), key=lambda t: str(t["time"])), "console": said})
    return out


def render_proof(camps: list[dict], runs: list[dict], decoys: list[dict] | None = None) -> str:
    by_id = {c["id"]: c for c in camps}
    lines = ["# Attack proof", "",
             "Generated by `rasd campaign proof --write` from the kept lab runs in `purple/lab_runs/`; do not edit by hand. "
             "`rasd ci` reads the runs again with today's rules and fails when this page no longer says what they show.", "",
             "Each campaign below was run end to end on lab machines that exist only for this purpose, through "
             "`red/Invoke-RasdCampaign.ps1`: it refuses without `-LabConfirmed`, the lab guard checks the machine itself, "
             "every stage carries one run marker, and every cleanup is given that marker alone, last stage first. A stage "
             "is **raised** when the detection the campaign names fired on the events that stage left (bound to it the way "
             "`rasd evidence` binds them); a **gap** stage is one no rule in the library reads yet, and it is shown quiet "
             "only when nothing fired in its window. A stage the run recorded as a gap that a rule written since reads is shown "
             "with that rule, marked as written after the run: the verdict is today's rule on the run's own records. These "
             "are engine verdicts on the hosts' exported logs; whether a SIEM raised the alert is in each detection's "
             "`evidence.md`.", ""]
    if not runs:
        lines += ["No campaign has a kept lab run yet.", ""]
    else:
        lines += ["| Campaign | Run marker | Host | Stages executed | Raised | Quiet gaps | Not raised | Cleanup |",
                  "|---|---|---|---|---|---|---|---|"]
    for r in runs:
        ex = [s for s in r["stages"] if s["status"] == "executed"]
        raised = [s for s in ex if s["expected"] and all(d in {f["detection"] for f in s["fired"]} for d in s["expected"])]
        gaps = [s for s in ex if not s["expected"] and not s["other"]]
        missed = [s for s in ex if s["expected"] and s not in raised]
        clean = "verified" if all(s["cleanup"] == "verified" for s in ex) else ", ".join(sorted({str(s["cleanup"]) for s in ex}))
        name = by_id.get(r["campaign"], {}).get("name", r["campaign"])
        lines.append(f"| {name} | `{r['marker']}` | {r['host']} | {len(ex)} of {len(r['stages'])} | {len(raised)} | {len(gaps)} | "
                     f"{len(missed)} | {clean} |")
    labs = {r["part"].split("/")[0]: r["note"] for r in runs if r["note"]}
    for run, note in sorted(labs.items()):
        lines += ["", f"The lab, as `purple/lab_runs/{run}/run.yml` describes it: {md_note(note)}"]
    for r in runs:
        camp = by_id.get(r["campaign"], {})
        gap_text = {s["id"]: s.get("gap") for s in camp.get("stages", [])}
        note_text = {s["id"]: s.get("note") for s in camp.get("stages", [])}
        lines += ["", f"## {camp.get('name', r['campaign'])}", "",
                  f"Run marker `{r['marker']}` on {r['host']} as `{r['user']}`, {r['stages'][0]['utc_start'][:10]}; "
                  f"{r['events']} exported events (profile {r['profile']}). Kept as `{r['part']}`: "
                  + ", ".join(f"`{f}`" for f in r["files"]) + ".", "",
                  "| # | Stage | ATT&CK | Started (UTC) | What fired | Cleanup |", "|---|---|---|---|---|---|"]
        for n, s in enumerate(r["stages"], 1):
            if s["status"] != "executed":
                what = f"not run: {_why(s)}"
            else:
                got = [f"`{f['detection']}` ({f['events']} event(s), {f['seconds']}s"
                       + _since(f["detection"], s, ", ") + ")" for f in s["fired"]]
                miss = [f"`{d}` did not fire" + _since(d, s, " (", ")") for d in s["expected"]
                        if d not in {f['detection'] for f in s['fired']}]
                other = [f"also `{f['detection']}`" for f in s["other"]]
                what = "; ".join(got + miss + other) or "nothing (gap)"
            lines.append(f"| {n} | {_cell(s['name'])} | {s['technique']} | {(s['utc_start'] or '')[11:19]} | {what} | {s['cleanup']} |")
        quiet = [s for s in r["stages"] if s["status"] == "executed" and not s["expected"]]
        if quiet:
            lines += ["", "Gaps, as the run left them:", ""]
            for s in quiet:
                why = gap_text.get(s["stage"]) or "no rule in the library reads this stage"
                state = "nothing fired in its window" if not s["other"] else "fired: " + ", ".join(f["detection"] for f in s["other"])
                lines.append(f"- **{s['technique']} {s['name']}**: {state}. {why}")
        unraised = [s for s in r["stages"] if s["status"] != "executed"
                    or [d for d in s["expected"] if d not in {f["detection"] for f in s["fired"]}]]
        if unraised:
            lines += ["", "Not raised, and why:", ""]
            for s in unraised:
                if s["status"] != "executed":
                    lines.append(f"- **{s['technique']} {s['name']}**: not run. {_why(s)}"
                                 + (f" {note_text[s['stage']]}" if note_text.get(s["stage"]) else ""))
                    continue
                if s.get("unrecorded"):
                    lines.append(f"- **{s['technique']} {s['name']}**: ran as `{_cell(s.get('user') or r['user'])}`, and the run's "
                                 "exports hold no record of the log source " + ", ".join(
                                     f"`{d}` reads" + _since(d, s, " (", ")")
                                     for d in s["unrecorded"]) + ": the rule had nothing to fire on, which says nothing of the rule.")
                    continue
                missing = [d for d in s["expected"] if d not in {f["detection"] for f in s["fired"]}]
                if all(_since(d, s, "x") for d in missing):
                    lines.append(f"- **{s['technique']} {s['name']}**: ran as `{_cell(s.get('user') or r['user'])}`, and "
                                 + ", ".join(f"`{d}`" + _since(d, s, " (", ")") for d in missing)
                                 + " fired on none of the events bound to it: the stage, as this run performed it, was not "
                                 "written for that rule, so its quiet here says nothing of the rule.")
                    continue
                lines.append(f"- **{s['technique']} {s['name']}**: ran as `{_cell(s.get('user') or r['user'])}`, and the expected "
                             "rule fired on none of the events bound to it. "
                             + (note_text.get(s["stage"]) or "No note on this stage: read the step's events with `rasd evidence --run`."))
    for d in decoys or []:
        m = d["manifest"]
        lines += ["", "## Per-run decoys, planted, touched and removed", "",
                  f"Run marker `{m['marker']}` on {m.get('host')}, planted {m.get('created')} by "
                  "`deceive/Invoke-RasdDecoyLifecycle.ps1 -Action Create` through `red/lab/Invoke-RasdDecoyLifecycleRun.ps1`; "
                  f"kept in `{d['folder']}` (`{d['zip']}`, SHA-256 `{d['sha256']}`).", "",
                  "| Planted object | Kind | Watched by |", "|---|---|---|"]
        for o in m.get("objects") or []:
            lines.append(f"| `{_cell(o.get('path') or o.get('target'))}` | {o['kind']} | `{o.get('detection', '')}` |")
        lines += ["", "What the watching detections fired on, from the host's and the beacon server's logs:", "",
                  "| Time (UTC) | Detection | Object | From |", "|---|---|---|---|"]
        lines += [f"| {t['time']} | `{t['detection']}` | `{_cell(t['object'])}` | {t['source'] or '-'} |" for t in d["touches"]] or ["| - | nothing | - | - |"]
        if d["console"]:
            lines += ["", "The run's own console:", ""] + [f"- {_cell(c)}" for c in d["console"]]
        if d["note"]:
            lines += ["", f"The lab: {md_note(d['note'])}"]
    return "\n".join(lines) + "\n"


def _shown(path: Path) -> str:
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.as_posix()


def _why(stage: dict) -> str:
    """What a stage that did not run recorded, without PowerShell's position lines (At <script>:1 char:1 + ... + ~~)."""
    text = " ".join(str(stage.get("error") or stage.get("status") or "").split())
    text = re.sub(r"^At \S+:\d+ char:\d+ (\+ .*? \+ ~+ )?", "", text)
    return _cell(text[:200])


def md_note(text: str) -> str:
    return " ".join(str(text).split())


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
        if s.get("as_user"):
            print(f"     runs as: {AS_USERS[s['as_user']]}, removed by the marker when the step ends")
        if s.get("note"):
            print(f"     note: {s['note']}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", nargs="?", choices=["list", "show", "proof"], default="list")
    ap.add_argument("name", nargs="?")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    camps, errs = build()
    if args.action == "proof":
        body = render_proof(camps, live_runs(), lifecycle_runs())
        if args.check:
            ok = PROOF.exists() and PROOF.read_text(encoding="utf-8") == body
            print(("" if ok else f"{RED}[STALE]{RESET} ") + f"{PROOF.relative_to(ROOT).as_posix()}"
                  + ("" if ok else " (run: rasd campaign proof --write)"))
            return 0 if ok else 1
        if args.write:
            PROOF.write_text(body, encoding="utf-8", newline="\n")
            print(f"wrote {PROOF.relative_to(ROOT).as_posix()}")
            return 0
        print(body)
        return 0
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
        raised = sum(1 for s in c["stages"] if s["fired"] or s["correlations"])
        print(f"{c['id']:<11} {len(c['stages'])} stages, {raised} raised, "
              f"{sum(1 for s in c['stages'] if s['gap'])} gap(s)  {DIM}{c['name']}{RESET}")
    for e in errs:
        print(f"{RED}[FAIL]{RESET} {e}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())

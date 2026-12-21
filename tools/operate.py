#!/usr/bin/env python3
"""
operate.py - the operational layer: one readiness record per detection, and the gaps, report and export built on it.

  rasd readiness       per detection: Strength, Evasion Resistance, DFIR Readiness and Public Evidence scores, the
                       telemetry it needs, and a deployment recommendation; this is the record decisions are read from
  rasd gap-analysis    every open gap in one list, worst first: techniques not covered, campaign stages no rule
                       reads, rewritings that slip past, quiet public recordings to review, readiness blockers
  rasd report          the whole state in one document: readiness, coverage, campaigns and gaps
  rasd export          readiness, gaps or the report written as clean Markdown or JSON to a file

Scores (each computed elsewhere, read here)
  Strength             from detect/strength.json (rasd certify audit strength): 60 x the share of the behaviour
                       spec's variants the rule catches, 20 x its mutation tests (up to 10), 20 x the depth of its
                       true positives and true negatives (the smaller, up to 10)
  Evasion Resistance   detect/evasion/resistance.json (rasd fuzz resistance)
  DFIR Readiness       the best playbook section for it (rasd playbook)
  Public Evidence      datasets/scores.json (rasd datasets score); none for a decoy, which no public file holds
  Query forms          detect/parity.json (rasd parity --write): the SIEM forms whose verdicts equal the rule's on its
                       corpus; a deployed query that diverges keeps a detection from Production Candidate

Safety and evidence links
  Every detection's offensive tests are read with the scripts their steps run: a test whose script lacks the typed
  acknowledgement, the lab guard or the run marker is a blocker, so is a step of the impact tactic whose script does
  not refuse a hosted runner (the isolated lab only), and so is a detection no offensive test reaches.
  Only a kept lab run (rasd evidence) can make a detection more than Lab Only: the Verified rule, unchanged.

Deployment recommendation
  Production Candidate  fired in a kept lab run, Strength >= 70, Resistance >= 90, DFIR >= 80, no false positive in
                        public data, and a Public Evidence Score >= 60 unless the detection is environment-specific
  Staging               fired in a kept lab run, and short of one of those bars (each named)
  Lab Only              no kept lab run has fired it

Usage
  rasd readiness [--json] [--write | --check]
  rasd gap-analysis [--json]
  rasd report [--json]
  rasd export readiness|gaps|report --format md|json --out FILE
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DETECTIONS, DIM, GREEN, RED, RESET, ROOT, YELLOW, write_output
from score import evidence_front

CORRELATIONS = ROOT / "detect" / "correlations"
OUT_JSON, OUT_MD = ROOT / "status" / "readiness.json", ROOT / "docs" / "READINESS.md"
BARS = {"strength": 70, "resistance": 90, "dfir": 80, "public": 60}


def _json(p: Path):
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def strength_score(row: dict | None) -> int | None:
    if not row or not row.get("variants"):
        return None
    caught = max(row["variants"] - row.get("gaps", 0), 0) / row["variants"]
    return round(60 * caught + 20 * min(row.get("mutations", 0), 10) / 10
                 + 20 * min(row.get("true_positives", 0), row.get("true_negatives", 0), 10) / 10)


def telemetry(folder: Path) -> dict:
    c = yaml.safe_load((folder / "contract.yml").read_text(encoding="utf-8")) or {}
    dc = c.get("data_contract") or {}
    return {"log_source": dc.get("required_logsource") or {}, "events": list(dc.get("required_events") or []),
            "fields": list(dc.get("required_fields") or []), "risks": sorted((dc.get("telemetry_risk") or {}).keys())}


def readiness() -> list[dict]:
    import playbook
    strength = _json(ROOT / "detect" / "strength.json").get("rules", {})
    resist = _json(ROOT / "detect" / "evasion" / "resistance.json")
    public = {r["detection"]: r for r in _json(ROOT / "datasets" / "scores.json").get("detections", [])}
    parity = _json(ROOT / "detect" / "parity.json").get("detections", {})
    offensive = red_tests()
    dfir: dict[str, int] = {}
    for r in playbook.build()[0]:
        dfir[r["detection"]] = max(dfir.get(r["detection"], 0), r["readiness"])
    rows = []
    for base, kind in ((DETECTIONS, "detection"), (CORRELATIONS, "correlation")):
        for folder in sorted(p for p in base.iterdir() if p.is_dir()):
            det = folder.name
            lab = evidence_front(folder)
            pub = public.get(det, {})
            scores = {"strength": strength_score(strength.get(det)), "resistance": (resist.get(det) or {}).get("score"),
                      "dfir": dfir.get(det), "public": pub.get("score")}
            fired = bool(lab and lab.get("result") == "fired")
            short = []
            # a resistance record with no score: no rewriting reaches the fields the rule reads, so the bar does not apply
            na = ["resistance"] if det in resist and resist[det].get("score") is None else []
            for k, bar in BARS.items():
                v = scores[k]
                if v is None and k in na:
                    continue
                if v is None:
                    if k == "public" and det in public:
                        continue                                  # environment-specific: no public file can hold it
                    if k in ("strength", "resistance") and kind == "correlation":
                        continue                                  # a correlation's base rule is scored through its own tests
                    short.append(f"no {k} score")
                elif v < bar:
                    short.append(f"{k} {v} < {bar}")
            if pub.get("false_positives"):
                short.append(f"{pub['false_positives']} false positive(s) in public data")
            tests = offensive.get(det, [])
            if not tests:
                short.append("no offensive test reaches it")
            for t in tests:
                if t["unfenced"]:
                    short.append(f"red test {t['test']} is not fenced (-LabConfirmed, lab guard, run marker, and the isolated "
                                 f"lab for an impact step): {', '.join(t['unfenced'])}")
            siems = query_forms(parity.get(det)) if kind == "detection" else None
            if kind == "detection" and siems is None:
                short.append("no parity record (rasd parity --write)")
            elif siems and siems["diverging"]:
                short.append("deployed query diverges from the rule: " + ", ".join(siems["diverging"]))
            rec = "Lab Only" if not fired else "Production Candidate" if not short else "Staging"
            rows.append({"detection": det, "kind": kind, **scores, "not_applicable": na, "lab": (lab or {}).get("result", "none"),
                         "recommendation": rec, "short_of": short if fired else ["no kept lab run has fired it", *short],
                         "query_forms": siems, "red_tests": [t["test"] for t in tests], "telemetry": telemetry(folder)})
    return rows


FORMS = {"spl": "SPL", "kql": "KQL", "mde": "Defender", "eql": "EQL", "eql_ecs": "EQL-ECS"}
FENCE = {".ps1": ("Refusing to run without -LabConfirmed.", "Assert-RasdLab", "^rasd_[0-9a-f]{8}$"),
         ".sh": ("Refusing to run without --lab-confirmed.", "rasd_assert_lab", "^rasd_[0-9a-f]{8}$"),
         ".py": ("rasd_web.base_parser", "rasd_web.check_args(args)")}


def red_tests() -> dict[str, list[dict]]:
    """For each detection, the offensive tests that must trigger it, with the scripts each step runs and whether every
    one of them carries the three fences: the typed acknowledgement, the lab guard and the run marker; a step of the
    impact tactic (isolated_lab_only) carries a fourth, the refusal of a hosted runner."""
    import red
    out: dict[str, list[dict]] = {}
    for t in red.load_tests():
        if "_yaml_error" in t:
            continue
        open_ = []
        for step in t.get("steps") or []:
            path = t["_folder"] / step["script"]
            text = path.read_text(encoding="utf-8") if path.exists() else ""
            fences = FENCE.get(path.suffix, ("never",)) + ((red.ISOLATED_FENCE.get(path.suffix, "never"),)
                                                           if step.get("isolated_lab_only") else ())
            if not text or not all(x in text for x in fences):
                open_.append(step["script"])
        for det in red.covers(t):
            out.setdefault(det, []).append({"test": t["id"], "unfenced": open_})
    return out


def query_forms(rec: dict | None) -> dict | None:
    """From the parity record: the SIEM forms whose verdicts equal the rule's on its whole corpus, the ones that
    diverge, and the ones with no form (each with its reason)."""
    if not rec:
        return None
    out: dict = {"identical": [], "diverging": [], "none": {}, "events": rec.get("events")}
    for key, label in FORMS.items():
        v = rec.get(key)
        if not v:
            continue
        if "not_translatable" in v:
            out["none"][label] = v["not_translatable"]
        elif v.get("divergent"):
            out["diverging"].append(label)
        else:
            out["identical"].append(label)
    return out


def gaps(rows: list[dict] | None = None) -> list[dict]:
    import campaign
    import coverage_matrix
    rows = rows or readiness()
    out = []
    for r in coverage_matrix.build():
        if r["status"] in ("Gap", "Blocked"):
            out.append({"kind": "technique", "what": f"{r['technique']} {r['name']}", "weight": r["priority"],
                        "status": r["status"], "next": r["next"]})
    for c in campaign.build()[0]:
        for s in c["stages"]:
            if s["gap"]:
                out.append({"kind": "campaign stage", "what": f"{c['id']}/{s['id']} ({s['technique']})", "weight": 60,
                            "status": "quiet", "next": s["gap"]})
    for det, rec in _json(ROOT / "detect" / "evasion" / "resistance.json").items():
        for m in rec["misses"]:
            out.append({"kind": "evasion", "what": f"{det} {m}", "weight": 50, "status": "slips past",
                        "next": "rasd fuzz resistance --filter " + det.split("_")[0] + " -v"})
    for f in _json(ROOT / "datasets" / "scores.json").get("false_negatives", []):
        if f["review"]:
            out.append({"kind": "public recording", "what": f"{f['detection']} on {f['dataset']}", "weight": 30,
                        "status": f"computed {f['cause']}, catalog {f['catalog']}", "next": "read the file and correct the catalog note or the rule"})
    for r in rows:
        if r["recommendation"] != "Production Candidate":
            out.append({"kind": "readiness", "what": r["detection"], "weight": 40 if r["recommendation"] == "Staging" else 55,
                        "status": r["recommendation"], "next": "; ".join(r["short_of"])})
    return sorted(out, key=lambda g: (-g["weight"], g["kind"], g["what"]))


def readiness_md(rows: list[dict]) -> str:
    tally = {k: sum(1 for r in rows if r["recommendation"] == k) for k in ("Production Candidate", "Staging", "Lab Only")}
    out = ["# Operational readiness", "",
           "Generated by `rasd readiness --write`; do not edit by hand. How each score and the recommendation are "
           "computed is in `tools/operate.py`. This is a lab and pilot record, not a production deployment record.", "",
           ", ".join(f"**{v} {k}**" for k, v in tally.items()) + f" of {len(rows)} detections and correlations.", "",
           "| Detection | Strength | Resistance | DFIR | Public | Lab run | Query forms identical to the rule | Recommendation | Short of |",
           "|---|---:|---:|---:|---:|---|---|---|---|"]
    def cell(v, na=False):
        return "n/a" if na else "-" if v is None else str(v)
    for r in rows:
        q = r.get("query_forms")
        forms = "-" if not q else ", ".join(q["identical"]) + (f" (none: {', '.join(q['none'])})" if q["none"] else "")
        out.append(f"| {r['detection']} | {cell(r['strength'])} | {cell(r['resistance'], 'resistance' in r.get('not_applicable', []))} | {cell(r['dfir'])} | "
                   f"{cell(r['public'])} | {r['lab']} | {forms} | **{r['recommendation']}** | {'; '.join(r['short_of']) or '-'} |")
    out += ["", "## Telemetry requirements", "", "| Detection | Log source | Events | Fields the rule reads | Risks |", "|---|---|---|---|---|"]
    for r in rows:
        t = r["telemetry"]
        ls = "/".join(str(v) for v in t["log_source"].values())
        out.append(f"| {r['detection']} | {ls} | {'; '.join(t['events'])} | {', '.join(t['fields'])} | {', '.join(t['risks'])} |")
    return "\n".join(out) + "\n"


def gaps_md(gs: list[dict]) -> str:
    out = ["# Gap analysis", "", f"{len(gs)} open gaps, worst first.", "", "| Weight | Kind | What | Status | Next step |", "|---:|---|---|---|---|"]
    out += [f"| {g['weight']} | {g['kind']} | {g['what']} | {g['status']} | {g['next'].replace('|', '/')} |" for g in gs]
    return "\n".join(out) + "\n"


def report_doc() -> dict:
    import campaign
    import coverage_matrix
    rows = readiness()
    matrix = coverage_matrix.build()
    camps = campaign.build()[0]
    return {"readiness": rows, "coverage": {s: sum(1 for r in matrix if r["status"] == s) for s in ("Verified", "Partial", "Blocked", "Gap")},
            "campaigns": [{"id": c["id"], "stages": len(c["stages"]), "raised": sum(1 for s in c["stages"] if s["fired"]),
                           "gaps": sum(1 for s in c["stages"] if s["gap"])} for c in camps],
            "gaps": gaps(rows)}


def report_md(doc: dict) -> str:
    rows = doc["readiness"]
    out = ["# RASD report", "", "A lab and pilot record built from the repository's own evidence; not a production attestation.", "",
           "## Coverage", "", ", ".join(f"{v} {k}" for k, v in doc["coverage"].items()) + " techniques (`rasd coverage matrix`).", "",
           "## Campaigns", "", "| Campaign | Stages | Raised | Gaps |", "|---|---:|---:|---:|"]
    out += [f"| {c['id']} | {c['stages']} | {c['raised']} | {c['gaps']} |" for c in doc["campaigns"]]
    table = [line for line in readiness_md(rows).splitlines()[2:] if not line.startswith("Generated by")]
    out += ["", "## Readiness", *table, "", gaps_md(doc["gaps"]).replace("# Gap analysis", "## Gaps")]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["readiness", "gap-analysis", "report", "export"])
    ap.add_argument("what", nargs="?", choices=["readiness", "gaps", "report"])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    if args.action == "export":
        if not args.what or not args.out:
            ap.error("export needs what to export (readiness, gaps or report) and --out FILE")
        if args.what == "readiness":
            rows = readiness()
            text = json.dumps(rows, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else readiness_md(rows)
        elif args.what == "gaps":
            gs = gaps()
            text = json.dumps(gs, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else gaps_md(gs)
        else:
            doc = report_doc()
            text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else report_md(doc)
        print(f"wrote {write_output(args.out, text)}")
        return 0
    if args.action == "readiness":
        rows = readiness()
        if args.write or args.check:
            files = {OUT_JSON: json.dumps(rows, indent=2, ensure_ascii=False) + "\n", OUT_MD: readiness_md(rows)}
            stale = [p for p, b in files.items() if not p.exists() or p.read_text(encoding="utf-8") != b]
            if args.check:
                for p in stale:
                    print(f"{RED}[STALE]{RESET} {p.relative_to(ROOT).as_posix()} (run: rasd readiness --write)")
                return 1 if stale else 0
            for p, b in files.items():
                p.write_text(b, encoding="utf-8", newline="\n")
            print(f"wrote {OUT_JSON.relative_to(ROOT).as_posix()} and {OUT_MD.relative_to(ROOT).as_posix()}")
            return 0
        if args.json:
            print(json.dumps(rows, indent=2, ensure_ascii=False))
            return 0
        col = {"Production Candidate": GREEN, "Staging": YELLOW, "Lab Only": RED}
        for r in rows:
            sc = "  ".join(f"{k[:4]} {'-' if r[k] is None else r[k]:>3}" for k in ("strength", "resistance", "dfir", "public"))
            print(f"{col[r['recommendation']]}{r['recommendation']:<21}{RESET} {r['detection']:<46} {DIM}{sc}{RESET}")
        return 0
    if args.action == "gap-analysis":
        gs = gaps()
        if args.json:
            print(json.dumps(gs, indent=2, ensure_ascii=False))
            return 0
        for g in gs:
            print(f"{g['weight']:>3} {g['kind']:<17} {g['what'][:70]:<70} {DIM}{g['status']}{RESET}")
        print(f"\n{BOLD}{len(gs)} open gaps{RESET}")
        return 0
    doc = report_doc()
    print(json.dumps(doc, indent=2, ensure_ascii=False) if args.json else report_md(doc))
    return 0


if __name__ == "__main__":
    sys.exit(main())

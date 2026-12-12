#!/usr/bin/env python3
"""
public_score.py - the Public Evidence Score of every detection, and why each public recording it stays quiet on is quiet.

Public data is data RASD did not write: OTRF Security-Datasets (Mordor), Splunk Attack Data and EVTX-ATTACK-SAMPLES,
pinned by commit and hash in datasets/catalog.yml and replayed by `rasd datasets run` into datasets/results.json.
This tool reads those results and each detection's public_evidence.md and computes:

  Public Evidence Score (0-100)
     40 x recall on the recordings of its behaviour (halved when the rule was changed after those files were
        replayed: in-sample, that recall confirms a change, it does not test one)
   + 30 x recall on the held-out files, labelled before their first replay (0 when there are none)
   + 20 when no alert fell outside the recorded attacks
   + 10 x the number of independent sources it fired on, up to three
  A decoy's detection has no public recording by design (its decoy exists only in the environment that plants
  it): it gets no score, "environment-specific", and its lab evidence stands alone.

  False negatives, with their cause computed from the replay itself:
     no telemetry   the file holds no event of the log source the rule reads
     rule logic     events of that log source reached the rule and it did not match
  beside the cause the catalog writes down (telemetry / scope / blind-spot / gap / negative). Where the two
  disagree (the catalog says telemetry and events of the rule's source did reach it, or it names the rule's scope or
  a blind spot and no event of that source was in the file) the row is marked for review; a gap agrees with either.

  Lab against public: each detection's kept lab run (fired or not) beside its public recall.

Usage
  rasd datasets score                 # the score per detection
  rasd datasets score --why           # every false negative with its computed and written cause
  rasd datasets score --write         # datasets/SCORES.md and datasets/scores.json
  rasd datasets score --check         # CI: both files are current
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DETECTIONS, DIM, GREEN, RED, RESET, ROOT, YELLOW
from convert import logsource_key
from score import evidence_front

DATASETS = ROOT / "datasets"
CORRELATIONS = ROOT / "detect" / "correlations"
OUT_MD, OUT_JSON = DATASETS / "SCORES.md", DATASETS / "scores.json"
NO_TELEMETRY_KINDS = {"telemetry", "gap"}     # a gap names a rule RASD lacks, which may read another source
LOGIC_KINDS = {"scope", "blind-spot", "negative", "gap"}


def _front(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    return yaml.safe_load(text[4:text.index("\n---\n", 4)]) or {}


def folders() -> dict[str, tuple[Path, dict]]:
    out = {}
    for base, rule_file in ((DETECTIONS, "rule.yml"), (CORRELATIONS, "base.yml")):
        for f in sorted(p for p in base.iterdir() if p.is_dir()):
            out[f.name] = (f, yaml.safe_load((f / rule_file).read_text(encoding="utf-8")))
    return out


def build() -> dict:
    catalog = yaml.safe_load((DATASETS / "catalog.yml").read_text(encoding="utf-8"))
    results = json.loads((DATASETS / "results.json").read_text(encoding="utf-8"))["datasets"]
    sources = {e["id"]: e["source"] for e in catalog["datasets"]}
    dets = folders()
    fired_sources: dict[str, set[str]] = {}
    for ds_id, r in results.items():
        for det in list(r.get("alerts") or {}) + list(r.get("correlations") or {}):
            fired_sources.setdefault(det, set()).add(sources.get(ds_id, "?"))
    fns = []
    for e in catalog["datasets"]:
        r = results.get(e["id"]) or {}
        for det, q in (e.get("quiet") or {}).items():
            if det not in dets:
                continue
            key = logsource_key(dets[det][1])
            routed = int((r.get("routed") or {}).get(key, 0))
            cause = "rule logic" if routed else "no telemetry"
            written = q.get("kind")
            review = written not in (NO_TELEMETRY_KINDS if cause == "no telemetry" else LOGIC_KINDS)
            fns.append({"detection": det, "dataset": e["id"], "source": e["source"], "log_source": key, "routed": routed,
                        "cause": cause, "catalog": written, "reason": " ".join(str(q.get("reason", "")).split()),
                        "review": review, "read": bool(r)})
    sigmahq_file = DATASETS / "sigmahq" / "results.json"
    sigmahq = json.loads(sigmahq_file.read_text(encoding="utf-8")).get("detections", {}) if sigmahq_file.exists() else {}
    rows = []
    for det, (folder, _rule) in dets.items():
        pe = _front(folder / "public_evidence.md") if (folder / "public_evidence.md").exists() else {}
        lab = evidence_front(folder)
        rec, fired = int(pe.get("recordings", 0)), int(pe.get("fired_on", 0))
        hx, hf = int(pe.get("holdout_expected", 0)), int(pe.get("holdout_fired_on", 0))
        if rec == 0 and hx == 0:
            score, recall = None, None
        else:
            recall = fired / rec if rec else 0.0
            part = 40 * recall * (0.5 if pe.get("in_sample") else 1)
            score = round(part + (30 * hf / hx if hx else 0) + (20 if int(pe.get("false_positives", 0)) == 0 else 0)
                          + 10 * min(len(fired_sources.get(det, set())), 3) / 3)
        sh = sigmahq.get(det)
        rows.append({"detection": det, "score": score, "recordings": rec, "fired_on": fired, "in_sample": bool(pe.get("in_sample")),
                     "sigmahq": None if not sh or not sh["samples"] else {"fired": sh["fired"], "samples": sh["samples"]},
                     "holdout": f"{hf}/{hx}" if hx else "-", "false_positives": int(pe.get("false_positives", 0)),
                     "sources": sorted(fired_sources.get(det, set())), "recall": None if recall is None else round(recall, 3),
                     "lab": (lab or {}).get("result", "none"),
                     "false_negatives": sum(1 for f in fns if f["detection"] == det)})
    return {"detections": rows, "false_negatives": fns}


def markdown(doc: dict) -> str:
    rows, fns = doc["detections"], doc["false_negatives"]
    scored = [r for r in rows if r["score"] is not None]
    out = ["# Public Evidence Score", "",
           "Generated by `rasd datasets score --write` from `datasets/results.json`, `datasets/catalog.yml` and each "
           "detection's `public_evidence.md`; how the score is computed is in `tools/public_score.py`. Public data is "
           "data RASD did not write; a score here is what the rules did on it, not what a lab proved.", "",
           f"{len(scored)} detections scored, {len(rows) - len(scored)} environment-specific (decoys: no public "
           f"recording can hold them). {len(fns)} quiet recordings, {sum(1 for f in fns if f['review'])} whose computed "
           "cause differs from the catalog's note.", "",
           "*SigmaHQ samples*: the regression samples of SigmaHQ's rules for the detection's technique that it fired on "
           "(`datasets/sigmahq`, `rasd datasets sigmahq`), outside the score.", "",
           "| Detection | Score | Recall (recordings) | Held-out | False positives | Sources fired | SigmaHQ samples | Lab run | Quiet on |",
           "|---|---:|---|---|---:|---|---|---|---:|"]
    for r in sorted(rows, key=lambda r: (r["score"] is None, -(r["score"] or 0), r["detection"])):
        recall = "-" if r["recall"] is None else f"{r['fired_on']}/{r['recordings']}" + (" (in-sample)" if r["in_sample"] else "")
        out.append(f"| {r['detection']} | {'environment-specific' if r['score'] is None else r['score']} | {recall} | "
                   f"{r['holdout']} | {r['false_positives']} | {', '.join(r['sources']) or '-'} | "
                   + (f"{r['sigmahq']['fired']}/{r['sigmahq']['samples']}" if r.get("sigmahq") else "-")
                   + f" | {r['lab']} | {r['false_negatives']} |")
    out += ["", "## False negatives and their cause", "",
            "*Computed*: whether any event of the rule's log source reached it in that file. *Catalog*: the cause written "
            "down when the file was added. **review** marks a disagreement.", "",
            "| Detection | Dataset | Log source | Events of it | Computed | Catalog | |", "|---|---|---|---:|---|---|---|"]
    for f in sorted(fns, key=lambda f: (not f["review"], f["detection"], f["dataset"])):
        out.append(f"| {f['detection']} | {f['dataset']} | {f['log_source']} | {f['routed']} | {f['cause']} | "
                   f"{f['catalog']} | {'**review**' if f['review'] else ''} |")
    return "\n".join(out) + "\n"


def files(doc: dict) -> dict[Path, str]:
    return {OUT_MD: markdown(doc), OUT_JSON: json.dumps(doc, indent=1, ensure_ascii=False) + "\n"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--why", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    doc = build()
    if args.write or args.check:
        stale = [p for p, body in files(doc).items() if not p.exists() or p.read_text(encoding="utf-8") != body]
        if args.check:
            for p in stale:
                print(f"{RED}[STALE]{RESET} {p.relative_to(ROOT).as_posix()} (run: rasd datasets score --write)")
            return 1 if stale else 0
        for p, body in files(doc).items():
            p.write_text(body, encoding="utf-8", newline="\n")
        print(f"wrote {OUT_MD.relative_to(ROOT).as_posix()} and {OUT_JSON.relative_to(ROOT).as_posix()}")
        return 0
    if args.json:
        print(json.dumps(doc, indent=1, ensure_ascii=False))
        return 0
    if args.why:
        for f in doc["false_negatives"]:
            print(f"{RED + 'review ' + RESET if f['review'] else '       '}{f['detection']:<44} {f['cause']:<13} "
                  f"{DIM}catalog: {f['catalog']}{RESET}  {f['dataset']}")
        return 0
    for r in doc["detections"]:
        s = r["score"]
        col = DIM if s is None else GREEN if s >= 70 else YELLOW if s >= 40 else RED
        print(f"{col}{'  -' if s is None else f'{s:>3}'}{RESET} {r['detection']:<46} "
              + ("environment-specific" if s is None else f"{r['fired_on']}/{r['recordings']} recordings, held-out {r['holdout']}, lab {r['lab']}"))
    n = sum(1 for f in doc["false_negatives"] if f["review"])
    print(f"\n{BOLD}{len(doc['false_negatives'])} false negatives, {n} to review (rasd datasets score --why){RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

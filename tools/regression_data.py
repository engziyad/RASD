#!/usr/bin/env python3
"""
regression_data.py - SigmaHQ's regression samples through RASD: `rasd datasets sigmahq`.

SigmaHQ keeps, for each tested rule, an event sample its contributors recorded (regression_data/, an EVTX file and its
JSON export). It is attack telemetry RASD did not write, recorded for somebody else's rule. This replays the samples
of every SigmaHQ rule whose ATT&CK technique a RASD detection carries through every RASD detection, and records what
fired on each and, where the detection of the sample's technique stayed quiet, why:

  --refresh REPO   read a checkout of SigmaHQ/sigma (regression_data/ and rules/ checked out): pin its commit and
                   select the samples, the JSON export (<rule id>.json) of each tested rule tagged with a technique a
                   RASD detection carries (under its ATT&CK v18 name too); keep each file's path, size and SHA-256 with
                   its rule's title, id and techniques (datasets/sigmahq/catalog.json)
  run REPO         replay every sample: check its hash, read its events, route each to its log source and run every
                   detection on the events of its own log source; per sample the detections that fired, and for the
                   detection of the sample's technique that stayed quiet the computed cause: no event of its log
                   source, or events that reached the rule and did not match. --write keeps datasets/sigmahq/
                   results.json and README.md
  --check          CI, offline: the results were produced by the rules, the catalog and the reader in the repository
  (default)        the report: per detection, the samples of its technique, how many it fired on, and each quiet one

Nothing of a sample is copied into the repository: the results hold counts, hashes and the names RASD gives. A
sample is a positive for its SigmaHQ rule, not a statement that every rule of the same technique must fire on it:
a quiet detection with "did not match" is a behaviour of the technique the RASD rule does not read, to be weighed,
not a defect by itself.

Usage
  git clone --filter=blob:none --sparse https://github.com/SigmaHQ/sigma /tmp/sigma
  git -C /tmp/sigma sparse-checkout set regression_data rules
  rasd datasets sigmahq --refresh /tmp/sigma
  rasd datasets sigmahq run /tmp/sigma --write
  rasd datasets sigmahq
  rasd datasets sigmahq --check
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DIM, GREEN, RED, RESET, ROOT, YELLOW, legacy_technique, load_detections, write_output
from convert import logsource_key
from replay import route
from sigma_engine import SigmaError, matches

HERE = ROOT / "datasets" / "sigmahq"
CATALOG, RESULTS, README = HERE / "catalog.json", HERE / "results.json", HERE / "README.md"
READER = 1
REPO_URL = "https://github.com/SigmaHQ/sigma"
TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)


class SampleError(Exception):
    pass


GIT = shutil.which("git") or "git"


def git(repo: Path, *args: str, binary: bool = False) -> Any:
    out = subprocess.run([GIT, "-C", str(repo), *args], capture_output=True, check=True)
    return out.stdout if binary else out.stdout.decode("utf-8")


def detection_techniques() -> dict[str, set[str]]:
    """Each RASD technique (and its ATT&CK v18 name) -> the detections that carry it."""
    out: dict[str, set[str]] = {}
    for det in load_detections():
        for tech in {det.technique, legacy_technique(det.technique) or det.technique}:
            out.setdefault(tech.upper(), set()).add(det.id)
    return out


def refresh(repo: Path) -> dict:
    commit = git(repo, "rev-parse", "HEAD").strip()
    names = git(repo, "ls-tree", "-r", "--name-only", "HEAD").splitlines()
    wanted = detection_techniques()
    samples = []
    for info in sorted(n for n in names if n.startswith("regression_data/rules/") and n.endswith("/info.yml")):
        doc = yaml.safe_load(git(repo, "show", f"HEAD:{info}")) or {}
        for meta in doc.get("rule_metadata") or []:
            rule_path = "rules/" + info[len("regression_data/rules/"):-len("/info.yml")] + ".yml"
            if rule_path not in names:
                continue
            rule = yaml.safe_load(git(repo, "show", f"HEAD:{rule_path}")) or {}
            techs = sorted({m.group(1).upper() for t in rule.get("tags") or [] if (m := TAG.match(str(t)))})
            if not any(t in wanted for t in techs):
                continue
            sample = info[:-len("info.yml")] + f"{meta.get('id')}.json"      # the JSON export beside the EVTX, named by the rule id
            if sample not in names:
                continue
            counts = [t.get("match_count") for t in doc.get("regression_tests_info") or [] if t.get("match_count") is not None]
            blob = git(repo, "show", f"HEAD:{sample}", binary=True)
            samples.append({"path": sample, "sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob),
                            "sigma_rule": rule.get("title"), "sigma_id": meta.get("id"), "rule_path": rule_path,
                            "techniques": techs, "match_count": counts[0] if counts else None,
                            "logsource": rule.get("logsource") or {}})
    return {"source": {"repo": REPO_URL, "commit": commit, "license": "SigmaHQ: the rules under the Detection Rule License "
                       "1.1; the samples carry no license of their own, so no value of theirs is copied here",
                       "url": "https://raw.githubusercontent.com/SigmaHQ/sigma/{commit}/{path}"},
            "selection": "the JSON sample of every tested SigmaHQ rule tagged with a technique a RASD detection carries",
            "samples": samples}


def flatten(obj: Any) -> dict | None:
    """One record of an EVTX export (`{"Event": {"System": ..., "EventData": ...}}`) as RASD's own field names."""
    if not isinstance(obj, dict):
        return None
    e = obj.get("Event")
    if not isinstance(e, dict):
        return obj if ("EventID" in obj or "Image" in obj) else None
    system = e.get("System") or {}
    ev: dict[str, Any] = {}
    eid = system.get("EventID")
    if isinstance(eid, dict):
        eid = eid.get("#text")
    ev["EventID"] = int(str(eid)) if str(eid).isdigit() else eid
    for key in ("Channel", "Computer", "EventRecordID"):
        if system.get(key) is not None:
            ev[key] = system[key]
    provider = ((system.get("Provider") or {}).get("#attributes") or {}).get("Name")
    if provider:
        ev["Provider_Name"] = provider
    when = ((system.get("TimeCreated") or {}).get("#attributes") or {}).get("SystemTime")
    if when:
        ev["TimeCreated"] = when
    for section in (e.get("EventData"), *(v for v in (e.get("UserData") or {}).values() if isinstance(v, dict))):
        if isinstance(section, dict):
            for k, v in section.items():
                if k == "#attributes":
                    continue
                ev[k] = v.get("#text") if isinstance(v, dict) and "#text" in v else v
    return ev


def read_events(text: str) -> list[dict]:
    """Every record of a JSON or NDJSON export; a line that is not JSON (`Record 12`) is passed over."""
    dec, i, out = json.JSONDecoder(), 0, []
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        if text[i] not in "{[":
            nl = text.find("\n", i)
            i = len(text) if nl < 0 else nl + 1
            continue
        obj, i = dec.raw_decode(text, i)
        for o in obj if isinstance(obj, list) else [obj]:
            ev = flatten(o)
            if ev:
                out.append(ev)
    return out


def rules_digest() -> str:
    h = hashlib.sha256()
    for det in load_detections():
        h.update(det.id.encode())
        h.update(json.dumps({"logsource": det.rule.get("logsource"), "detection": det.rule.get("detection")},
                            sort_keys=True, default=str).encode())
    return h.hexdigest()


def fingerprints() -> dict:
    return {"reader": READER, "rules": rules_digest(),
            "catalog": hashlib.sha256(CATALOG.read_bytes()).hexdigest() if CATALOG.exists() else None}


def run(repo: Path) -> dict:
    cat = json.loads(CATALOG.read_text(encoding="utf-8"))
    dets = load_detections()
    wanted = detection_techniques()
    samples: dict[str, dict] = {}
    per_det: dict[str, dict[str, Any]] = {d.id: {"samples": 0, "fired": 0, "quiet": [], "elsewhere": 0} for d in dets}
    for s in cat["samples"]:
        blob = git(repo, "show", f"{cat['source']['commit']}:{s['path']}", binary=True)
        if hashlib.sha256(blob).hexdigest() != s["sha256"]:
            raise SampleError(f"{s['path']}: the SHA-256 is not the catalog's")
        events = read_events(blob.decode("utf-8-sig"))
        routed = Counter(route(ev) or "unrouted" for ev in events)
        fired: Counter = Counter()
        for det in dets:
            key = logsource_key(det.rule)
            for ev in events:
                if route(ev) != key:
                    continue
                try:
                    if matches(det.rule, ev):
                        fired[det.id] += 1
                except SigmaError:
                    continue
        own = sorted({d for t in s["techniques"] for d in wanted.get(t, ())})
        for d in own:
            per_det[d]["samples"] += 1
            if fired[d]:
                per_det[d]["fired"] += 1
            else:
                key = logsource_key(next(x for x in dets if x.id == d).rule)
                cause = "events reached the rule and did not match" if routed.get(key) else "no event of its log source"
                per_det[d]["quiet"].append({"sample": s["path"], "sigma_rule": s["sigma_rule"], "cause": cause})
        for d in fired:
            if d not in own:
                per_det[d]["elsewhere"] += 1
        samples[s["path"]] = {"sha256": s["sha256"], "events": len(events), "routed": dict(sorted(routed.items())),
                              "fired": dict(sorted(fired.items())), "own": own}
    return {"what": "SigmaHQ regression samples replayed through every RASD detection (rasd datasets sigmahq)",
            "source": cat["source"], "fingerprints": fingerprints(), "samples": samples,
            "detections": {k: v for k, v in sorted(per_det.items()) if v["samples"] or v["elsewhere"]}}


def render(res: dict) -> str:
    src = res["source"]
    out = ["# SigmaHQ regression samples", "",
           f"Generated by `rasd datasets sigmahq run REPO --write` from [SigmaHQ/sigma]({src['repo']}) at commit "
           f"`{src['commit'][:12]}`; do not edit by hand. Each sample is an event its SigmaHQ rule's contributors recorded "
           "and SigmaHQ's own CI matches against that rule: telemetry RASD did not write. Every RASD detection ran on "
           "the events of its own log source. A quiet detection is a behaviour of its technique it does not read, "
           "to be weighed, not a defect by itself; nothing of a sample is copied here.", "",
           f"{len(res['samples'])} samples, {sum(v['events'] for v in res['samples'].values())} events.", "",
           "| Detection | Samples of its technique | Fired on | Quiet: no event of its log source | Quiet: did not match | Fired on other techniques' samples |",
           "|---|---:|---:|---:|---:|---:|"]
    for det, v in res["detections"].items():
        nolog = sum(1 for q in v["quiet"] if q["cause"] == "no event of its log source")
        out.append(f"| {det} | {v['samples']} | {v['fired']} | {nolog} | {len(v['quiet']) - nolog} | {v['elsewhere']} |")
    out += ["", "## Quiet samples that reached the rule", ""]
    for det, v in res["detections"].items():
        missed = [q for q in v["quiet"] if q["cause"] != "no event of its log source"]
        if missed:
            out += [f"**{det}**", ""] + [f"- {q['sigma_rule']} (`{q['sample'].rsplit('/', 2)[-2]}`)" for q in missed] + [""]
    return "\n".join(out) + "\n"


def check() -> list[str]:
    if not RESULTS.exists():
        return ["datasets/sigmahq/results.json is missing: rasd datasets sigmahq run REPO --write"]
    res = json.loads(RESULTS.read_text(encoding="utf-8"))
    errs = []
    if res.get("fingerprints") != fingerprints():
        errs.append("datasets/sigmahq/results.json was produced by other rules, catalog or reader: "
                    "rasd datasets sigmahq run REPO --write")
    if not README.exists() or README.read_text(encoding="utf-8") != render(res):
        errs.append("datasets/sigmahq/README.md is out of date: rasd datasets sigmahq run REPO --write")
    return errs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", nargs="?", choices=["run"])
    ap.add_argument("repo", nargs="?", type=Path)
    ap.add_argument("--refresh", type=Path, metavar="REPO")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if args.refresh:
        doc = refresh(args.refresh)
        write_output(CATALOG, json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        print(f"{len(doc['samples'])} samples of SigmaHQ {doc['source']['commit'][:12]} in {CATALOG.relative_to(ROOT).as_posix()}")
        return 0
    if args.check:
        errs = check()
        for e in errs:
            print(f"{RED}[FAIL]{RESET} {e}")
        print("SigmaHQ regression samples: " + ("results current" if not errs else f"{len(errs)} problem(s)"))
        return 1 if errs else 0
    if args.action == "run":
        if not args.repo:
            ap.error("run needs the SigmaHQ checkout")
        try:
            res = run(args.repo)
        except (SampleError, subprocess.CalledProcessError) as e:
            print(f"{RED}{e}{RESET}")
            return 2
        if args.write:
            write_output(RESULTS, json.dumps(res, indent=1, ensure_ascii=False) + "\n")
            write_output(README, render(res))
            print(f"wrote {RESULTS.relative_to(ROOT).as_posix()} and {README.relative_to(ROOT).as_posix()}")
    else:
        if not RESULTS.exists():
            print("no results yet: rasd datasets sigmahq run REPO --write")
            return 1
        res = json.loads(RESULTS.read_text(encoding="utf-8"))
    if args.json:
        print(json.dumps(res["detections"], indent=2))
        return 0
    print(f"{BOLD}SigmaHQ regression samples{RESET} · {len(res['samples'])} samples at {res['source']['commit'][:12]}")
    for det, v in res["detections"].items():
        mark = GREEN if v["samples"] and v["fired"] == v["samples"] else YELLOW if v["fired"] else DIM
        print(f"  {mark}{det:<48}{RESET} fired on {v['fired']} of {v['samples']} samples of its technique"
              + (f" · {v['elsewhere']} other" if v["elsewhere"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())

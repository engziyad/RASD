#!/usr/bin/env python3
"""
coverage_matrix.py - the ATT&CK coverage matrix, rebuilt from the record on every build.

Which techniques: every technique the library, the offensive tests, the campaigns, the detection backlog or the
actor map names, and the twenty Windows and Linux techniques ATT&CK ties to the most groups. For each one:

  Verified   a detection or correlation for it fired in a kept lab run (its evidence.md says fired)
  Partial    a detection exists and passes its tests, but no kept lab run has fired it yet
  Blocked    no detection, and the backlog records why one cannot be built from the telemetry RASD reads
             (the log source is not mapped, or the offensive test cannot produce the event)
  Gap        no detection, and nothing recorded stands in the way

Priority (0-100) says where work pays most: ATT&CK's group count for the technique (up to 50, on a log scale
to the most-used technique), named in RASD's actor map (15), exercised by a campaign stage that stays quiet
(20), an offensive test ready for it (15); a Verified technique keeps a fifth of it, a Partial one half.

SigmaHQ: the number of rules in the pinned SigmaHQ release that carry the technique's tag (exactly, and with
its sub-techniques for a parent), counted once from the hash-checked archive into
purple/sigmahq/<release>-techniques.json.

Usage
  rasd coverage matrix                       # the matrix, critical gaps first
  rasd coverage matrix --json
  rasd coverage matrix --write               # detect/coverage/MATRIX.md, matrix.json, matrix_navigator_layer.json
  rasd coverage matrix --check               # CI: the three files are current
  rasd coverage matrix --sigmahq sigma_all_rules.zip --sha256 HEX   # recount the SigmaHQ tags
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import zipfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ATTACK_VERSION, COVERAGE_DIR, DETECTIONS, INTEL, PURPLE, RED, RESET, ROOT, TECHNIQUES, YELLOW, GREEN, DIM
from score import evidence_front

CORRELATIONS = ROOT / "detect" / "correlations"
ATTACK = INTEL / "mappings" / "attack_enterprise.json"
ACTORS = INTEL / "mappings" / "actors.yml"
BACKLOG = INTEL / "mappings" / "backlog.yml"
SIGMAHQ = PURPLE / "sigmahq"
RELEASE = "r2026-07-01"
COUNTS = SIGMAHQ / f"{RELEASE}-techniques.json"
OUT_MD, OUT_JSON, OUT_LAYER = COVERAGE_DIR / "MATRIX.md", COVERAGE_DIR / "matrix.json", COVERAGE_DIR / "matrix_navigator_layer.json"
TOP = 20
COLORS = {"Verified": "#2e7d32", "Partial": "#f9a825", "Blocked": "#6d4c41", "Gap": "#c62828"}
KEEP = {"Verified": 0.2, "Partial": 0.5, "Blocked": 1.0, "Gap": 1.0}


def _yaml(p: Path):
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def sigmahq_counts(archive: Path) -> dict[str, int]:
    """Rules per ATT&CK technique tag in a SigmaHQ release archive."""
    counts: dict[str, int] = {}
    with zipfile.ZipFile(archive) as z:
        for name in z.namelist():
            if not name.endswith(".yml"):
                continue
            try:
                doc = yaml.safe_load(z.read(name).decode("utf-8"))
            except (yaml.YAMLError, UnicodeDecodeError):
                continue
            tags = {t.lower() for t in (doc or {}).get("tags") or [] if isinstance(t, str)}
            for t in tags:
                if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t):
                    tid = t.split(".", 1)[1].upper()
                    counts[tid] = counts.get(tid, 0) + 1
    return dict(sorted(counts.items()))


def detections_by_technique() -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for base in (DETECTIONS, CORRELATIONS):
        for folder in sorted(p for p in base.iterdir() if p.is_dir()):
            ev = evidence_front(folder)
            out.setdefault(folder.name.split("_")[0], []).append(
                {"id": folder.name, "fired": bool(ev and ev.get("result") == "fired")})
    return out


def build() -> list[dict]:
    attack = json.loads(ATTACK.read_text(encoding="utf-8"))["techniques"]
    actors = _yaml(ACTORS).get("actors") or []
    backlog = {g["technique"]: g for g in _yaml(BACKLOG).get("gaps") or []}
    sys.path.insert(0, str(ROOT / "tools"))
    import campaign
    camps, _errs = campaign.build()
    quiet = {s["technique"]: s for c in camps for s in c["stages"] if s["gap"]}
    red_tests: dict[str, list[str]] = {}
    for p in sorted((ROOT / "red").glob("*/*/test.yml")):
        t = _yaml(p)
        if (t.get("mitre") or {}).get("technique"):
            red_tests.setdefault(t["mitre"]["technique"], []).append(t["id"])
    for s in quiet.values():
        red_tests.setdefault(s["technique"], []).append(f"campaigns/{s['ref'].split('/')[-1]}")
    named = {t["id"]: a["group"] for a in actors for t in a.get("techniques") or []}
    dets = detections_by_technique()
    top = [k for _g, k in sorted(((v["groups"], k) for k, v in attack.items()
                                  if set(v.get("platforms") or []) & {"Windows", "Linux"}), reverse=True)[:TOP]]
    universe = sorted(set(TECHNIQUES) | set(quiet) | set(backlog) | set(named) | set(dets) | set(top),
                      key=lambda t: [int(x) for x in t[1:].split(".")])
    counts = json.loads(COUNTS.read_text(encoding="utf-8"))["techniques"] if COUNTS.exists() else {}
    most = max(v["groups"] for v in attack.values())
    rows = []
    for tid in universe:
        a = attack.get(tid, {})
        mine = dets.get(tid, [])
        gap_note = backlog.get(tid)
        if any(d["fired"] for d in mine):
            status = "Verified"
        elif mine:
            status = "Partial"
        elif gap_note and (not gap_note.get("log_source_mapped", True) or not gap_note.get("red_test_produces", True)):
            status = "Blocked"
        else:
            status = "Gap"
        groups = int(a.get("groups") or 0)
        raw = (50 * math.log1p(groups) / math.log1p(most) + (15 if tid in named else 0)
               + (20 if tid in quiet else 0) + (15 if tid in red_tests else 0))
        priority = round(raw * KEEP[status])
        if gap_note:
            nxt = " ".join(str(gap_note.get("next", "")).split())
        elif tid in quiet:
            nxt = quiet[tid]["gap"]
        elif status == "Partial":
            nxt = "Run its offensive test in the lab and keep the run (`rasd evidence --keep`), so the rule is proven on a real host"
        elif status == "Gap":
            nxt = "No offensive test or rule yet: write the test first (`rasd new` scaffolds the detection that must follow it)"
        else:
            nxt = ""
        sig = counts.get(tid, 0)
        sig_family = sum(v for k, v in counts.items() if k == tid or (("." not in tid) and k.startswith(tid + ".")))
        rows.append({"technique": tid, "name": a.get("name") or TECHNIQUES.get(tid, (tid,))[0],
                     "tactics": a.get("tactics") or list(TECHNIQUES.get(tid, ("", ()))[1]), "status": status,
                     "priority": priority, "groups": groups, "actor": named.get(tid), "detections": [d["id"] for d in mine],
                     "tests": red_tests.get(tid, []), "sigmahq": sig, "sigmahq_with_subs": sig_family, "next": nxt})
    return rows


def layer(rows: list[dict]) -> dict:
    return {"name": "RASD coverage matrix", "versions": {"attack": ATTACK_VERSION.split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": "Verified / Partial / Blocked / Gap per technique, from rasd coverage matrix; the score is the priority",
            "techniques": [{"techniqueID": r["technique"], "color": COLORS[r["status"]], "score": r["priority"],
                            "comment": f"{r['status']}; priority {r['priority']}; SigmaHQ {RELEASE}: {r['sigmahq']} rule(s)",
                            "enabled": True} for r in rows],
            "legendItems": [{"label": k, "color": v} for k, v in COLORS.items()],
            "gradient": {"colors": ["#ffffff", "#c62828"], "minValue": 0, "maxValue": 100}}


def markdown(rows: list[dict]) -> str:
    tally = {k: sum(1 for r in rows if r["status"] == k) for k in COLORS}
    out = ["# ATT&CK coverage matrix", "",
           "Generated by `rasd coverage matrix --write`; do not edit by hand. How each status and the priority are "
           "computed is in `tools/coverage_matrix.py`.", "",
           f"{len(rows)} techniques: " + ", ".join(f"**{v} {k}**" for k, v in tally.items()) + ". "
           "Navigator layer: [`matrix_navigator_layer.json`](matrix_navigator_layer.json).", "",
           "## Critical gaps", "", "The ten techniques that are not Verified with the highest priority, and the next step for each.", "",
           "| Technique | Status | Priority | Groups | SigmaHQ rules | Next step |", "|---|---|---|---|---|---|"]
    for r in sorted((r for r in rows if r["status"] != "Verified"), key=lambda r: (-r["priority"], r["technique"]))[:10]:
        out.append(f"| {r['technique']} {r['name']} | {r['status']} | {r['priority']} | {r['groups']} | "
                   f"{r['sigmahq_with_subs']} | {r['next'].replace('|', '/')} |")
    out += ["", "## Every technique", "",
            f"SigmaHQ: rules in the pinned release {RELEASE} tagged with the technique (with its sub-techniques for a "
            "parent). A count there is what a public library claims, not what was proven.", "",
            "| Technique | Tactics | Status | Priority | RASD detections | Offensive tests | SigmaHQ rules |",
            "|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['technique']} {r['name']} | {', '.join(r['tactics'])} | {r['status']} | {r['priority']} | "
                   f"{len(r['detections'])} | {len(r['tests'])} | {r['sigmahq_with_subs']} |")
    return "\n".join(out) + "\n"


def files(rows: list[dict]) -> dict[Path, str]:
    return {OUT_MD: markdown(rows), OUT_JSON: json.dumps(rows, indent=2, ensure_ascii=False) + "\n",
            OUT_LAYER: json.dumps(layer(rows), indent=2) + "\n"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--sigmahq", metavar="ARCHIVE")
    ap.add_argument("--sha256")
    args = ap.parse_args(argv)
    if args.sigmahq:
        data = Path(args.sigmahq).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        pinned = json.loads((SIGMAHQ / f"{RELEASE}.json").read_text(encoding="utf-8"))["sha256"]
        if sha != (args.sha256 or "").lower() or sha != pinned:
            print(f"{RED}refused{RESET}: the archive hashes {sha}, the release pins {pinned}")
            return 1
        doc = {"release": RELEASE, "sha256": sha, "techniques": sigmahq_counts(Path(args.sigmahq))}
        COUNTS.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"{len(doc['techniques'])} technique tags counted into {COUNTS.relative_to(ROOT).as_posix()}")
        return 0
    rows = build()
    if args.write or args.check:
        stale = [p for p, body in files(rows).items() if not p.exists() or p.read_text(encoding="utf-8") != body]
        if args.check:
            for p in stale:
                print(f"{RED}[STALE]{RESET} {p.relative_to(ROOT).as_posix()} (run: rasd coverage matrix --write)")
        else:
            for p, body in files(rows).items():
                p.write_text(body, encoding="utf-8", newline="\n")
        print(f"coverage matrix: {len(rows)} techniques")
        return 1 if args.check and stale else 0
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    col = {"Verified": GREEN, "Partial": YELLOW, "Blocked": DIM, "Gap": RED}
    for r in sorted(rows, key=lambda r: (-r["priority"], r["technique"])):
        print(f"{r['priority']:>3} {col[r['status']]}{r['status']:<8}{RESET} {r['technique']:<10} {r['name'][:60]:<60} "
              f"{DIM}SigmaHQ {r['sigmahq_with_subs']}{RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

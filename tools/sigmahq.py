#!/usr/bin/env python3
"""sigmahq.py - a public Sigma library through RASD: what it can read, and where a rule slips.

For every rule in a Sigma rule archive (the zip of a SigmaHQ release, checked against the SHA-256 the
release publishes):
  read     the engine compiles it, or refuses it, and the refusal is kept in the engine's own words
  model    certify turns it into automata and builds the shortest event that fires it
  evasion  every spelling the fuzzer makes of that event (doubled blanks, a quoted, full, renamed or
           extension-less program, PowerShell's other parameter dashes ...) that the rule no longer fires
           on; only spellings in the fuzzer's `semantic` category count as proven, and of those neither a
           change of letter case nor a renamed program: most Windows programs read their switches in any
           case, but not every program a public library names does (curl's -k and -K differ), and for some
           rules the program's name is the attack itself (cmd copied as wermgr.exe, a binary planted under a
           name a product excludes), so a rename is another attack, not another spelling; both are listed
           as plausible

A rule RASD cannot read is counted and named, never guessed. Nothing here touches the network: pass the
archive you downloaded.

Usage
  python3 tools/sigmahq.py ARCHIVE.zip --sha256 HEX [--json out.json] [--markdown out.md]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from collections import Counter
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import certify
import fuzz
from sigma_engine import SigmaError, matches


def rules_in(archive: Path):
    with zipfile.ZipFile(archive) as z:
        for name in sorted(z.namelist()):
            if not name.endswith((".yml", ".yaml")):
                continue
            try:
                doc = yaml.safe_load(z.read(name).decode("utf-8"))
            except (yaml.YAMLError, UnicodeDecodeError):
                continue
            if isinstance(doc, dict) and isinstance(doc.get("detection"), dict):
                yield name, doc


def short(err: Exception) -> str:
    text = re.sub(r"'[^']*'|\"[^\"]*\"", "'…'", str(err).splitlines()[0])
    return re.sub(r"\s+", " ", text)[:120]


# What a process creation event looks like: a full Windows path for the program, and a command line that
# starts with a program (plain, quoted or with its path) followed by printable text. The shortest event
# certify builds without these is a string no process writes, and rewriting it proves nothing.
IMAGE = r'[A-Z]:\\(?:[A-Za-z0-9 ._()-]+\\)*[A-Za-z0-9._-]+\.exe'
COMMAND = r'"?(?:[A-Z]:\\(?:[A-Za-z0-9 ._()-]+\\)*)?[A-Za-z0-9._-]+(?:\.exe)?"?(?: [ -~]*)?'


def realistic_firing_event(model: certify.RuleModel) -> dict | None:
    fields = {f.lower(): certify.FieldSpec(f, [pat], [], None, False)
              for f, pat in (("Image", IMAGE), ("CommandLine", COMMAND))}
    variant = certify.Variant("realistic", "quiet", "", "", "", [], fields, [], [])
    found = certify.VariantCheck(model, variant).counterexample()
    if found is None:
        return None
    event = dict(found[1])
    program = str(event["Image"]).rsplit("\\", 1)[-1]
    first = str(event["CommandLine"]).split(" ", 1)[0].strip('"').rsplit("\\", 1)[-1].lower()
    if first not in (program.lower(), program.lower().removesuffix(".exe")):
        led = {**event, "CommandLine": f"{program} {event['CommandLine']}"}
        if not matches(model.rule, led):
            return None
        event = led
    return event


def judge(name: str, rule: dict, wider: bool = False) -> dict:
    ls = rule.get("logsource") or {}
    row: dict = {"rule": name, "title": rule.get("title"), "id": rule.get("id"),
                 "logsource": "/".join(str(ls[k]) for k in ("product", "category", "service") if ls.get(k))}
    try:
        matches(rule, {})
    except SigmaError as e:
        return {**row, "state": "refused", "why": short(e)}
    except Exception as e:
        return {**row, "state": "refused", "why": type(e).__name__}
    if not (ls.get("product") == "windows" and ls.get("category") == "process_creation"):
        return {**row, "state": "not judged", "why": "only Windows process creation rules are judged"}
    try:
        event = realistic_firing_event(certify.RuleModel(rule, name))
    except certify.CertifyError as e:
        return {**row, "state": "unmodelled", "why": short(e)}
    except Exception as e:
        return {**row, "state": "unmodelled", "why": type(e).__name__}
    if event is None:
        return {**row, "state": "no realistic firing event"}
    proven: list[dict] = []
    plausible: list[dict] = []
    as_written: list[dict] = []
    for vname, cat, new in fuzz.variants(event, wider):
        try:
            hit = matches(rule, new)
        except SigmaError:
            hit = False
        if not hit:
            changed = {k: v for k, v in new.items() if new.get(k) != event.get(k)}
            sure = cat == "proven" or (cat == "semantic" and not vname.startswith("case_") and vname != "binary_renamed")
            # what a sensor writes is no spelling an intruder chose: it is told apart and leaves the verdict as it is
            (as_written if cat == "sensor" else proven if sure else plausible).append({"variant": vname, "category": cat, "changed": changed})
    return {**row, "state": "evaded" if proven else "held", "fires": event, "evasions": proven, "plausible": plausible,
            "sensor": as_written}


def summarise(rows: list[dict]) -> dict:
    states = Counter(r["state"] for r in rows)
    variants = Counter(e["variant"] for r in rows for e in r.get("evasions", []))
    refusals = Counter(r["why"] for r in rows if r["state"] == "refused")
    unmodelled = Counter(r["why"] for r in rows if r["state"] == "unmodelled")
    return {"rules": len(rows), "states": dict(states.most_common()), "evasions_by_variant": dict(variants.most_common()),
            "refused_because": dict(refusals.most_common(12)), "unmodelled_because": dict(unmodelled.most_common(8)),
            "evaded": sorted(r["rule"] for r in rows if r["state"] == "evaded")}


def markdown(summary: dict, archive: str, sha: str) -> str:
    s = summary["states"]
    lines = ["# A public Sigma library through RASD", "",
             f"Archive `{archive}`, SHA-256 `{sha}`. Command: `python3 tools/sigmahq.py {archive} --sha256 {sha}`.", "",
             f"{summary['rules']} rules with a detection. RASD's engine read {summary['rules'] - s.get('refused', 0)}; "
             f"certify modelled {summary['rules'] - s.get('refused', 0) - s.get('unmodelled', 0)}; of those, "
             f"{s.get('evaded', 0)} miss at least one spelling of their own firing event that Windows treats as the same "
             f"action, and {s.get('held', 0)} hold against every such spelling.", "",
             "| State | Rules |", "|---|---|"] + [f"| {k} | {v} |" for k, v in s.items()]
    lines += ["", "## Spellings that slip past", "", "| Variant | Rules it slips past |", "|---|---|"]
    lines += [f"| `{k}` | {v} |" for k, v in summary["evasions_by_variant"].items()]
    lines += ["", "## Why the engine refused a rule", "", "| Reason | Rules |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in summary["refused_because"].items()]
    lines += ["", "A refused rule uses a construct RASD does not read (docs/SIGMA_SUPPORT.md); it is counted, not judged.", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("archive")
    ap.add_argument("--sha256", required=True, help="the SHA-256 the release publishes for the archive")
    ap.add_argument("--json")
    ap.add_argument("--markdown")
    args = ap.parse_args()
    path = Path(args.archive)
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    if sha != args.sha256.lower():
        print(f"the archive's SHA-256 is {sha}, not the one given: refusing to read it")
        return 1
    rows = [judge(n, r) for n, r in rules_in(path)]
    summary = summarise(rows)
    if args.json:
        Path(args.json).write_text(json.dumps({"archive": path.name, "sha256": sha, "summary": summary, "rules": rows},
                                              ensure_ascii=False, indent=1, default=str) + "\n", encoding="utf-8", newline="\n")
    if args.markdown:
        Path(args.markdown).write_text(markdown(summary, path.name, sha), encoding="utf-8", newline="\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "evaded"}, ensure_ascii=False))
    print("evaded:", len(summary["evaded"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

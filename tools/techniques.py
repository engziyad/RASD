#!/usr/bin/env python3
"""
techniques.py - the eight techniques, each by the question it answers.

RASD is built as a library that proves itself, and every technique also answers one question for someone
who brings a single file and wants a single answer. tools/techniques.yml states, for each technique, the
question, what it takes, what it gives back, what it needs of the rest, and the technique its answer leads
to. This tool prints that, and every technique ends its own answer with the step its result points to.

  rasd techniques              the eight questions, and the command that answers each
  rasd techniques NAME         one technique: what it takes, what it gives, whether it stands alone
  rasd techniques --write      docs/TECHNIQUES.md
  rasd techniques --check      every command named exists, the chain closes, and the page is current

A user runs one technique, or any of them together once with `rasd scan EXPORT`, or keeps the watch running
(docs/PILOT.md). The three give the same verdicts: they differ in how much of the record they read.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FILE = Path(__file__).resolve().parent / "techniques.yml"
PAGE = ROOT / "docs" / "TECHNIQUES.md"
HEAD = "<!-- written by `rasd techniques --write` from tools/techniques.yml; edit that file, not this page -->"


def load() -> dict:
    return yaml.safe_load(FILE.read_text(encoding="utf-8"))


def by_id(doc: dict | None = None) -> dict[str, dict]:
    return {t["id"]: t for t in (doc or load())["techniques"]}


def front(doc: dict | None = None) -> list[str]:
    doc = doc or load()
    width = max(len(t["run"]) for t in doc["techniques"])
    lines = [f"  {t['run']:<{width}}   {t['asks']}" for t in doc["techniques"]]
    return [*lines, "", f"  {doc['together']['run']:<{width}}   all of them or the ones you choose, once: one decision per detection"]


def after(name: str, result: dict | None = None, export: str = "EXPORT") -> str:
    """The step a technique's own result points to. It is computed from the result where the result
    decides it, and falls back to the technique that follows it in the chain."""
    r = result or {}
    counts = r.get("counts") or {}
    if name == "certify":
        slips = r.get("evasions") or []
        if r.get("state") == "refused":
            return "next: rasd certify audit gaps RULE.yml names the construct RASD does not read"
        if slips:
            return (f"next: {len(slips)} spelling(s) slip past; widen the rule and run this again, or bring it into the "
                    "library with `rasd new` and close each one with a shadow (`rasd shadow`)")
        if r.get("sensor"):
            return ("next: on Sysmon the rule misses the command line it was written for; let the pattern take the sign "
                    "once or twice (%%? in a regular expression) and run this again")
        if r.get("plausible"):
            return (f"next: {len(r['plausible'])} spelling(s) may slip past; run each once against the program the rule "
                    "names, and widen the rule for those the program accepts")
        return f"next: rasd doctor {export} says whether your logs hold what this rule reads"
    if name == "doctor":
        blind = sum(1 for x in r.get("rows", []) if x.get("verdict") == "BLIND")
        if blind:
            return f"next: {blind} rule(s) cannot be fed from this export; rasd adopt {export} turns that into a decision each"
        return f"next: rasd adopt {export} gives every detection its decision"
    if name == "adopt":
        c = r.get("counts") or {}
        if c.get("fix first"):
            return (f"next: {c['fix first']} detection(s) wait on a field or a feed named above; once fixed, rasd "
                    f"silence {export} says what the quiet of the deployed ones is worth")
        if c.get("hold"):
            return (f"next: {c['hold']} detection(s) are held because their source is not in this export; for the "
                    f"rest, rasd silence {export} says what their quiet is worth")
        return f"next: rasd silence {export} says what the quiet of the deployed ones is worth"
    if name == "silence":
        if counts.get("unattested"):
            return (f"next: {counts['unattested']} detection-host pair(s) are quiet without proof; rasd blindpath "
                    f"{export} shows the routes that leaves open")
        return f"next: rasd blindpath {export} walks the routes the rules claim to hold"
    if name == "blindpath":
        if counts.get("routes_unseen"):
            return (f"next: {counts['routes_unseen']} route(s) can be walked unseen; the plan above ends them, and "
                    "`rasd deceive` lists the decoys that catch whoever walks the rest")
        return f"next: rasd infer {export} reads the alerts this export did raise"
    if name == "health":
        bad = sum(1 for v in r.get("verdicts", []) if v in ("blind", "degraded"))
        if bad:
            return f"next: {bad} detection(s) are not fed as they were; rasd silence {export} gives the hours each was blind"
        return f"next: rasd silence {export} says what today's quiet proves, host by host"
    if name == "infer":
        if counts.get("unseen"):
            return (f"next: {counts['unseen']} implied step(s) raised no alert; each names its proof above, and "
                    "`rasd certify` shows the spelling when the proof is a way past a rule")
        if not counts.get("alerts"):
            return f"next: no alert in this export; rasd silence {export} says whether that quiet is evidence"
        return "next: every implied step was seen; rasd replay EXPORT --case-dir cases writes one folder per storyline"
    t = by_id().get(name)
    return f"next: {by_id()[t['then']]['run']}" if t else ""


def show_all(doc: dict) -> None:
    print(doc["question"] + "\n")
    for line in front(doc):
        print(line)
    print(f"\n  rasd techniques NAME   what one of them takes and gives ({', '.join(by_id(doc))})")


def show_one(t: dict, doc: dict) -> None:
    follows = by_id(doc)[t["then"]]
    print(f"{t['name']}: {t['asks']}\n")
    print(f"  run      {t['run']}")
    print(f"  try      {t['try']}   (from the clone, on the files it ships with)")
    print(f"  takes    {t['takes']}")
    print(f"  gives    {t['gives']}")
    print(f"  alone    {t['alone']}")
    print(f"  then     {follows['run']}   {follows['asks']}")


def page(doc: dict) -> str:
    out = ["# The eight techniques", "", HEAD, "",
           "Each technique answers one question and can be run by itself. Bring the one file it takes and read "
           "the one answer it gives; its last line names the step that answer leads to. The library's own "
           "pipeline (`rasd ci`) runs the same code.", "",
           "| Question | Command | Takes |", "|---|---|---|"]
    out += [f"| {t['asks']} | `{t['run']}` | {t['takes'][0].upper() + t['takes'][1:]} |" for t in doc["techniques"]]
    for t in doc["techniques"]:
        follows = by_id(doc)[t["then"]]
        out += ["", f"## {t['name']}", "", f"**{t['asks']}**", "", f"`{t['run']}`", "",
                f"- **Takes:** {t['takes']}.", f"- **Gives:** {t['gives']}",
                f"- **Try it:** `{t['try']}`, from the clone, on the files it ships with.",
                f"- **Alone:** {t['alone']}.", f"- **Then:** `{follows['run']}`: {follows['asks']}"]
    out += ["", "## All of them once", "", f"`{doc['together']['run']}`", "", doc["together"]["gives"], "",
            "## Kept running", "", doc["together"]["continuous"], ""]
    return "\n".join(out)


def problems(doc: dict) -> list[str]:
    sys.path.insert(0, str(ROOT))
    import rasd
    known = by_id(doc)
    found: list[str] = []
    if len(known) != len(doc["techniques"]):
        found.append("tools/techniques.yml names a technique twice")
    for t in doc["techniques"]:
        command = t["run"].split()[1]
        if command not in rasd.COMMANDS:
            found.append(f"`{t['run']}` is not a rasd command")
        if t["then"] not in known:
            found.append(f"{t['id']} leads to `{t['then']}`, which is not a technique")
        if str(t.get("try") or "").split()[1:2] != [command]:
            found.append(f"{t['id']}: `try` has to run the same command as `run`")
        for word in str(t.get("try") or "").split()[2:]:
            if "/" in word and not (ROOT / word).exists():
                found.append(f"{t['id']}: `try` names {word}, which is not in the repository")
        for key in ("asks", "takes", "gives", "alone"):
            if not str(t.get(key) or "").strip():
                found.append(f"{t['id']} has no `{key}`")
    seen, at = [], doc["techniques"][0]["id"]
    while at in known and at not in seen:
        seen.append(at)
        at = known[at]["then"]
    if len(seen) != len(known):
        found.append("the chain of `then` does not pass through every technique and return to the first")
    if doc["together"]["run"].split()[1] not in rasd.COMMANDS:
        found.append(f"`{doc['together']['run']}` is not a rasd command")
    for line in front(doc):
        if line and line not in rasd.FRONT:
            found.append(f"the front door of rasd.py does not carry: {line.strip()}")
    return found


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("name", nargs="?", help="one technique")
    ap.add_argument("--write", action="store_true", help="write docs/TECHNIQUES.md")
    ap.add_argument("--check", action="store_true", help="CI: the table is sound and the page is current")
    args = ap.parse_args()
    doc = load()
    if args.write:
        PAGE.write_text(page(doc), encoding="utf-8", newline="\n")
        print(f"wrote {PAGE.relative_to(ROOT)}")
        return 0
    if args.check:
        found = problems(doc)
        if not PAGE.exists() or PAGE.read_text(encoding="utf-8") != page(doc):
            found.append(f"{PAGE.relative_to(ROOT)} is stale - run: rasd techniques --write (or rasd build)")
        for f in found:
            print(f)
        if not found:
            print(f"techniques: {len(doc['techniques'])} questions, each with its command, and the chain closes")
        return 1 if found else 0
    if args.name:
        t = by_id(doc).get(args.name.lower())
        if t is None:
            print(f"no technique `{args.name}`: {', '.join(by_id(doc))}")
            return 2
        show_one(t, doc)
        return 0
    show_all(doc)
    return 0


if __name__ == "__main__":
    sys.exit(main())

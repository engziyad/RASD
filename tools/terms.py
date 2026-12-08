#!/usr/bin/env python3
"""
terms.py - one word for one thing.

RASD names a detection's state in several places: a verdict, a grade on each link, a maturity level, an
adoption decision. tools/terms.yml defines every one of those words once and lists the words that were
retired, with what replaced them.

  rasd terms             the glossary
  rasd terms --write     docs/GLOSSARY.md
  rasd terms --check     fails when a retired word appears in a tracked file, when a state the code uses has
                         no definition, when a defined state is one the code no longer uses, or when the
                         glossary page is out of date

Files kept exactly as they were written (lab runs, attestations, the ledger, public extracts, generated
queries, the changelog) are not scanned: their bytes are evidence.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import yaml

import adopt
import doctor
import model
import status

ROOT = Path(__file__).resolve().parent.parent
TERMS_FILE = Path(__file__).resolve().parent / "terms.yml"
PAGE = ROOT / "docs" / "GLOSSARY.md"
TEXT = re.compile(r"\.(py|md|yml|yaml|json|txt|toml|ps1|sh|cfg|conf|spl|kql)$")


def load_terms() -> dict:
    return yaml.safe_load(TERMS_FILE.read_text(encoding="utf-8"))


def in_code(source: str) -> list[str]:
    """The states the code uses for one group, read from the code itself."""
    if source == "status.DISPLAY":
        return list(status.DISPLAY)
    if source == "status.MATURITY":
        return list(status.MATURITY)
    if source == "adopt.ORDER":
        return list(adopt.ORDER)
    if source == "doctor.VERDICTS":
        return list(doctor.VERDICTS)
    loaded = model.load_model()
    if source == "model.grades":
        return [g["id"] for g in loaded["grades"]]
    if source == "model.links":
        return [x["name"] for x in loaded["links"]]
    raise ValueError(f"unknown source {source}")


def tracked() -> list[str]:
    done = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=False)  # noqa: S607
    return [line for line in done.stdout.splitlines() if line]


def retired_uses(doc: dict, files: list[str] | None = None) -> list[str]:
    kept = tuple(doc["kept_as_written"])
    found: list[str] = []
    for name in files if files is not None else tracked():
        if name.startswith(kept) or name.endswith("/evidence.md") or not TEXT.search(name):
            continue
        try:
            lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for number, line in enumerate(lines, 1):
            for entry in doc["retired"]:
                word = entry["word"]
                pattern = re.escape(word) if not word[0].isalnum() else rf"\b{re.escape(word)}\b"
                if re.search(pattern, line):
                    found.append(f"{name}:{number}: `{word}` is retired, write `{entry['use']}`")
    return found


def undefined(doc: dict) -> list[str]:
    problems: list[str] = []
    for group in doc["groups"]:
        if "source" not in group:
            continue
        used, defined = in_code(group["source"]), list(group["terms"])
        problems += [f"{group['name']}: `{t}` is used by the code and has no definition" for t in used if t not in defined]
        problems += [f"{group['name']}: `{t}` is defined and the code no longer uses it" for t in defined if t not in used]
    return problems


def render(doc: dict) -> str:
    out = ["# Glossary", "",
           "<!-- written by `rasd terms --write` from tools/terms.yml; edit that file, not this page -->", "",
           "One word for one thing. Every state RASD gives a detection is defined here once, and `rasd terms --check` "
           "fails the build when the code uses a state this page does not define.", ""]
    for group in doc["groups"]:
        out += [f"## {group['name']}", "", group["intro"], "", "| Term | Meaning |", "|---|---|"]
        out += [f"| **{term}** | {meaning} |" for term, meaning in group["terms"].items()]
        out.append("")
    out += ["## Retired words", "",
            "These are not used for a detection's state anywhere in the repository, except in files kept exactly as they "
            "were written because their bytes are evidence.", "", "| Retired | Write | Why |", "|---|---|---|"]
    out += [f"| {entry['word'].strip(chr(34))} | {entry['use'].strip(chr(34))} | {entry['why']} |"
            for entry in doc["retired"] if entry["word"][0].isalnum()]
    out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    doc = load_terms()
    page = render(doc)
    if args.write:
        PAGE.write_text(page, encoding="utf-8", newline="\n")
        print(f"[+] {PAGE.relative_to(ROOT).as_posix()}")
        return 0
    if args.check:
        problems = retired_uses(doc) + undefined(doc)
        if not PAGE.exists() or PAGE.read_text(encoding="utf-8") != page:
            problems.append("docs/GLOSSARY.md is out of date: run `rasd terms --write`")
        for p in problems:
            print(f"  FAIL  {p}")
        count = sum(len(g["terms"]) for g in doc["groups"])
        print(f"terms: {count} defined, {len(doc['retired'])} retired"
              + (f"; {len(problems)} problem{'' if len(problems) == 1 else 's'}" if problems else "; in order"))
        return 1 if problems else 0
    for group in doc["groups"]:
        print(f"\n{group['name']}")
        width = max(len(t) for t in group["terms"])
        for term, meaning in group["terms"].items():
            print(f"  {term:<{width}}  {meaning}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

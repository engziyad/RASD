#!/usr/bin/env python3
"""
evasionboard.py - the evasion board: every way round a rule that a shadow reads, run for real on a lab
host, with the spelling the rule names and a harmless twin beside it, and what the SIEM's own searches
made of each.

A shadow is proven against events in `rasd shadow`. The board is the same claim made by a machine:
red/lab/Invoke-RasdEvasionBoard.ps1 runs each step on a lab host and records its command line and its
UTC window, and red/lab/evasion_board.py runs the rule's search and every shadow's search on the lab's
Splunk over that window. A step is as expected when

  core     the rule fires on it
  evasion  the rule misses it and the shadow named for it fires
  benign   neither the rule nor any of its shadows fires
  open     a known gap that no shadow closes, run so that the board shows it: neither fires

Each kept board lives in purple/evasion_board/<run>/: board.json (the steps, as the lab host wrote
them), result.json (what the searches returned, as the Splunk host wrote it) and run.json (where it
ran, notes, the shadows left off the board with the reason, and the SHA-256 of every query as it ran).
A query changed since then is shown as such: the board speaks for the query that ran, not for its
successor, and a later board has to have run the text as it stands today.

  --check    CI: every board is whole (the same steps in both files, every verdict recomputes, every
             query it names exists), a query changed since its board ran has been run again by another,
             every shadow is either fired on a board or listed with a reason, and
             purple/evasion_board/README.md is up to date
  --write    write purple/evasion_board/README.md

Usage
  rasd board
  rasd board --check
  rasd board --write
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import encoded

ROOT = Path(__file__).resolve().parent.parent
BOARDS = ROOT / "purple" / "evasion_board"
PAGE = BOARDS / "README.md"
SHADOW_SPL = ROOT / "queries" / "shadows" / "spl"
RULE_SPL = ROOT / "queries" / "spl"
KINDS = ("core", "evasion", "benign", "open")


def load(folder: Path) -> dict:
    steps = json.loads((folder / "board.json").read_text(encoding="utf-8-sig"))
    result = json.loads((folder / "result.json").read_text(encoding="utf-8"))
    about = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    return {"name": folder.name, "steps": steps, "result": result, "about": about}


def boards(root: Path = BOARDS) -> list[dict]:
    return [load(p) for p in sorted(root.iterdir()) if p.is_dir() and (p / "board.json").is_file()] if root.is_dir() else []


def pairs(b: dict) -> list[tuple[dict, dict]]:
    """Each step beside its result; problems() refuses a board whose two files do not line up."""
    return list(zip(b["steps"], b["result"].get("steps", []), strict=False))


def verdict(step: dict, got: dict) -> bool:
    kind = step["kind"]
    if kind == "core":
        return got["rule_fired"] is True
    if kind == "evasion":
        return got["rule_fired"] is False and got["shadows"].get(step["shadow"]) is True
    return got["rule_fired"] is False and not any(got["shadows"].values())


def all_shadows() -> list[str]:
    return sorted(p.stem for p in SHADOW_SPL.glob("*.spl"))


def problems(items: list[dict], root: Path = ROOT) -> list[str]:
    out: list[str] = []
    for b in items:
        name, steps, got = b["name"], b["steps"], b["result"].get("steps", [])
        if [s["id"] for s in steps] != [g["id"] for g in got]:
            out.append(f"{name}: board.json and result.json do not list the same steps in the same order")
            continue
        for s, g in pairs(b):
            if s["kind"] not in KINDS:
                out.append(f"{name}: {s['id']} is of no known kind ({s['kind']})")
                continue
            if (s["kind"] == "evasion") != bool(s["shadow"]) and s["kind"] not in ("benign", "open"):
                out.append(f"{name}: {s['id']} - an evasion names its shadow and a core step names none")
            if not (root / "queries" / "spl" / f"{s['rule']}.spl").is_file():
                out.append(f"{name}: {s['id']} names a rule with no search ({s['rule']})")
            for shadow in g["shadows"]:
                if not (root / "queries" / "shadows" / "spl" / f"{s['rule']}.{shadow}.spl").is_file():
                    out.append(f"{name}: {s['id']} reports a shadow with no search ({s['rule']}.{shadow})")
            if g.get("as_expected") != verdict(s, g):
                out.append(f"{name}: {s['id']} - the verdict written ({g.get('as_expected')}) is not the one its results give")
        for path in b["about"].get("queries", {}):
            if not (root / path).is_file():
                out.append(f"{name}: run.json names {path}, which is not in the repository")
    out += unanswered(items, root)
    fired = {f"{s['rule']}.{s['shadow']}" for b in items for s, g in pairs(b)
             if s["kind"] == "evasion" and verdict(s, g)}
    reasons = {k for b in items for k in b["about"].get("not_run", {})}
    for shadow in all_shadows():
        if shadow not in fired and shadow not in reasons:
            out.append(f"{shadow}: fired on no board and listed with no reason")
    return out


def changed(b: dict, root: Path = ROOT) -> list[str]:
    """The queries whose text is no longer the one the board ran."""
    return [path for path, digest in sorted(b["about"].get("queries", {}).items())
            if (root / path).is_file() and hashlib.sha256((root / path).read_bytes()).hexdigest() != digest]


def run_again(path: str, items: list[dict], root: Path = ROOT) -> list[str]:
    """The boards that ran a query as its text stands today."""
    file = root / path
    if not file.is_file():
        return []
    today = hashlib.sha256(file.read_bytes()).hexdigest()
    return [b["name"] for b in items if b["about"].get("queries", {}).get(path) == today]


def unanswered(items: list[dict], root: Path = ROOT) -> list[str]:
    """A rule on a board is held to a lab run of its text of today: a query that has changed since a board ran it
    must have been run again by another board. The earlier board stays as the record of the earlier text."""
    return [f"{b['name']}: {path} has changed since the board ran and no board has run it as it stands today"
            for b in items for path in changed(b, root) if not run_again(path, items, root)]


def short(command: str) -> str:
    """The command line with the program's folder left out: "C:\\Windows\\System32\\sc.exe" create x -> sc.exe create x."""
    exe, _, rest = command.partition('" ') if command.startswith('"') else command.partition(" ")
    return f"{exe.strip(chr(34)).rsplit(chr(92), 1)[-1]} {rest}".strip()


ENCODED = re.compile(r"(?i)\s[-/]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+(\S.*)$")


def decoded(command: str) -> str | None:
    """The text a step's encoded command decodes to, when its command line gives one after the switch."""
    found = ENCODED.search(command)
    read = encoded.text(found.group(1).replace('"', "")) if found else None
    return read if read and read.strip() and read.isprintable() else None


def shown(read: str) -> str:
    """A decoded text for the page: blanks before it are counted in words, since inline code does not show them."""
    lead = len(read) - len(read.lstrip(" "))
    before = {0: "", 1: "one blank and ", 2: "two blanks and "}.get(lead, f"{lead} blanks and ")
    return f" (the value decodes to {before}{cell(read.strip())})"


def cell(text: str) -> str:
    """A command line as inline code in a table cell: a pipe escaped, and a text that holds backticks fenced by
    one more than its longest run of them, so a backtick on a command line is shown as it was typed."""
    text = text.replace("|", "\\|")
    fence = "`" * (max((len(run) for run in re.findall("`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def page(items: list[dict], root: Path = ROOT) -> str:
    lines = ["# The evasion board", "",
             "Each way round a rule that a shadow reads, run for real on a lab host, beside the spelling the rule names "
             "and a harmless twin, with what the SIEM's own searches made of it. A core step should fire the rule, an "
             "evasion should slip past the rule and fire its shadow, and a twin should fire neither; an open step is a known "
             "gap that no shadow closes, run so that the board shows it, and fires neither. Written by "
             "`rasd board --write`; how a shadow is made is in [SHADOWS](../../docs/SHADOWS.md).", ""]
    fired: dict[str, str] = {}
    for b in items:
        about, got = b["about"], b["result"]["steps"]
        good = sum(1 for s, g in pairs(b) if verdict(s, g))
        lines += [f"## {b['name']}", "",
                  f"{about['date']} · {about['host']} · {about['siem']}. {about['how']}.", "",
                  f"**{good} of {len(got)} steps as expected.**", ""]
        stale = changed(b, root)
        if stale:
            lines += ["These queries have changed since the board ran, so for them it speaks of the earlier text: "
                      + ", ".join(f"`{p}`" + (f" (run as it stands today on {' and '.join(again)})" if (again := run_again(p, items, root)) else "")
                                  for p in stale) + ".", ""]
        rule = None
        for s, g in pairs(b):
            if s["rule"] != rule:
                lines += [""] if rule else []
                rule = s["rule"]
                lines += [f"### {rule}", "", "| Step | Ran | Rule | Shadow | |", "|---|---|---|---|---|"]
            shadow = ("-" if s["kind"] == "core" or not g["shadows"] else
                      ", ".join(n + (" (promoted part fired)" if (g.get("promoted") or {}).get(n) else "")
                                for n, hit in g["shadows"].items() if hit) or "quiet")
            if s["kind"] == "evasion" and verdict(s, g):
                fired.setdefault(f"{s['rule']}.{s['shadow']}", b["name"])
            ran = decoded(s["command_line"])
            lines.append(f"| {s['kind']} | {cell(short(s['command_line']))}{shown(ran) if ran else ''} "
                         f"| {'fired' if g['rule_fired'] else 'quiet'} "
                         f"| {shadow} | {'as expected' if verdict(s, g) else '**not as expected**'} |")
        lines.append("")
        for note in about.get("notes", []):
            lines += [f"- {note}"]
        if about.get("notes"):
            lines.append("")
    not_run = {k: v for b in items for k, v in b["about"].get("not_run", {}).items()}
    shadows = all_shadows()
    lines += ["## Every shadow", "", f"{len(fired)} of {len(shadows)} shadows have fired on a board.", "",
              "| Shadow | Board |", "|---|---|"]
    for name in shadows:
        lines.append(f"| `{name}` | {fired.get(name) or 'not run: ' + not_run.get(name, 'no reason given')} |")
    parts = promoted_parts(root)
    if parts:
        lines += ["", "## Every promoted part", "",
                  "A promoted part is its shadow and one more condition, raised as an alert while the rest of the shadow stays in "
                  "observation. Its search is its own text: a board has run that text only where it says so.", "",
                  "| Promoted part | Its text run on a board | Its shadow |", "|---|---|---|"]
        for name, path in parts.items():
            by = run_again(path, items, root)
            lines.append(f"| `{name}` | {' and '.join(by) if by else 'not yet'} | "
                         + (f"fired on {fired[name]}" if name in fired else "fired on no board") + " |")
    return "\n".join(lines) + "\n"


def promoted_parts(root: Path = ROOT) -> dict[str, str]:
    """The promoted parts of shadows, by shadow name, with the path of the search each one runs."""
    folder = root / "queries" / "shadows" / "promoted" / "spl"
    return {p.stem: p.relative_to(root).as_posix() for p in sorted(folder.glob("*.spl"))} if folder.is_dir() else {}


def show(items: list[dict]) -> None:
    for b in items:
        print(f"{b['name']}")
        for s, g in pairs(b):
            print(f"  {'ok ' if verdict(s, g) else 'NO '} {s['id']:<26} rule {'fired' if g['rule_fired'] else 'quiet':<6}"
                  f" {', '.join(n for n, hit in g['shadows'].items() if hit) or '-'}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="CI: every board whole, every shadow accounted for, the page current")
    ap.add_argument("--write", action="store_true", help="write purple/evasion_board/README.md")
    args = ap.parse_args()
    items = boards()
    if args.write:
        PAGE.write_text(page(items), encoding="utf-8", newline="\n")
        print(f"wrote {PAGE.relative_to(ROOT)}")
        return 0
    if args.check:
        bad = problems(items)
        if not PAGE.is_file() or PAGE.read_text(encoding="utf-8") != page(items):
            bad.append(f"{PAGE.relative_to(ROOT)} is out of date (run: rasd board --write)")
        for line in bad:
            print(f"✗ {line}")
        if bad:
            return 1
        steps = sum(len(b["steps"]) for b in items)
        good = sum(1 for b in items for s, g in pairs(b) if verdict(s, g))
        print(f"✓ evasion board · {len(items)} board(s), {good} of {steps} steps as expected, every shadow accounted for")
        return 0
    show(items)
    return 0


if __name__ == "__main__":
    sys.exit(main())

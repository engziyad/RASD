#!/usr/bin/env python3
"""
model.py - the one model RASD is built on, and every detection's place in it.

The question: when a detection is quiet, is that evidence that nothing happened? Only if five links hold
between the behaviour and the alert: the behaviour is Seen, the record is Delivered, the rule Matched it,
the deployed query Carried the rule, and the live SIEM Raised the alert. Every command of RASD states one
link, tries to break one, or decides on what survived (tools/model.yml places each of them once).

  rasd model                    the question, the three laws, the five links and the commands on each
  rasd model --chains           every detection's chain: the grade of each link, the weakest, what quiet is worth
  rasd model --detection ID     one detection's chain, link by link, with the file each grade rests on
  rasd model --where COMMAND    where one command sits and what it is for
  rasd model --json FILE        the chains as JSON
  rasd model --write            docs/MODEL.md, docs/assets/chain.svg and status/chain.json
  rasd model --check            fails when a command has no place, a link has no control, a status stage maps
                                to no link, or the written files are out of date

Grades, weakest first: broken, open, claimed, modelled, witnessed, standing. A chain is as strong as its
weakest link, and a link reaches `witnessed` only on a live system: no number of code checks lifts it there.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from xml.sax.saxutils import escape

import yaml

ROOT = Path(__file__).resolve().parent.parent
MODEL_FILE = Path(__file__).resolve().parent / "model.yml"
STATUS_FILE = ROOT / "status" / "status.json"
PAGE = ROOT / "docs" / "MODEL.md"
SVG = ROOT / "docs" / "assets" / "chain.svg"
CHAIN_FILE = ROOT / "status" / "chain.json"
ESTATE_HINT = {"seen": "rasd doctor", "delivered": "rasd health"}
TIE = ["seen", "matched", "carried", "raised", "delivered"]
FALLBACK = {"seen": "claimed", "delivered": "open", "matched": "modelled", "carried": "modelled", "raised": "open"}
INK, SAND, SAGE, TEAL, GREY, PANEL, NIGHT = "#eeeeee", "#d7af87", "#87af87", "#87afaf", "#9e9e9e", "#16161d", "#0d0d12"
FONT = "DejaVu Sans, Segoe UI, Helvetica, Arial, sans-serif"


def load_model() -> dict:
    return yaml.safe_load(MODEL_FILE.read_text(encoding="utf-8"))


def cli_commands() -> set[str]:
    """Every command the `rasd` entry point accepts, companions written as two words."""
    spec = importlib.util.spec_from_file_location("rasd_entry", ROOT / "rasd.py")
    if spec is None or spec.loader is None:
        return set()
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return set(module.COMMANDS) | {" ".join(pair) for pair in module.SECOND} | {"build", "ci"}


def places(model: dict) -> list[dict]:
    return [*model["links"], model["route"], {"id": "whole", "name": "The whole chain"}]


def on(model: dict, place: str, verb: str | None = None, control: bool | None = None) -> list[str]:
    return [name for name, c in model["commands"].items()
            if c["place"] == place and (verb is None or c["verb"] == verb)
            and (control is None or bool(c.get("control")) == control)]


def check_model(model: dict, cli: set[str]) -> list[str]:
    """What is wrong with the model against the command line and the repository: an empty list when every
    command has one place, every link has something that states it, something that tries to break it and a
    control, and every folder a link names exists."""
    problems: list[str] = []
    placed = set(model["commands"])
    known = {p["id"] for p in places(model)}
    grades = [g["id"] for g in model["grades"]]
    problems += [f"command `{c}` has no place in tools/model.yml" for c in sorted(cli - placed)]
    problems += [f"tools/model.yml places `{c}`, which is not a rasd command" for c in sorted(placed - cli)]
    for name, c in model["commands"].items():
        if c.get("place") not in known:
            problems.append(f"`{name}` sits on `{c.get('place')}`, which is not a link")
        if c.get("verb") not in model["verbs"]:
            problems.append(f"`{name}` has the verb `{c.get('verb')}`, which is not one of {', '.join(model['verbs'])}")
        if not str(c.get("role") or "").strip():
            problems.append(f"`{name}` has no role")
    for link in [*model["links"], model["route"]]:
        if not on(model, link["id"], "assurance"):
            problems.append(f"{link['name']}: nothing tries to break it")
        if not on(model, link["id"], control=True):
            problems.append(f"{link['name']}: no control (law 3: no instrument counts until it has been seen to fail)")
        problems += [f"{link['name']}: `{path}` does not exist" for path in link["stated_in"] if not (ROOT / path).exists()]
    for stage, link in model["stages"].items():
        if link not in {x["id"] for x in model["links"]}:
            problems.append(f"status stage `{stage}` maps to `{link}`, which is not a link")
    if grades != ["broken", "open", "claimed", "modelled", "witnessed", "standing"]:
        problems.append("the grades are not the six the chain is computed with, weakest first")
    return problems


def _state(by: dict, stage: str) -> str:
    return (by.get(stage) or {}).get("state", "")


def _detail(by: dict, stage: str) -> str:
    return (by.get(stage) or {}).get("detail", "")


def _proof(by: dict, stage: str) -> str | None:
    return (by.get(stage) or {}).get("proof")


def grade_chain(rec: dict, model: dict) -> dict:
    """One detection's chain from its status record: for each link a grade, the reason and the file it rests
    on; then the weakest link and what the detection's quiet is worth."""
    by = {c["stage"]: c for c in rec["checks"]}
    unmapped = sorted(set(by) - set(model["stages"]))
    fired, alerted = _state(by, "Lab run") == "passed", _state(by, "Live SIEM") == "passed"
    stale = rec["verdict"] == "Stale"
    code = [s for s, link in model["stages"].items() if link == "matched" and s in by]
    failed = [s for s in code if _state(by, s) == "failed"]
    proven = [s for s in code if s not in ("Public attack data", "False positives")]
    links: dict[str, dict] = {}

    def put(link: str, grade: str, why: str, proof: str | None = None) -> None:
        links[link] = {"grade": grade, "why": why, "proof": proof}

    if _state(by, "Lab run") == "failed":
        put("seen", "broken", _detail(by, "Lab run"), _proof(by, "Lab run"))
    elif fired:
        put("seen", "witnessed", "a lab host recorded its attack step: " + _detail(by, "Lab run"), _proof(by, "Lab run"))
    elif (rec.get("foundation") or {}).get("contract"):
        put("seen", "claimed", "its telemetry contract names the record; no lab host has recorded its step yet",
            rec["folder"] + "/contract.yml")
    else:
        put("seen", "open", "no telemetry contract says which record the behaviour leaves")

    health = _state(by, "Telemetry health")
    if health == "degraded":
        put("delivered", "broken", _detail(by, "Telemetry health"), _proof(by, "Telemetry health"))
    elif health == "passed":
        put("delivered", "standing", _detail(by, "Telemetry health"), _proof(by, "Telemetry health"))
    elif alerted:
        put("delivered", "witnessed", "the lab's pipe carried the record to the SIEM in time for the alert; "
            "where it runs, unknown until `rasd health` reads that SIEM", _proof(by, "Live SIEM"))
    else:
        put("delivered", "open", "no pipe has been watched carrying its record")

    if failed:
        put("matched", "broken", f"{failed[0]}: {_detail(by, failed[0])}", _proof(by, failed[0]))
    elif fired:
        note = "; a documented miss on held-out public data" if _state(by, "Public attack data") == "limit" else ""
        put("matched", "witnessed", "the rule matched the record of its real attack step" + note, _proof(by, "Lab run"))
    elif proven and all(_state(by, s) == "passed" for s in proven):
        put("matched", "modelled", "survived " + ", ".join(s.lower() for s in proven) + "; no real attack step has met it",
            _proof(by, proven[0]))
    else:
        put("matched", "open", "no tests say what the rule must match")

    if _state(by, "Query parity") == "failed":
        put("carried", "broken", _detail(by, "Query parity"), _proof(by, "Query parity"))
    elif alerted:
        put("carried", "witnessed", "the search deployed in the lab SIEM returned the event its rule matched",
            _proof(by, "Live SIEM"))
    elif _state(by, "Query parity") == "passed":
        put("carried", "modelled", _detail(by, "Query parity"), _proof(by, "Query parity"))
    else:
        put("carried", "open", "no query has been held against the rule")

    if _state(by, "Live SIEM") == "failed":
        put("raised", "broken", _detail(by, "Live SIEM"), _proof(by, "Live SIEM"))
    elif alerted:
        put("raised", "witnessed", _detail(by, "Live SIEM"), _proof(by, "Live SIEM"))
    else:
        put("raised", "open", _detail(by, "Lab run") or _detail(by, "Live SIEM") or "no live SIEM has been asked",
            _proof(by, "Lab run"))

    if stale:
        until = (rec.get("evidence") or {}).get("fresh_until", "")
        for link, entry in links.items():
            if entry["grade"] == "witnessed":
                put(link, FALLBACK[link], f"its witness expired on {until}: a lab run must fire it again", entry["proof"])

    order = [g["id"] for g in model["grades"]]
    lowest = min(TIE, key=lambda link: order.index(links[link]["grade"]))
    low = links[lowest]["grade"]
    name = {x["id"]: x["name"] for x in model["links"]}
    weakest = lowest if order.index(low) < order.index("witnessed") else None
    if weakest is None:
        estate = [x["id"] for x in model["links"] if x["scope"] == "estate" and links[x["id"]]["grade"] != "standing"]
        quiet = "In the lab every link was witnessed: quiet from it there is evidence."
        if estate:
            quiet += (" Where it runs, " + " and ".join(name[x] for x in estate) + " can only be witnessed there ("
                      + ", ".join(f"`{ESTATE_HINT[x]}`" for x in estate) + ").")
    else:
        why = links[lowest]["why"]
        quiet = f"Not evidence yet: {name[lowest]} is {low}. {why[:1].upper()}{why[1:]}."
    return {"id": rec["id"], "verdict": rec["verdict"], "links": links, "weakest": weakest,
            "weakest_grade": low, "quiet": quiet, "unmapped_stages": unmapped}


def chains(model: dict, status: dict | None = None) -> dict:
    status = status if status is not None else json.loads(STATUS_FILE.read_text(encoding="utf-8"))
    rows = [grade_chain(rec, model) for rec in status["detections"]]
    order = [g["id"] for g in model["grades"]]
    cells = dict.fromkeys(order, 0)
    for row in rows:
        for entry in row["links"].values():
            cells[entry["grade"]] += 1
    whole = sum(1 for r in rows if order.index(r["weakest_grade"]) >= order.index("witnessed"))
    standing = sum(1 for r in rows if r["links"]["delivered"]["grade"] == "standing")
    return {"rasd_chain": 1, "as_of": status.get("as_of"), "question": model["question"],
            "summary": {"detections": len(rows), "links": len(rows) * len(model["links"]), "cells": cells,
                        "witnessed_end_to_end": whole, "delivered_where_it_runs": standing},
            "detections": rows}


def sentence(doc: dict) -> str:
    s = doc["summary"]
    cells = ", ".join(f"{n} {g}" for g, n in s["cells"].items() if n)
    return (f"{s['witnessed_end_to_end']} of {s['detections']} chains witnessed end to end in a lab; "
            f"{s['delivered_where_it_runs']} of {s['detections']} watched where they run. "
            f"Of {s['links']} links: {cells}.")


def _weakest(model: dict, row: dict) -> str:
    if row["weakest"] is None:
        return "none in the lab"
    return next(x["name"] for x in model["links"] if x["id"] == row["weakest"])


def _cmds(names: list[str]) -> str:
    return " · ".join(f"`{n}`" for n in names) or "-"


def render_page(model: dict, doc: dict) -> str:
    out = ["# The RASD Model", "",
           "<!-- written by `rasd model --write` from tools/model.yml and status/status.json; edit those, not this page -->", "",
           f"**{model['question']}**", "",
           "Most of the time a detection says nothing. Whether that quiet means *nothing happened* or *nothing was "
           "looking* is the one question a detection library has to answer, and it is the question RASD is built on. "
           "Every folder, every command and every verdict in this repository has one place in the answer.", "",
           '<img src="assets/chain.svg" alt="The five links between a behaviour and an alert, and the route between detections" width="760">', "",
           "## Three laws", ""]
    for i, law in enumerate(model["laws"], 1):
        out += [f"**{i}. {law['title']}.** {law['text']}", ""]
    out += ["## Five links", "",
            "Quiet is evidence only while all five hold. Each link has a claim, a way it breaks, the files that state it, "
            "the commands that try to break it, and a control: the link broken on purpose, to show its guard can fail.", "",
            "| | Link | The claim | It breaks when | Stated in | Broken by | Control |", "|:-:|---|---|---|---|---|---|"]
    for i, link in enumerate(model["links"], 1):
        stated = " · ".join(f"[{p}](../{p})" for p in link["stated_in"])
        out.append(f"| {i} | **{link['name']}** | {link['claim']} | {link['breaks_when']} | {stated} | "
                   f"{_cmds(on(model, link['id'], 'assurance', control=False))} | {_cmds(on(model, link['id'], control=True))} |")
    route = model["route"]
    out += ["", "## The route", "",
            f"{route['claim']} A chain is one detection; the route is what lies between them.", "",
            "| Stated in | Walked by | Control |", "|---|---|---|",
            "| " + " · ".join(f"[{p}](../{p})" for p in route["stated_in"]) + f" | {_cmds(on(model, 'route', 'assurance', control=False))} "
            f"| {_cmds(on(model, 'route', control=True))} |", "",
            "## Three verbs", "",
            "Foundation → Assurance → Decision is what RASD does to every link.", "",
            "| Layer | What it does to a link |", "|---|---|"]
    out += [f"| **{verb.capitalize()}** | {what} |" for verb, what in model["verbs"].items()]
    out += ["", "## Six grades", "", "A link carries one grade, and a chain is as strong as its weakest link.", "",
            "| Grade | Meaning |", "|---|---|"]
    out += [f"| `{g['id']}` | {g['meaning']} |" for g in model["grades"]]
    library = [x["name"] for x in model["links"] if x["scope"] == "library"]
    estate = [x["name"] for x in model["links"] if x["scope"] == "estate"]
    out += ["", "## What travels with the library, and what only your estate can witness", "",
            f"**{', '.join(library)}** are properties of the rule, its query and the SIEM product. A lab witness of them "
            "travels with the repository: the raw run is kept and recomputed on every build.", "",
            f"**{' and '.join(estate)}** are properties of the place a detection runs: its sensors, its forwarders, its "
            "audit policy. A lab can show they held once on lab hosts. Whether they hold on your hosts today is something "
            "only your own telemetry can say, which is what [`rasd adopt`](ENTERPRISE_ADOPTION.md), `rasd doctor` and "
            "`rasd health` read.", "",
            "## Where the library stands", "", sentence(doc), "",
            "| Detection | Verdict | " + " | ".join(x["name"] for x in model["links"]) + " | Weakest link |",
            "|---|---|" + "---|" * (len(model["links"]) + 1)]
    for row in doc["detections"]:
        marks = " | ".join(row["links"][x["id"]]["grade"] for x in model["links"])
        out.append(f"| `{row['id']}` | {row['verdict']} | {marks} | {_weakest(model, row)} |")
    out += ["", "`rasd model --detection <id>` prints one chain with the reason and the file behind every grade; "
            "the same record is [status/chain.json](../status/chain.json).", "",
            "## Every command's place", "",
            "One place each. A command that states a link belongs to the Foundation, one that tries to break it to the "
            "Assurance layer, one that acts on what survived to the Decision layer. `rasd model --check` fails the build "
            "when a command has no place.", ""]
    for place in places(model):
        names = on(model, place["id"])
        out += [f"### {place['name']}", "", "| Command | Layer | What it is for |", "|---|---|---|"]
        out += [f"| `rasd {n}` | {model['commands'][n]['verb'].capitalize()}"
                f"{' · control' if model['commands'][n].get('control') else ''} | {model['commands'][n]['role']} |" for n in names]
        out.append("")
    out += ["## What the model does not claim", "",
            "- A witnessed chain is evidence about the attack step that was run, on the hosts it was run on. It says "
            "nothing about a technique no step exercises.",
            "- `modelled` is a statement about RASD's own model of a rule or a query language. Where a live system was "
            "compared with the model, the page of that comparison says which product and version.",
            "- Quiet that is evidence in a lab is not evidence on an estate until Seen and Delivered are read there.",
            "- The grades are computed from the status record. A link nobody tested is `open`, never assumed to hold.", ""]
    return "\n".join(out)


def _text(x: float, y: float, s: str, size: int, fill: str, weight: str = "normal", anchor: str = "middle") -> str:
    return (f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
            f'text-anchor="{anchor}">{escape(s)}</text>')


def _wrap(s: str, width: int) -> list[str]:
    lines: list[str] = []
    for word in s.split():
        if lines and len(lines[-1]) + 1 + len(word) <= width:
            lines[-1] += " " + word
        else:
            lines.append(word)
    return lines


def render_svg(model: dict) -> str:
    w, h, n = 1520, 760, len(model["links"])
    gap, left = 28, 40
    box = (w - 2 * left - gap * (n - 1)) / n
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" '
           'aria-label="RASD: five links between a behaviour and an alert, and the route between detections">',
           f'<rect width="100%" height="100%" rx="18" fill="{NIGHT}"/>',
           _text(w / 2, 70, model["question"], 30, INK, "bold"),
           _text(w / 2, 108, "Only while five links hold. RASD states each one, tries to break it, and decides on what survived.", 20, GREY),
           _text(left, 176, "the behaviour", 19, GREY, anchor="start"), _text(w - left, 176, "the alert", 19, GREY, anchor="end"),
           f'<line x1="{left + 140}" y1="170" x2="{w - left - 100}" y2="170" stroke="{GREY}" stroke-width="1.5" stroke-dasharray="3 7"/>']
    for i, link in enumerate(model["links"]):
        x = left + i * (box + gap)
        edge = SAND if link["scope"] == "estate" else TEAL
        out.append(f'<rect x="{x}" y="200" width="{box}" height="330" rx="14" fill="{PANEL}" stroke="{edge}" stroke-width="3"/>')
        out.append(_text(x + 24, 250, f"{i + 1}", 22, edge, "bold", "start"))
        out.append(_text(x + 52, 250, link["name"], 28, INK, "bold", "start"))
        for j, line in enumerate(_wrap(link["claim"], 23)):
            out.append(_text(x + 24, 292 + j * 26, line, 18, INK, anchor="start"))
        out.append(_text(x + 24, 400, "breaks when", 15, edge, "bold", "start"))
        for j, line in enumerate(_wrap(link["breaks_when"], 28)[:5]):
            out.append(_text(x + 24, 426 + j * 22, line, 15, GREY, anchor="start"))
        if i < n - 1:
            ax = x + box + 4
            out.append(f'<path d="M{ax} 365 h{gap - 12} m-8 -7 l8 7 l-8 7" stroke="{INK}" stroke-width="2.5" fill="none"/>')
    out += [f'<rect x="{left}" y="556" width="{w - 2 * left}" height="74" rx="14" fill="{PANEL}" stroke="{SAGE}" stroke-width="3"/>',
            _text(left + 24, 602, "The route", 26, INK, "bold", "start"),
            _text(left + 190, 601, "An intruder walks between detections: every step is alerted, or its quiet is explained.", 19, INK, anchor="start"),
            f'<rect x="{left}" y="668" width="18" height="18" rx="4" fill="none" stroke="{SAND}" stroke-width="3"/>',
            _text(left + 30, 683, "only your estate can witness it", 17, GREY, anchor="start"),
            f'<rect x="{left + 330}" y="668" width="18" height="18" rx="4" fill="none" stroke="{TEAL}" stroke-width="3"/>',
            _text(left + 360, 683, "a lab witness travels with the library", 17, GREY, anchor="start"),
            _text(w - left, 683, "Foundation states it  →  Assurance tries to break it  →  Decision acts on what survived", 17, SAND, anchor="end"),
            "</svg>", ""]
    return "\n".join(out)


def files(model: dict, doc: dict) -> dict[Path, str]:
    return {PAGE: render_page(model, doc), SVG: render_svg(model),
            CHAIN_FILE: json.dumps(doc, indent=1, ensure_ascii=False) + "\n"}


def show_model(model: dict, doc: dict) -> None:
    print(model["question"] + "\n")
    for i, law in enumerate(model["laws"], 1):
        print(f"  law {i}  {law['title']}")
    print()
    for i, link in enumerate(model["links"], 1):
        print(f"  {i} {link['name']:<10} {link['claim']}")
        print(f"    {'states':<10} {', '.join([*on(model, link['id'], 'foundation'), *link['stated_in']])}")
        print(f"    {'breaks':<10} {', '.join(on(model, link['id'], 'assurance', control=False))}")
        print(f"    {'control':<10} {', '.join(on(model, link['id'], control=True))}")
    print(f"\n  {'the route':<12} {', '.join(on(model, 'route'))}")
    print(f"  {'the whole':<12} {', '.join(on(model, 'whole'))}")
    print("\n" + sentence(doc))
    print("rasd model --chains shows every detection; rasd model --detection ID shows one.")


def show_chains(model: dict, doc: dict) -> None:
    width = max(len(r["id"]) for r in doc["detections"])
    print(f"{'detection':<{width}}  " + "  ".join(f"{x['name']:<9}" for x in model["links"]) + "  weakest")
    for row in doc["detections"]:
        marks = "  ".join(f"{row['links'][x['id']]['grade']:<9}" for x in model["links"])
        print(f"{row['id']:<{width}}  {marks}  {_weakest(model, row)}")
    print("\n" + sentence(doc))


def show_one(model: dict, doc: dict, wanted: str) -> int:
    rows = [r for r in doc["detections"] if wanted.lower() in r["id"].lower()]
    if len(rows) != 1:
        print(f"'{wanted}' matches {len(rows)} detections" + (": " + ", ".join(r["id"] for r in rows) if rows else ""))
        return 2
    row = rows[0]
    print(f"{row['id']}  ({row['verdict']})\n")
    for link in model["links"]:
        entry = row["links"][link["id"]]
        print(f"  {link['name']:<10} {entry['grade']:<10} {entry['why']}")
        if entry["proof"]:
            print(f"  {'':<21} {entry['proof']}")
    print(f"\n  quiet      {row['quiet']}")
    return 0


def show_where(model: dict, command: str) -> int:
    entry = model["commands"].get(command)
    if entry is None:
        print(f"'{command}' is not a rasd command. rasd model lists every one.")
        return 2
    place = next(p for p in places(model) if p["id"] == entry["place"])
    print(f"rasd {command}\n  place   {place['name']}" + (f": {place['claim']}" if place.get("claim") else ""))
    print(f"  layer   {entry['verb'].capitalize()}: {model['verbs'][entry['verb']]}" + (" (a control)" if entry.get("control") else ""))
    print(f"  role    {entry['role']}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--chains", action="store_true")
    ap.add_argument("--detection")
    ap.add_argument("--where", nargs="+")
    ap.add_argument("--json")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    model = load_model()
    if args.where:
        return show_where(model, " ".join(args.where))
    doc = chains(model)
    if args.check:
        problems = check_model(model, cli_commands())
        problems += [f"{row['id']}: status stage `{s}` maps to no link" for row in doc["detections"] for s in row["unmapped_stages"]]
        problems += [f"{path.relative_to(ROOT).as_posix()} is out of date: run `rasd model --write`"
                     for path, text in files(model, doc).items()
                     if not path.exists() or path.read_text(encoding="utf-8") != text]
        for p in problems:
            print(f"  FAIL  {p}")
        print(f"model: {len(model['commands'])} commands placed, {len(model['links'])} links and the route, "
              f"{sum(1 for c in model['commands'].values() if c.get('control'))} controls"
              + (f"; {len(problems)} problem{'' if len(problems) == 1 else 's'}" if problems else "; in order"))
        return 1 if problems else 0
    if args.write:
        for path, text in files(model, doc).items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"[+] {path.relative_to(ROOT).as_posix()}")
        return 0
    if args.json:
        Path(args.json).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        print(f"[+] JSON: {args.json}")
        return 0
    if args.detection:
        return show_one(model, doc, args.detection)
    if args.chains:
        show_chains(model, doc)
        return 0
    show_model(model, doc)
    return 0


if __name__ == "__main__":
    sys.exit(main())

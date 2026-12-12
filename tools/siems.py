#!/usr/bin/env python3
"""
siems.py - what each SIEM does differently with each detection: `rasd parity siems`.

One rule, six queries: Splunk SPL, Microsoft Sentinel KQL, Microsoft Defender XDR advanced hunting, Elastic ES|QL
and Elastic EQL (each Elastic one on the rule's own field names and on ECS). The queries are generated, and
`rasd parity` holds each against the tested rule on the same corpus; what a reviewer still needs is where the
languages part: how each reads case, a missing field, a regular expression, a number and a field name, which
backend has no form for a rule and why, and which of those verdicts a live SIEM has confirmed.

Everything here is computed: the constructs from the rule, the mechanics from the converters (tools/convert.py,
tools/mappings.yml), the verdict counts from the parity record (detect/parity.json, `rasd parity --write`), the live
runs from detect/parity_live.yml. Nothing is written by hand into docs/SIEM_DIFFERENCES.md.

Usage
  rasd parity siems                      per detection, one line per SIEM
  rasd parity siems --detection T1039    one detection in full
  rasd parity siems --write | --check    docs/SIEM_DIFFERENCES.md
  rasd parity siems --json
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DIM, RED, RESET, ROOT, load_detections, write_output
from convert import DEFENDER, MAPPINGS, MAX_REGEX_LENGTH, convert, ecs_columns, eql_regex, logsource_key, numeric_fields, referenced_fields
from sigma_engine import SigmaError

RECORD = ROOT / "detect" / "parity.json"
LIVE = ROOT / "detect" / "parity_live.yml"
OUT = ROOT / "docs" / "SIEM_DIFFERENCES.md"
SIEMS = [("spl", "Splunk SPL", "spl"), ("kql", "Microsoft Sentinel KQL", "kql"), ("mde", "Microsoft Defender XDR", DEFENDER),
         ("esql", "Elastic ES|QL", "esql"), ("esql_ecs", "Elastic ES|QL on ECS", "esql-ecs"),
         ("eql", "Elastic EQL", "eql"), ("eql_ecs", "Elastic EQL on ECS", "eql-ecs")]

MECHANICS = {
    "case": {
        "spl": "`lower()` of the field against the lower-cased value, `(?i)` in `match()`; PCRE folds ASCII and the two "
               "non-ASCII twins (U+017F long s, U+212A Kelvin sign)",
        "kql": "`=~`, `contains`, `startswith`, `endswith`; `(?i)` in `matches regex`",
        "mde": "as Sentinel, over the columns the query rebuilds",
        "esql": "`TO_LOWER()` of the field against the lower-cased value through `LIKE`; a `(?i)` pattern lower-cased "
                "for `RLIKE`",
        "eql": "no lower-case function and ASCII-only `~` operators, so a case-sensitive `regex` whose classes hold "
               "every character Python's own folding accepts for each letter (k: k, K and the Kelvin sign)",
    },
    "missing": {
        "spl": "null, and NOT null is null: inside a negated branch the field is read as `coalesce('F', \"\")`",
        "kql": "a string column is `\"\"`, never null; a numeric comparison on a missing value is null",
        "mde": "as Sentinel",
        "esql": "every predicate wrapped in `COALESCE(..., false)`",
        "eql": "every predicate guarded by `F != null`, so it is false, not null, under a query and under a script",
    },
    "regex": {
        "spl": "PCRE, a search",
        "kql": "RE2, a search",
        "mde": "RE2, a search",
        "esql": "Lucene over the whole value: `.*` added for a search, anchors become the absence of it, `\\b` "
                "rewritten into classes where its neighbours are decidable, refused elsewhere",
        "eql": "as ES|QL, over the raw value with case folded into the classes",
    },
    "numbers": {
        "spl": "`F=4625` compares numbers when both sides are numbers",
        "kql": "`F == 4625` on a numeric column",
        "mde": "as Sentinel",
        "esql": "a double on the native schema; on ECS `event.code` and the like are keywords, compared as text",
        "eql": "as ES|QL",
    },
    "names": {
        "spl": "the rule's own field names (the Splunk app's props map the TA's)",
        "kql": "the rule's own names; on `SecurityEvent` and `Event` every field that is no column is extracted from "
               "`EventData` before the filter",
        "mde": "rebuilt from Defender columns: a path from `FolderPath` and `FileName`, an account from domain and name, a "
               "registry key with Defender's hive names",
        "esql": "the rule's own names (esql), or the ECS columns of profiles/elastic-ecs.yml (esql-ecs)",
        "eql": "the rule's own names (eql), or the same ECS columns (eql-ecs); an `ip` column compared as an address "
               "through `cidrMatch`",
    },
}


def _patterns(detection: dict) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []

    def walk(sel: Any) -> None:
        if isinstance(sel, list):
            for item in sel:
                walk(item)
        elif isinstance(sel, dict):
            for key, value in sel.items():
                field, *mods = key.split("|")
                if "re" in mods:
                    for v in value if isinstance(value, list) else [value]:
                        out.append((field, str(v)))

    for name, sel in detection.items():
        if name != "condition":
            walk(sel)
    return out


def constructs(rule: dict) -> dict:
    """What in this rule the languages read differently."""
    det = rule["detection"]
    pats = _patterns(det)
    cond = " ".join(det["condition"] if isinstance(det["condition"], list) else [det["condition"]])
    text = json.dumps({k: v for k, v in det.items() if k != "condition"}, ensure_ascii=False)
    return {"logsource": logsource_key(rule), "fields": referenced_fields(det), "numeric": sorted(numeric_fields(rule)),
            "regex": len(pats), "regex_ci": sum(1 for _, p in pats if p.startswith("(?i)")),
            "boundary": sum(1 for _, p in pats if re.search(r"(?<!\\)\\b", p)),
            "shorthand": sorted({m for _, p in pats for m in re.findall(r"(?<!\\)\\([wWdD])", p)}),
            "anchors": sum(1 for _, p in pats if "^" in p or p.endswith("$")),
            "negation": " not " in f" {cond} ".lower(), "wildcards": bool(re.search(r'[^\\]\*', text)) and "|re" not in text}


def kql_extracted(rule: dict) -> list[str]:
    cfg = MAPPINGS["kql"].get("eventdata") or {}
    if logsource_key(rule) not in cfg.get("logsources", []):
        return []
    fmap, native = MAPPINGS["kql"].get("fields") or {}, set(cfg.get("native", []))
    return [fmap.get(f, f) for f in referenced_fields(rule["detection"]) if fmap.get(f, f) not in native]


def notes(rule: dict, c: dict) -> dict[str, list[str]]:
    """The differences that apply to this rule, per backend."""
    out: dict[str, list[str]] = {k: [] for k, _, _ in SIEMS}
    if c["regex_ci"]:
        out["spl"].append(f"{c['regex_ci']} case-insensitive pattern(s) under PCRE's folding")
        out["eql"].append(f"{c['regex_ci']} case-insensitive pattern(s) with the folding written into the classes")
        out["eql_ecs"].append(out["eql"][-1])
    if c["regex"]:
        out["kql"].append(f"{c['regex']} pattern(s) run by RE2")
        for k in ("esql", "esql_ecs", "eql", "eql_ecs"):
            out[k].append(f"{c['regex']} pattern(s) as Lucene over the whole value")
    if c["boundary"]:
        for k in ("esql", "esql_ecs", "eql", "eql_ecs"):
            out[k].append(f"{c['boundary']} word boundary(ies) rewritten under ASCII word characters: a non-ASCII letter "
                          "beside one can read differently from the engine's Unicode \\b")
    if c["shorthand"]:
        for k in ("esql", "esql_ecs", "eql", "eql_ecs"):
            out[k].append("\\" + ", \\".join(c["shorthand"]) + " read as ASCII (the engine's are Unicode)")
    folded_long = 0
    for _field, pattern in _patterns(rule["detection"]):
        with contextlib.suppress(SigmaError):
            folded_long += len(eql_regex(pattern)) > MAX_REGEX_LENGTH
    if folded_long:
        for k in ("eql", "eql_ecs"):
            out[k].append(f"{folded_long} pattern(s) past index.max_regex_length once folded, sent with regex~ (ASCII folding)")
    if c["negation"]:
        out["spl"].append("negated fields read through coalesce(F, \"\")")
        for k in ("esql", "esql_ecs"):
            out[k].append("negated predicates hold through COALESCE(..., false)")
        for k in ("eql", "eql_ecs"):
            out[k].append("negated predicates hold through their F != null guard")
    extracted = kql_extracted(rule)
    if extracted:
        out["kql"].append("extracted from EventData: " + ", ".join(extracted))
    if c["numeric"]:
        out["esql_ecs"].append("compared as text on ECS: " + ", ".join(c["numeric"]))
        out["eql_ecs"].append(out["esql_ecs"][-1])
    if logsource_key(rule) in MAPPINGS["esql_ecs"]["logsources"]:
        try:
            cols = ecs_columns(rule)
        except (SigmaError, KeyError):
            cols = {}
        ips = [f"{f} as {col}" for f, (col, kind) in cols.items() if kind == "ip"]
        if ips:
            out["esql_ecs"].append("an address column read through TO_STRING: " + ", ".join(ips))
            out["eql_ecs"].append("an address column compared as an address (cidrMatch): " + ", ".join(ips)
                                  + "; text that names the same address another way reads equal")
    return out


def live_runs() -> list[dict]:
    return (yaml.safe_load(LIVE.read_text(encoding="utf-8")) or {}).get("runs", []) if LIVE.exists() else []


def build() -> list[dict]:
    record = json.loads(RECORD.read_text(encoding="utf-8")) if RECORD.exists() else {"detections": {}}
    runs = live_runs()
    rows = []
    for det in load_detections():
        c = constructs(det.rule)
        n = notes(det.rule, c)
        par = record["detections"].get(det.id, {})
        siems = []
        for key, label, backend in SIEMS:
            try:
                convert(det.rule, backend)
                form = None
            except SigmaError as e:
                form = str(e)
            p = par.get(key) if key in ("kql", "spl", "mde", "eql", "eql_ecs") else None
            if key == "mde" and p is None and form is None:
                form = "no Defender table for this log source"
            modelled = ("not held by `rasd parity` (proven live only)" if key in ("esql", "esql_ecs") else
                        "no record" if not p else
                        f"{p['identical']} of {p.get('rows', par.get('events'))} identical" if "identical" in p else
                        p.get("not_translatable", ""))
            now = hashlib.sha256((det.folder / "rule.yml").read_bytes()).hexdigest()[:16]
            live = [f"{r['siem']} {r['date']}" + ("" if r["rules"][det.id] == now else " (on an earlier text of the rule)")
                    + "".join(f" ({x['text']})" for x in r.get("exceptions") or [] if x["detection"] == det.id and key in x["backends"])
                    for r in runs if key in r.get("backends", []) and det.id in (r.get("rules") or {})]
            siems.append({"siem": label, "backend": key, "form": form, "modelled": modelled, "live": live,
                          "differs": n[key]})
        rows.append({"detection": det.id, "logsource": c["logsource"], "fields": c["fields"], "constructs": c,
                     "siems": siems})
    return rows


def render(rows: list[dict]) -> str:
    runs = live_runs()
    out = ["# What each SIEM does differently, per detection", "",
           "Generated by `rasd parity siems` from the rules, the converters (`tools/convert.py`, `tools/mappings.yml`), "
           "the parity record (`detect/parity.json`, `rasd parity --write`) and the live runs (`detect/parity_live.yml`). "
           "Modelled verdicts are RASD's model of each language holding the generated query against the tested rule on "
           "the same corpus; a live run is a real SIEM doing the same. Do not edit by hand.", "",
           "## How each language reads a rule", "",
           "| | Splunk SPL | Sentinel KQL | Defender XDR | Elastic ES\\|QL | Elastic EQL |", "|---|---|---|---|---|---|"]
    for k, label in (("case", "Case-insensitive text"), ("missing", "A missing field"), ("regex", "Regular expressions"),
                     ("numbers", "Numbers"), ("names", "Field names")):
        m = MECHANICS[k]
        out.append("| " + " | ".join([label] + [m[x].replace("|", "\\|") for x in ("spl", "kql", "mde", "esql", "eql")]) + " |")
    out += ["", "## Live runs", "", "| SIEM | Date | Where | Backends | Result |", "|---|---|---|---|---|"]
    for r in runs:
        out.append(f"| {r['siem']} | {r['date']} | {r['where']} | {', '.join(r['backends'])} | {r['result']} |")
    out += ["", "Correlations (event counts over a window) are not in this table: `rasd correlate` holds their SPL and KQL, "
            "and EQL has no aggregation to express a count.", ""]
    for r in rows:
        c = r["constructs"]
        out += [f"## {r['detection']}", "",
                f"Log source `{r['logsource']}` · fields {', '.join(f'`{f}`' for f in r['fields'])} · "
                f"{c['regex']} regular expression(s), {c['boundary']} with a word boundary · "
                f"{'a negated selection' if c['negation'] else 'no negation'}", "",
                "| SIEM | Form | Modelled verdicts | Live | What differs here |", "|---|---|---|---|---|"]
        for s in r["siems"]:
            form = "written" if s["form"] is None else "none: " + s["form"].replace("|", "\\|")
            out.append("| " + " | ".join([s["siem"].replace("|", "\\|"), form, s["modelled"].replace("|", "\\|"),
                                          ("; ".join(s["live"]) or "not run live").replace("|", "\\|"),
                                          ("; ".join(s["differs"]) or "nothing beyond the table above").replace("|", "\\|")]) + " |")
        out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--detection")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    rows = build()
    if args.write or args.check:
        body = render(rows) + "\n"
        if args.check:
            if not OUT.exists() or OUT.read_text(encoding="utf-8") != body:
                print(f"{RED}[STALE]{RESET} docs/SIEM_DIFFERENCES.md (run: rasd parity siems --write)")
                return 1
            return 0
        write_output(OUT, body)
        print(f"SIEM differences: {len(rows)} detections, {len(SIEMS)} query forms each")
        return 0
    if args.detection:
        rows = [r for r in rows if args.detection.lower() in r["detection"].lower()]
        if not rows:
            print(f"{RED}no detection matches {args.detection}{RESET}")
            return 2
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    for r in rows:
        print(f"{BOLD}{r['detection']}{RESET} {DIM}{r['logsource']}{RESET}")
        for s in r["siems"]:
            form = "" if s["form"] is None else f"{RED}no form{RESET} {DIM}{s['form']}{RESET} "
            print(f"  {s['siem']:<24} {form}{s['modelled']}" + (f"  {DIM}live: {'; '.join(s['live'])}{RESET}" if s["live"] else ""))
            if args.detection:
                for d in s["differs"]:
                    print(f"      {DIM}{d}{RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

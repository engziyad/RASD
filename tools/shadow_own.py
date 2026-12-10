#!/usr/bin/env python3
"""
shadow_own.py - RASD-Shadow for a rule of your own: the spellings that slip past it, and a second rule for them.

`rasd shadow` proves the shadow rules written beside the library's detections. This is the same technique for a
Sigma rule that is not in the library:

  rasd shadow RULE.yml [RULE.yml ...]

For each rule it builds a realistic event the rule fires on, rewrites it every way the fuzzer knows and keeps the
spellings the rule no longer catches (what `rasd certify RULE.yml` lists). Then it writes shadow rules for them.
A shadow is the rule read again with one tolerance, minus everything the rule already fires on:

  quotes_inside_words      a quote inside or around a word the rule reads (/cr"eate", "-urlcache"). Nothing
                           writes a word this way by accident: an alert here says the command was shaped
  blanks_between_words     more than one blank, or a tab, where the rule reads one blank
  dash_or_slash_switch     a switch written with the other of - and /
  either_path_separator    a path written with / where the rule reads a backslash, or the reverse
  words_inside_encoded_command   the words the rule reads, as they are or inside the Base64 text of a PowerShell
                           encoded command, where the command line no longer spells them (tools/encoded.py)

A tolerance is offered only when the shadow it gives catches a spelling that slipped. Every shadow that is offered
carries its proof: it can fire, no event fires it and the rule together (proven with the automata of
tools/certify.py for every event the fields can hold), each spelling it is said to close fires it in the engine,
and the KQL and SPL it converts to agree with the engine on every spelling tried. What it does not do is said too:
a spelling no tolerance reaches is listed as left open, with what in the rule to change.

  --shadows FILE   shadow rules you wrote yourself, in the form of the library's shadows.yml (a list under
                   `shadows:`, each with name, title, level, detection); they are composed and proven the same way
  --may            also write the shadow for a spelling that only may run (it depends on the program: by default
                   such a spelling is listed with the tolerance that would read it, for you to try first)
  --export FILE    replay the rule and its shadows on your own logs: how often each fired, and on what
  --out DIR        write each shadow as a Sigma rule with its KQL and SPL, the widened selections as shadows.yml
                   for you to keep and edit, and the report
  --json           the whole answer as JSON

Only Windows process creation rules get shadows written for them: that is the kind of record the fuzzer rewrites.
A regular expression in your rule is kept as you wrote it; a spelling that only a rewritten expression would catch
is left open and said so.
"""
from __future__ import annotations

import copy
import json
import re
import sys
import uuid
from datetime import date
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import certify
import encoded
from common import BOLD, DIM, GREEN, RED, RESET, VERSION, YELLOW, load_jsonl, md_text, write_output
from convert import convert, logsource_key
from parity import compile_query
from replay import CANARY, HOST_FIELDS, first, route
from sigma_engine import SigmaError, compile_rule, conditions, matches, selection_names
from validate import lint_rule

FORMAT = 1
WIDENED = ("CommandLine", "ParentCommandLine", "ImagePath", "Details")     # the fields a spelling can be changed in
AFFIX = {"contains", "startswith", "endswith"}
NAMESPACE = uuid.UUID("6f0f7f5e-3a44-4f0a-9d0e-2b7c1c9d5a10")
ANY, ONE = object(), object()


class OwnError(Exception):
    """A rule or a shadow file that cannot be read as what it was given as."""


# --------------------------------------------------------------------------- #
# The rule's condition, with every pattern spelled out
# --------------------------------------------------------------------------- #
def explicit(detection: dict) -> str:
    """The rule's condition as one expression that names every selection: `1 of selection_*` and `all of them`
    become the selections they stand for, so a selection added beside them is not swept in."""
    names = [n for n in selection_names(detection) if n not in ("condition", "timeframe")]

    def spelled(m: re.Match) -> str:
        count, pattern = m.group(1).lower(), m.group(2)
        if count not in ("1", "any", "all"):
            raise OwnError(f"the condition counts selections ({m.group(0)}): RASD does not write a shadow for that")
        chosen = names if pattern.lower() == "them" else \
            [n for n in names if re.fullmatch(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."), n)]
        if not chosen:
            raise OwnError(f"the condition names no selection with '{m.group(0)}'")
        return "(" + (" and " if count == "all" else " or ").join(chosen) + ")"

    parts = [re.sub(r"\b(\d+|any|all)\s+of\s+([A-Za-z0-9_*?]+)", spelled, c, flags=re.I) for c in conditions(detection)]
    return " or ".join(f"({p})" for p in parts) if len(parts) > 1 else parts[0]


def _tokens(text: str) -> list[str]:
    return re.findall(r"\(|\)|[A-Za-z0-9_.-]+", text)


def _parse(tokens: list[str]) -> Any:
    """or-expression := and-expression (or and-expression)*, with not and parentheses; a name is a string."""
    pos = 0

    def factor() -> Any:
        nonlocal pos
        if pos >= len(tokens):
            raise OwnError("the condition ends early")
        tok = tokens[pos]
        pos += 1
        if tok.lower() == "not":
            return ("not", factor())
        if tok == "(":
            inner = either()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise OwnError("the condition has a parenthesis that is not closed")
            pos += 1
            return inner
        if tok == ")" or tok.lower() in ("and", "or"):
            raise OwnError(f"the condition cannot be read at '{tok}'")
        return tok

    def both() -> Any:
        nonlocal pos
        items = [factor()]
        while pos < len(tokens) and tokens[pos].lower() == "and":
            pos += 1
            items.append(factor())
        return items[0] if len(items) == 1 else ("and", *items)

    def either() -> Any:
        nonlocal pos
        items = [both()]
        while pos < len(tokens) and tokens[pos].lower() == "or":
            pos += 1
            items.append(both())
        return items[0] if len(items) == 1 else ("or", *items)

    tree = either()
    if pos != len(tokens):
        raise OwnError(f"the condition cannot be read at '{tokens[pos]}'")
    return tree


def _render(tree: Any, twins: dict[str, str], negated: bool = False) -> str:
    """The condition again, each selection that counts toward firing replaced by its widened twin. A selection
    under `not` is an exclusion: it is kept as the rule has it."""
    if isinstance(tree, str):
        return tree if negated else twins.get(tree, tree)
    if tree[0] == "not":
        return f"not {_render(tree[1], twins, not negated)}" if isinstance(tree[1], str) else f"not ({_render(tree[1], twins, not negated)})"
    joined = f" {tree[0]} ".join(_render(t, twins, negated) if isinstance(t, str) or t[0] == "not" else f"({_render(t, twins, negated)})"
                                 for t in tree[1:])
    return joined


# --------------------------------------------------------------------------- #
# One literal, read again with a tolerance
# --------------------------------------------------------------------------- #
def _items(value: str, wildcards: bool) -> list[Any]:
    """The characters of a value; in a plain equality * and ? are wildcards unless a backslash stands before them."""
    out: list[Any] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if wildcards and ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?":
            out.append(value[i + 1])
            i += 2
            continue
        out.append(ANY if wildcards and ch == "*" else ONE if wildcards and ch == "?" else ch)
        i += 1
    return out


def _piece(item: Any) -> str:
    """One character as a pattern every dialect reads the same way: a backslash only before what a pattern reads."""
    return ".*" if item is ANY else "." if item is ONE else ("\\" + item if item in ".^$*+?{}[]\\|()" else item)


def quotes(items: list[Any]) -> str:
    return '"*'.join(_piece(i) for i in items)


def blanks(items: list[Any]) -> str:
    out, i = [], 0
    while i < len(items):
        if items[i] == " ":
            while i < len(items) and items[i] == " ":
                i += 1
            out.append(r"\s+")
            continue
        out.append(_piece(items[i]))
        i += 1
    return "".join(out)


def switch(items: list[Any]) -> str:
    return "".join("[-/]" if c in ("-", "/") and (i == 0 or items[i - 1] == " ") and i + 1 < len(items)
                   and isinstance(items[i + 1], str) and items[i + 1].isalnum() else _piece(c) for i, c in enumerate(items))


def separators(items: list[Any]) -> str:
    out = []
    for i, c in enumerate(items):
        before, after = (items[i - 1] if i else None), (items[i + 1] if i + 1 < len(items) else None)
        path = c == "\\" or (c == "/" and before not in (None, " ", ":", "/") and after != "/")
        out.append(r"[\\/]" if path else _piece(c))
    return "".join(out)


def inside_base64(items: list[Any], cased: bool = False) -> str | None:
    """A word as it is, or as it stands inside Base64 of UTF-16LE text: what PowerShell decodes and runs when its
    code is given as an encoded command. None for a word with a wildcard, with a character Base64 patterns are not
    built for, or shorter than four characters (its Base64 patterns would be met by chance)."""
    if len(items) < 4 or not all(isinstance(c, str) for c in items):
        return None
    try:
        found = encoded.search("".join(items), insensitive=not cased)
    except ValueError:
        return None
    plain = "".join(_piece(c) if cased or not (c.isascii() and c.isalpha()) else f"[{c.lower()}{c.upper()}]" for c in items)
    return "(?:" + "|".join([plain, *found]) + ")"


TOLERANCES = (
    ("quotes_inside_words", "evasion", quotes, "Quotes Inside a Word the Rule Reads",
     "a quote inside or around a word the rule reads. Windows removes the quotes before most programs read their "
     "arguments, so the command runs, while a rule that expects each word unbroken finds nothing. Nothing writes a "
     "word this way by accident."),
    ("blanks_between_words", "variant", blanks, "More Than One Blank Where the Rule Reads One",
     "more than one blank, or a tab, where the rule reads a single blank. The program is given the same arguments."),
    ("dash_or_slash_switch", "variant", switch, "A Switch Written With the Other of - and /",
     "a switch written with / where the rule reads -, or the reverse. Many Windows programs take both."),
    ("either_path_separator", "variant", separators, "A Path Written With the Other Separator",
     "a path written with / where the rule reads a backslash, or the reverse. Most Windows interfaces take both."),
    ("words_inside_encoded_command", "evasion", inside_base64, "Words the Rule Reads, Inside a PowerShell Encoded Command",
     "the words it reads being given inside the Base64 text of a PowerShell encoded command, where the command line no "
     "longer spells them. PowerShell decodes the text and runs it. Each word is read as it is, or inside Base64 of "
     "UTF-16LE text at the three places its first byte can take in a group of three bytes."),
)


def widen_selection(sel: Any, how) -> tuple[Any, int, int]:
    """A selection with every literal it reads on a command line read again with a tolerance: the selection, how many
    matchers changed, and how many regular expressions were kept as they are."""
    if isinstance(sel, list):
        if not all(isinstance(s, dict) for s in sel):
            return sel, 0, 0
        parts = [widen_selection(s, how) for s in sel]
        return [p[0] for p in parts], sum(p[1] for p in parts), sum(p[2] for p in parts)
    if not isinstance(sel, dict):
        return sel, 0, 0
    out: dict[str, Any] = {}
    changed = kept = 0
    for key, value in sel.items():
        field, *mods = key.split("|")
        values = value if isinstance(value, list) else [value]
        if field not in WIDENED:
            out[key] = copy.deepcopy(value)
            continue
        if "re" in mods:
            kept += 1
            out[key] = copy.deepcopy(value)
            continue
        if set(mods) - AFFIX - {"all", "cased"} or not values or not all(isinstance(v, str) and v for v in values):
            out[key] = copy.deepcopy(value)
            continue
        if how is inside_base64:                   # a word found anywhere: an anchored one has no place inside Base64
            found = [inside_base64(_items(v, wildcards=False), "cased" in mods) for v in values] if "contains" in mods else [None]
            new_key = f"{field}|re" + ("|all" if "all" in mods else "")
            if any(f is None for f in found) or new_key in out:
                out[key] = copy.deepcopy(value)
                continue
            out[new_key] = found if len(found) > 1 or isinstance(value, list) else found[0]
            changed += 1
            continue
        flag = "" if "cased" in mods else "(?i)"
        wide = []
        for v in values:
            body = how(_items(v, wildcards=not set(mods) & AFFIX))
            lead = '"*' if how is quotes else ""         # an anchored word may also be wrapped whole
            head = "^" + lead if "startswith" in mods or not set(mods) & AFFIX else ""
            tail = lead + "$" if "endswith" in mods or not set(mods) & AFFIX else ""
            wide.append(f"{flag}{head}{body}{tail}")
        new_key = f"{field}|re" + ("|all" if "all" in mods else "")
        if new_key in out:                         # two matchers of one field in one selection: keep both readable
            out[key] = copy.deepcopy(value)
            continue
        out[new_key] = wide if len(wide) > 1 or isinstance(value, list) else wide[0]
        changed += 1
    return out, changed, kept


# --------------------------------------------------------------------------- #
# A shadow: the widened reading, minus the rule
# --------------------------------------------------------------------------- #
def _prefix(detection: dict, wanted: str) -> str:
    names = set(selection_names(detection))
    prefix = wanted
    while any(n.startswith(prefix) for n in names):
        prefix += "_"
    return prefix


def proposal(rule: dict, name: str, kind: str, how, title: str, what: str) -> dict | None:
    """The shadow one tolerance gives for a rule, in the form of a shadows.yml entry; None when the rule reads no
    literal the tolerance changes."""
    detection = rule["detection"]
    prefix = _prefix(detection, "wide_")
    twins: dict[str, str] = {}
    wide: dict[str, Any] = {}
    kept = 0
    for sel in selection_names(detection):
        if sel in ("condition", "timeframe"):
            continue
        new, changed, regexes = widen_selection(detection[sel], how)
        kept += regexes
        if changed and new != detection[sel]:
            twins[sel] = prefix + sel
            wide[prefix + sel] = new
    if not wide:
        return None
    tree = _parse(_tokens(explicit(detection)))
    condition = _render(tree, twins)
    used = {n for n in wide if re.search(rf"(?<![A-Za-z0-9_]){re.escape(n)}(?![A-Za-z0-9_])", condition)}
    if not used:
        return None                                # every literal it changes sits in an exclusion
    wide = {n: v for n, v in wide.items() if n in used}
    rule_title = str(rule.get("title") or "the rule")
    return {"name": name, "id": str(uuid.uuid5(NAMESPACE, f"{rule.get('id') or rule_title}:{name}")), "kind": kind,
            "closes": what.split(".")[0], "title": f"{'Evasion' if kind == 'evasion' else 'Variant'} - {rule_title}: {title}",
            "description": f"Fires where '{rule_title}' would fire but for {what} It never fires on an event the rule fires on.",
            "date": date.today().isoformat(), "level": "high" if kind == "evasion" else str(rule.get("level") or "medium"),
            "tags": ["attack.t1027.010"] if kind == "evasion" else [],
            "detection": {**wide, "condition": condition},
            "falsepositives": ["None known; the spelling has no use but to break text matching"] if kind == "evasion" else
                              ["Software that writes the same command with this spelling; tune it as you tune the rule"],
            "kept_regexes": kept}


def compose(rule: dict, shadow: dict, rule_name: str) -> dict:
    """The deployable Sigma rule: (the widened condition) and not (the rule's condition), every name spelled out."""
    detection = rule["detection"]
    clash = sorted(set(selection_names(detection)) & set(selection_names(shadow["detection"])) - {"condition"})
    if clash:
        raise OwnError(f"shadow '{shadow['name']}': selection name(s) {', '.join(clash)} already belong to the rule")
    wide_condition = (shadow["detection"].get("condition") or "").strip()
    if not wide_condition:
        raise OwnError(f"shadow '{shadow['name']}': detection.condition is missing")
    merged = {k: copy.deepcopy(v) for k, v in detection.items() if k not in ("condition", "timeframe")}
    merged.update({k: copy.deepcopy(v) for k, v in shadow["detection"].items() if k != "condition"})
    merged["condition"] = f"({wide_condition}) and not ({explicit(detection)})"
    out = {"title": shadow["title"], "id": shadow["id"], "status": "experimental",
           "description": " ".join(str(shadow.get("description") or "").split()),
           "references": list(rule.get("references") or []), "author": rule.get("author"), "date": str(shadow.get("date") or date.today()),
           "tags": list(dict.fromkeys([*(rule.get("tags") or []), *(shadow.get("tags") or [])])),
           "logsource": copy.deepcopy(rule["logsource"]), "detection": merged,
           "falsepositives": list(shadow.get("falsepositives") or []), "level": shadow.get("level") or rule.get("level") or "medium",
           "x_rasd_shadow": {"of": rule_name, "closes": shadow.get("closes"), "kind": shadow.get("kind") or "variant"}}
    if rule.get("id"):
        out["related"] = [{"id": rule["id"], "type": "derived"}]
    return {k: v for k, v in out.items() if v not in (None, [], "")}


def prove(rule: dict, composed: dict, name: str, corpus: list[dict]) -> dict:
    """What holds of one composed shadow: it can fire, it never fires with the rule, its queries agree with the engine."""
    problems: list[str] = []
    errors, _warnings = lint_rule(composed)
    problems += [f"rule: {e}" for e in errors]
    fires = None
    apart = False
    states = None
    try:
        model = certify.RuleModel(composed, name)
        states = model.size().get("states")
        fires = model.witness(True)
        if fires is None:
            problems.append("it can never fire")
        both = copy.deepcopy(composed)
        both["detection"]["condition"] = f"({composed['detection']['condition']}) and ({explicit(rule['detection'])})"
        together = certify.RuleModel(both, name + "&rule").witness(True)
        apart = together is None
        if together is not None:
            problems.append(f"an event fires the rule and the shadow: {json.dumps(together, ensure_ascii=False)}")
    except certify.CertifyError as e:
        problems.append(f"the automata cannot read it, so nothing is proven for every event: {str(e).splitlines()[0]}")
    parity = 0
    try:
        queries = {b: compile_query(composed, b) for b in ("kql", "spl")}
        for ev in corpus:
            parity += 1
            for b, q in queries.items():
                if (q(ev) is True) != matches(composed, ev):
                    problems.append(f"{b.upper()} disagrees with the engine on {json.dumps(ev, ensure_ascii=False)[:200]}")
    except Exception as e:                          # a query that cannot be built is a finding, not a crash
        problems.append(f"queries: {str(e).splitlines()[0]}")
    return {"fires": fires, "apart_proven": apart, "states": states, "parity_events": parity, "problems": problems}


def read_shadows(path: Path) -> list[dict]:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise OwnError(f"{path}: {str(e).splitlines()[0]}") from e
    rows = doc.get("shadows") if isinstance(doc, dict) else doc
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise OwnError(f"{path}: shadows are a list under `shadows:`, each with a name and a detection")
    out = []
    for n, row in enumerate(rows, 1):
        if not row.get("name") or not isinstance(row.get("detection"), dict):
            raise OwnError(f"{path}: shadow {n} needs a name and a detection")
        name = str(row["name"])
        out.append({"kind": "variant", "closes": name.replace("_", " "), "title": f"Shadow - {name}", "description": "",
                    "level": "medium", "date": date.today().isoformat(), "tags": [], "falsepositives": [],
                    **row, "id": str(row.get("id") or uuid.uuid5(NAMESPACE, f"{path.name}:{name}")), "yours": True})
    return out


# --------------------------------------------------------------------------- #
# One rule, whole
# --------------------------------------------------------------------------- #
def assess(path: str, own: list[dict] | None = None, events: list[dict] | None = None, may: bool = False) -> dict:
    """Everything this technique says of one rule file. `may`: also write a shadow that closes only spellings that
    may run (they depend on the program, and are otherwise listed for a person to try first)."""
    try:
        rule = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise OwnError(f"{path}: {str(e).splitlines()[0]}") from e
    if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
        raise OwnError(f"{path}: not a Sigma rule")
    name = Path(path).stem
    told = certify.outside(path)
    row: dict[str, Any] = {"rule": name, "file": path, "title": rule.get("title"), "id": rule.get("id"), "state": told["state"],
                           "why": told.get("why"), "tried": told.get("tried", 0), "fires": told.get("fires"), "shadows": [],
                           "not_offered": [], "open": [], "unread": told.get("unread")}
    base = told.get("fires")
    slips = [{"variant": e["variant"], "sure": True, "event": {**base, **e["changed"]}} for e in told.get("evasions") or []] if base else []
    slips += [{"variant": e["variant"], "sure": False, "event": {**base, **e["changed"]}} for e in told.get("plausible") or []] if base else []
    row["slips"] = [{"variant": s["variant"], "sure": s["sure"], "changed": {k: v for k, v in s["event"].items() if (base or {}).get(k) != v}}
                    for s in slips]
    candidates = list(own or [])
    if base is not None:
        try:
            for tol_name, kind, how, title, what in TOLERANCES:
                made = proposal(rule, tol_name, kind, how, title, what)
                if made is not None:
                    candidates.append(made)
        except OwnError as e:
            row["not_offered"].append({"name": "every tolerance", "why": str(e)})
    corpus = [base, *(s["event"] for s in slips)] if base else []
    closed: dict[int, str] = {}
    reads: dict[int, str] = {}                      # a spelling that may run, and the tolerance that would read it
    for cand in candidates:
        try:
            composed = compose(rule, cand, name)
            match = compile_rule(composed)
            caught = [i for i, s in enumerate(slips) if match(s["event"])]
        except (OwnError, SigmaError, KeyError, TypeError) as e:
            row["not_offered"].append({"name": cand["name"], "why": str(e).splitlines()[0]})
            continue
        if not cand.get("yours") and not any(slips[i]["sure"] or may for i in caught):
            for i in caught:
                reads.setdefault(i, cand["name"])
            continue                                # a tolerance that closes nothing that runs is not a shadow of this rule
        proof = prove(rule, composed, f"{name}.{cand['name']}", corpus)
        if proof["problems"]:
            row["not_offered"].append({"name": cand["name"], "why": proof["problems"][0]})
            continue
        fresh = [i for i in caught if i not in closed]
        for i in fresh:
            closed[i] = cand["name"]
        row["shadows"].append({"name": cand["name"], "kind": cand.get("kind"), "yours": bool(cand.get("yours")), "title": cand["title"],
                               "level": composed["level"], "rule": composed, "spec": {k: v for k, v in cand.items() if k not in ("yours", "kept_regexes")},
                               "closes": sorted({slips[i]["variant"] for i in caught}), "closes_sure": sum(1 for i in caught if slips[i]["sure"]),
                               "closes_may": sum(1 for i in caught if not slips[i]["sure"]), "kept_regexes": cand.get("kept_regexes", 0),
                               "queries": {b: convert(composed, b) for b in ("kql", "spl")}, **proof})
    for i, s in enumerate(slips):
        if i not in closed:
            row["open"].append({"variant": s["variant"], "sure": s["sure"], "changed": row["slips"][i]["changed"],
                                "would_read": reads.get(i)})
    if events is not None:
        row["export"] = replayed(rule, row["shadows"], events)
    return row


def replayed(rule: dict, shadows: list[dict], events: list[dict]) -> dict:
    """The rule and its shadows on the user's own logs."""
    source = logsource_key(rule)
    mine = [ev for ev in events if route(ev) == source]

    def hits(r: dict) -> dict:
        match = compile_rule(r)
        found = []
        for ev in mine:
            try:
                if match(ev):
                    found.append(ev)
            except SigmaError:
                continue
        ours = [ev for ev in found if any(isinstance(v, str) and CANARY.search(v) for v in ev.values())]
        return {"hits": len(found) - len(ours), "canary_hits": len(ours),
                "samples": [{"host": str(first(ev, HOST_FIELDS) or ""), "record": str(ev.get("CommandLine") or ev.get("EventID") or "")[:300]}
                            for ev in found[:3]]}
    return {"records": len(mine), "source": source, "rule": hits(rule), "shadows": {s["name"]: hits(s["rule"]) for s in shadows}}


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def show(rows: list[dict]) -> None:
    print(f"{BOLD}RASD-Shadow · a rule of your own{RESET}  the spellings that slip past it, and a second rule for them\n")
    for r in rows:
        print(f"{BOLD}{r['rule']}{RESET}  {DIM}{r.get('title') or ''}{RESET}")
        if r["state"] not in ("held", "evaded"):
            print(f"    {YELLOW}no shadow written{RESET}: {r['state']}" + (f" ({r['why']})" if r.get("why") else ""))
        else:
            sure, may = sum(1 for s in r["slips"] if s["sure"]), sum(1 for s in r["slips"] if not s["sure"])
            print(f"    spellings  {r['tried']} tried on a realistic firing event: "
                  + (f"{RED}{sure} slip past{RESET}" if sure else f"{GREEN}none slips past{RESET}") + (f", {YELLOW}{may} may{RESET}" if may else ""))
        for s in r["shadows"]:
            what = f"closes {s['closes_sure']} that slip" + (f" and {s['closes_may']} that may" if s["closes_may"] else "")
            print(f"    {GREEN}shadow{RESET}     {s['name']} ({s['kind']}, {s['level']})" + (" · yours" if s["yours"] else "") + f": {what}")
            print(f"               {DIM}fires on {json.dumps(s['fires'], ensure_ascii=False)}{RESET}")
            print(f"               {DIM}never with the rule: proven · KQL and SPL agree on {s['parity_events']} events"
                  + (f" · {s['kept_regexes']} regular expression(s) of the rule kept as written" if s["kept_regexes"] else "") + f"{RESET}")
            got = (r.get("export") or {}).get("shadows", {}).get(s["name"])
            if got:
                print(f"               in your export: {got['hits']} hit(s)" + (f", {got['canary_hits']} on a canary record" if got["canary_hits"] else ""))
                for x in got["samples"]:
                    print(f"               {DIM}{x['host']}: {x['record'][:160]}{RESET}")
        for n in r["not_offered"]:
            print(f"    {YELLOW}not offered{RESET} {n['name']}: {n['why'][:220]}")
        for o in r["open"]:
            label = f"{RED}left open{RESET}" if o["sure"] else f"{YELLOW}may slip{RESET} "
            print(f"    {label}  {o['variant']}: {json.dumps(o['changed'], ensure_ascii=False)[:200]}"
                  + (f"  {DIM}({o['would_read']} would read it: run it on the program, then --may writes the shadow){RESET}"
                     if o.get("would_read") else ""))
        if r.get("export"):
            e = r["export"]
            print(f"    your export: {e['records']} records of {e['source']}; the rule fired {e['rule']['hits']} time(s)"
                  + (f" and {e['rule']['canary_hits']} on a canary record" if e["rule"]["canary_hits"] else ""))
        print()
    made = sum(len(r["shadows"]) for r in rows)
    left = sum(1 for r in rows for o in r["open"] if o["sure"])
    print(f"{BOLD}{len(rows)} rule(s) · {made} shadow(s) written · {left} spelling(s) left open{RESET}")
    if left:
        print(f"{DIM}A spelling left open is closed in the rule itself: rasd certify RULE.yml shows each one.{RESET}")


def report(rows: list[dict]) -> str:
    lines = ["# Shadows for your own rules", "",
             "Each rule was fired on a realistic event, the event was rewritten every way RASD knows, and a second rule was "
             "written for the spellings that slipped. A shadow fires only where its rule is blind.", ""]
    for r in rows:
        lines += [f"## {md_text(r['rule'])}", "", f"{md_text(r.get('title') or '')}", ""]
        if r["state"] not in ("held", "evaded"):
            lines += [f"No shadow written: {md_text(r['state'])}" + (f" ({md_text(r['why'])})" if r.get("why") else "") + ".", ""]
            continue
        sure, may = sum(1 for s in r["slips"] if s["sure"]), sum(1 for s in r["slips"] if not s["sure"])
        lines += [f"{r['tried']} spellings tried on `{md_text(json.dumps(r['fires'], ensure_ascii=False))}`: **{sure} slip past, {may} may**.", ""]
        if r["shadows"]:
            lines += ["| Shadow | Kind | Closes | Proof |", "|---|---|---|---|"]
            for s in r["shadows"]:
                lines.append(f"| `{s['name']}`" + (" (yours)" if s["yours"] else "") + f" | {s['kind']} | {s['closes_sure']} that slip"
                             + (f", {s['closes_may']} that may" if s["closes_may"] else "") + f": {', '.join(s['closes'])} | "
                             f"can fire; never fires with the rule (proven for every event); KQL and SPL agree with the engine on {s['parity_events']} events |")
            lines.append("")
        for o in r["open"]:
            lines.append(f"- {'Left open' if o['sure'] else 'May slip'}: `{o['variant']}` `{md_text(json.dumps(o['changed'], ensure_ascii=False))}`"
                         + (f" (`{o['would_read']}` would read it; `--may` writes that shadow)" if o.get("would_read") else ""))
        for n in r["not_offered"]:
            lines.append(f"- Not offered: `{n['name']}`: {md_text(n['why'])}")
        if r.get("export"):
            e = r["export"]
            lines += ["", f"In your export ({e['records']} records of `{e['source']}`): the rule fired {e['rule']['hits']} time(s)"
                      + "".join(f"; `{k}` {v['hits']}" for k, v in e["shadows"].items()) + "."]
        lines.append("")
    lines += ["## What this does not say", "",
              "- The spellings are the ones RASD's fuzzer knows; a rule that holds against them is not proven against every spelling there is.",
              "- A spelling marked *may* depends on the program: run it once on a test host before counting on it either way.",
              "- A shadow is proven apart from its rule for every event its fields can hold. What it costs in alerts on your own "
              "logs is read with `--export`, on the logs you give it.", ""]
    return "\n".join(lines)


def write_files(rows: list[dict], out: Path) -> list[Path]:
    written = []
    for r in rows:
        if not r["shadows"]:
            continue
        for s in r["shadows"]:
            stem = f"{r['rule']}.{s['name']}"
            header = f"# A shadow of {Path(r['file']).name}, written by `rasd shadow`: it fires only where that rule is blind.\n"
            written.append(write_output(out / f"{stem}.yml", header + yaml.safe_dump(s["rule"], sort_keys=False, allow_unicode=True, width=110)))
            for backend, text in s["queries"].items():
                written.append(write_output(out / f"{stem}.{backend}", text if text.endswith("\n") else text + "\n"))
        keep = {"shadows": [s["spec"] for s in r["shadows"]]}
        note = (f"# The widened selections behind the shadows of {Path(r['file']).name}. Edit them and give the file back with\n"
                f"# rasd shadow {Path(r['file']).name} --shadows THIS_FILE\n")
        written.append(write_output(out / f"{r['rule']}.shadows.yml", note + yaml.safe_dump(keep, sort_keys=False, allow_unicode=True, width=110)))
    written.append(write_output(out / "shadows.md", report(rows)))
    return written


def run(paths: list[str], *, shadows: str | None = None, export: list[str] | None = None, profile: str | None = None,
        out: str | None = None, as_json: bool = False, may: bool = False) -> int:
    try:
        files = certify.rule_files(paths)
        if not files:
            raise OwnError("no Sigma rule in what was given")
        own = read_shadows(Path(shadows)) if shadows else None
        if own and len(files) > 1:
            raise OwnError("--shadows belongs to one rule: give one rule file with it")
        events = None
        if export:
            import profiles
            for p in export:
                if not Path(p).exists():
                    raise OwnError(f"{p}: no such file")
            events, _used = profiles.apply([e for p in export for e in load_jsonl(Path(p))], profile)
        rows = [assess(f, own, events, may) for f in files]
    except OwnError as e:
        print(f"  {RED}✗{RESET} {e}")
        return 2
    if as_json:
        print(json.dumps({"rasd_shadow_own": FORMAT, "rasd": VERSION, "rules": rows}, indent=2, ensure_ascii=False, default=str))
    else:
        show(rows)
    if out:
        for written in write_files(rows, Path(out)):
            if not as_json:
                print(f"[+] {written}")
    return 1 if any(n for r in rows for n in r["not_offered"] if own and n["name"] in {s["name"] for s in own}) else 0

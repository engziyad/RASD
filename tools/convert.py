#!/usr/bin/env python3
"""
convert.py - translate the lab's Sigma rules into SIEM queries.

Backends
  kql : Microsoft Sentinel (Kusto Query Language)
  spl : Splunk (Search Processing Language)
  mde : Microsoft Defender XDR advanced hunting - optional, for the log sources a Defender
        table carries (process creation, registry); the KQL filter over an extend that
        rebuilds the rule's field names from the Defender columns
  esql: Elasticsearch ES|QL - optional; the rule's own field names, case-insensitive text through
        TO_LOWER, wildcards through LIKE and |re through RLIKE (Lucene regular expressions, which
        match the whole value and have no \b, no lookaround and no anchors: a pattern that needs
        one of these is refused rather than approximated)

Field names and base tables come from tools/mappings.yml, so the same
rule can be retargeted to any environment by editing one file.

Usage
  rasd convert --backend kql                 # print all
  rasd convert --backend spl --rule "detect/detections/T1059.001_*/rule.yml"
  rasd convert --all --out queries/          # write files
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wordboundary
from sigma_engine import SigmaError, _parse_key, check_values, conditions, resolve_pattern, tokenize

ROOT = Path(__file__).resolve().parent.parent
MAPPINGS = yaml.safe_load((ROOT / "tools" / "mappings.yml").read_text(encoding="utf-8"))


def logsource_key(rule: dict) -> str:
    """Windows categories keep their bare name (process_creation); a category on another product
    is qualified with it (linux/process_creation); services are product/service."""
    ls = rule.get("logsource", {})
    product, category = ls.get("product", ""), ls.get("category")
    if category:
        return category if product in ("", "windows") else f"{product}/{category}"
    return f"{product}/{ls.get('service', '')}"


def sigma_regex(value: Any, mods: list[str]) -> str:
    """The rule's |re pattern for a SIEM: Sigma semantics (case-sensitive unless the
    pattern says (?i) or the rule uses re|i), sub-modifiers merged into ONE leading
    inline-flag group - RE2 (KQL) and PCRE (SPL) both accept (?ims), and a second
    group would be rejected."""
    pattern = str(value)
    letters = {m for m in "ims" if m in mods}
    lead = re.match(r"\(\?([ims]+)\)", pattern)
    if lead:
        letters |= set(lead.group(1))
        pattern = pattern[lead.end():]
    return (f"(?{''.join(sorted(letters))})" if letters else "") + pattern


def wildcard_to_regex(value: str) -> str:
    return "^" + re.escape(value).replace(r"\*", ".*").replace(r"\?", ".") + "$"


# --------------------------------------------------------------------------- #
# Backends: each turns (field, modifiers, value) into one predicate string
# --------------------------------------------------------------------------- #
class KQL:
    name = "kql"
    AND, OR = "and", "or"

    @staticmethod
    def negate(x: str) -> str:
        return f"not({x})"

    @staticmethod
    def s(v: Any) -> str:                       # verbatim string literal
        return '@"' + str(v).replace('"', '""') + '"'

    def predicate(self, f: str, mods: list[str], v: Any, null_safe: bool = False) -> str:
        # string columns are never null in Kusto (missing = ""), so negation is already safe
        if "exists" in mods:
            return f"isnotempty({f})" if v else f"isempty({f})"
        if v is None:
            return f"isempty({f})"
        if "re" in mods:
            return f"{f} matches regex {self.s(sigma_regex(v, mods))}"
        cs = "cased" in mods
        if "contains" in mods:
            return f"{f} {'contains_cs' if cs else 'contains'} {self.s(v)}"
        if "startswith" in mods:
            return f"{f} {'startswith_cs' if cs else 'startswith'} {self.s(v)}"
        if "endswith" in mods:
            return f"{f} {'endswith_cs' if cs else 'endswith'} {self.s(v)}"
        if isinstance(v, str) and ("*" in v or "?" in v):
            return f"{f} matches regex {self.s(('' if cs else '(?i)') + wildcard_to_regex(v))}"
        if isinstance(v, (int, float)):
            return f"{f} == {v}"
        return f"{f} {'==' if cs else '=~'} {self.s(v)}"

    @staticmethod
    def wrap(base: str, where: str) -> str:
        return f"{base}\n| where {where}"


class SPL:
    name = "spl"
    AND, OR = "AND", "OR"

    @staticmethod
    def negate(x: str) -> str:
        return f"NOT {x if x.startswith('(') else '(' + x + ')'}"

    @staticmethod
    def s(v: Any) -> str:
        return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'

    def predicate(self, f: str, mods: list[str], v: Any, null_safe: bool = False) -> str:
        if "exists" in mods:
            return f"isnotnull('{f}')" if v else f"isnull('{f}')"
        if v is None:
            return f"isnull('{f}')"
        # In SPL a missing field is NULL and NOT NULL is still NULL, so under a negation
        # `NOT match('F', ...)` would silently drop every event that lacks F. Inside a
        # negated branch the field is read as coalesce('F', "") - missing reads as empty,
        # exactly like the Sigma semantics the tests run against (proven by parity.py).
        ref = f"coalesce('{f}', \"\")" if null_safe else f"'{f}'"
        flag = "" if "cased" in mods else "(?i)"
        if "re" in mods:
            return f"match({ref}, {self.s(sigma_regex(v, mods))})"
        if isinstance(v, (int, float)):
            return f"{ref}={v}"
        # contains/startswith/endswith/wildcards -> anchored regex (safe with backslashes)
        if "contains" in mods:
            rx = re.escape(str(v))
        elif "startswith" in mods:
            rx = "^" + re.escape(str(v))
        elif "endswith" in mods:
            rx = re.escape(str(v)) + "$"
        elif "*" in str(v) or "?" in str(v):
            rx = wildcard_to_regex(str(v))
        else:
            if "cased" in mods:
                return f"{ref}={self.s(v)}"
            return f"lower({ref})={self.s(str(v).lower())}"
        return f"match({ref}, {self.s(flag + rx)})"

    @staticmethod
    def wrap(base: str, where: str) -> str:
        return f"{base}\n| where {where}"


class ESQL:
    """Elasticsearch ES|QL. A missing field is null in ES|QL and a comparison with null is null, so every
    predicate is wrapped in COALESCE(..., false): missing reads as no match, also under NOT."""
    name = "esql"
    AND, OR = "AND", "OR"

    def __init__(self, keyword: bool = False, as_text: frozenset[str] = frozenset()):
        self.keyword, self.as_text = keyword, as_text

    @staticmethod
    def negate(x: str) -> str:
        return f"NOT {x if x.startswith('(') else '(' + x + ')'}"

    @staticmethod
    def s(v: Any) -> str:
        text = str(v)
        if '"""' not in text and not text.endswith('"') and "\n" not in text and "\r" not in text:
            return '"""' + text + '"""'
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t") + '"'

    def ref(self, f: str) -> str:
        quoted = "`" + f.replace("`", "``") + "`"
        return f"TO_STRING({quoted})" if f in self.as_text else quoted

    @staticmethod
    def like(v: str, wild: bool) -> str:
        out = []
        for ch in v:
            if ch == "\\" or (not wild and ch in "*?"):
                out.append("\\" + ch)
            else:
                out.append(ch)
        return "".join(out)

    def predicate(self, f: str, mods: list[str], v: Any, null_safe: bool = False) -> str:
        ref = self.ref(f)
        if "exists" in mods:
            present = f'COALESCE({ref} != "", false)'
            return present if v else f"NOT {present}"
        if v is None:
            return f'NOT COALESCE({ref} != "", false)'
        if "re" in mods:
            ci, body = lucene_regex(sigma_regex(v, mods))
            return f"COALESCE({'TO_LOWER(' + ref + ')' if ci else ref} RLIKE {self.s(body)}, false)"
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return f"COALESCE({ref} == {self.s(v) if self.keyword else v}, false)"
        cs = "cased" in mods
        target = ref if cs else f"TO_LOWER({ref})"
        text = str(v) if cs else str(v).lower()
        if "contains" in mods:
            return f"COALESCE({target} LIKE {self.s('*' + self.like(text, False) + '*')}, false)"
        if "startswith" in mods:
            return f"COALESCE({target} LIKE {self.s(self.like(text, False) + '*')}, false)"
        if "endswith" in mods:
            return f"COALESCE({target} LIKE {self.s('*' + self.like(text, False))}, false)"
        if "*" in text or "?" in text:
            return f"COALESCE({target} LIKE {self.s(self.like(text, True))}, false)"
        return f"COALESCE({target} == {self.s(text)}, false)"

    @staticmethod
    def wrap(base: str, where: str) -> str:
        return f"{base}\n| where {where}"


WHITESPACE = "".join(c for c in map(chr, range(0x3000 + 1)) if re.match(r"\s", c))
LUCENE_LITERAL = set('"#@&<>~')
LUCENE_CLASS = {"d": "0-9", "w": "A-Za-z0-9_", "s": WHITESPACE}
CONTROL = {"t": "\t", "n": "\n", "r": "\r", "f": "\f", "v": "\v", "a": "\a"}


def _group_end(p: str, start: int) -> int:
    depth, i = 0, start
    while i < len(p):
        c = p[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i = _class_end(p, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise SigmaError(f"unbalanced group in {p!r}")


def _class_end(p: str, start: int) -> int:
    i = start + 1
    if i < len(p) and p[i] == "^":
        i += 1
    if i < len(p) and p[i] == "]":
        i += 1
    while i < len(p) and p[i] != "]":
        i += 2 if p[i] == "\\" else 1
    if i >= len(p):
        raise SigmaError(f"unterminated character class in {p!r}")
    return i + 1


def _lucene_body(p: str, lower: bool, dotall: bool) -> str:
    """One PCRE fragment in Lucene syntax. Raises SigmaError for what Lucene cannot express."""
    out, i = [], 0
    while i < len(p):
        c = p[i]
        if c == "\\":
            n = p[i + 1] if i + 1 < len(p) else ""
            if n in "bBAzZG" or n.isdigit():
                raise SigmaError(f"\\{n} has no Lucene equivalent")
            if n in LUCENE_CLASS:
                out.append("[" + LUCENE_CLASS[n] + "]")
            elif n.lower() in LUCENE_CLASS:
                out.append("[^" + LUCENE_CLASS[n.lower()] + "]")
            elif n in CONTROL:
                out.append(CONTROL[n])
            elif n == "x":
                out.append("\\" + chr(int(p[i + 2:i + 4], 16)))
                i += 2
            else:
                out.append("\\" + (n.lower() if lower else n))
            i += 2
            continue
        if c == "[":
            end = _class_end(p, i)
            out.append(_lucene_class(p[i:end], lower))
            i = end
            continue
        if c == "(":
            if p.startswith("(?:", i):
                out.append("(")
                i += 3
                continue
            if p.startswith("(?", i):
                raise SigmaError("lookaround, named groups and inline flags have no Lucene equivalent")
        if c in "^$":
            raise SigmaError(f"an anchor ({c}) inside the pattern has no Lucene equivalent")
        if c == "." and not dotall:
            out.append("[^\n]")
        elif c in "*+?" and i + 1 < len(p) and p[i + 1] in "+":
            raise SigmaError("possessive quantifiers have no Lucene equivalent")
        elif c in LUCENE_LITERAL:
            out.append("\\" + c)
        else:
            out.append(c.lower() if lower else c)
        i += 1
    return "".join(out)


def _lucene_class(cls: str, lower: bool) -> str:
    body = cls[1:-1]
    neg = body.startswith("^")
    if neg:
        body = body[1:]
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            n = body[i + 1]
            if n in LUCENE_CLASS:
                out.append(LUCENE_CLASS[n])
            elif n.lower() in LUCENE_CLASS:
                raise SigmaError(f"\\{n} inside a character class has no Lucene equivalent")
            elif n in CONTROL:
                out.append(CONTROL[n])
            elif n == "x":                         # \x60: the character itself, escaped, as outside a class
                ch = chr(int(body[i + 2:i + 4], 16))
                out.append("\\" + (ch.lower() if lower else ch))
                i += 2
            else:
                out.append("\\" + (n.lower() if lower else n))
            i += 2
            continue
        if c == "-" and (i == 0 or i == len(body) - 1):
            out.append("\\-")
        else:
            out.append(c.lower() if lower else c)
        i += 1
    return "[" + ("^" if neg else "") + "".join(out) + "]"


def lucene_regex(pattern: str) -> tuple[bool, str]:
    """A Sigma |re pattern (a search, Python semantics) as a Lucene regular expression over the whole value, and
    whether the value must be lower-cased first: Lucene has no case-insensitive flag in ES|QL, so a (?i)
    pattern is matched lower-case against TO_LOWER of the field."""
    lead = re.match(r"\(\?([ims]+)\)", pattern)
    flags = set(lead.group(1)) if lead else set()
    p = pattern[lead.end():] if lead else pattern
    if "m" in flags and ("^" in p or "$" in p):
        raise SigmaError("multi-line anchors have no Lucene equivalent")
    ci, dotall = "i" in flags, "s" in flags
    if wordboundary.has_boundary(p):
        try:
            pieces = wordboundary.rewrite(p, dotall)
        except wordboundary.Refused as e:
            raise SigmaError(f"\\b has no Lucene equivalent here: {e}") from e
        return ci, wordboundary.render(pieces, "lucene", lambda fragment: _lucene_body(fragment, ci, dotall))
    head, tail = ".*", ".*"
    if p.startswith("^"):
        p, head = p[1:], ""
    elif p.startswith("(^|"):
        end = _group_end(p, 0)
        alt = p[3:end]
        p, head = p[end + 1:], "(.*" + _lucene_body(alt, ci, dotall) + ")?"
    if p.endswith("$") and not p.endswith("\\$"):
        p, tail = p[:-1], "(\n)?"
    elif p.endswith("|$)"):
        start = _open_of(p)
        alt = p[start + 1:-3]
        p, tail = p[:start], "(" + _lucene_body(alt, ci, dotall) + ".*|\n)?"
    return ci, head + _lucene_body(p, ci, dotall) + tail


def _open_of(p: str) -> int:
    for start in range(len(p) - 1, -1, -1):
        if p[start] == "(" and (start == 0 or p[start - 1] != "\\"):
            try:
                if _group_end(p, start) == len(p) - 1:
                    return start
            except SigmaError:
                continue
    raise SigmaError(f"no group closes the pattern {p!r}")


BACKENDS: dict[str, KQL | SPL] = {"kql": KQL(), "spl": SPL()}
DEFENDER = "mde"                                   # optional backend: not every log source has a table
ESQL_BACKEND = "esql"                              # optional backend: Elasticsearch ES|QL
ESQL_ECS = "esql-ecs"                              # the same, on Elastic Common Schema field names
ECS_EVENT = {"EventID": "event.code", "Channel": "winlog.channel"}


def legacy_note(rule: dict) -> str:
    """' | ATT&CK v19.2 T1685.005, v18 T1070.001' for a rule whose technique moved in ATT&CK v19, else ''."""
    from common import attack_aliases, legacy_technique
    for tag in rule.get("tags") or []:
        if re.match(r"^attack\.t\d{4}", str(tag)):
            tech = str(tag).split(".", 1)[1].upper()
            old = legacy_technique(tech)
            if old:
                a = attack_aliases()
                return f" | ATT&CK v{a['attack_version']} {tech}, v{a['legacy_version']} {old}"
    return ""


def defender_expression(spec: Any) -> str:
    """The KQL expression that rebuilds one rule field from Defender columns (see tools/mappings.yml)."""
    if isinstance(spec, str):
        return f"tostring({spec})"
    if "path" in spec:
        folder, file = spec["path"]
        trimmed = rf'trim_end(@"[\\/]+", {folder})'
        return (f"iff(isempty({folder}), {file}, iff(isempty({file}) or {trimmed} endswith {file}, {folder}, "
                rf'strcat({trimmed}, @"\", {file})))')
    if "account" in spec:
        domain, name = spec["account"]
        return rf'iff(isempty({domain}), {name}, strcat({domain}, @"\", {name}))'
    if "registry" in spec:
        key, value = spec["registry"]
        hive = (f'replace_regex(replace_regex(replace_regex({key}, @"(?i)^HKEY_LOCAL_MACHINE", "HKLM"), '
                f'@"(?i)^HKEY_(CURRENT_USER|USERS)", "HKU"), @"(?i)^HKEY_CLASSES_ROOT", "HKCR")')
        # an empty value name is the key's default value, which Sysmon writes as "(Default)"
        return rf'strcat({hive}, @"\", iff(isempty({value}), "(Default)", {value}))'
    raise SigmaError(f"invalid Defender field spec {spec!r}")


def convert_defender(rule: dict) -> str:
    """Microsoft Defender XDR advanced hunting: the Defender table, an extend that gives the rule
    its own field names, then the KQL backend's filter."""
    m, key = MAPPINGS[DEFENDER], logsource_key(rule)
    if key not in m["logsources"]:
        raise SigmaError(f"Defender advanced hunting has no table for log source '{key}'")
    spec = (m.get("extend") or {}).get(key) or {}
    fields = referenced_fields(rule["detection"])
    missing = [f for f in fields if f not in spec]
    if missing:
        raise SigmaError(f"Defender advanced hunting has no column for {', '.join(missing)} ({key})")
    base = m["logsources"][key].strip()
    if fields:
        base += "\n| extend " + ",\n    ".join(f"{f} = {defender_expression(spec[f])}" for f in fields)
    where = translate_condition(rule["detection"], BACKENDS["kql"], {})
    return f"// {rule['title']} | {rule['id']} | Microsoft Defender XDR advanced hunting{legacy_note(rule)}\n{KQL.wrap(base, where)}"


# --------------------------------------------------------------------------- #
# Generic translation of selections + condition
# --------------------------------------------------------------------------- #
def _join(parts: list[str], op: str) -> str:
    parts = [p for p in parts if p]
    if len(parts) == 1:
        return parts[0]
    return "(" + f" {op} ".join(parts) + ")"


def translate_selection(sel: Any, backend, fieldmap: dict, null_safe: bool = False) -> str:
    if isinstance(sel, list):
        if not all(isinstance(s, dict) for s in sel):
            raise SigmaError("Keyword selections are not supported by the converter")
        return _join([translate_selection(s, backend, fieldmap, null_safe) for s in sel], backend.OR)
    if not isinstance(sel, dict):
        raise SigmaError(f"Invalid selection type: {type(sel).__name__}")
    clauses = []
    for key, value in sel.items():
        field, parsed = _parse_key(key)          # the engine's own validation: one definition of what is supported
        check_values(field, parsed, value)
        mods = list(parsed)
        field = fieldmap.get(field, field)
        values = value if isinstance(value, list) else [value]
        preds = [backend.predicate(field, mods, v, null_safe) for v in values]
        clauses.append(_join(preds, backend.AND if "all" in mods else backend.OR))
    return _join(clauses, backend.AND)


class _CondTranslator:
    """Recursive-descent translator mirroring sigma_engine's grammar."""

    def __init__(self, tokens, detection, backend, fieldmap):
        self.t, self.i = tokens, 0
        self.det, self.b, self.fm = detection, backend, fieldmap
        self.negations = 0                      # >0 while inside a `not` branch

    def peek(self):
        return self.t[self.i].lower() if self.i < len(self.t) else None

    def take(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def expr(self):
        parts = [self.term()]
        while self.peek() == "or":
            self.take()
            parts.append(self.term())
        return _join(parts, self.b.OR)

    def term(self):
        parts = [self.factor()]
        while self.peek() == "and":
            self.take()
            parts.append(self.factor())
        return _join(parts, self.b.AND)

    def factor(self):
        tok = self.peek()
        if tok == "not":
            self.take()
            self.negations += 1
            inner = self.factor()
            self.negations -= 1
            return self.b.negate(inner)
        if tok == "(":
            self.take()
            val = self.expr()
            self.take()  # ')'
            return val
        if tok in ("1", "all") and self.i + 1 < len(self.t) and self.t[self.i + 1].lower() == "of":
            quant = self.take().lower()
            self.take()
            names = resolve_pattern(self.det, self.take())
            subs = [translate_selection(self.det[n], self.b, self.fm, self.negations > 0) for n in names]
            return _join(subs, self.b.AND if quant == "all" else self.b.OR)
        return translate_selection(self.det[self.take()], self.b, self.fm, self.negations > 0)


def translate_condition(detection: dict, backend, fieldmap: dict) -> str:
    return _join([_CondTranslator(tokenize(c), detection, backend, fieldmap).expr() for c in conditions(detection)],
                 backend.OR)


def referenced_fields(detection: dict) -> list[str]:
    """Every field name a rule's selections read, in first-seen order."""
    seen: list[str] = []

    def walk(sel: Any) -> None:
        if isinstance(sel, dict):
            for key in sel:
                name = key.split("|")[0]
                if name and name not in seen:
                    seen.append(name)
        elif isinstance(sel, list):
            for item in sel:
                walk(item)

    for name, sel in detection.items():
        if name != "condition":
            walk(sel)
    return seen


def kql_eventdata(rule: dict, key: str, fieldmap: dict) -> str:
    """`| extend` lines that read the rule's non-column fields from the EventData XML."""
    cfg = MAPPINGS["kql"].get("eventdata") or {}
    if key not in cfg.get("logsources", []):
        return ""
    native = set(cfg.get("native", []))
    lines = []
    for f in referenced_fields(rule["detection"]):
        col = fieldmap.get(f, f)
        if col in native:
            continue
        lines.append(f'| extend {col} = coalesce(tostring(column_ifexists("{col}", "")), '
                     f"extract(@'Name=\"{col}\">([^<]*)<', 1, EventData))")
    return ("\n" + "\n".join(lines)) if lines else ""


def convert_esql(rule: dict) -> str:
    m, key = MAPPINGS[ESQL_BACKEND], logsource_key(rule)
    if key not in m["logsources"]:
        raise SigmaError(f"No esql mapping for logsource '{key}'")
    where = translate_condition(rule["detection"], ESQL(), m.get("fields") or {})
    return f"// {rule['title']} | {rule['id']}{legacy_note(rule)}\n{m['logsources'][key].strip()}\n| where {where}"


def ecs_columns(rule: dict) -> dict[str, tuple[str, str]]:
    """For each field the rule reads, the ECS column that holds it and the column's type. An override in
    tools/mappings.yml wins; then the event identity fields; then the first candidate the ECS telemetry
    profile gives the field for this log source; then the profile's EventData prefix."""
    m, key = MAPPINGS["esql_ecs"], logsource_key(rule)
    profile = yaml.safe_load((Path(__file__).resolve().parent.parent / "profiles" / f"{m['profile']}.yml")
                             .read_text(encoding="utf-8"))
    known = {**(profile["fields"].get("common") or {}), **(profile["fields"].get(key) or {})}
    overrides = (m.get("fields") or {}).get(key) or {}
    out: dict[str, tuple[str, str]] = {}
    for f in referenced_fields(rule["detection"]):
        if f in overrides:
            o = overrides[f]
            out[f] = (o["field"], o.get("type", "keyword")) if isinstance(o, dict) else (o, "keyword")
        elif f in ECS_EVENT:
            out[f] = (ECS_EVENT[f], "keyword")
        elif f in known and isinstance(known[f][0], str):
            out[f] = (known[f][0], "keyword")
        else:
            out[f] = (profile["fallback_prefix"] + f, "keyword")
    return out


def convert_esql_ecs(rule: dict) -> str:
    m, key = MAPPINGS["esql_ecs"], logsource_key(rule)
    if key not in m["logsources"]:
        raise SigmaError(f"No ECS mapping for logsource '{key}': it has no Elastic integration, use --backend esql")
    columns = ecs_columns(rule)
    backend = ESQL(keyword=True, as_text=frozenset(c for c, kind in columns.values() if kind != "keyword"))
    where = translate_condition(rule["detection"], backend, {f: c for f, (c, _) in columns.items()})
    return f"// {rule['title']} | {rule['id']}{legacy_note(rule)}\n{m['logsources'][key].strip()}\n| where {where}"


def numeric_fields(rule: dict) -> set[str]:
    """The fields a rule compares with a number, which an Elasticsearch mapping holds as numbers."""
    out: set[str] = set()

    def walk(sel: Any) -> None:
        if isinstance(sel, list):
            for item in sel:
                walk(item)
        elif isinstance(sel, dict):
            for key, value in sel.items():
                name, *mods = key.split("|")
                if mods:
                    continue
                for v in value if isinstance(value, list) else [value]:
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        out.add(name)

    for name, sel in (rule.get("detection") or {}).items():
        if name != "condition":
            walk(sel)
    return out


def convert(rule: dict, backend_name: str) -> str:
    if backend_name == DEFENDER:
        return convert_defender(rule)
    if backend_name == ESQL_BACKEND:
        return convert_esql(rule)
    if backend_name == ESQL_ECS:
        return convert_esql_ecs(rule)
    backend = BACKENDS[backend_name]
    m = MAPPINGS[backend_name]
    key = logsource_key(rule)
    if key not in m["logsources"]:
        raise SigmaError(f"No {backend_name} mapping for logsource '{key}'")
    base = m["logsources"][key].strip()
    if backend_name == "kql":
        base += kql_eventdata(rule, key, m.get("fields", {}))
    where = translate_condition(rule["detection"], backend, m.get("fields", {}))
    query = backend.wrap(base, where)
    if backend_name == "kql":
        return f"// {rule['title']} | {rule['id']}{legacy_note(rule)}\n{query}"
    # SPL: no leading comment - the file must start with the search itself so it
    # pastes cleanly into any Splunk version and saved-search/API context.
    return query


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", choices=[*BACKENDS, DEFENDER, ESQL_BACKEND, ESQL_ECS], default="kql")
    ap.add_argument("--rule", help="glob of rule files (default: all)")
    ap.add_argument("--all", action="store_true", help="generate every backend")
    ap.add_argument("--out", help="write queries to this directory instead of stdout")
    args = ap.parse_args()

    files = sorted(glob.glob(args.rule or str(ROOT / "detect" / "detections" / "*" / "rule.yml")))
    backends = [*BACKENDS, DEFENDER] if args.all else [args.backend]
    failed = written = 0
    defender_files: set[str] = set()
    for path in files:
        rule = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        folder = Path(path).parent.name
        for b in backends:
            if b == DEFENDER and logsource_key(rule) not in MAPPINGS[DEFENDER]["logsources"]:
                continue                               # no Defender table for this log source
            try:
                q = convert(rule, b)
            except SigmaError as e:
                print(f"[!] {folder} ({b}): {e}", file=sys.stderr)
                failed += 1
                continue
            if args.out:
                os.makedirs(Path(args.out) / b, exist_ok=True)
                ext = "spl" if b == "spl" else "kql"
                (Path(args.out) / b / f"{folder}.{ext}").write_text(q + "\n", encoding="utf-8", newline="\n")
                written += 1
                if b == DEFENDER:
                    defender_files.add(f"{folder}.kql")
            else:
                print(q, end="\n\n")
    if args.out and DEFENDER in backends and not args.rule:   # only a full run knows which files are stale
        for stale in (Path(args.out) / DEFENDER).glob("*.kql"):
            if stale.name not in defender_files:
                stale.unlink()                         # a rule removed, or its log source no longer covered
    if args.out:
        print(f"[+] wrote {written} queries to {args.out}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

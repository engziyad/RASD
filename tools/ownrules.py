#!/usr/bin/env python3
"""
ownrules.py - Sigma rules from outside the library, read the way the library's own detections are.

A detection of the library is a rule with a contract beside it: the fields it cannot work without. A rule that
arrives as one file has no contract, so one is read out of the rule itself, field by field:

  needed      every way of firing the rule reads the field: without it the rule is blind
  branch      only some ways of firing read it: without it those are blind and the others still work
  exclusion   only an exclusion reads it: without it the exclusion never applies, and the rule alerts on what
              it was written to leave out

The rule is called by the name of its file. It is read when the engine takes it and can route a record to its
log source (Windows process creation, process access and registry value set, the Security and System logs,
Linux process creation, a web server's log, a decoy host's log). Any other rule is listed as not read, with
the reason; no verdict is made up for it.

  rasd doctor | adopt | silence | blindpath | infer EXPORT --rules PATH [PATH ...]     a file, or a folder of them
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DETECTIONS
from convert import logsource_key
from sigma_engine import SigmaError, compile_rule

ROUTED = ("process_creation", "process_access", "registry_set", "file_event", "windows/security", "windows/system", "linux/process_creation",
          "webserver", "opencanary/honeypot", "azure/activitylogs", "aws/cloudtrail", "kubernetes/audit",
          "azure/auditlogs")
KINDS = ("needed", "branch", "exclusion")
_TECHNIQUE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)


class OwnRulesError(Exception):
    """A path given as rules that holds none, or cannot be read."""


@dataclass
class OwnRule:
    """One rule from outside, with what the other tools read of a detection."""
    file: Path
    rule: dict
    id: str
    contract: dict = field(default_factory=dict)
    folder: None = None                              # it has no folder of tests, specs and guides
    yours: bool = True

    @property
    def title(self) -> str: return str(self.rule.get("title") or self.id)

    @property
    def level(self) -> str: return str(self.rule.get("level") or "medium")

    @property
    def technique(self) -> str:
        found = [m.group(1).upper() for t in self.rule.get("tags") or [] if (m := _TECHNIQUE.match(str(t)))]
        return found[0] if found else ""

    @property
    def techniques(self) -> list[str]:
        return [m.group(1).upper() for t in self.rule.get("tags") or [] if (m := _TECHNIQUE.match(str(t)))]

    @property
    def tactics(self) -> list[str]:
        return [str(t).split(".", 1)[1] for t in self.rule.get("tags") or []
                if str(t).startswith("attack.") and not re.match(r"^attack\.[tgs]\d{4}", str(t), re.I)]

    def tests(self, kind: str) -> list[dict]:
        return []


# --------------------------------------------------------------------------- #
# The contract a rule states by how it is written
# --------------------------------------------------------------------------- #
def _alternatives(sel: Any) -> list[dict]:
    """A selection as the maps any one of which satisfies it; words searched in the whole record read no field."""
    if isinstance(sel, dict):
        return [sel]
    if isinstance(sel, list):
        return [a if isinstance(a, dict) else {} for a in sel]
    return [{}]


def _absent_ok(key: str, value: Any) -> bool:
    """The matcher is satisfied by a record that does not carry the field."""
    mods = [m.lower() for m in key.split("|")[1:]]
    if "exists" in mods:
        return value in (False, "false", "False")
    values = value if isinstance(value, list) else [value]
    return any(v is None for v in values)


def _reads(alt: dict) -> set[str]:
    return {str(k).split("|")[0] for k in alt}


def _needs(sel: Any, name: str) -> bool:
    """No alternative of the selection is satisfied by a record without the field."""
    return all(any(str(k).split("|")[0] == name and not _absent_ok(str(k), v) for k, v in alt.items()) for alt in _alternatives(sel))


def _tokens(text: str) -> list[str]:
    return re.findall(r"\(|\)|[A-Za-z0-9_.*?-]+", text)


def _parse(tokens: list[str], names: list[str]) -> Any:
    """The condition as a tree of and, or, not and `N of pattern`; a leaf is a selection's name."""
    pos = 0

    def chosen(pattern: str) -> list[str]:
        if pattern.lower() == "them":
            return list(names)
        return [n for n in names if re.fullmatch(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."), n)]

    def factor() -> Any:
        nonlocal pos
        if pos >= len(tokens):
            raise OwnRulesError("the condition ends early")
        tok = tokens[pos]
        pos += 1
        low = tok.lower()
        if low == "not":
            return ("not", factor())
        if tok == "(":
            inner = either()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise OwnRulesError("a parenthesis of the condition is not closed")
            pos += 1
            return inner
        if pos + 1 < len(tokens) and tokens[pos].lower() == "of" and (low in ("any", "all") or low.isdigit()):
            group = chosen(tokens[pos + 1])
            pos += 2
            return ("of", len(group) if low == "all" else 1 if low == "any" else int(low), group)
        if tok == ")" or low in ("and", "or", "of"):
            raise OwnRulesError(f"the condition cannot be read at '{tok}'")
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
        raise OwnRulesError(f"the condition cannot be read at '{tokens[pos]}'")
    return tree


def _leaves(tree: Any, negated: bool = False) -> list[tuple[str, bool]]:
    if isinstance(tree, str):
        return [(tree, negated)]
    if tree[0] == "not":
        return _leaves(tree[1], not negated)
    if tree[0] == "of":
        return [(n, negated) for n in tree[2]]
    return [leaf for t in tree[1:] for leaf in _leaves(t, negated)]


def _fires_without(tree: Any, name: str, detection: dict) -> bool:
    """Some record that does not carry the field can still fire this part of the condition. A part under `not` is
    an exclusion: a record can always stay out of it."""
    if isinstance(tree, str):
        return not _needs(detection.get(tree), name)
    if tree[0] == "not":
        return True
    if tree[0] == "of":
        return sum(1 for n in tree[2] if not _needs(detection.get(n), name)) >= max(1, tree[1])
    parts = [_fires_without(t, name, detection) for t in tree[1:]]
    return all(parts) if tree[0] == "and" else any(parts)


def read_fields(rule: dict) -> dict[str, str]:
    """Every field the rule reads, and what the rule loses without it: needed, branch or exclusion."""
    detection = rule.get("detection") or {}
    names = [n for n in detection if n not in ("condition", "timeframe")]
    conds = detection.get("condition")
    trees = [_parse(_tokens(str(c).split("|")[0]), names) for c in (conds if isinstance(conds, list) else [conds])]
    tree = trees[0] if len(trees) == 1 else ("or", *trees)
    firing: set[str] = set()
    excluding: set[str] = set()
    for name, negated in _leaves(tree):
        for alt in _alternatives(detection.get(name)):
            (excluding if negated else firing).update(_reads(alt))
    out = {f: ("branch" if _fires_without(tree, f, detection) else "needed") for f in sorted(firing)}
    out.update(dict.fromkeys(sorted(excluding - firing), "exclusion"))
    return out


def contract_of(rule: dict) -> dict:
    """The data contract the rule states by how it is written, in the shape a contract.yml has."""
    fields = read_fields(rule)
    ordered = sorted(fields, key=lambda f: (KINDS.index(fields[f]), f))
    return {"data_contract": {"read_from": "rule", "required_fields": ordered,
                              "telemetry_risk": {f"missing_{f.lower()}": kind for f, kind in fields.items() if kind != "needed"}}}


# --------------------------------------------------------------------------- #
# The files
# --------------------------------------------------------------------------- #
def rule_files(paths: list[str]) -> list[tuple[Path, bool]]:
    """Each file given, and every YAML file under a folder given (marked: a folder may hold YAML that is no rule)."""
    found: list[tuple[Path, bool]] = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            found += [(q, True) for q in sorted(path.rglob("*")) if q.suffix in (".yml", ".yaml") and q.is_file()]
        elif path.is_file():
            found.append((path, False))
        else:
            raise OwnRulesError(f"{p}: no such file or folder")
    return found


def library_ids() -> set[str]:
    return {p.name for p in DETECTIONS.iterdir() if p.is_dir()} if DETECTIONS.is_dir() else set()


def load(paths: list[str]) -> tuple[list[OwnRule], list[dict]]:
    """The rules that can be read, and a row for each that cannot, with the reason."""
    rules: list[OwnRule] = []
    skipped: list[dict] = []
    taken = library_ids()
    for path, walked in rule_files(paths):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
            if walked:
                continue
            raise OwnRulesError(f"{path}: {str(e).splitlines()[0]}") from e
        if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict):
            if walked:
                continue
            raise OwnRulesError(f"{path}: not a Sigma rule (it has no detection)")
        ident = path.stem
        if ident in taken:
            ident = f"{path.parent.name}/{path.stem}"
        n = 2
        while ident in taken:
            ident = f"{path.parent.name}/{path.stem}#{n}"
            n += 1
        taken.add(ident)
        row = {"detection": ident, "file": str(path), "title": str(doc.get("title") or ident)}
        if doc.get("correlation") or "timeframe" in doc["detection"] or "|" in str(doc["detection"].get("condition") or ""):
            skipped.append({**row, "why": "it counts or correlates records: only single-record rules are read from outside the library"})
            continue
        source = logsource_key(doc)
        try:
            compile_rule(doc)({})
            contract = contract_of(doc)
        except (SigmaError, OwnRulesError) as e:
            skipped.append({**row, "why": f"the engine does not read it: {str(e).splitlines()[0]}"})
            continue
        except Exception as e:                      # a rule file is outside input: no shape of it may stop the others
            skipped.append({**row, "why": f"the engine does not read it: {type(e).__name__}"})
            continue
        if source not in ROUTED:
            skipped.append({**row, "why": f"the engine routes no record to its log source '{source}'"})
            continue
        rules.append(OwnRule(path, doc, ident, contract))
    if not rules and not skipped:
        raise OwnRulesError(f"no Sigma rule in {', '.join(paths)}")
    return rules, skipped


def describe(rule: OwnRule) -> str:
    """One line on what the rule reads: its log source and its fields by kind."""
    fields = read_fields(rule.rule)
    parts = [f"{kind}: {', '.join(f for f, k in fields.items() if k == kind)}" for kind in KINDS if kind in fields.values()]
    return f"{logsource_key(rule.rule)} · " + " · ".join(parts)

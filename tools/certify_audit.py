#!/usr/bin/env python3
"""
certify_audit.py - `rasd certify audit`: make the proofs checkable by someone other than the prover, and keep a rule from
getting weaker without anyone saying so.

`rasd certify` proves what a rule catches. `rasd silence` says when a quiet detector is evidence. The rest of the
assurance rests on both, so this tool adds the ways to doubt them:

  corpus     export the events certify built (fires / does not fire) as JSONL with the expected verdict, and
             compare them with the KQL and SPL the rule converts to; `corpus --verify` reads what a real
             Splunk / Sentinel / Elastic returned for the same events (needs a live SIEM)
  dialects   every |re in the rules against PCRE, RE2 and Lucene: lookarounds, back-references, lazy quantifiers,
             class shorthands, inline flags and anchors that a dialect reads differently or not at all
  cuts       per silence cut: the red tests that produce it and the break silence must report; `cuts --verify
             EXPORT` checks a real export; the self-test inserts each cut into the sample fleet
  mini       a second, small Sigma evaluator written apart from the engine, run on every witness, test and
             example: two programs that agree are a better proof than one that agrees with itself
  strength   the per-rule strength numbers against detect/strength.json; a number that fell needs a waiver in
             detect/waivers.yml (rule, metric, rule digest, approver, expiry, optional Ed25519 signature)
  gaps       a Sigma file from outside: what RASD's engine cannot read, fields outside tools/fields.yml, what
             the file lacks of the artefacts a RASD detection carries
  selftest   rules and variants whose truth is known by construction, run through certify
  ids        record-id continuity per host and channel: the gaps, and one digest over the ranges seen
  shrink     the shortest readable event that still slips past a variant (ddmin over the counterexample)
  history    each past version of a rule re-certified against today's behaviour spec, and what each change did

  --check    CI: the mini evaluator agrees with the engine everywhere, the self-test passes, every cut survives
             the sample fleet, the regex report has no unreadable pattern, and no rule is weaker than its baseline
             without a waiver

Usage
  rasd certify audit corpus [--out cases.jsonl] [--verify results.jsonl]
  rasd certify audit dialects
  rasd certify audit cuts [--verify EXPORT]
  rasd certify audit mini
  rasd certify audit strength [--write]
  rasd certify audit gaps RULE.yml
  rasd certify audit selftest
  rasd certify audit ids EXPORT
  rasd certify audit shrink RULE_ID [--variant NAME]
  rasd certify audit history RULE_ID [--steps N]
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import itertools
import json
import re
import subprocess
import sys
import unicodedata
from datetime import date, datetime, timedelta
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import attest
import certify
import parity
import silence
from common import BOLD, DIM, GREEN, RED, RESET, ROOT, YELLOW, load_detections, load_jsonl, write_output
from sigma_engine import SigmaError, matches

try:
    sre_parse = importlib.import_module("re._parser")
except ImportError:                      # pragma: no cover
    sre_parse = importlib.import_module("sre_parse")

STRENGTH = ROOT / "detect" / "strength.json"
WAIVERS = ROOT / "detect" / "waivers.yml"
FIELDS = ROOT / "tools" / "fields.yml"
MAX_WAIVER_DAYS = 180


class PlusError(Exception):
    pass


# --------------------------------------------------------------------------- #
# 1. corpus: certify's events with their expected verdicts
# --------------------------------------------------------------------------- #
def witnesses(det) -> list[dict]:
    """The events certify builds for one rule: one that fires, the nearest one that does not, one that is quiet."""
    try:
        model = certify.RuleModel(det.rule, det.id)
    except certify.CertifyError:
        return []
    out = []
    fires = model.witness(True)
    if fires is not None:
        out.append({"label": "fires", "event": fires, "expect": True})
        near = model.near_miss(fires, False)
        if near is not None:
            out.append({"label": "nearest quiet", "event": near[1], "expect": False})
    quiet = model.witness(False)
    if quiet is not None:
        out.append({"label": "quiet", "event": quiet, "expect": False})
    return out


def corpus(filter_: str | None = None) -> list[dict]:
    cases = []
    for det in load_detections(filter_):
        for n, w in enumerate(witnesses(det), 1):
            cases.append({"case": f"{det.id}#w{n}", "rule": det.id, "label": w["label"], "event": w["event"],
                          "expect": w["expect"]})
        for kind, want in (("true_positive", True), ("true_negative", False)):
            for n, ev in enumerate(det.tests(kind), 1):
                cases.append({"case": f"{det.id}#{kind[5:8]}{n}", "rule": det.id, "label": kind, "event": ev,
                              "expect": want})
    return cases


def compare_backends(filter_: str | None = None) -> dict:
    """Run every case through the engine and through the KQL and SPL the rule converts to."""
    by_id = {d.id: d for d in load_detections(filter_)}
    compiled: dict[str, dict] = {}
    rows: dict = {"cases": 0, "mismatch": [], "unparsed": []}
    for case in corpus(filter_):
        det = by_id[case["rule"]]
        if det.id not in compiled:
            try:
                compiled[det.id] = {b: parity.compile_query(det.rule, b) for b in ("kql", "spl")}
            except (parity.ParseError, SigmaError, re.error) as e:
                compiled[det.id] = {}
                rows["unparsed"].append({"rule": det.id, "why": str(e)})
        rows["cases"] += 1
        engine = matches(det.rule, case["event"])
        if engine != case["expect"]:
            rows["mismatch"].append({"case": case["case"], "backend": "engine", "expect": case["expect"], "got": engine})
        for b, q in compiled[det.id].items():
            got = q(case["event"]) is True
            if got != engine:
                rows["mismatch"].append({"case": case["case"], "backend": b, "expect": engine, "got": got})
    return rows


def verify_live(results: list[dict], cases: list[dict]) -> dict:
    """Compare what a live SIEM returned for the exported cases (`case`, `fired`) with the expected verdicts."""
    got = {}
    for r in results:
        if "case" not in r or "fired" not in r:
            raise PlusError("every result line needs `case` and `fired`")
        got[str(r["case"])] = bool(r["fired"])
    want = {c["case"]: c for c in cases}
    wrong = [{"case": k, "expect": want[k]["expect"], "got": v, "rule": want[k]["rule"]}
             for k, v in sorted(got.items()) if k in want and want[k]["expect"] != v]
    return {"returned": len(got), "unknown": sorted(set(got) - set(want)), "unanswered": len(set(want) - set(got)),
            "wrong": wrong}


# --------------------------------------------------------------------------- #
# 2. regex dialects
# --------------------------------------------------------------------------- #
DIALECTS = {
    "pcre": ("Splunk rex / regex", set()),
    "re2": ("KQL matches regex, Microsoft Defender", {"lookaround", "backreference", "atomic", "possessive"}),
    "lucene": ("Elasticsearch regexp query", {"lookaround", "backreference", "atomic", "possessive", "lazy", "shorthand",
                                              "noncapturing", "inline_flag", "anchor"}),
}
FEATURE_TEXT = {
    "lookaround": "a lookahead or lookbehind",
    "backreference": "a back-reference",
    "atomic": "an atomic group",
    "possessive": "a possessive quantifier",
    "lazy": "a lazy quantifier",
    "shorthand": "a class shorthand (\\s \\d \\w ...)",
    "noncapturing": "a non-capturing group (?:...)",
    "inline_flag": "an inline flag such as (?i)",
    "anchor": "an anchor (^ or $), which Lucene reads as a literal and always matches the whole value",
}


def regex_features(pattern: str, flags: int = 0) -> set[str]:
    """The constructs of a pattern that dialects disagree on, read from Python's own parse of it."""
    parsed = sre_parse.parse(pattern, flags)
    found: set[str] = set()
    if parsed.state.flags & ~(re.UNICODE | re.ASCII) & ~flags or re.match(r"\(\?[aiLmsux-]+[:)]", pattern) or re.search(r"\(\?[aiLmsux]+\)", pattern):
        found.add("inline_flag")

    def walk(items) -> None:
        for op, av in items:
            name = str(op)
            if name in ("ASSERT", "ASSERT_NOT"):
                found.add("lookaround")
            elif name == "GROUPREF" or name == "GROUPREF_EXISTS":
                found.add("backreference")
            elif name == "ATOMIC_GROUP":
                found.add("atomic")
            elif name == "POSSESSIVE_REPEAT":
                found.add("possessive")
            elif name == "MIN_REPEAT":
                found.add("lazy")
            elif name == "CATEGORY":
                found.add("shorthand")
            elif name == "AT" and ("BEGINNING" in str(av) or "END" in str(av)):
                found.add("anchor")
            if name == "SUBPATTERN":
                group, _add, _del, sub = av
                if group is None:
                    found.add("noncapturing")
                walk(sub)
            elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                walk(av[2])
            elif name in ("ASSERT", "ASSERT_NOT", "ATOMIC_GROUP"):
                walk(av[1] if name != "ATOMIC_GROUP" else av)
            elif name == "BRANCH":
                for branch in av[1]:
                    walk(branch)
            elif name == "IN":
                for sub_op, _sub_av in av:
                    if str(sub_op) == "CATEGORY":
                        found.add("shorthand")
    walk(parsed)
    if re.search(r"(?<!\\)(?:\\\\)*\(\?:", pattern):
        found.add("noncapturing")
    return found


def regex_items(rule: dict) -> list[tuple[str, str, int]]:
    """Every |re pattern of a rule as (field, pattern, flags)."""
    out: list[tuple[str, str, int]] = []
    det = rule.get("detection") or {}
    flags_of = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}

    def visit(selection) -> None:
        if isinstance(selection, dict):
            for key, value in selection.items():
                field, *mods = str(key).split("|")
                if "re" not in mods:
                    continue
                flags = sum(flags_of[m] for m in mods if m in flags_of)
                for v in value if isinstance(value, list) else [value]:
                    out.append((field, str(v), flags))
        elif isinstance(selection, list):
            for s in selection:
                visit(s)
    for name, selection in det.items():
        if name not in ("condition", "timeframe"):
            visit(selection)
    return out


def dialects(filter_: str | None = None) -> dict:
    rows, unreadable = [], []
    for det in load_detections(filter_):
        for field, pattern, flags in regex_items(det.rule):
            try:
                feats = regex_features(pattern, flags)
            except re.error as e:
                unreadable.append({"rule": det.id, "field": field, "pattern": pattern, "why": str(e)})
                continue
            row: dict = {"rule": det.id, "field": field, "pattern": pattern, "features": sorted(feats), "unsupported": {}}
            for name, (_who, bad) in DIALECTS.items():
                hit = sorted(feats & bad)
                if hit:
                    row["unsupported"][name] = hit
            rows.append(row)
    return {"patterns": len(rows), "rows": rows, "unreadable": unreadable,
            "by_dialect": {name: sum(name in r["unsupported"] for r in rows) for name in DIALECTS}}


# --------------------------------------------------------------------------- #
# 3. silence cuts: the red tests that make them, and the break that must follow
# --------------------------------------------------------------------------- #
def red_tests() -> dict[str, dict]:
    """The red steps of the lab library, by id."""
    out: dict[str, dict] = {}
    for path in sorted((ROOT / "red").glob("*/*/test.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for t in doc.get("steps") or []:
            if isinstance(t, dict) and t.get("id"):
                out[str(t["id"])] = {"script": t.get("script"), "file": path.relative_to(ROOT).as_posix()}
    return out


def trace_erasures() -> dict[str, dict]:
    """The anti-forensic actions of dfir/trace/model.yml, which a silence cut names in `erasures`."""
    doc = yaml.safe_load((ROOT / "dfir" / "trace" / "model.yml").read_text(encoding="utf-8")) or {}
    return {str(e["id"]): {"name": str(e.get("name", "")), "example": str(e.get("example", ""))}
            for e in doc.get("erasures") or [] if isinstance(e, dict) and e.get("id")}


def cut_plan() -> list[dict]:
    """Per cut: the anti-forensic actions that leave its record, the command that does each, the red step that
    runs it in the lab where one exists, and the break silence must then report."""
    sm = silence.load_model()
    steps, actions = red_tests(), trace_erasures()
    plan = []
    for cut in sm.cuts:
        rows = [{"action": e, "known": e in actions, "command": actions.get(e, {}).get("example"),
                 "red_step": steps.get(e, {}).get("script")} for e in cut.erasures]
        plan.append({"cut": cut.id, "name": cut.name, "record": cut.record, "edge": cut.edge,
                     "channels": list(cut.cuts) if isinstance(cut.cuts, tuple) else cut.cuts,
                     "actions": rows,
                     "expect": f"silence reports a break with cut '{cut.id}' on the host at the time of the record"})
    return plan


def cut_verify(events: list[dict]) -> dict:
    """In a real export: a clear or a change of settings must be named by silence in a break on its host; a stop or a start
    that pairs with its other half is an explained pause, and is listed without being required to break."""
    sm = silence.load_model()
    res = silence.assess(events)
    named = {(b["host"], c) for b in res["breaks"] for c in b.get("cuts") or []}
    rows = []
    for cut in sm.cuts:
        hosts = sorted({str(ev.get(h)) for ev in events if silence.holds(ev, cut.record)
                        for h in ("Computer", "host") if ev.get(h)})
        for host in hosts:
            rows.append({"cut": cut.id, "host": host, "named": (host, cut.id) in named,
                         "must": cut.edge in ("clear", "change")})
    return {"records": len(events), "rows": rows, "missed": [r for r in rows if r["must"] and not r["named"]]}


def _stamp(ev: dict) -> datetime:
    return datetime.fromisoformat(str(ev["TimeCreated"]).replace("Z", "+00:00"))


def cut_selftest(lost: int = 12) -> list[dict]:
    """Put each cut's own record into the sample fleet and ask silence whether it reports the cut.
    A clear or a change of settings is only visible next to what it ended, so for those the records
    of the channel just before it are removed, as a real clear removes them."""
    sm = silence.load_model()
    base = load_jsonl(silence.SAMPLE_EXPORT)
    broken = {b["host"] for b in silence.sample_result()["breaks"]}
    hosts = sorted({e["Computer"] for e in base if e.get("Computer")} - broken)
    host = next((h for h in hosts if h.startswith("WS")), hosts[0])
    rows = []
    for cut in sm.cuts:
        if not cut.event:
            rows.append({"cut": cut.id, "tested": False, "reported": None, "why": "the model carries no event for it"})
            continue
        ev = dict(cut.event)
        ev["Computer"] = host
        channels = sorted({str(e["Channel"]) for e in base if e.get("Computer") == host and e.get("Channel")})
        names = {c.lower(): c for c in channels}
        events = list(base)
        if cut.edge in ("clear", "change"):
            hit = [names[t] for t in cut.targets(ev, list(names)) if t in names]
            chan = hit[0] if hit else channels[0]
            mine = sorted((e for e in base if e.get("Computer") == host and e.get("Channel") == chan), key=_stamp)
            k = len(mine) // 2
            gone = {id(e) for e in mine[k:k + lost]}
            events = [e for e in base if id(e) not in gone]
            at = _stamp(mine[min(k + lost, len(mine) - 1)]) - timedelta(milliseconds=5)
        else:
            mine = sorted((e for e in base if e.get("Computer") == host), key=_stamp)
            at = _stamp(mine[len(mine) // 2])
        ev["TimeCreated"] = at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03d}Z"
        res = silence.assess(events + [ev])
        reported = any(cut.id in (b.get("cuts") or []) and b["host"] == host for b in res["breaks"])
        rows.append({"cut": cut.id, "tested": True, "reported": reported})
    return rows


# --------------------------------------------------------------------------- #
# 4. a second evaluator, written apart from the engine
# --------------------------------------------------------------------------- #
class Unsupported(Exception):
    pass


def _lookup(ev: dict, field: str):
    if field in ev:
        return ev[field]
    low = field.lower()
    for k, v in ev.items():
        if k.lower() == low:
            return v
    cur = ev
    for part in field.split("."):
        if not isinstance(cur, dict):
            return None
        hit = [v for k, v in cur.items() if k.lower() == part.lower()]
        if not hit or hit[0] is None:
            return None
        cur = hit[0]
    return cur


def _glob(pattern: str) -> re.Pattern[str]:
    out = []
    for ch in pattern:
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
    return re.compile("".join(out), re.DOTALL)


def _one(actual, expected, mods: list[str]) -> bool:
    if "exists" in mods:
        return (actual is not None and actual != "") == bool(expected)
    if expected is None:
        return actual is None or actual == ""
    if actual is None:
        return False
    a, e = str(actual), str(expected)
    if "re" in mods:
        flags = 0
        for m, f in (("i", re.IGNORECASE), ("m", re.MULTILINE), ("s", re.DOTALL)):
            if m in mods:
                flags |= f
        return re.compile(e, flags).search(a) is not None
    if "cased" not in mods:
        a, e = a.lower(), e.lower()
    if "contains" in mods:
        return e in a
    if "startswith" in mods:
        return a[:len(e)] == e
    if "endswith" in mods:
        return len(e) == 0 or a[-len(e):] == e
    if "*" in e or "?" in e:
        return _glob(e).fullmatch(a) is not None
    return a == e


def _selection(ev: dict, sel) -> bool:
    if isinstance(sel, dict):
        for key, expected in sel.items():
            field, *mods = str(key).split("|")
            actual = _lookup(ev, field)
            actuals = actual if isinstance(actual, list) else [actual]
            wanted = expected if isinstance(expected, list) else [expected]
            hits = [any(_one(a, w, mods) for a in actuals) for w in wanted]
            if not (all(hits) if "all" in mods else any(hits)):
                return False
        return True
    if isinstance(sel, list) and all(isinstance(s, dict) for s in sel):
        return any(_selection(ev, s) for s in sel)
    if isinstance(sel, list):
        if any(isinstance(w, str) and ("*" in w or "?" in w) for w in sel):
            raise Unsupported("a keyword with a wildcard is refused by the engine and not read here")
        text = " ".join(str(v) for v in ev.values()).lower()
        return any(str(w).lower() in text for w in sel)
    raise Unsupported(f"a selection of type {type(sel).__name__}")


def _condition_tokens(text: str) -> list[str]:
    return re.findall(r"\(|\)|[^\s()]+", text)


class _Condition:
    """expr := term (or term)* ; term := factor (and factor)* ; factor := not factor | ( expr ) | quantifier | name"""

    def __init__(self, text: str, det: dict, names: list[str], ev: dict):
        self.toks, self.pos, self.det, self.names, self.ev = _condition_tokens(text), 0, det, names, ev

    def peek(self) -> str | None:
        return self.toks[self.pos].lower() if self.pos < len(self.toks) else None

    def take(self) -> str:
        self.pos += 1
        return self.toks[self.pos - 1]

    def expr(self) -> bool:
        v = self.term()
        while self.peek() == "or":
            self.take()
            v = self.term() or v
        return v

    def term(self) -> bool:
        v = self.factor()
        while self.peek() == "and":
            self.take()
            v = self.factor() and v
        return v

    def factor(self) -> bool:
        t = self.peek()
        if t == "not":
            self.take()
            return not self.factor()
        if t == "(":
            self.take()
            v = self.expr()
            self.take()
            return v
        if t in ("1", "all") and self.pos + 1 < len(self.toks) and self.toks[self.pos + 1].lower() == "of":
            q = self.take().lower()
            self.take()
            pat = self.take()
            chosen = self.names if pat.lower() == "them" else [
                n for n in self.names if re.fullmatch(re.escape(pat).replace(r"\*", ".*"), n)]
            got = [_selection(self.ev, self.det[n]) for n in chosen]
            return all(got) if q == "all" else any(got)
        return _selection(self.ev, self.det[self.take()])


def mini_matches(rule: dict, ev: dict) -> bool:
    det = rule.get("detection") or {}
    names = [k for k in det if k not in ("condition", "timeframe")]
    cond = det.get("condition")
    return any(_Condition(str(text), det, names, ev).expr() for text in (cond if isinstance(cond, list) else [cond]))


def mini_corpus(filter_: str | None = None) -> list[tuple[str, dict, bool]]:
    out = [(c["case"], c["event"], c["expect"]) for c in corpus(filter_)]
    for det in load_detections(filter_):
        spec = det.folder / certify.SPEC
        if spec.exists():
            try:
                for v in certify.load_spec(spec).variants:
                    for n, ex in enumerate(v.examples, 1):
                        out.append((f"{det.id}#{v.name}#{n}", ex, v.expect != "quiet"))
            except certify.CertifyError:
                continue
        mut = det.folder / "tests" / "mutations.yml"
        if mut.exists():
            tps = det.tests("true_positive")
            for m in (yaml.safe_load(mut.read_text(encoding="utf-8")) or {}).get("mutations") or []:
                base = m.get("base")
                if isinstance(base, int) and 1 <= base <= len(tps):
                    ev = dict(tps[base - 1])
                    ev.update(m.get("set") or {})
                    for k in m.get("unset") or []:
                        ev.pop(k, None)
                    out.append((f"{det.id}#mut:{m.get('name')}", ev, bool(m.get("should_match"))))
    return out


def mini(filter_: str | None = None) -> dict:
    by_id = {d.id: d for d in load_detections(filter_)}
    agree = skipped = 0
    differ = []
    for case, ev, _expect in mini_corpus(filter_):
        det = by_id[case.split("#")[0]]
        try:
            theirs = matches(det.rule, ev)
        except SigmaError:
            skipped += 1
            continue
        try:
            mine = mini_matches(det.rule, ev)
        except Unsupported:
            skipped += 1
            continue
        if mine == theirs:
            agree += 1
        else:
            differ.append({"case": case, "engine": theirs, "mini": mine})
    return {"agree": agree, "skipped": skipped, "differ": differ}


# --------------------------------------------------------------------------- #
# 5. strength numbers and the quiet-weakening alarm
# --------------------------------------------------------------------------- #
LOWER_IS_WEAKER = ("true_positives", "true_negatives", "mutations", "variants", "proven", "level")
HIGHER_IS_WEAKER = ("gaps", "failed")
LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def strength(filter_: str | None = None) -> dict:
    rows = {r["id"]: r for r in certify.run(filter_)}
    out = {}
    for det in load_detections(filter_):
        row = rows.get(det.id, {})
        counts = certify.behaviour_counts(row)
        mut = det.folder / "tests" / "mutations.yml"
        mutations = len((yaml.safe_load(mut.read_text(encoding="utf-8")) or {}).get("mutations") or []) if mut.exists() else 0
        out[det.id] = {"true_positives": len(det.tests("true_positive")), "true_negatives": len(det.tests("true_negative")),
                       "mutations": mutations, "variants": counts["variants"], "proven": counts["proven"],
                       "gaps": counts["gaps"], "failed": counts["failed"],
                       "level": LEVELS.get(str(det.level).lower(), 2), "digest": attest.rule_digest(det.folder)}
    return out


def weakened(base: dict, now: dict) -> list[dict]:
    out = []
    for rid, old in sorted(base.items()):
        cur = now.get(rid)
        if cur is None:
            out.append({"rule": rid, "metric": "present", "was": 1, "now": 0, "digest": old.get("digest")})
            continue
        for m in LOWER_IS_WEAKER:
            if cur.get(m, 0) < old.get(m, 0):
                out.append({"rule": rid, "metric": m, "was": old.get(m, 0), "now": cur.get(m, 0), "digest": cur.get("digest")})
        for m in HIGHER_IS_WEAKER:
            if cur.get(m, 0) > old.get(m, 0):
                out.append({"rule": rid, "metric": m, "was": old.get(m, 0), "now": cur.get(m, 0), "digest": cur.get("digest")})
    return out


def waiver_payload(w: dict) -> bytes:
    return attest.canonical({k: str(w.get(k)) for k in ("rule", "metric", "digest", "approver", "expires")})


def load_waivers(path: Path = WAIVERS) -> list[dict]:
    if not path.exists():
        return []
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return [w for w in doc.get("waivers") or [] if isinstance(w, dict)]


def waiver_problems(w: dict, today: date | None = None, public_key: bytes | None = None) -> list[str]:
    today = today or date.today()
    out = []
    for k in ("rule", "metric", "digest", "approver", "reason", "expires"):
        if not w.get(k):
            out.append(f"waiver for {w.get('rule', '?')}: `{k}` is missing")
    if out:
        return out
    try:
        until = date.fromisoformat(str(w["expires"]))
    except ValueError:
        return [f"waiver for {w['rule']}: `expires` is not a date"]
    if until < today:
        out.append(f"waiver for {w['rule']} ({w['metric']}) expired on {until}")
    elif until > today + timedelta(days=MAX_WAIVER_DAYS):
        out.append(f"waiver for {w['rule']} runs more than {MAX_WAIVER_DAYS} days")
    if w.get("signature"):
        if public_key is None:
            out.append("")                       # unverified, noted by the caller
        elif not attest.verify_signature(waiver_payload(w), str(w["signature"]), public_key):
            out.append(f"waiver for {w['rule']}: the signature does not verify")
    return [o for o in out if o]


def alarm(base: dict, now: dict, waivers: list[dict], today: date | None = None, public_key: bytes | None = None) -> dict:
    drops = weakened(base, now)
    open_: list[dict] = []
    covered: list[dict] = []
    problems: list[dict] = []
    for d in drops:
        match = [w for w in waivers if w.get("rule") == d["rule"] and w.get("metric") == d["metric"]
                 and w.get("digest") == d["digest"]]
        if not match:
            open_.append(d)
            continue
        bad = waiver_problems(match[0], today, public_key)
        (problems if bad else covered).append({**d, "waiver": match[0].get("approver")} if not bad else
                                              {**d, "problems": bad})
    return {"drops": drops, "unwaived": open_, "waived": covered, "bad_waivers": problems}


def read_strength(path: Path = STRENGTH) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8")).get("rules") or {}


def write_strength(now: dict, path: Path = STRENGTH) -> None:
    write_output(path, json.dumps({"rules": now}, indent=1, sort_keys=True, ensure_ascii=False) + "\n")


# --------------------------------------------------------------------------- #
# 6. Sigma import gap report
# --------------------------------------------------------------------------- #
ARTEFACTS = ("tests/true_positive.jsonl", "tests/true_negative.jsonl", "behavior.yml", "contract.yml")


def known_fields() -> set[str]:
    doc = yaml.safe_load(FIELDS.read_text(encoding="utf-8")) or {}
    return {str(f).lower() for fields in doc.values() if isinstance(fields, list) for f in fields}


def rule_field_names(rule: dict) -> set[str]:
    out: set[str] = set()

    def visit(sel) -> None:
        if isinstance(sel, dict):
            out.update(str(k).split("|")[0] for k in sel)
        elif isinstance(sel, list):
            for s in sel:
                visit(s)
    for name, sel in (rule.get("detection") or {}).items():
        if name not in ("condition", "timeframe"):
            visit(sel)
    return out


def import_gaps(rule: dict, folder: Path | None = None) -> dict:
    gaps: dict = {"engine": [], "fields": [], "dialects": [], "missing": [], "model": None}
    det = rule.get("detection")
    if not isinstance(det, dict):
        gaps["engine"].append("the file has no detection section")
        return gaps
    try:
        matches(rule, {})
    except SigmaError as e:
        gaps["engine"].append(str(e))
    except Exception as e:                      # a malformed rule must be reported, not stop the report
        gaps["engine"].append(f"{type(e).__name__}: {e}")
    try:
        certify.RuleModel(rule, "import")
        gaps["model"] = "certify can model it"
    except certify.CertifyError as e:
        gaps["model"] = f"certify cannot model it: {e}"
    known = known_fields()
    gaps["fields"] = sorted(f for f in rule_field_names(rule) if f.lower() not in known)
    for field, pattern, flags in regex_items(rule):
        try:
            feats = regex_features(pattern, flags)
        except re.error as e:
            gaps["dialects"].append(f"{field}: {e}")
            continue
        for name, (_who, bad) in DIALECTS.items():
            hit = sorted(feats & bad)
            if hit:
                gaps["dialects"].append(f"{field}: {name} does not read {', '.join(FEATURE_TEXT[h] for h in hit)}")
    for need in ARTEFACTS:
        if folder is None or not (folder / need).exists():
            gaps["missing"].append(need)
    for key in ("title", "id", "status", "level", "logsource", "tags"):
        if key not in rule:
            gaps["missing"].append(f"rule field `{key}`")
    return gaps


# --------------------------------------------------------------------------- #
# 7. certify against rules whose truth is known by construction
# --------------------------------------------------------------------------- #
def synthetic() -> list[dict]:
    """Rules and events whose verdict is true by how they were written, not by any tool."""
    cases = [
        ({"title": "a", "detection": {"s": {"A": "x"}, "condition": "s"}}, {"A": "x"}, True),
        ({"title": "a", "detection": {"s": {"A": "x"}, "condition": "s"}}, {"A": "y"}, False),
        ({"title": "b", "detection": {"s": {"A|contains": "ab"}, "condition": "s"}}, {"A": "xxABxx"}, True),
        ({"title": "b", "detection": {"s": {"A|contains": "ab"}, "condition": "s"}}, {"A": "xxaXbxx"}, False),
        ({"title": "c", "detection": {"s": {"A|startswith": "pw"}, "f": {"B": "ok"}, "condition": "s and not f"}},
         {"A": "pwsh", "B": "no"}, True),
        ({"title": "c", "detection": {"s": {"A|startswith": "pw"}, "f": {"B": "ok"}, "condition": "s and not f"}},
         {"A": "pwsh", "B": "OK"}, False),
        ({"title": "d", "detection": {"s": {"A|endswith": ".exe", "B|contains|all": ["p", "q"]}, "condition": "s"}},
         {"A": "X.EXE", "B": "qp"}, True),
        ({"title": "e", "detection": {"s1": {"A": "a"}, "s2": {"A": "b"}, "condition": "1 of s*"}}, {"A": "b"}, True),
        ({"title": "e", "detection": {"s1": {"A": "a"}, "s2": {"A": "b"}, "condition": "1 of s*"}}, {"A": "c"}, False),
        ({"title": "f", "detection": {"s": {"A|re": "^a+b$"}, "condition": "s"}}, {"A": "aaab"}, True),
        ({"title": "f", "detection": {"s": {"A|re": "^a+b$"}, "condition": "s"}}, {"A": "aaabc"}, False),
        ({"title": "g", "detection": {"s": {"A": "a*z"}, "condition": "s"}}, {"A": "a-anything-z"}, True),
        ({"title": "h", "detection": {"s": {"A|exists": False}, "condition": "s"}}, {"B": "1"}, True),
        ({"title": "h", "detection": {"s": {"A|exists": False}, "condition": "s"}}, {"A": "1"}, False),
    ]
    return [{"rule": r, "event": e, "expect": v} for r, e, v in cases]


def selftest() -> dict:
    wrong = []
    n = 0
    for c in synthetic():
        n += 1
        try:
            model = certify.RuleModel(c["rule"], f"synthetic{n}")
            if model.verdict(c["event"]) != c["expect"] or matches(c["rule"], c["event"]) != c["expect"]:
                wrong.append({"case": n, "why": "the verdict differs from the known truth"})
            if mini_matches(c["rule"], c["event"]) != c["expect"]:
                wrong.append({"case": n, "why": "the second evaluator differs from the known truth"})
            w = model.witness(True)
            if w is not None and not matches(c["rule"], w):
                wrong.append({"case": n, "why": "a firing witness does not fire"})
            q = model.witness(False)
            if q is not None and matches(c["rule"], q):
                wrong.append({"case": n, "why": "a quiet witness fires"})
        except certify.CertifyError as e:
            wrong.append({"case": n, "why": str(e)})
    # variants with a known answer: the rule below catches only the plain spelling
    rule = {"title": "v", "detection": {"s": {"A|contains": "evil"}, "condition": "s"}}
    model = certify.RuleModel(rule, "variant-known")
    spec_variants = (
        ("evil in any case", {"a": certify_field("[eE][vV][iI][lL]")}, "fires", None),
        ("split by a caret", {"a": certify_field("ev\\^il")}, "fires", "bypass"),
    )
    verdicts = {}
    for name, fields, expect, want in spec_variants:
        var = certify.Variant(name, expect, "w", "", "", [], fields, [], [])
        found = certify.VariantCheck(model, var).counterexample()
        verdicts[name] = "bypass" if found else "proven"
        if (want or "proven") != verdicts[name]:
            wrong.append({"case": name, "why": f"expected {want or 'proven'}, got {verdicts[name]}"})
    return {"cases": n + len(spec_variants), "wrong": wrong, "variants": verdicts}


# --------------------------------------------------------------------------- #
# 12. certify against itself: random rules, three evaluators, one answer
# --------------------------------------------------------------------------- #
RANDOM_CHARS = "abcAB-/ .:\\" + "\u00e9\u00c9\u00df\u212a"
RANDOM_RECORD = ROOT / "detect" / "certify_random.json"


def _rand_text(rng, n_max: int = 5) -> str:
    text = "".join(rng.choice(RANDOM_CHARS) for _ in range(rng.randint(1, n_max)))
    return re.sub(r"\\(?=[*?\\])|\\$", "", text) or "a"


def _rand_regex(rng) -> str:
    pieces = []
    for _ in range(rng.randint(1, 4)):
        k = rng.random()
        if k < 0.45:
            pieces.append(re.escape(_rand_text(rng, 3)))
        elif k < 0.6:
            pieces.append("[ab" + rng.choice(["", "A", "-", "\u00e9"]) + "]")
        elif k < 0.7:
            pieces.append(rng.choice(["a", "b", "."]) + rng.choice(["*", "+", "?", "{1,2}"]))
        elif k < 0.85:
            pieces.append("(" + re.escape(_rand_text(rng, 2)) + "|" + re.escape(_rand_text(rng, 2)) + ")")
        else:
            pieces.append(".")
    body = "".join(pieces)
    return ("^" if rng.random() < 0.25 else "") + body + ("$" if rng.random() < 0.25 else "")


def _rand_selection(rng, fields: list[str]) -> dict:
    sel = {}
    for field in rng.sample(fields, rng.randint(1, 2)):
        mode = rng.choice(["", "contains", "startswith", "endswith", "contains|all", "re", "cased", "contains|cased", "exists"])
        if mode == "exists":
            sel[f"{field}|exists"] = rng.random() < 0.7
            continue
        if mode == "re":
            flags = "".join(f for f in ("i", "m", "s") if rng.random() < 0.3)
            sel[f"{field}|re" + "".join(f"|{f}" for f in flags)] = _rand_regex(rng)
            continue
        values = []
        for _ in range(rng.randint(1, 3)):
            v = _rand_text(rng)
            if mode in ("", "cased") and rng.random() < 0.3:
                pos = rng.randint(0, len(v))
                v = v[:pos] + rng.choice("*?") + v[pos:]
            values.append(v)
        key = field if not mode else f"{field}|{mode}"
        sel[key] = values if len(values) > 1 or "all" in mode else values[0]
    return sel


def _rand_condition(rng, names: list[str], depth: int = 0) -> str:
    k = rng.random()
    if depth > 2 or k < 0.35:
        if rng.random() < 0.15:
            return rng.choice(["1 of s*", "all of s*", "1 of them", "all of them"])
        return rng.choice(names)
    if k < 0.5:
        return "not " + _rand_condition(rng, names, depth + 1)
    op = rng.choice(["and", "or"])
    return f"({_rand_condition(rng, names, depth + 1)} {op} {_rand_condition(rng, names, depth + 1)})"


def _rand_event(rng, rule: dict, fields: list[str]) -> dict:
    values = [str(v) for sel in rule["detection"].values() if isinstance(sel, dict)
              for vs in sel.values() for v in (vs if isinstance(vs, list) else [vs]) if not isinstance(v, bool)]
    ev = {}
    for field in fields:
        k = rng.random()
        if k < 0.12:
            continue
        if k < 0.2:
            ev[field] = ""
            continue
        base = rng.choice(values) if values else _rand_text(rng)
        base = base.replace("*", _rand_text(rng, 2) if rng.random() < 0.5 else "").replace("?", rng.choice(RANDOM_CHARS))
        if rng.random() < 0.5:
            base = "".join(c.swapcase() if rng.random() < 0.4 else c for c in base)
        if rng.random() < 0.5:
            base = _rand_text(rng, 2) + base
        if rng.random() < 0.5:
            base = base + _rand_text(rng, 2)
        if rng.random() < 0.2 and base:
            i = rng.randrange(len(base))
            base = base[:i] + base[i + 1:]
        ev[field] = base
    return ev


def random_selftest(rules: int = 300, events: int = 20, seed: int = 20261205) -> dict:
    import random
    rng = random.Random(seed)  # noqa: S311 - a seeded generator so that a run can be repeated
    fields = ["A", "B", "C"]
    checked = refused = verdicts = fired = 0
    wrong: list[dict] = []
    for n in range(rules):
        names = [f"s{i}" for i in range(1, rng.randint(1, 3) + 1)]
        det: dict = {name: _rand_selection(rng, fields) for name in names}
        det["condition"] = _rand_condition(rng, names)
        rule = {"title": f"random {n}", "detection": det}
        try:
            matches(rule, {})
            model = certify.RuleModel(rule, f"random{n}")
        except (SigmaError, certify.CertifyError):
            refused += 1
            continue
        checked += 1
        for _ in range(events):
            ev = _rand_event(rng, rule, fields)
            try:
                a, e, m = model.verdict(ev), matches(rule, ev), mini_matches(rule, ev)
            except (certify.CertifyError, Unsupported):
                continue
            verdicts += 1
            fired += e
            if not a == e == m:
                wrong.append({"rule": rule, "event": ev, "automaton": a, "engine": e, "mini": m})
        for want in (True, False):
            w = model.witness(want)
            if w is not None and matches(rule, w) != want:
                wrong.append({"rule": rule, "event": w, "why": f"a witness built to {'fire' if want else 'stay quiet'} does not"})
    return {"seed": seed, "rules": checked, "refused": refused, "verdicts": verdicts, "fired": fired, "wrong": wrong}


# --------------------------------------------------------------------------- #
# 13. the library through time: every past version against today's behaviour specs
# --------------------------------------------------------------------------- #
TIMELINE = ROOT / "purple" / "certify_timeline.json"
TIMELINE_DOC = ROOT / "docs" / "CERTIFY_TIMELINE.md"


def _tree_point(rule_files: dict[str, str], specs: dict[str, certify.Spec]) -> dict:
    """Certify every rule text of one tree against today's spec of the same detection."""
    point: dict = {"rules": 0, "unmodelled": 0, "checked_variants": 0, "caught": 0, "missed": 0, "exclusions_broken": 0,
                   "missed_by_rule": {}}
    for ident, text in sorted(rule_files.items()):
        point["rules"] += 1
        try:
            model = certify.RuleModel(certify._as_rule(text, ident), ident)
        except certify.CertifyError:
            point["unmodelled"] += 1
            continue
        spec = specs.get(ident)
        if spec is None:
            continue
        missed = 0
        for r in certify.check_spec(model, spec):
            point["checked_variants"] += 1
            if r["expect"] == "quiet":
                point["exclusions_broken"] += r["result"] == "fires"
            elif r["result"] == "proven":
                point["caught"] += 1
            else:
                missed += 1
        point["missed"] += missed
        if missed:
            point["missed_by_rule"][ident] = missed
    return point


def _rule_files_at(commit: str) -> dict[str, str]:
    code, listing = certify._git(["ls-tree", "-r", "--name-only", commit, "--", "detect/detections", "detect/correlations"])
    out: dict[str, str] = {}
    if code != 0:
        return out
    for path in listing.splitlines():
        parts = path.split("/")
        if len(parts) == 4 and ((parts[1] == "detections" and parts[3] == "rule.yml")
                                or (parts[1] == "correlations" and parts[3] == "base.yml")):
            c, text = certify._git(["show", f"{commit}:{path}"])
            if c == 0:
                out[parts[2]] = text
    return out


def today_specs() -> dict[str, certify.Spec]:
    out = {}
    for ident, _kind, _rule, folder in certify.rules():
        if folder is not None and (folder / certify.SPEC).exists():
            out[ident] = certify.load_spec(folder / certify.SPEC)
    return out


def current_point() -> dict:
    files = {}
    for ident, kind, _rule, folder in certify.rules():
        if folder is not None:
            files[ident] = (folder / ("rule.yml" if kind == "rule" else "base.yml")).read_text(encoding="utf-8")
    return _tree_point(files, today_specs())


def timeline() -> dict:
    code, log = certify._git(["log", "--reverse", "--format=%H %cs", "--", "detect/detections", "detect/correlations"])
    if code != 0:
        raise PlusError("no git history here")
    specs = today_specs()
    points = []
    for line in log.splitlines():
        sha, day = line.split()
        files = _rule_files_at(sha)
        if files:
            points.append({"commit": sha[:10], "date": day, **_tree_point(files, specs)})
    return {"what": "every commit that changed a rule, certified with today's engine against today's behaviour specs: "
                    "variants the rule then caught for certain, and variants it then missed",
            "specs": len(specs), "points": points, "now": current_point()}


def render_timeline(doc: dict) -> str:
    rows = doc["points"] + [{"commit": "working tree", "date": "now", **doc["now"]}]
    top = max([r["caught"] + r["missed"] for r in rows] + [1])
    lines = ["# The library through time", "",
             "Every commit that changed a rule, certified again with today's engine and judged against today's behaviour "
             "specs (`rasd certify audit timeline --write`). A variant is *caught* when the automaton proves the rule fires on "
             "every spelling of it, and *missed* when certify builds an event of that variant the rule does not fire on. "
             "A rule that did not exist yet adds nothing, so the bars grow as the library does.", "",
             f"{doc['specs']} detections have a behaviour spec today.", "",
             "| Commit | Date | Rules | Caught | Missed | Exclusions broken | |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        bar = "\u2588" * round(20 * r["caught"] / top) + "\u2591" * round(20 * r["missed"] / top)
        lines.append(f"| {r['commit']} | {r['date']} | {r['rules']} | {r['caught']} | {r['missed']} | "
                     f"{r['exclusions_broken']} | `{bar}` |")
    lines += ["", "The filled part of a bar is what was caught, the shaded part what was missed.", ""]
    return "\n".join(lines)


def certify_field(pattern: str):
    """A variant field that must match a full-string pattern (certify's own syntax: {i:text} is any case)."""
    return certify.FieldSpec("a", [pattern], [], None, False)


# --------------------------------------------------------------------------- #
# 8. record-id continuity
# --------------------------------------------------------------------------- #
def id_continuity(events: list[dict], fields: tuple[str, ...] | None = None) -> dict:
    fields = fields or silence.load_model().fields
    streams: dict[tuple[str, str], list[int]] = {}
    nameless = 0
    for ev in events:
        rid = silence.record_id(ev, fields)
        host = next((str(ev[h]) for h in ("Computer", "host", "Hostname") if ev.get(h)), None)
        if rid is None or host is None:
            nameless += 1
            continue
        streams.setdefault((host, str(ev.get("Channel", ""))), []).append(rid)
    rows = []
    for (host, channel), ids in sorted(streams.items()):
        ordered = sorted(set(ids))
        runs, start = [], ordered[0]
        for a, b in itertools.pairwise(ordered):
            if b != a + 1:
                runs.append((start, a))
                start = b
        runs.append((start, ordered[-1]))
        gaps = [{"after": runs[i][1], "before": runs[i + 1][0], "missing": runs[i + 1][0] - runs[i][1] - 1}
                for i in range(len(runs) - 1)]
        rows.append({"host": host, "channel": channel, "records": len(ids), "duplicates": len(ids) - len(ordered),
                     "first": ordered[0], "last": ordered[-1], "runs": len(runs), "gaps": gaps,
                     "missing": sum(g["missing"] for g in gaps),
                     "digest": attest.sha256_bytes(json.dumps(runs).encode())[:16]})
    return {"streams": rows, "without_id": nameless,
            "digest": attest.sha256_bytes(json.dumps([(r["host"], r["channel"], r["digest"]) for r in rows]).encode())[:32]}


# --------------------------------------------------------------------------- #
# 9. the shortest readable event that still slips past
# --------------------------------------------------------------------------- #
def ddmin(text: str, keep) -> str:
    """Delta debugging over the characters of a string: the smallest piece for which `keep` still holds."""
    n = 2
    while len(text) >= 2:
        size = max(1, len(text) // n)
        chunks = [text[i:i + size] for i in range(0, len(text), size)]
        reduced = False
        for i in range(len(chunks)):
            candidate = "".join(chunks[:i] + chunks[i + 1:])
            if candidate != text and keep(candidate):
                text, n, reduced = candidate, max(n - 1, 2), True
                break
        if not reduced:
            if n >= len(text):
                break
            n = min(len(text), n * 2)
    return text


def shrink_event(variant_check, event: dict, rule: dict, want_fire: bool) -> dict:
    """Shrink every field value of a counterexample while it stays in the variant and keeps its verdict."""
    best = dict(event)
    for field in sorted(best):
        if not isinstance(best[field], str):
            continue

        def keep(candidate: str, field=field) -> bool:
            trial = {**best, field: candidate}
            try:
                return matches(rule, trial) == want_fire and variant_check(trial)
            except SigmaError:
                return False
        best[field] = ddmin(best[field], keep)
    return best


def variant_holds(variant) -> object:
    def holds(ev: dict) -> bool:
        for f, fs in variant.fields.items():
            value = certify._value(ev, f)
            if not fs.holds(value):
                return False
        return True
    return holds


def shrink(ident: str, variant_name: str | None = None) -> list[dict]:
    det = next((d for d in load_detections() if d.id == ident), None)
    if det is None:
        raise PlusError(f"no detection named {ident}")
    spec_path = det.folder / certify.SPEC
    if not spec_path.exists():
        raise PlusError(f"{ident} has no behaviour spec")
    spec = certify.load_spec(spec_path)
    model = certify.RuleModel(det.rule, ident)
    out = []
    for v in spec.variants:
        if variant_name and v.name != variant_name:
            continue
        found = certify.VariantCheck(model, v).counterexample()
        if found is None:
            continue
        want = v.expect == "quiet"
        small = shrink_event(variant_holds(v), found[1], det.rule, want)
        out.append({"variant": v.name, "expect": v.expect, "event": found[1], "shortest": small,
                    "saved": sum(len(str(x)) for x in found[1].values()) - sum(len(str(x)) for x in small.values())})
    return out


# --------------------------------------------------------------------------- #
# 10. re-certify a rule through its git history
# --------------------------------------------------------------------------- #
def history(ident: str, steps: int = 6) -> list[dict]:
    det = next((d for d in load_detections() if d.id == ident), None)
    if det is None:
        raise PlusError(f"no detection named {ident}")
    path = certify._rule_path("rule", det.folder) or ""
    code, log = certify._git(["log", f"-n{steps}", "--format=%H %cs", "--", path])
    if code != 0 or not log.strip():
        raise PlusError("no git history for this rule here")
    spec = None
    spec_path = det.folder / certify.SPEC
    if spec_path.exists():
        spec = certify.load_spec(spec_path)
    versions = []
    for line in log.splitlines():
        sha, day = line.split()
        code, text = certify._git(["show", f"{sha}:{path}"])
        if code == 0:
            versions.append((sha, day, text))
    out = []
    for i, (sha, day, text) in enumerate(versions):
        row: dict = {"commit": sha[:10], "date": day}
        try:
            rule = certify._as_rule(text, sha[:10])
            model = certify.RuleModel(rule, sha[:10])
            row["fires"] = model.witness(True) is not None
            if spec is not None:
                checked = certify.check_spec(model, spec)
                row["variants"] = {"proven": sum(r["ok"] and r["result"] == "proven" and r["expect"] == "fires" for r in checked),
                                   "failed": sum(not r["ok"] for r in checked)}
            if i + 1 < len(versions):
                older = certify._as_rule(versions[i + 1][2], versions[i + 1][0][:10])
                diff = certify.RulePair(older, rule).difference()
                row["change"] = "changed the verdict on some event" if diff else "meaning-preserving"
                if diff:
                    row["witness"] = diff
        except certify.CertifyError as e:
            row["unmodelled"] = str(e)
        out.append(row)
    return out


# --------------------------------------------------------------------------- #
# CI
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# 11. certificates a rule carries, checked by a verifier that shares no code
# --------------------------------------------------------------------------- #
CERTS = ROOT / "detect" / "certificates"


def _canonical(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def cert_digest(doc: dict) -> str:
    return hashlib.sha256(_canonical({k: v for k, v in doc.items() if k != "digest"})).hexdigest()


def automaton_digest(model: certify.RuleModel) -> str:
    fields = {}
    for field, idx in sorted(model.fields.items()):
        ab = model.alphabet(field)
        fields[field] = {"starts": ab.starts, "classes": ab.seg_class,
                         "atoms": [{"atom": i, "missing": model.atoms[i].when_missing,
                                    "delta": model.atom_dfa(i, ab).delta, "accept": model.atom_dfa(i, ab).accept}
                                   for i in idx]}
    return hashlib.sha256(_canonical({"formula": repr(model.formula), "fields": fields})).hexdigest()


def seal_one(ident: str, kind: str, rule: dict, folder: Path) -> dict:
    rule_file = folder / ("rule.yml" if kind == "rule" else "base.yml")
    model = certify.RuleModel(rule, ident)
    row = certify.certify_rule(ident, kind, rule, folder)
    events: list[tuple[str, dict]] = []
    if row.get("fires") is not None:
        events.append(("shortest event that fires", row["fires"]))
    if row.get("quiet") is not None:
        events.append(("nearest event that stays quiet", row["quiet"]))
    spec = folder / certify.SPEC
    if spec.exists():
        for v in certify.load_spec(spec).variants:
            events += [(f"behaviour {v.name} #{n}", ex) for n, ex in enumerate(v.examples, 1)]
    if kind == "rule":
        det = next(d for d in load_detections(ident) if d.id == ident)
        for label in ("true_positive", "true_negative"):
            events += [(f"{label} #{n}", ev) for n, ev in enumerate(det.tests(label), 1)]
    witnesses = []
    for name, ev in events:
        engine = matches(rule, ev)
        if engine != model.verdict(ev):
            raise PlusError(f"{ident}: {name}: the engine and the automaton disagree, nothing to seal")
        witnesses.append({"name": name, "event": ev, "fires": engine})
    doc = {"format": 1, "rule": ident, "kind": kind, "rule_file": rule_file.relative_to(ROOT).as_posix(),
           "rule_sha256": hashlib.sha256(rule_file.read_bytes()).hexdigest(),
           "automaton_sha256": automaton_digest(model), "automaton": model.size(), "witnesses": witnesses,
           "unicode": unicodedata.unidata_version}
    doc["digest"] = cert_digest(doc)
    return doc


def seal(filter_: str | None = None) -> list[dict]:
    return [seal_one(i, k, r, f) for i, k, r, f in certify.rules(filter_) if f is not None]


def cert_text(doc: dict) -> str:
    return json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n"


AUTOMATON_KEYS = ("automaton_sha256", "automaton", "unicode", "digest")


def built_elsewhere(kept: dict, doc: dict) -> bool:
    """A certificate sealed under another Unicode version than this Python's: the automaton reads character
    classes (\\s, \\w, a letter's case) from Python's Unicode database, so its digest belongs to that version.
    Such a certificate is current when it is intact and everything else in it is what this build gives."""
    if not kept.get("unicode") or kept.get("unicode") == doc.get("unicode") or kept.get("digest") != cert_digest(kept):
        return False
    return {k: v for k, v in kept.items() if k not in AUTOMATON_KEYS} == {k: v for k, v in doc.items() if k not in AUTOMATON_KEYS}


def seal_difference(path: Path, doc: dict) -> str:
    """Which part of a kept certificate differs from the one built now, so a stale seal says why."""
    if not path.exists():
        return ""
    kept = json.loads(path.read_text(encoding="utf-8"))
    parts = [k for k in ("rule_sha256", "automaton_sha256", "automaton") if kept.get(k) != doc.get(k)]
    old, new = kept.get("witnesses") or [], doc.get("witnesses") or []
    if old != new:
        names = [w.get("name") for w in new]
        first = next((i for i, (a, b) in enumerate(zip(old, new, strict=False)) if a != b), min(len(old), len(new)))
        what = names[first] if first < len(names) else "a witness the kept one has"
        parts.append(f"witnesses ({len(old)} kept, {len(new)} now; first change at '{what}')")
    return f" ({', '.join(parts)})" if parts else ""


def seal_problems() -> list[str]:
    out = []
    docs = seal()
    for doc in docs:
        path = CERTS / f"{doc['rule']}.json"
        if path.exists() and built_elsewhere(json.loads(path.read_text(encoding="utf-8")), doc):
            continue
        if not path.exists() or path.read_text(encoding="utf-8") != cert_text(doc):
            out.append(f"{path.relative_to(ROOT).as_posix()} is not current{seal_difference(path, doc)}: "
                       "run `rasd certify audit seal --write`")
    extra = {p.stem for p in CERTS.glob("*.json")} - {d["rule"] for d in docs}
    out += [f"detect/certificates/{x}.json names no rule" for x in sorted(extra)]
    if not out:
        run = subprocess.run([sys.executable, str(ROOT / "tools" / "rasd_verify.py")], capture_output=True, text=True, encoding="utf-8")
        if run.returncode != 0:
            out.append("the independent verifier rejects a certificate: " + run.stdout.strip().splitlines()[-1])
    return out


def check() -> int:
    problems: list[str] = []
    m = mini()
    problems += [f"mini evaluator and engine differ on {d['case']}" for d in m["differ"]]
    s = selftest()
    problems += [f"selftest {w['case']}: {w['why']}" for w in s["wrong"]]
    for r in cut_selftest():
        if r["tested"] and not r["reported"]:
            problems.append(f"silence does not report the cut '{r['cut']}' when its own record is in the fleet")
    d = dialects()
    problems += [f"{u['rule']}: pattern for {u['field']} does not compile: {u['why']}" for u in d["unreadable"]]
    plan = cut_plan()
    problems += [f"cut '{p['cut']}' names '{x['action']}', which dfir/trace/model.yml does not define"
                 for p in plan for x in p["actions"] if not x["known"]]
    b = compare_backends()
    problems += [f"{x['case']}: {x['backend']} returned {x['got']}, expected {x['expect']}" for x in b["mismatch"]]
    base = read_strength()
    if not base:
        problems.append("detect/strength.json is missing: run `rasd certify audit strength --write`")
    else:
        a = alarm(base, strength(), load_waivers(), public_key=attest.ledger_public_key())
        problems += [f"{x['rule']}: {x['metric']} fell from {x['was']} to {x['now']} with no waiver" for x in a["unwaived"]]
        problems += [f"{x['rule']}: {'; '.join(x['problems'])}" for x in a["bad_waivers"]]
    problems += seal_problems()
    if not TIMELINE.exists():
        problems.append("purple/certify_timeline.json is missing: run `rasd certify audit timeline --write`")
    elif json.loads(TIMELINE.read_text(encoding="utf-8"))["now"] != current_point():
        problems.append("purple/certify_timeline.json does not end at today's library: run `rasd certify audit timeline --write`")
    rnd = random_selftest(300, 20)
    problems += [f"random rule: {json.dumps(w, ensure_ascii=False)[:200]}" for w in rnd["wrong"]]
    if not RANDOM_RECORD.exists():
        problems.append("detect/certify_random.json is missing: run `rasd certify audit random --seeds 20261205 7 424242 --write`")
    if problems:
        for p in problems:
            print(f"{RED}✗{RESET} {p}")
        return 1
    print(f"{GREEN}✓{RESET} certify audit: {len(list(CERTS.glob('*.json')))} certificates current and verified apart from the engine, {rnd['verdicts']} random-rule verdicts agree, {m['agree']} verdicts agree between the engine and the second evaluator, "
          f"{s['cases']} synthetic cases hold, {len(plan)} cuts planned, {d['patterns']} regexes read, "
          f"{b['cases']} cases agree across the engine, KQL and SPL")
    return 0


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def show_json(obj) -> None:
    print(json.dumps(obj, indent=1, ensure_ascii=False, default=str))


def dispatch(args) -> int:
    cmd = args.cmd
    if cmd == "corpus":
        cases = corpus(args.filter)
        if args.verify:
            res = verify_live(load_jsonl(Path(args.verify)), cases)
            print(f"{res['returned']} results, {res['unanswered']} cases unanswered, {len(res['wrong'])} wrong")
            for w in res["wrong"]:
                print(f"  {RED}✗{RESET} {w['case']}: expected {'a hit' if w['expect'] else 'no hit'}")
            return 1 if res["wrong"] else 0
        if args.out:
            write_output(args.out, "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in cases))
            print(f"{len(cases)} cases written to {args.out}; run each event in your SIEM and write "
                  "{{\"case\": id, \"fired\": bool}} lines, then `corpus --verify FILE`")
        cmp = compare_backends(args.filter)
        print(f"{cmp['cases']} cases through the engine, KQL and SPL: {len(cmp['mismatch'])} disagreements, "
              f"{len(cmp['unparsed'])} rules not convertible")
        for x in cmp["mismatch"]:
            print(f"  {RED}✗{RESET} {x['case']} ({x['backend']})")
        return 1 if cmp["mismatch"] else 0
    if cmd == "dialects":
        d = dialects(args.filter)
        print(f"{BOLD}{d['patterns']} patterns{RESET}; unsupported by: " +
              ", ".join(f"{k} {v}" for k, v in d["by_dialect"].items()))
        for r in d["rows"]:
            for name, hit in r["unsupported"].items():
                if name != "lucene" or args.all:
                    print(f"  {YELLOW}{name}{RESET} {r['rule']} {r['field']}: " + ", ".join(FEATURE_TEXT[h] for h in hit))
        if d["by_dialect"]["lucene"] and not args.all:
            print(f"{DIM}lucene reads none of these as written (anchors, inline flags, shorthands): --all lists them{RESET}")
        return 0
    if cmd == "cuts":
        if args.verify:
            res = cut_verify(load_jsonl(Path(args.verify)))
            print(f"{len(res['rows'])} cut records seen, {len(res['missed'])} not reported by silence")
            return 1 if res["missed"] else 0
        for p in cut_plan():
            print(f"{BOLD}{p['cut']}{RESET}: {p['name']}")
            for x in p["actions"]:
                lab = f"red step {x['red_step']}" if x["red_step"] else "run the command on a lab host"
                print(f"  {x['action']}: {x['command']}  {DIM}({lab}){RESET}")
            if not p["actions"]:
                print(f"  {DIM}a host event (shutdown, service start); produced by restarting the lab host{RESET}")
        return 0
    if cmd == "mini":
        m = mini(args.filter)
        print(f"{m['agree']} agree, {m['skipped']} skipped, {len(m['differ'])} differ")
        for d in m["differ"]:
            print(f"  {RED}✗{RESET} {d['case']}: engine {d['engine']}, mini {d['mini']}")
        return 1 if m["differ"] else 0
    if cmd == "strength":
        now = strength(args.filter)
        if args.write:
            base = read_strength()
            a = alarm(base, now, load_waivers()) if base else {"unwaived": []}
            if a["unwaived"]:
                for x in a["unwaived"]:
                    print(f"{RED}✗{RESET} {x['rule']}: {x['metric']} fell from {x['was']} to {x['now']}: add a waiver")
                return 1
            write_strength(now)
            print(f"{len(now)} rules recorded in {STRENGTH.relative_to(ROOT)}")
            return 0
        a = alarm(read_strength(), now, load_waivers())
        print(f"{len(a['drops'])} metrics fell, {len(a['waived'])} waived, {len(a['unwaived'])} without a waiver")
        for x in a["unwaived"]:
            print(f"  {RED}✗{RESET} {x['rule']}: {x['metric']} {x['was']} → {x['now']}")
        return 1 if a["unwaived"] else 0
    if cmd == "gaps":
        path = Path(args.rule)
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        show_json(import_gaps(rule if isinstance(rule, dict) else {}, path.parent))
        return 0
    if cmd == "timeline":
        doc = timeline()
        for r in doc["points"] + [{"commit": "now", "date": "", **doc["now"]}]:
            print(f"  {r['commit']} {r['date']}: {r['rules']} rules, {r['caught']} variants caught, {r['missed']} missed, "
                  f"{r['exclusions_broken']} exclusions broken")
        if args.write:
            write_output(TIMELINE, json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
            write_output(TIMELINE_DOC, render_timeline(doc))
            print(f"written to {TIMELINE.relative_to(ROOT).as_posix()} and {TIMELINE_DOC.relative_to(ROOT).as_posix()}")
        return 0
    if cmd == "random":
        runs = [random_selftest(args.rules, args.events, seed) for seed in args.seeds]
        for r in runs:
            print(f"  seed {r['seed']}: {r['rules']} rules ({r['refused']} refused by the engine), {r['verdicts']} verdicts, "
                  f"{r['fired']} fired, {len(r['wrong'])} disagreements")
            for w in r["wrong"][:5]:
                print(f"    {RED}✗{RESET} {json.dumps(w, ensure_ascii=False)[:300]}")
        if args.write and not any(r["wrong"] for r in runs):
            doc = {"what": "random rules from the supported Sigma subset; every event judged by the automaton, the engine "
                           "and the second evaluator, and every witness replayed through the engine",
                   "command": f"rasd certify audit random --rules {args.rules} --events {args.events} --seeds "
                              + " ".join(str(x) for x in args.seeds),
                   "runs": [{k: v for k, v in r.items() if k != "wrong"} | {"disagreements": 0} for r in runs]}
            write_output(RANDOM_RECORD, json.dumps(doc, indent=1) + "\n")
            print(f"recorded in {RANDOM_RECORD.relative_to(ROOT).as_posix()}")
        return 1 if any(r["wrong"] for r in runs) else 0
    if cmd == "seal":
        docs = seal(args.filter)
        if args.write:
            CERTS.mkdir(parents=True, exist_ok=True)
            for doc in docs:
                write_output(CERTS / f"{doc['rule']}.json", cert_text(doc))
        for doc in docs:
            print(f"  {doc['rule']}: {len(doc['witnesses'])} witnesses, automaton {doc['automaton_sha256'][:16]}")
        print(f"{len(docs)} certificates" + (" written to detect/certificates" if args.write else ""))
        return 0
    if cmd == "selftest":
        s = selftest()
        print(f"{s['cases']} cases, {len(s['wrong'])} wrong")
        for w in s["wrong"]:
            print(f"  {RED}✗{RESET} {w['case']}: {w['why']}")
        return 1 if s["wrong"] else 0
    if cmd == "ids":
        show_json(id_continuity(load_jsonl(Path(args.export))))
        return 0
    if cmd == "shrink":
        for r in shrink(args.rule, args.variant):
            print(f"{BOLD}{r['variant']}{RESET} ({r['expect']}): saved {r['saved']} characters")
            print(f"  {json.dumps(r['shortest'], ensure_ascii=False)}")
        return 0
    if cmd == "history":
        for r in history(args.rule, args.steps):
            print(json.dumps(r, ensure_ascii=False, default=str))
        return 0
    return 2


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("corpus")
    p.add_argument("--out")
    p.add_argument("--verify")
    p.add_argument("--filter")
    p = sub.add_parser("dialects")
    p.add_argument("--filter")
    p.add_argument("--all", action="store_true")
    p = sub.add_parser("cuts")
    p.add_argument("--verify")
    p = sub.add_parser("mini")
    p.add_argument("--filter")
    p = sub.add_parser("strength")
    p.add_argument("--write", action="store_true")
    p.add_argument("--filter")
    p = sub.add_parser("gaps")
    p.add_argument("rule")
    sub.add_parser("selftest")
    p = sub.add_parser("timeline")
    p.add_argument("--write", action="store_true")
    p = sub.add_parser("random")
    p.add_argument("--rules", type=int, default=5000)
    p.add_argument("--events", type=int, default=40)
    p.add_argument("--seeds", type=int, nargs="+", default=[20261205])
    p.add_argument("--write", action="store_true")
    p = sub.add_parser("seal")
    p.add_argument("--write", action="store_true")
    p.add_argument("--filter")
    p = sub.add_parser("ids")
    p.add_argument("export")
    p = sub.add_parser("shrink")
    p.add_argument("rule")
    p.add_argument("--variant")
    p = sub.add_parser("history")
    p.add_argument("rule")
    p.add_argument("--steps", type=int, default=6)
    args = ap.parse_args()
    if args.check:
        return check()
    if not args.cmd:
        ap.print_help()
        return 0
    try:
        return dispatch(args)
    except (PlusError, certify.CertifyError, silence.SilenceError) as e:
        print(f"{RED}✗{RESET} {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

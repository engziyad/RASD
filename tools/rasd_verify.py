#!/usr/bin/env python3
"""rasd_verify.py - check RASD rule certificates without trusting RASD.

A certificate (detect/certificates/<id>.json) is written by `rasd certify audit seal`. It names one rule
file by SHA-256 and lists events with the verdict the rule must give each: the shortest event that
fires, the nearest one that stays quiet, every behaviour example and every test case.

This file shares no code with the engine, certify or any other tool of the repository. It needs only
Python and PyYAML. It checks three things, and nothing else:
  1. the certificate is intact (its digest covers every other field)
  2. the rule file on disk is the one the certificate names (SHA-256 of its bytes)
  3. every listed event gets the listed verdict from the small Sigma evaluator below

The automaton digest in a certificate is recomputed by `rasd certify audit --check`, which needs the
engine; this verifier reports it and does not recompute it.

Usage
  python3 tools/rasd_verify.py                      every certificate under detect/certificates
  python3 tools/rasd_verify.py CERT.json [...]      the named certificates
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "detect" / "certificates"


def canonical(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def digest(doc: dict) -> str:
    return hashlib.sha256(canonical({k: v for k, v in doc.items() if k != "digest"})).hexdigest()


def lookup(ev: dict, field: str):
    if field in ev:
        return ev[field]
    for k, v in ev.items():
        if k.lower() == field.lower():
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


def glob(pattern: str) -> re.Pattern[str]:
    return re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern), re.DOTALL)


def one(actual, expected, mods: list[str]) -> bool:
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
        return glob(e).fullmatch(a) is not None
    return a == e


def selection(ev: dict, sel) -> bool:
    if isinstance(sel, dict):
        for key, expected in sel.items():
            field, *mods = str(key).split("|")
            actual = lookup(ev, field)
            actuals = actual if isinstance(actual, list) else [actual]
            wanted = expected if isinstance(expected, list) else [expected]
            hits = [any(one(a, w, mods) for a in actuals) for w in wanted]
            if not (all(hits) if "all" in mods else any(hits)):
                return False
        return True
    if isinstance(sel, list) and all(isinstance(s, dict) for s in sel):
        return any(selection(ev, s) for s in sel)
    if isinstance(sel, list):
        text = " ".join(str(v) for v in ev.values()).lower()
        return any(str(w).lower() in text for w in sel)
    raise ValueError(f"a selection of type {type(sel).__name__} is not read here")


class Condition:
    """expr := term (or term)* ; term := factor (and factor)* ; factor := not factor | ( expr ) | quantifier | name"""

    def __init__(self, text: str, det: dict, ev: dict):
        self.toks = re.findall(r"\(|\)|[^\s()]+", text)
        self.pos, self.det, self.ev = 0, det, ev
        self.names = [k for k in det if k not in ("condition", "timeframe")]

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
            got = [selection(self.ev, self.det[n]) for n in chosen]
            return all(got) if q == "all" else any(got)
        return selection(self.ev, self.det[self.take()])


def fires(rule: dict, ev: dict) -> bool:
    det = rule.get("detection") or {}
    cond = det.get("condition")
    return any(Condition(str(c), det, ev).expr() for c in (cond if isinstance(cond, list) else [cond]))


def verify(path: Path) -> list[str]:
    try:
        cert = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return [f"{path.name}: unreadable ({e})"]
    name = cert.get("rule", path.stem)
    if cert.get("digest") != digest(cert):
        return [f"{name}: the certificate was altered after it was sealed"]
    rule_path = ROOT / cert["rule_file"]
    try:
        data = rule_path.read_bytes()
    except OSError:
        return [f"{name}: {cert['rule_file']} is missing"]
    if hashlib.sha256(data).hexdigest() != cert["rule_sha256"]:
        return [f"{name}: {cert['rule_file']} is not the file the certificate names"]
    rule = yaml.safe_load(data.decode("utf-8"))
    errors = []
    for w in cert["witnesses"]:
        try:
            got = fires(rule, w["event"])
        except (ValueError, KeyError, re.error) as e:
            errors.append(f"{name}: {w['name']}: not readable here ({e})")
            continue
        if got != w["fires"]:
            errors.append(f"{name}: {w['name']}: the certificate says {'fires' if w['fires'] else 'quiet'}, "
                          f"this evaluator says {'fires' if got else 'quiet'}")
    return errors


def main(argv: list[str]) -> int:
    paths = [Path(a) for a in argv] or sorted(FOLDER.glob("*.json"))
    if not paths:
        print("no certificates found: run rasd certify audit seal --write")
        return 1
    problems, witnesses = [], 0
    for p in paths:
        errs = verify(p)
        problems += errs
        if not errs:
            witnesses += len(json.loads(p.read_text(encoding="utf-8"))["witnesses"])
    for e in problems:
        print(f"  x {e}")
    ok = len(paths) - len({e.split(':')[0] for e in problems})
    print(f"{ok}/{len(paths)} certificates verified independently, {witnesses} witness verdicts reproduced")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

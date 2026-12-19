#!/usr/bin/env python3
"""
parity.py - prove that the queries you deploy behave exactly like the rules you tested.

Every test in this repository runs the Sigma rule through the offline engine. The SOC
never runs the Sigma rule: it runs the KQL in Sentinel and the SPL in Splunk that
convert.py generates. A converter bug (escaping, operator precedence, null handling)
would leave the tested rule green while the deployed query is blind or noisy.

parity.py closes that gap. It takes the query text convert.py produces (the same text
`rasd build` writes to queries/ and CI drift-checks), parses the rule's `where` clause
back, evaluates it with each SIEM's own semantics, and compares the verdict with the
engine on a large corpus:

  samples     every true positive and true negative of every rule on the same log source
  mutations   hand-written technique mutations and generic case mutations
  fuzz        every evasion-fuzzer variant of the true positives
  probes      each sample with each field the rule uses removed, then set to "" -
              this is where SIEMs differ: in SPL a missing field is NULL and NOT NULL is
              still NULL, so a naive `NOT match(...)` silently drops the event
  replay      the replay corpus events routed to the rule's log source
  public      every committed public dataset extract event routed to the rule's log source
              (real attack telemetry from datasets/extracts, normalised with its profile)
  witnesses   the rule's certificate witnesses: for every branch, the firing event and its nearest quiet event
              (detect/certificates), the events a live differential run sends as well

For the rules on a log source a Microsoft Defender XDR table carries (process creation,
registry), the generated advanced hunting query is checked the same way: its extend and its
filter are parsed back and run on every corpus event written as Defender writes it - paths
split into folder and file name (the folder alone, and the full path), accounts into domain
and name, registry keys with Defender's hive names.

For Elastic EQL (`rasd convert --backend eql` and `eql-ecs`) the condition after `any where` is parsed back and run
on every corpus event as Elasticsearch indexes it: the rule's own field names, or the ECS columns where every value
is a keyword and an ip column holds an address. A rule EQL cannot express is reported with the reason, not failed.

SIEM semantics modelled
  KQL  string columns are never null (missing = ""), a numeric comparison on a missing
       value is null; contains / startswith / endswith / =~ ignore case; *_cs and == do
       not; `matches regex` is a regex search.
  SPL  a missing or empty field is null, every function over null returns null, `where`
       keeps only true, NOT null is null; = is case-sensitive; match() is a regex search.
  EQL  a field with no indexed value is null and any comparison with it is null; == and regex hold when one of
       the field's values does; regex is a Lucene expression over the whole value; == is case-sensitive.
  All use three-valued logic: false AND null = false, true OR null = true.

The record: `rasd parity --write` keeps the counts per detection and backend in detect/parity.json, with the
fingerprint of the corpus; `--check` (in CI) fails when the record and a fresh run differ, so a converter change
that moves a verdict cannot land without the record moving with it. `rasd parity siems` writes what each SIEM
does differently for each detection (docs/SIEM_DIFFERENCES.md).

The log-source base of each query (table, index, EventID pre-filter) is environment
configuration from tools/mappings.yml and is not part of the comparison - with one check:
on SecurityEvent / Event, every field the rule reads that is not a native column must be
extended from EventData before the filter, or the stock table would compare it as empty.

Usage
  rasd parity
  rasd parity --filter T1218 -v
  rasd parity --json
  rasd parity --write | --check
  rasd parity siems [--detection ID] [--write | --check]
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any
from collections.abc import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DIM, GREEN, RED, RESET, ROOT, load_detections, load_jsonl, selected
from convert import DEFENDER, EQL_BACKEND, EQL_ECS, MAPPINGS, convert, ecs_columns, eql_where, logsource_key, numeric_fields, referenced_fields
from fuzz import variants
from mutation_test import generic_mutations, technique_mutations
from replay import route
from sigma_engine import SigmaError, _get_field, matches
from validate import rule_fields

Node = Callable[[dict], Any]          # event -> True / False / None (null)
REPLAY_CORPUS = ROOT / "samples" / "replay" / "lab-day.jsonl"


class ParseError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Three-valued logic shared by both SIEMs
# --------------------------------------------------------------------------- #
def AND(nodes: list[Node]) -> Node:
    def f(ev):
        vals = [n(ev) for n in nodes]
        return False if False in vals else (None if None in vals else True)
    return f


def OR(nodes: list[Node]) -> Node:
    def f(ev):
        vals = [n(ev) for n in nodes]
        return True if True in vals else (None if None in vals else False)
    return f


def NOT(node: Node) -> Node:
    def f(ev):
        v = node(ev)
        return None if v is None else not v
    return f


class Parser:
    """Recursive descent over a token list; subclasses supply the atoms."""
    AND_KW = OR_KW = NOT_KW = ""

    def __init__(self, text: str, lookup: Callable[[dict, str], Any]):
        self.text, self.lookup = text, lookup
        self.t = self.tokenize(text)
        self.i = 0

    def tokenize(self, text: str) -> list[str]:
        raise NotImplementedError

    def peek(self, k: int = 0) -> str | None:
        return self.t[self.i + k] if self.i + k < len(self.t) else None

    def take(self, expected: str | None = None) -> str:
        tok = self.peek()
        if tok is None or (expected is not None and tok != expected):
            raise ParseError(f"expected {expected or 'token'} at token {self.i}, got {tok!r} in: {self.text[:120]}")
        self.i += 1
        return tok

    def parse(self) -> Node:
        node = self.expr()
        if self.i != len(self.t):
            raise ParseError(f"trailing tokens from {self.t[self.i]!r}")
        return node

    def expr(self) -> Node:
        parts = [self.term()]
        while self.peek() == self.OR_KW:
            self.take()
            parts.append(self.term())
        return parts[0] if len(parts) == 1 else OR(parts)

    def term(self) -> Node:
        parts = [self.factor()]
        while self.peek() == self.AND_KW:
            self.take()
            parts.append(self.factor())
        return parts[0] if len(parts) == 1 else AND(parts)

    def factor(self) -> Node:
        if self.peek() == self.NOT_KW:
            self.take()
            return NOT(self.factor())
        if self.peek() == "(":
            self.take("(")
            node = self.expr()
            self.take(")")
            return node
        return self.atom()

    def atom(self) -> Node:
        raise NotImplementedError


# --------------------------------------------------------------------------- #
# KQL
# --------------------------------------------------------------------------- #
KQL_TOKEN = re.compile(r'\s*(@"(?:[^"]|"")*"|-?\d+(?:\.\d+)?(?![\w.])|=~|==|!=|\(|\)|[A-Za-z_][\w.]*)')
KQL_STRING_OPS = {
    "contains": lambda a, e: e.lower() in a.lower(), "contains_cs": lambda a, e: e in a,
    "startswith": lambda a, e: a.lower().startswith(e.lower()), "startswith_cs": lambda a, e: a.startswith(e),
    "endswith": lambda a, e: a.lower().endswith(e.lower()), "endswith_cs": lambda a, e: a.endswith(e),
    "=~": lambda a, e: a.lower() == e.lower(), "==": lambda a, e: a == e,
}


def _tokens(pattern: re.Pattern, text: str) -> list[str]:
    pos, out, text = 0, [], text.strip()
    while pos < len(text):
        m = pattern.match(text, pos)
        if not m:
            raise ParseError(f"cannot tokenize near {text[pos:pos + 40]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


class KQLParser(Parser):
    AND_KW, OR_KW, NOT_KW = "and", "or", "not"

    def tokenize(self, text):
        return _tokens(KQL_TOKEN, text)

    @staticmethod
    def literal(tok: str) -> str:
        if not (tok.startswith('@"') and tok.endswith('"')):
            raise ParseError(f"expected verbatim string, got {tok!r}")
        return tok[2:-1].replace('""', '"')

    def factor(self) -> Node:
        if self.peek() == "not":                  # KQL negation is the function not(...)
            self.take()
            self.take("(")
            node = self.expr()
            self.take(")")
            return NOT(node)
        return super().factor()

    def atom(self) -> Node:
        tok = self.take()
        if tok in ("isempty", "isnotempty"):
            self.take("(")
            field = self.take()
            self.take(")")
            want_empty = tok == "isempty"
            return lambda ev: (self._raw(ev, field) in (None, "")) == want_empty
        field, op = tok, self.take()
        if op == "matches":
            self.take("regex")
            rx = re.compile(self.literal(self.take()))
            return lambda ev: rx.search(self._str(ev, field)) is not None
        rhs = self.take()
        if op == "==" and re.fullmatch(r"-?\d+(\.\d+)?", rhs):
            num = float(rhs)
            return lambda ev: self._num_eq(ev, field, num)
        if op not in KQL_STRING_OPS:
            raise ParseError(f"unsupported KQL operator {op!r}")
        fn, lit = KQL_STRING_OPS[op], self.literal(rhs)
        return lambda ev: fn(self._str(ev, field), lit)

    def _raw(self, ev, field):
        return self.lookup(ev, field)

    def _str(self, ev, field) -> str:              # string columns: missing -> ""
        v = self._raw(ev, field)
        return "" if v is None else str(v)

    def _num_eq(self, ev, field, num):             # numeric columns: missing -> null
        v = self._raw(ev, field)
        if v in (None, ""):
            return None
        try:
            return float(v) == num
        except (TypeError, ValueError):
            return False


class KQLTableFilter(KQLParser):
    """The table's own filter in mappings.yml (`ActionType == "RegistryValueSet"`), which uses a plain
    string. Rule filters stay on KQLParser, which accepts only the verbatim strings the converter writes."""
    TOKEN = re.compile(r'\s*("(?:[^"\\]|\\.)*"|==|=~|\(|\)|[A-Za-z_][\w.]*)')

    def tokenize(self, text):
        return _tokens(self.TOKEN, text)

    @staticmethod
    def literal(tok: str) -> str:
        if not (len(tok) >= 2 and tok[0] == tok[-1] == '"'):
            raise ParseError(f"expected a string, got {tok!r}")
        return re.sub(r"\\(.)", r"\1", tok[1:-1])


# --------------------------------------------------------------------------- #
# SPL
# --------------------------------------------------------------------------- #
def pcre_compile(pattern: str) -> re.Pattern:
    """Compile a pattern the way Splunk's PCRE does, not the way Python's re does.

    Measured against Splunk 10.6.2.5 (tools/livediff.py regex): PCRE folds case and
    classes \\w \\b only for ASCII, folds case with Unicode simple folding (s~U+017F, k~U+212A), and its `$` also matches before a trailing \\r\\n.
    Python's re defaults to Unicode for both, so the model diverged on 523 strings."""
    fold = pattern.startswith("(?i)")
    out, i, in_class, class_at = [], 0, False, 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            out.append(pattern[i:i + 2])
            i += 2
            continue
        if fold and c in "sSkK":                       # the only ASCII letters with a non-ASCII case twin
            twin = "\u017f" if c in "sS" else "\u212a"
            out.append(c + twin if in_class else f"[{c}{twin}]")
            i += 1
            continue
        if c == "[" and not in_class:
            in_class, class_at = True, len(out)
        elif c == "]" and in_class:
            in_class = False
            if fold:                                   # a range such as A-Za-z also folds to the twins
                body = "".join(out[class_at:])
                for lo, hi in re.findall(r"([A-Za-z])-([A-Za-z])", body):
                    lo, hi = lo.lower(), hi.lower()
                    if lo <= "s" <= hi and "\u017f" not in body:
                        out.append("\u017f")
                    if lo <= "k" <= hi and "\u212a" not in body:
                        out.append("\u212a")
        elif c == "$" and not in_class and i == len(pattern) - 1:
            out.append(r"(?=(?:\r\n|\r|\n)?\Z)")
            i += 1
            continue
        out.append(c)
        i += 1
    return re.compile("".join(out), re.ASCII)


SPL_TOKEN = re.compile(r"""\s*("(?:[^"\\]|\\.)*"|'[^']*'|-?\d+(?:\.\d+)?(?![\w.])|!=|=|\(|\)|,|[A-Za-z_]\w*)""")


class SPLParser(Parser):
    AND_KW, OR_KW, NOT_KW = "AND", "OR", "NOT"

    def tokenize(self, text):
        return _tokens(SPL_TOKEN, text)

    @staticmethod
    def literal(tok: str) -> str:
        if not (tok.startswith('"') and tok.endswith('"')):
            raise ParseError(f"expected string literal, got {tok!r}")
        out, body, i = [], tok[1:-1], 0
        while i < len(body):
            ch = body[i]
            if ch == "\\":
                nxt = body[i + 1] if i + 1 < len(body) else ""
                if nxt not in ('\\', '"'):
                    raise ParseError(f"ambiguous escape '\\{nxt}' in SPL string {tok[:60]!r}")
                out.append(nxt)
                i += 2
                continue
            out.append(ch)
            i += 1
        return "".join(out)

    @staticmethod
    def field(tok: str) -> str:
        if not (tok.startswith("'") and tok.endswith("'")):
            raise ParseError(f"expected 'field' reference, got {tok!r}")
        return tok[1:-1]

    def value(self) -> Callable[[dict], str | None]:
        """'F' | coalesce('F', "lit") | lower(<value>)"""
        tok = self.take()
        if tok == "lower":
            self.take("(")
            inner = self.value()
            self.take(")")
            return lambda ev: None if (v := inner(ev)) is None else v.lower()
        if tok == "coalesce":
            self.take("(")
            field = self.field(self.take())
            self.take(",")
            default = self.literal(self.take())
            self.take(")")
            return lambda ev: default if (v := self._val(ev, field)) is None else v
        field = self.field(tok)
        return lambda ev: self._val(ev, field)

    def atom(self) -> Node:
        tok = self.peek()
        if tok == "match":
            self.take()
            self.take("(")
            value = self.value()
            self.take(",")
            rx = pcre_compile(self.literal(self.take()))
            self.take(")")
            return lambda ev: None if (v := value(ev)) is None else rx.search(v) is not None
        if tok in ("isnull", "isnotnull"):
            self.take()
            self.take("(")
            field = self.field(self.take())
            self.take(")")
            want_null = tok == "isnull"
            return lambda ev: (self._val(ev, field) is None) == want_null
        value = self.value()
        if self.peek() == "!=":                    # 'F'!="lit": null when F is null, like =
            self.take()
            lit = self.literal(self.take())
            return lambda ev: None if (v := value(ev)) is None else v != lit
        self.take("=")
        rhs = self.take()
        if re.fullmatch(r"-?\d+(\.\d+)?", rhs):
            num = float(rhs)

            def num_eq(ev):
                v = value(ev)
                if v is None:
                    return None
                try:
                    return float(v) == num
                except ValueError:
                    return v == rhs
            return num_eq
        lit = self.literal(rhs)
        return lambda ev: None if (v := value(ev)) is None else v == lit

    def _val(self, ev, field) -> str | None:       # missing or empty -> null
        v = self.lookup(ev, field)
        return None if v in (None, "") else str(v)


# --------------------------------------------------------------------------- #
# Elastic EQL (optional backend)
# --------------------------------------------------------------------------- #
EQL_TOKEN = re.compile(r'\s*("""[\s\S]*?"""(?!")|"(?:[^"\\]|\\.)*"|`(?:[^`]|``)+`|-?\d+(?:\.\d+)?(?![\w.])|==|!=|\(|\)|,|regex~|[A-Za-z_@][\w.@]*)')
EQL_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"'}


def lucene_to_python(p: str) -> str:
    """A Lucene regular expression as the converter writes it, as a Python pattern for re.fullmatch with DOTALL. Strict:
    an unescaped Lucene operator (" # @ & < > ~) or an unknown construct is an error, not a guess."""
    out, i = [], 0

    def one(j: int) -> tuple[str, int]:
        return (p[j + 1], j + 2) if p[j] == "\\" else (p[j], j + 1)

    while i < len(p):
        c = p[i]
        if c == "\\":
            if i + 1 >= len(p):
                raise ParseError("a Lucene pattern ends in a backslash")
            out.append(re.escape(p[i + 1]))
            i += 2
        elif c == "[":
            j, neg, items = i + 1, False, []
            if p[j:j + 1] == "^":
                neg, j = True, j + 1
            while j < len(p) and p[j] != "]":
                lo, j = one(j)
                if p[j:j + 1] == "-" and p[j + 1:j + 2] not in ("]", ""):
                    hi, j = one(j + 1)
                    if ord(hi) < ord(lo):
                        raise ParseError(f"a Lucene range runs backwards: {lo!r}-{hi!r}")
                    items.append(re.escape(lo) + "-" + re.escape(hi))
                else:
                    items.append(re.escape(lo))
            if j >= len(p) or not items:
                raise ParseError(f"an unterminated or empty Lucene class in {p[:80]!r}")
            out.append("[" + ("^" if neg else "") + "".join(items) + "]")
            i = j + 1
        elif c in '"#@&<>~':
            raise ParseError(f"an unescaped Lucene operator {c!r}")
        elif c in ".()|*+?":
            out.append(c)
            i += 1
        elif c == "{":
            m = re.match(r"\{\d+(,\d*)?\}", p[i:])
            if not m:
                raise ParseError(f"a brace that is no Lucene repetition in {p[:80]!r}")
            out.append(m.group())
            i += m.end()
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


class EQLParser(Parser):
    """The `where` condition of a generated EQL query, read as Elasticsearch reads its documents: a field holds the
    values its mapping indexed (a double for a field compared with a number, an address for an ip column, else the
    value's text), `==` and `regex` hold when any value does, `regex` matches the whole value, and a field with no
    indexed value is null. A comparison with null is null (three-valued), so a query is only right if its guards are."""
    AND_KW, OR_KW, NOT_KW = "and", "or", "not"

    def __init__(self, text: str, lookup: Callable[[dict, str], Any], numeric: set[str], ip: set[str], keyword: bool):
        self.numeric, self.ip, self.keyword = numeric, ip, keyword
        super().__init__(text, lookup)

    def tokenize(self, text):
        return _tokens(EQL_TOKEN, text)

    @staticmethod
    def literal(tok: str) -> str:
        if tok.startswith('"""') and tok.endswith('"""') and len(tok) >= 6:
            return tok[3:-3]
        if len(tok) >= 2 and tok[0] == tok[-1] == '"':
            body, out, i = tok[1:-1], [], 0
            while i < len(body):
                if body[i] == "\\":
                    nxt = body[i + 1:i + 2]
                    if nxt not in EQL_ESCAPES:
                        raise ParseError(f"an EQL escape the converter does not write: \\{nxt}")
                    out.append(EQL_ESCAPES[nxt])
                    i += 2
                else:
                    out.append(body[i])
                    i += 1
            return "".join(out)
        raise ParseError(f"expected an EQL string, got {tok!r}")

    @staticmethod
    def field(tok: str) -> str:
        if tok.startswith("`"):
            return tok[1:-1].replace("``", "`")
        if not re.fullmatch(r"[A-Za-z_@][\w.@]*", tok) or tok in ("and", "or", "not", "null", "regex"):
            raise ParseError(f"expected a field, got {tok!r}")
        return tok

    def values(self, ev: dict, field: str) -> list | None:
        v = self.lookup(ev, field)
        if v is None:
            return None
        raw = [x for x in (v if isinstance(v, list) else [v]) if x is not None]
        out: list[Any] = []
        for x in raw:
            if field in self.ip:
                text = _keyword_text(x).strip()
                try:
                    a = ipaddress.ip_address(text)
                except ValueError:
                    continue                                # an ip column indexes no value that is no address
                out.append(a.ipv4_mapped if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped else a)
            elif field in self.numeric and not self.keyword:
                try:
                    out.append(float(str(x)))
                except ValueError:
                    continue                                # a double field indexes no value that is no number
            else:
                out.append(_keyword_text(x) if self.keyword else str(x))
        return out or None

    def atom(self) -> Node:
        tok = self.take()
        if tok == "cidrMatch":
            self.take("(")
            field = self.field(self.take())
            self.take(",")
            net = ipaddress.ip_network(self.literal(self.take()), strict=False)
            self.take(")")
            return lambda ev: None if (vs := self.values(ev, field)) is None else any(a in net for a in vs)
        field, op = self.field(tok), self.take()
        if op in ("regex", "regex~"):
            # regex~ folds ASCII letters only (Lucene's case-insensitive flag), as re.ASCII | re.IGNORECASE does
            flags = re.DOTALL | (re.IGNORECASE | re.ASCII if op == "regex~" else 0)
            rx = re.compile(lucene_to_python(self.literal(self.take())), flags)
            return lambda ev: None if (vs := self.values(ev, field)) is None else any(rx.fullmatch(str(x)) for x in vs)
        rhs = self.take()
        if rhs == "null":
            if op not in ("==", "!="):
                raise ParseError(f"unsupported EQL null comparison {op!r}")
            present = op == "!="
            return lambda ev: (self.values(ev, field) is not None) == present
        if op != "==":
            raise ParseError(f"unsupported EQL operator {op!r}")
        if re.fullmatch(r"-?\d+(\.\d+)?", rhs):
            num = float(rhs)
            return lambda ev: None if (vs := self.values(ev, field)) is None else any(
                isinstance(x, float) and x == num for x in vs)
        lit = self.literal(rhs)
        return lambda ev: None if (vs := self.values(ev, field)) is None else any(x == lit for x in vs)


def _keyword_text(v: Any) -> str:
    """A value as an ECS keyword holds it: a whole number with no trailing .0 (elasticlive.text_of)."""
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def compile_eql(rule: dict, backend: str) -> Node:
    """The generated EQL condition of a rule as a predicate over the rule's own events."""
    query = convert(rule, backend)
    if backend == EQL_ECS:
        columns = ecs_columns(rule)
        reverse = {c: f for f, (c, _) in columns.items()}

        def lookup(ev: dict, col: str) -> Any:
            return _get_field(ev, reverse.get(col, col))
        return EQLParser(eql_where(query), lookup, set(), {c for c, kind in columns.values() if kind == "ip"}, True).parse()
    return EQLParser(eql_where(query), lambda ev, f: _get_field(ev, f),
                     set(numeric_fields(rule)), set(), False).parse()


# --------------------------------------------------------------------------- #
# Corpus and comparison
# --------------------------------------------------------------------------- #
def where_clause(query: str) -> str:
    return query.rsplit("\n| where ", 1)[1]


def make_lookup(backend: str) -> Callable[[dict, str], Any]:
    reverse = {v: k for k, v in (MAPPINGS[backend].get("fields") or {}).items()}
    return lambda ev, f: _get_field(ev, reverse.get(f, f))


def compile_query(rule: dict, backend: str) -> Node:
    cls = KQLParser if backend == "kql" else SPLParser
    return cls(where_clause(convert(rule, backend)), make_lookup(backend)).parse()


# --------------------------------------------------------------------------- #
# Microsoft Defender XDR advanced hunting (optional backend)
# --------------------------------------------------------------------------- #
DEFENDER_HIVES = (("HKLM\\", "HKEY_LOCAL_MACHINE\\"), ("HKU\\", "HKEY_CURRENT_USER\\"), ("HKCR\\", "HKEY_CLASSES_ROOT\\"))


def defender_action(rule: dict) -> str | None:
    """The ActionType the rule's Defender table is filtered on (registry value sets), if any."""
    m = re.search(r'ActionType == "([^"]+)"', str(MAPPINGS[DEFENDER]["logsources"].get(logsource_key(rule), "")))
    return m.group(1) if m else None


def defender_spec(rule: dict) -> dict | None:
    """The extend map of the rule's log source, or None when no Defender table carries it."""
    key = logsource_key(rule)
    if key not in MAPPINGS[DEFENDER]["logsources"]:
        return None
    return (MAPPINGS[DEFENDER].get("extend") or {}).get(key) or {}


EXTEND_TOKEN = re.compile(r'\s*(@"(?:[^"]|"")*"|"(?:[^"\\]|\\.)*"|\(|\)|,|=|[A-Za-z_]\w*)')


class KQLExtend:
    """The `| extend` of a generated Defender query, parsed back and evaluated with Kusto
    semantics: a missing string column reads as "", endswith ignores case, trim_end and
    replace_regex take a regular expression. Only the functions the converter writes parse."""

    def __init__(self, text: str):
        self.text, self.t, self.i = text, _tokens(EXTEND_TOKEN, text), 0
        self.columns: dict[str, Callable[[dict], Any]] = {}
        while self.i < len(self.t):
            name = self.take()
            self.take("=")
            self.columns[name] = self.expr()
            if self.peek() is not None:
                self.take(",")

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self, expected: str | None = None) -> str:
        tok = self.peek()
        if tok is None or (expected is not None and tok != expected):
            raise ParseError(f"extend: expected {expected or 'token'}, got {tok!r} in: {self.text[:120]}")
        self.i += 1
        return tok

    def expr(self) -> Callable[[dict], Any]:
        parts = [self.conj()]
        while self.peek() == "or":
            self.take()
            parts.append(self.conj())
        if len(parts) == 1:
            return parts[0]
        return lambda row: any(p(row) for p in parts)

    def conj(self) -> Callable[[dict], Any]:
        parts = [self.comparison()]
        while self.peek() == "and":
            self.take()
            parts.append(self.comparison())
        if len(parts) == 1:
            return parts[0]
        return lambda row: all(p(row) for p in parts)

    def comparison(self) -> Callable[[dict], Any]:
        left = self.primary()
        if self.peek() == "endswith":
            self.take()
            right = self.primary()
            return lambda row: str(left(row)).lower().endswith(str(right(row)).lower())
        return left

    @staticmethod
    def constant(node: Callable[[dict], Any]) -> str:
        return str(node({}))

    def primary(self) -> Callable[[dict], Any]:
        tok = self.take()
        if tok == "(":
            node = self.expr()
            self.take(")")
            return node
        if tok.startswith('@"'):
            text = tok[2:-1].replace('""', '"')
            return lambda row: text
        if tok.startswith('"'):
            text = re.sub(r"\\(.)", r"\1", tok[1:-1])
            return lambda row: text
        if self.peek() == "(":
            self.take("(")
            args = [self.expr()]
            while self.peek() == ",":
                self.take(",")
                args.append(self.expr())
            self.take(")")
            return self.call(tok, args)
        return lambda row: "" if row.get(tok) is None else str(row.get(tok))

    def call(self, name: str, args: list) -> Callable[[dict], Any]:
        if name == "tostring" and len(args) == 1:
            return lambda row: str(args[0](row))
        if name == "isempty" and len(args) == 1:
            return lambda row: args[0](row) in (None, "")
        if name == "strcat":
            return lambda row: "".join(str(a(row)) for a in args)
        if name == "iff" and len(args) == 3:
            return lambda row: args[1](row) if args[0](row) else args[2](row)
        if name == "trim_end" and len(args) == 2:
            rx = re.compile(f"(?:{self.constant(args[0])})$")
            return lambda row: rx.sub("", str(args[1](row)))
        if name == "replace_regex" and len(args) == 3:
            rx, rewrite = re.compile(self.constant(args[1])), self.constant(args[2])
            return lambda row: rx.sub(rewrite, str(args[0](row)))
        raise ParseError(f"extend: unsupported function {name}() with {len(args)} argument(s)")


def defender_row(ev: dict, spec: dict, full_path: bool, action: str | None = None) -> dict:
    """A test event written the way Defender writes it: paths split into folder and file name
    (the folder alone, or the full path, as exports vary), accounts into domain and name,
    registry keys with Defender's hive names and the value name apart, and the ActionType of
    the event kind the test corpus holds (a Sysmon 13 value set is a RegistryValueSet)."""
    row: dict = {"ActionType": action} if action else {}
    for field, how in spec.items():
        value = _get_field(ev, field)
        if value is None:
            continue
        text = str(value)
        if isinstance(how, str):
            row[how] = value
        elif "path" in how:
            folder, sep, file = text.rpartition("\\")
            row[how["path"][0]] = (text if full_path else folder) if sep else ""
            row[how["path"][1]] = file if sep else text
        elif "account" in how:
            domain, sep, name = text.partition("\\")
            row[how["account"][0]], row[how["account"][1]] = (domain, name) if sep else ("", text)
        elif "registry" in how:
            key, sep, name = text.rpartition("\\")
            key, name = (key, name) if sep else (text, "")
            if name.lower() == "(default)":         # Defender leaves the default value's name empty
                name = ""
            for short, long in DEFENDER_HIVES:
                if key.upper().startswith(short):
                    key = long + key[len(short):]
                    break
            row[how["registry"][0]], row[how["registry"][1]] = key, name
    return row


def compile_defender(rule: dict) -> Node:
    """The generated advanced hunting query, parsed back: the table's own filter (ActionType) runs
    on the Defender row, its extend rebuilds the rule's fields from that row, then its filter runs
    with Kusto semantics."""
    head, where = convert(rule, DEFENDER).rsplit("\n| where ", 1)
    m = re.search(r"\n\| extend (.*)$", head, re.S)
    table = head[:m.start()] if m else head
    columns = KQLExtend(m.group(1)).columns if m else {}
    gates = [KQLTableFilter(w, lambda row, f: row.get(f)).parse() for w in re.findall(r"\| where (.+)", table)]
    lookup = lambda row, f: columns[f](row) if f in columns else row.get(f)
    rule_filter = KQLParser(where, lookup).parse()
    return lambda row: rule_filter(row) if all(g(row) is True for g in gates) else False


def base_errors(rule: dict) -> list[str]:
    """KQL on an EventData table: each non-column field is extracted before the filter."""
    cfg = MAPPINGS["kql"].get("eventdata") or {}
    key = logsource_key(rule)
    if key not in cfg.get("logsources", []):
        return []
    query, fmap, native = convert(rule, "kql"), MAPPINGS["kql"].get("fields") or {}, set(cfg.get("native", []))
    head = query.rsplit("\n| where ", 1)[0]
    return [f"KQL reads {col} but the stock table has no such column and it is not extracted from EventData"
            for col in (fmap.get(f, f) for f in referenced_fields(rule["detection"]))
            if col not in native and f"| extend {col} = " not in head]


def corpus_for(det, dets, replay_events, public_events=()) -> list[tuple[str, dict]]:
    key = logsource_key(det.rule)
    out: list[tuple[str, dict]] = []
    for other in dets:
        if logsource_key(other.rule) != key:
            continue
        for kind, tag in (("true_positive", "TP"), ("true_negative", "TN")):
            out += [(f"{other.id} {tag}#{i}", ev) for i, ev in enumerate(other.tests(kind), 1)]
    tps = det.tests("true_positive")
    out += [(f"mutation:{n}", ev) for n, ev, _ in generic_mutations(tps)]
    out += [(f"mutation:{n}", ev) for n, ev, _ in technique_mutations(det.folder, tps)]
    for i, ev in enumerate(tps, 1):
        out += [(f"TP#{i}~{n}", v) for n, _c, v in variants(ev)]
    fields = rule_fields(det.rule["detection"])
    for kind, tag in (("true_positive", "TP"), ("true_negative", "TN")):
        for i, ev in enumerate(det.tests(kind), 1):
            for f in sorted(fields):
                k = next((k for k in ev if k.lower() == f.lower()), None)
                if k is None:
                    continue
                dropped = {kk: vv for kk, vv in ev.items() if kk != k}
                out.append((f"{tag}#{i} without {k}", dropped))
                blank = copy.deepcopy(ev)
                blank[k] = ""
                out.append((f"{tag}#{i} with empty {k}", blank))
    out += [(f"replay:{i}", ev) for i, ev in enumerate(replay_events, 1) if route(ev) == key]
    out += [(label, ev) for label, ev in public_events if route(ev) == key]
    seen, unique = set(), []
    for label, ev in out:
        sig = json.dumps(ev, sort_keys=True, default=str)
        if sig not in seen:
            seen.add(sig)
            unique.append((label, ev))
    return unique


def with_witnesses(det, corpus: list[tuple[str, dict]]) -> list[tuple[str, dict]]:
    """The corpus and the rule's certificate witnesses (detect/certificates): the firing event and the nearest quiet
    event built for every branch of the rule, the events a live run sends too (livediff, kqllive, elasticlive)."""
    cert = ROOT / "detect" / "certificates" / f"{det.id}.json"
    if not cert.exists():
        return corpus
    seen = {json.dumps(ev, sort_keys=True, default=str) for _, ev in corpus}
    extra = [(f"certificate: {w['name']}", w["event"]) for w in json.loads(cert.read_text(encoding="utf-8")).get("witnesses", [])
             if json.dumps(w["event"], sort_keys=True, default=str) not in seen]
    return corpus + extra


def check(filter_: str | None = None) -> dict:
    dets = load_detections()
    replay_events = load_jsonl(REPLAY_CORPUS) if REPLAY_CORPUS.exists() else []
    from datasets import public_events as public       # imported here: datasets imports this module's neighbours
    public_events = public()
    report = {}
    for det in dets:
        if not selected(det.id, filter_):
            continue
        r: dict[str, Any] = {"events": 0, "kql": [], "spl": [], "errors": [], "mde": None, "mde_rows": 0, "witness_events": 0,
                             "eql": None, "eql_ecs": None, "not_translatable": {}}
        try:
            queries = {b: compile_query(det.rule, b) for b in ("kql", "spl")}
            spec = defender_spec(det.rule)
            defender = compile_defender(det.rule) if spec is not None else None
        except (ParseError, SigmaError, re.error) as e:
            r["errors"].append(str(e))
            report[det.id] = r
            continue
        eql: dict[str, Node] = {}
        for backend, key in ((EQL_BACKEND, "eql"), (EQL_ECS, "eql_ecs")):
            try:
                eql[key] = compile_eql(det.rule, backend)
                r[key] = []
            except SigmaError as e:                    # optional backend: a rule it cannot express is a finding, not a failure
                r["not_translatable"][key] = str(e)
            except (ParseError, re.error) as e:
                r["errors"].append(f"{key}: {e}")
        if defender is not None:
            r["mde"] = []
        action = defender_action(det.rule)
        r["errors"] += base_errors(det.rule)
        for label, ev in with_witnesses(det, corpus_for(det, dets, replay_events, public_events)):
            try:
                expected = matches(det.rule, ev)
            except SigmaError as e:
                r["errors"].append(f"{label}: {e}")
                continue
            r["events"] += 1
            r["witness_events"] += label.startswith("certificate: ")
            for b, q in queries.items():
                got = q(ev) is True
                if got != expected:
                    r[b].append({"event": label, "engine": expected, b: got, "raw": ev})
            for key, node in eql.items():
                got = node(ev) is True
                if got != expected:
                    r[key].append({"event": label, "engine": expected, key: got, "raw": ev})
            if defender is not None and spec is not None and not label.startswith("certificate: "):
                # a certificate's witness is the shortest event that fires (a bare \name for a path): Defender writes a
                # folder for every process, so such an event has no Defender row to compare
                for full_path in (False, True):
                    row = defender_row(ev, spec, full_path, action)
                    r["mde_rows"] += 1
                    got = defender(row) is True
                    if got != expected:
                        r["mde"].append({"event": f"{label} ({'full path' if full_path else 'folder'} in FolderPath)",
                                         "engine": expected, "mde": got, "raw": row})
        report[det.id] = r
    return report


RECORD = ROOT / "detect" / "parity.json"
BACKENDS = {"kql": "Microsoft Sentinel (KQL)", "spl": "Splunk (SPL)", "mde": "Microsoft Defender XDR (KQL)",
            "eql": "Elastic EQL", "eql_ecs": "Elastic EQL on ECS"}


def bad_of(v: dict) -> int:
    return (len(v["kql"]) + len(v["spl"]) + len(v["errors"]) + len(v["mde"] or [])
            + len(v.get("eql") or []) + len(v.get("eql_ecs") or []))


def corpus_sha256(filter_: str | None = None) -> str:
    """The fingerprint of what parity compares: every rule's corpus, labels, events and the engine's verdicts."""
    dets = load_detections()
    replay_events = load_jsonl(REPLAY_CORPUS) if REPLAY_CORPUS.exists() else []
    from datasets import public_events as public
    pub = public()
    h = hashlib.sha256()
    for det in dets:
        if not selected(det.id, filter_):
            continue
        h.update(det.id.encode())
        for label, ev in with_witnesses(det, corpus_for(det, dets, replay_events, pub)):
            try:
                verdict = matches(det.rule, ev)
            except SigmaError:
                verdict = None
            h.update(json.dumps([label, ev, verdict], sort_keys=True, default=str).encode())
    return h.hexdigest()


def record(report: dict) -> dict:
    """The parity record kept with the detections (detect/parity.json): per detection and backend, the verdicts the
    generated query gives against the tested rule on the same corpus, or why the backend has no form for it."""
    rows = {}
    for det, r in sorted(report.items()):
        row: dict[str, Any] = {"events": r["events"]}
        for key in BACKENDS:
            if key == "mde":
                row[key] = None if r["mde"] is None else {"identical": r["mde_rows"] - len(r["mde"]), "divergent": len(r["mde"]),
                                                          "rows": r["mde_rows"]}
            elif key in r.get("not_translatable", {}):
                row[key] = {"not_translatable": r["not_translatable"][key]}
            elif r.get(key) is None:
                row[key] = None
            else:
                row[key] = {"identical": r["events"] - len(r[key]), "divergent": len(r[key])}
        row["errors"] = list(r["errors"])
        rows[det] = row
    return {"what": "the deployed queries' verdicts against the tested rule on each rule's corpus, modelled per SIEM "
                    "(rasd parity); live runs on a SIEM are in docs/LIVEDIFF.md and the CI job that runs Elasticsearch",
            "corpus_sha256": corpus_sha256(), "backends": BACKENDS, "detections": rows}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--filter")
    ap.add_argument("-v", "--verbose", action="store_true", help="print every divergent event")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true", help="write the parity record detect/parity.json")
    ap.add_argument("--check", action="store_true", help="fail if detect/parity.json is not what this run computes")
    args = ap.parse_args()
    report = check(args.filter)

    if args.write or args.check:
        if args.filter:
            ap.error("--write and --check read every detection: no --filter")
        text = json.dumps(record(report), indent=2, ensure_ascii=False) + "\n"
        if args.write:
            RECORD.write_text(text, encoding="utf-8", newline="\n")
            print(f"[+] wrote {RECORD.relative_to(ROOT)}")
        elif not RECORD.exists() or RECORD.read_text(encoding="utf-8") != text:
            print(f"{RED}detect/parity.json is out of date: run rasd parity --write{RESET}")
            return 1
        bad = sum(bad_of(v) for v in report.values())
        if bad:
            print(f"{RED}{bad} divergence(s): rasd parity -v{RESET}")
        return 1 if bad else 0

    if args.json:
        strip = lambda rows: [{x: y for x, y in d.items() if x != "raw"} for d in rows]
        print(json.dumps({k: {**v, "kql": strip(v["kql"]), "spl": strip(v["spl"]),
                              "mde": None if v["mde"] is None else strip(v["mde"]),
                              "eql": None if v.get("eql") is None else strip(v["eql"]),
                              "eql_ecs": None if v.get("eql_ecs") is None else strip(v["eql_ecs"])}
                          for k, v in report.items()}, indent=2))
        return 1 if any(bad_of(v) for v in report.values()) else 0

    print(f"{BOLD}Query parity · deployed KQL / SPL / Defender advanced hunting / Elastic EQL vs tested rule{RESET}\n")
    width = max(len(k) for k in report) if report else 10
    total = bad = 0
    for det, r in report.items():
        total += r["events"]
        n = bad_of(r)
        bad += n
        mark = f"{GREEN}✓{RESET}" if not n else f"{RED}✗{RESET}"
        defender = "" if r["mde"] is None else " · Defender identical (both FolderPath forms)"
        eql = " · EQL " + ", ".join(x for x, key in (("native", "eql"), ("ECS", "eql_ecs")) if r.get(key) is not None)
        eql = (eql + " identical") if r.get("eql") is not None or r.get("eql_ecs") is not None else ""
        none = [k for k in ("eql", "eql_ecs") if k in r.get("not_translatable", {})]
        eql += "".join(f" · no {BACKENDS[k]} form" for k in none)
        detail = (f"{DIM}{r['events']} events · KQL identical · SPL identical{defender}{eql}{RESET}" if not n else
                  f"KQL {len(r['kql'])} divergent · SPL {len(r['spl'])} divergent"
                  + ("" if r["mde"] is None else f" · Defender {len(r['mde'])} divergent")
                  + "".join(f" · {BACKENDS[k]} {len(r[k])} divergent" for k in ("eql", "eql_ecs") if r.get(k))
                  + (f" · {len(r['errors'])} error(s)" if r["errors"] else ""))
        print(f"  {mark} {det:<{width}}  {detail}")
        for e in r["errors"]:
            print(f"      {RED}{e}{RESET}")
        for k, why in r.get("not_translatable", {}).items():
            if args.verbose:
                print(f"      {DIM}{BACKENDS[k]}: {why}{RESET}")
        for b in ("kql", "spl", "mde", "eql", "eql_ecs"):
            for d in (r.get(b) or [])[: None if args.verbose else 3]:
                print(f"      {RED}{b.upper()}{RESET} {d['event']}: engine={'match' if d['engine'] else 'no match'}"
                      f" {b}={'match' if d[b] else 'no match'}")
                if args.verbose:
                    print(f"        {DIM}{json.dumps(d['raw'])[:300]}{RESET}")
    verdict = f"{GREEN}0 divergences{RESET}" if not bad else f"{RED}{bad} divergence(s){RESET}"
    print(f"\n{BOLD}{total} event verdicts compared per backend · {verdict}{RESET}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

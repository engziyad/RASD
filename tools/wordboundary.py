#!/usr/bin/env python3
"""
wordboundary.py - a regular expression with \\b, rewritten exactly without it.

Lucene regular expressions (Elasticsearch RLIKE) have no \\b and no lookaround. A \\b is still expressible
whenever the characters on one side of it are known to be word characters or known not to be: the boundary
then says something about one neighbouring character only, and that can be written as a character class.

  after a word character     the next character is not a word character, or the value ends
  before a word character    the previous character is not a word character, or the value starts

rewrite(pattern) parses the pattern, removes every \\b this way and returns the pieces of a regular
expression that must match the WHOLE value (the pattern was a search). It refuses, with the reason, any \\b
whose neighbours it cannot decide: inside a repeated group, between two classes that hold both kinds of
character, or beside a backreference. A refusal is never a guess.

Word characters are [A-Za-z0-9_], the same set the ES|QL backend gives \\w.

render(pieces, "python") gives the same expression in Python syntax, so the rewrite can be held against the
original pattern on any string without an Elasticsearch; render(pieces, "lucene", body) gives the Lucene form.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

WORD = "A-Za-z0-9_"
ANY, NONWORD_TAIL, END = "any", "nonword_tail", "end"
RAW = {
    "python": {ANY: r"[\s\S]*", NONWORD_TAIL: rf"(?:[^{WORD}][\s\S]*)?", END: r"\n?",
               "head_any": r"[\s\S]*", "head_nonword": rf"(?:[\s\S]*[^{WORD}])?", "head_word": rf"[\s\S]*[{WORD}]"},
    "lucene": {ANY: ".*", NONWORD_TAIL: f"([^{WORD}].*)?", END: "(\n)?",
               "head_any": ".*", "head_nonword": f"(.*[^{WORD}])?", "head_word": f".*[{WORD}]"},
}


class Refused(ValueError):
    """A \\b this module cannot express without a word boundary."""


class Impossible(ValueError):
    """This way through the pattern can never match: a \\b sits between two word characters."""


@dataclass
class Item:
    kind: str
    src: str = ""
    alts: list[list[Item]] = field(default_factory=list)
    q: str = ""

    def bare(self) -> Item:
        return Item(self.kind, self.src, self.alts, "")


def _is_word(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _class_end(p: str, start: int) -> int:
    i = start + 1
    if i < len(p) and p[i] == "^":
        i += 1
    if i < len(p) and p[i] == "]":
        i += 1
    while i < len(p) and p[i] != "]":
        i += 2 if p[i] == "\\" else 1
    if i >= len(p):
        raise Refused(f"unterminated character class in {p!r}")
    return i + 1


def _quantifier(p: str, i: int) -> tuple[str, int]:
    if i < len(p) and p[i] in "*+?":
        q, i = p[i], i + 1
    elif i < len(p) and p[i] == "{":
        end = p.find("}", i)
        if end < 0 or not p[i + 1:end].replace(",", "").isdigit():
            return "", i
        q, i = p[i:end + 1], end + 1
    else:
        return "", i
    if i < len(p) and p[i] == "?":
        i += 1
    elif i < len(p) and p[i] == "+":
        raise Refused("a possessive quantifier beside \\b")
    return q, i


def has_boundary(p: str) -> bool:
    """Whether the pattern holds a real \\b: not an escaped backslash followed by a b, and not inside a class."""
    i = 0
    while i < len(p):
        if p[i] == "\\":
            if p[i + 1:i + 2] == "b":
                return True
            i += 2
        elif p[i] == "[":
            i = _class_end(p, i)
        else:
            i += 1
    return False


def parse(p: str) -> list[list[Item]]:
    """The pattern as alternatives of items. Lazy quantifiers are read as greedy: for a yes-or-no match they
    are the same."""
    alts, pos = _parse_alternation(p, 0)
    if pos != len(p):
        raise Refused(f"unbalanced group in {p!r}")
    return alts


def _parse_alternation(p: str, i: int) -> tuple[list[list[Item]], int]:
    alts: list[list[Item]] = [[]]
    while i < len(p):
        c = p[i]
        if c == ")":
            break
        if c == "|":
            alts.append([])
            i += 1
            continue
        if c == "\\":
            if i + 1 >= len(p):
                raise Refused("a trailing backslash")
            n = p[i + 1]
            if n == "b":
                alts[-1].append(Item("b"))
                i += 2
                continue
            if n in "BAzZG" or n.isdigit():
                raise Refused(f"\\{n} beside \\b")
            width = 4 if n == "x" else 2
            item = Item("lit", p[i:i + width])
            i += width
        elif c == "[":
            end = _class_end(p, i)
            item = Item("class", p[i:end])
            i = end
        elif c == "(":
            if p.startswith("(?:", i):
                i += 3
            elif p.startswith("(?", i):
                raise Refused("lookaround, a named group or inline flags beside \\b")
            else:
                i += 1
            inner, i = _parse_alternation(p, i)
            if i >= len(p) or p[i] != ")":
                raise Refused(f"unbalanced group in {p!r}")
            item = Item("group", alts=inner)
            i += 1
        elif c in "^$":
            alts[-1].append(Item("anchor", c))
            i += 1
            continue
        else:
            item = Item("lit", c)
            i += 1
        item.q, i = _quantifier(p, i)
        alts[-1].append(item)
    return alts, i


def _nullable(item: Item) -> bool:
    if item.kind in ("b", "anchor"):
        return True
    if item.kind == "raw":
        return item.src != "head_word"
    if item.q in ("?", "*") or item.q.startswith("{0"):
        return True
    return item.kind == "group" and any(all(_nullable(x) for x in alt) for alt in item.alts)


def _class_kinds(src: str) -> set[str]:
    body = src[1:-1]
    if body.startswith("^"):
        return {"w", "n"}
    kinds: set[str] = set()
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            kinds |= _escape_kinds(body[i:i + 2])
            i += 2
            continue
        if i + 2 < len(body) and body[i + 1] == "-":
            kinds |= {"w"} if _is_word(c) and _is_word(body[i + 2]) else {"w", "n"}
            i += 3
            continue
        kinds.add("w" if _is_word(c) else "n")
        i += 1
    return kinds


def _escape_kinds(src: str) -> set[str]:
    n = src[1]
    if n in "dw":
        return {"w"}
    if n in "sW":
        return {"n"}
    if n in "SD":
        return {"w", "n"}
    if n in "tnrfva":
        return {"n"}
    if n == "x":
        return {"w"} if _is_word(chr(int(src[2:4], 16))) else {"n"}
    return {"w"} if _is_word(n) else {"n"}


def _kinds(item: Item, side: int) -> set[str]:
    """Which kinds of character ('w' word, 'n' not) one item can start (side 0) or end (side -1) with."""
    if item.kind == "lit":
        if item.src == ".":
            return {"w", "n"}
        return _escape_kinds(item.src) if item.src.startswith("\\") else {"w" if _is_word(item.src) else "n"}
    if item.kind == "class":
        return _class_kinds(item.src)
    if item.kind == "group":
        out: set[str] = set()
        for alt in item.alts:
            out |= _edge(alt, side)[0]
        return out
    if item.kind == "raw":
        return {"n"} if item.src in (NONWORD_TAIL, END) else {"w", "n"}
    return set()


def _edge(seq: list[Item], side: int) -> tuple[set[str], bool]:
    """The kinds a sequence can start or end with, and whether the whole sequence can be empty."""
    kinds: set[str] = set()
    for item in (seq if side == 0 else reversed(seq)):
        if item.kind == "b":
            raise Refused("two \\b with nothing certain between them")
        kinds |= _kinds(item, side)
        if not _nullable(item):
            return kinds, False
    return kinds, True


def _only_nonword(item: Item, dotall: bool) -> Item:
    """The same single character, restricted to characters that are not word characters."""
    if item.kind == "lit":
        if item.src == ".":
            return Item("class", "[^\\w]" if dotall else "[^\\w\\n]")
        if item.src == "\\S":
            return Item("class", "[^\\w\\s]")
        if item.src == "\\D":
            return Item("class", "[^\\w]")
        raise Refused(f"{item.src} beside \\b")
    body = item.src[1:-1]
    if body.startswith("^"):
        return Item("class", "[^" + body[1:] + "\\w]")
    kept, i = [], 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            if _escape_kinds(body[i:i + 2]) == {"n"}:
                kept.append(body[i:i + 2])
            elif _escape_kinds(body[i:i + 2]) != {"w"}:
                raise Refused(f"{item.src} beside \\b")
            i += 2
            continue
        if i + 2 < len(body) and body[i + 1] == "-":
            if not (_is_word(c) and _is_word(body[i + 2])):
                raise Refused(f"the range {body[i:i + 3]} beside \\b")
            i += 3
            continue
        if not _is_word(c):
            kept.append(c)
        i += 1
    if not kept:
        raise Impossible
    return Item("class", "[" + "".join(kept) + "]")


def _closed(seq: list[Item]) -> bool:
    """Whether a sequence already carries its own tail to the end of the value."""
    if not seq:
        return False
    last = seq[-1]
    return last.kind == "raw" or (last.kind == "group" and not last.q and all(_closed(a) for a in last.alts))


def _then_nonword(rest: list[Item], tails: tuple[str, str], dotall: bool) -> list[Item]:
    """`rest`, restricted to matches whose first character is not a word character, or that are empty at the
    end of the value. The result always carries its own tail."""
    any_tail, nonword_tail = tails
    if not rest:
        return [Item("raw", nonword_tail)]
    head, after = rest[0], rest[1:]
    closed = _closed(rest)
    if head.kind == "raw":
        return [Item("raw", nonword_tail if head.src == ANY else head.src)]
    if head.kind == "anchor":
        raise Refused("an anchor after \\b inside the pattern")
    kinds = _kinds(head, 0)
    close = [] if closed else [Item("raw", any_tail)]
    if not _nullable(head):
        if kinds == {"n"}:
            return rest + close
        if kinds == {"w"}:
            raise Impossible
        if head.kind == "group" or head.q not in ("", "+"):
            raise Refused("\\b before a group or a counted repeat that can start with either kind of character")
        first = _only_nonword(head.bare(), dotall)
        more = [Item(head.kind, head.src, q="*")] if head.q == "+" else []
        return [first, *more, *after, *close]
    try:
        skipped: list[Item] | None = _then_nonword(after, tails, dotall)
    except Impossible:
        skipped = None
    if kinds == {"w"}:
        if skipped is None:
            raise Impossible
        return skipped
    if head.kind == "group":
        if kinds != {"n"} or head.q != "?":
            raise Refused("\\b before an optional group that can start with a word character")
        taken = [head.bare(), *after, *close]
    elif head.q in ("?", "*"):
        first = head.bare() if kinds == {"n"} else _only_nonword(head.bare(), dotall)
        more = [Item(head.kind, head.src, q="*")] if head.q == "*" else []
        taken = [first, *more, *after, *close]
    else:
        raise Refused("\\b before a counted repeat")
    return [Item("group", alts=[taken, skipped])] if skipped is not None else taken


def _one(seq: list[Item], dotall: bool) -> list[Item]:
    """One alternative of the search, as a sequence that matches the whole value."""
    head, tails = "head_any", (ANY, NONWORD_TAIL)
    if seq and seq[0].kind == "anchor" and seq[0].src == "^":
        head, seq = "", seq[1:]
    if seq and seq[-1].kind == "anchor" and seq[-1].src == "$":
        tails, seq = (END, END), seq[:-1]
    if any(x.kind == "anchor" for x in seq):
        raise Refused("an anchor inside the pattern")
    for item in seq:
        if item.kind == "group" and _has_boundary(item):
            raise Refused("\\b inside a group that is not the whole pattern")
    while any(x.kind == "b" for x in seq):
        i = max(k for k, x in enumerate(seq) if x.kind == "b")
        left, right = seq[:i], seq[i + 1:]
        before, left_empty = _edge(left, -1) if left else (set(), True)
        if not left:
            after, right_empty = _edge(right, 0)
            if right_empty or after not in ({"w"}, {"n"}):
                raise Refused("a leading \\b before something that can start with either kind of character")
            if head == "":
                if after != {"w"}:
                    raise Refused("\\b can never hold at the start of the value here")
            else:
                head = "head_nonword" if after == {"w"} else "head_word"
            seq = right
        elif left_empty or before not in ({"w"}, {"n"}):
            raise Refused("\\b after something that can end with either kind of character")
        elif before == {"w"}:
            seq = left + _then_nonword(right, tails, dotall)
        else:
            after, right_empty = _edge(right, 0)
            if right_empty or after != {"w"}:
                raise Refused("\\b between a non-word character and something that is not surely a word character")
            seq = left + right
    if not _closed(seq):
        seq = [*seq, Item("raw", tails[0])]
    return ([Item("raw", head)] if head else []) + seq


def _has_boundary(item: Item) -> bool:
    return any(x.kind == "b" or (x.kind == "group" and _has_boundary(x)) for alt in item.alts for x in alt)


def _flatten(alts: list[list[Item]]) -> list[list[Item]]:
    """Top-level alternatives. A pattern that is one unrepeated group is its alternatives: a search for
    (a|b) is a search for a or a search for b."""
    out: list[list[Item]] = []
    for alt in alts:
        if len(alt) == 1 and alt[0].kind == "group" and not alt[0].q:
            out += _flatten(alt[0].alts)
        else:
            out.append(alt)
    return out


def rewrite(pattern: str, dotall: bool = False) -> list[list[Item]]:
    """The whole-value alternatives of a searched pattern (flags already removed), with no \\b left."""
    pieces = []
    for alt in _flatten(parse(pattern)):
        try:
            pieces.append(_one(alt, dotall))
        except Impossible:
            continue
    if not pieces:
        raise Refused("the pattern can never match: every \\b sits between two word characters")
    return pieces


def render(pieces: list[list[Item]], target: str, body: Callable[[str], str] | None = None) -> str:
    """One regular expression for `target` ("python" or "lucene"). `body` translates a literal or a class from
    the pattern's own syntax into the target's (the identity for Python)."""
    convert = body or (lambda s: s)
    group_open = "(?:" if target == "python" else "("

    def seq(items: list[Item]) -> str:
        return "".join(one(x) for x in items)

    def one(item: Item) -> str:
        if item.kind == "raw":
            return RAW[target][item.src]
        if item.kind == "group":
            return group_open + "|".join(seq(a) for a in item.alts) + ")" + item.q
        return convert(item.src) + item.q

    return group_open + "|".join(seq(p) for p in pieces) + ")"

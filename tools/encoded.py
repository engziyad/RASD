#!/usr/bin/env python3
"""
encoded.py - what PowerShell reads from the value of -EncodedCommand.

powershell.exe takes the command it runs as Base64 of UTF-16LE text after -EncodedCommand (Microsoft Learn,
about_PowerShell_exe; the host decodes it with Convert.FromBase64String), so a command line can run a cmdlet
without spelling its name. Two things are built here from the same bit arithmetic:

  transducer()   the decoding as a finite-state transducer, one argument after another. rasd certify reads a
                 behaviour spec's `encoded:` pattern through it (docs/CERTIFY.md), which makes "every command
                 line whose encoded command names X" a set it can prove statements about.
  search(text)   the three patterns that find a text inside such Base64 on a raw command line, one for each
                 place the text's first byte can take in a group of three bytes. A rule written with them reads
                 the name without decoding anything, through quotes and white space inside the Base64 text.

  rasd shadow encoded TEXT...     print the three patterns for each text, ready for a rule's CommandLine|re
  rasd shadow encoded --decode VALUE   the text a value decodes to, as Windows PowerShell 5.1 read it on the lab

What the decoder writes for one argument (the view): the characters U+0001 to U+00FF as they are; a character
above U+00FF as its low byte (U+FFFD when that byte is zero) followed by U+FFFE; and U+FFFF where the argument
stops being Base64 of UTF-16 text: a character outside the alphabet, padding that is not `=` or `==` at the
end, a group or a character cut short, or a decoded U+0000. DECODED is the pattern of a view that decoded
whole, written so that a text found next to it is that text and never the low byte of a wider character.

The model is narrower than Windows PowerShell 5.1 in three places, each seen on a lab host
(red/lab/Test-RasdEncoded.ps1): PowerShell also ran text that ended on half a character, text with U+0000
inside a comment, and text whose last byte was written as three characters and `==`. All three are marked
here as not decoding whole, so a statement proven about an `encoded:` pattern leaves them out; the search
patterns do not depend on the first two and allow for the third.
"""
from __future__ import annotations

import argparse
import functools
import sys
from collections.abc import Iterable
from typing import Any

import automata as fa

BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
BLANK = "\t\n\r "            # Convert.FromBase64String skips these wherever they stand
SEP = "\x00"                 # arguments are joined by NUL, as in an argv pattern
JUNK, WIDE, PLACE = "￿", "￾", "�"
DECODED = "(?:[^\\x00\\ufffe\\uffff]\\ufffe?)*"
BETWEEN = '[\\s"]*'          # what a command line can hold between two Base64 characters of one argument


class _Table(fa.Transducer):
    """A transducer whose single-character moves are looked up instead of searched for: the decoder has one move
    for each Base64 character in each state."""

    def __init__(self, start: int, final: Iterable[int], moves: dict[int, list[fa.Move]]):
        super().__init__(start, final, moves)
        self._one: dict[int, dict[int, tuple[int | None, str, bool]]] = {}
        self._rest: dict[int, list[fa.Move]] = {}
        for state, ms in moves.items():
            one: dict[int, tuple[int | None, str, bool]] = {}
            rest = []
            for cs, nxt, prefix, copy in ms:
                if len(cs) <= 64:
                    one.update({cp: (nxt, prefix, copy) for cp in range(0x80) if cp in cs})
                else:
                    rest.append((cs, nxt, prefix, copy))
            self._one[state], self._rest[state] = one, rest

    def move(self, state: int, cp: int) -> tuple[int, str, bool] | None:
        hit = self._one[state].get(cp)
        if hit is None:
            hit = next(((nxt, prefix, copy) for cs, nxt, prefix, copy in self._rest[state] if cp in cs), None)
        return None if hit is None or hit[0] is None else (hit[0], hit[1], hit[2])


def _feed(key: tuple, v: int) -> tuple[tuple | None, str]:
    """One Base64 character of value v read in a decoding state: the next state (None when the text stops being
    UTF-16) and what is written. A state is ("L", characters read in the group, bits held of the low byte) or
    ("H", characters read in the group, a held bit of the high byte is set, the low byte was zero)."""
    half, pos = key[0], key[1]
    if pos == 0:
        return (("L", 1, v) if half == "L" else ("H", 1, v != 0, key[3])), ""
    used = (2, 4, 6)[pos - 1]                                   # bits of this character that finish the byte in progress
    top, rest = v >> (6 - used), v & ((1 << (6 - used)) - 1)
    after = (pos + 1) % 4
    if half == "L":
        byte = (key[2] << used) | top
        return ("H", after, rest != 0, byte == 0), (chr(byte) if byte else "")
    wide, zero_low = key[2] or top != 0, key[3]
    if not wide and zero_low:
        return None, JUNK                                       # U+0000
    return ("L", after, rest), ((PLACE if zero_low else "") + WIDE if wide else "")


@functools.cache
def transducer() -> fa.Transducer:
    """Every argument of an argv (the arguments joined by NUL) as its view.

    Four Base64 characters give three bytes and two bytes give one character, so a state holds at most six
    bits, how far the group has come, and which half of a character the byte in progress is. The low byte is
    written when it is complete; of the high byte only whether it is zero is kept, which is why a wider
    character is written as its low byte and a mark. White space is skipped wherever it stands, the bits a
    final `=` discards may hold anything, and nothing follows the padding but white space: the reading of
    Convert.FromBase64String. An argument that ends inside a group, or on half a character, gets the mark
    U+FFFF; when it is the last one the input is outside the domain, since nothing is read after it."""
    ids: dict[Any, int] = {}

    def state(key: Any) -> int:
        return ids.setdefault(key, len(ids))

    first = ("L", 0, 0)
    start, pad, done, junk = state(first), state("pad"), state("done"), state("junk")
    full = fa.CharSet.full()
    nul, eq, blank = fa.CharSet.points([0]), fa.CharSet.points([ord("=")]), fa.CharSet.points(map(ord, BLANK))
    other = full - (nul | eq | blank | fa.CharSet.points(map(ord, BASE64)))
    moves: dict[int, list[fa.Move]] = {
        pad: [(eq, done, "", False), (blank, pad, "", False), (nul, start, JUNK + SEP, False),
              (full - (nul | eq | blank), junk, JUNK, False)],
        done: [(blank, done, "", False), (nul, start, SEP, False), (full - (nul | blank), junk, JUNK, False)],
        junk: [(nul, start, SEP, False), (full - nul, junk, "", False)],
    }
    todo, seen = [first], {first}
    while todo:
        key = todo.pop()
        grouped: dict[tuple[Any, str], list[int]] = {}
        for v, ch in enumerate(BASE64):
            nxt, wrote = _feed(key, v)
            grouped.setdefault((nxt, wrote), []).append(ord(ch))
            if nxt is not None and nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
        ms: list[fa.Move] = [(fa.CharSet.points(cps), junk if nxt is None else state(nxt), wrote, False)
                             for (nxt, wrote), cps in grouped.items()]
        ms.append((blank, state(key), "", False))
        ms.append((nul, start, SEP if key == first else JUNK + SEP, False))
        # `==` after one byte of a group and `=` after two, and only when the bytes so far make whole characters
        padded = {2: pad, 3: done}.get(key[1]) if key[0] == "L" else None
        ms.append((eq, junk if padded is None else padded, JUNK if padded is None else "", False))
        ms.append((other, junk, JUNK, False))
        moves[state(key)] = ms
    return _Table(start, [start, done, junk], moves)


def view(arg: str, last: bool = False) -> str | None:
    """One argument's view, computed directly from the bytes (the reading the transducer is tested against).
    None for a last argument that ends inside a group or on half a character."""
    out: list[str] = []
    data: list[int] = []
    group: list[int] = []
    phase = "data"
    for ch in arg:
        if ch in BLANK:
            continue
        if phase == "data" and ch in BASE64:
            group.append(BASE64.index(ch))
            if len(group) == 1:
                continue
            a, b = group[-2], group[-1]
            data.append((((a << 2) | (b >> 4)), (((a & 15) << 4) | (b >> 2)), (((a & 3) << 6) | b))[len(group) - 2])
            if len(group) == 4:
                group = []
            if len(data) % 2:
                out.append(chr(data[-1]) if data[-1] else "")
            elif data[-1]:
                out.append(("" if data[-2] else PLACE) + WIDE)
            elif not data[-2]:
                return "".join(out) + JUNK
        elif phase == "data" and ch == "=" and len(group) in (2, 3) and len(data) % 2 == 0:
            phase = "pad" if len(group) == 2 else "done"
        elif phase == "pad" and ch == "=":
            phase = "done"
        else:
            return "".join(out) + JUNK
    if phase == "done" or (phase == "data" and not group and len(data) % 2 == 0):
        return "".join(out)
    return None if last else "".join(out) + JUNK


def argv_view(args: list[str]) -> str | None:
    """The views of the arguments joined by NUL: what the transducer writes for them."""
    views = [view(a, last=i == len(args) - 1) for i, a in enumerate(args)]
    return None if not views or views[-1] is None else SEP.join(v for v in views if v is not None)


def raw(value: str) -> bytes | None:
    """The bytes Windows PowerShell 5.1 decodes from a value of -EncodedCommand, read the way a lab host took
    each case (detect/evasion/programs.yml): white space skipped, any value in the bits padding discards, and
    a last group of three characters before `==` read as one byte made of the second and the third. None for
    a value it refuses."""
    chars = [c for c in value if c not in BLANK]
    body = "".join(chars).rstrip("=")
    pads = len(chars) - len(body)
    if any(c not in BASE64 for c in body):
        return None
    v = [BASE64.index(c) for c in body]
    whole = len(v) - len(v) % 4
    out = bytearray()
    for i in range(0, whole, 4):
        out += bytes(((v[i] << 2) | (v[i + 1] >> 4), ((v[i + 1] & 15) << 4) | (v[i + 2] >> 2), ((v[i + 2] & 3) << 6) | v[i + 3]))
    last = v[whole:]
    if (len(last), pads) == (2, 2):
        out.append((last[0] << 2) | (last[1] >> 4))
    elif (len(last), pads) == (3, 1):
        out += bytes(((last[0] << 2) | (last[1] >> 4), ((last[1] & 15) << 4) | (last[2] >> 2)))
    elif (len(last), pads) == (3, 2):
        out.append(((last[1] << 2) | (last[2] >> 4)) & 0xFF)
    elif (len(last), pads) != (0, 0):
        return None
    return bytes(out)


def text(value: str) -> str | None:
    """The text those bytes are, UTF-16LE; a last half character is read as U+FFFD, as the host read it."""
    data = raw(value)
    return None if data is None else data.decode("utf-16-le", errors="replace")


def _class(values: list[int]) -> str:
    """A set of Base64 characters as a regular expression atom, runs of three or more written as ranges."""
    chars = sorted(BASE64[v] for v in values)
    if len(chars) == 1:
        return "\\+" if chars[0] == "+" else chars[0]
    out, i = [], 0
    while i < len(chars):
        j = i
        while j + 1 < len(chars) and ord(chars[j + 1]) == ord(chars[j]) + 1 and chars[j].isalnum() and chars[j + 1].isalnum():
            j += 1
        out.append(f"{chars[i]}-{chars[j]}" if j - i >= 2 else "".join(chars[i:j + 1]))
        i = j + 1
    return "[" + "".join(out) + "]"


def search(text: str, insensitive: bool = True, between: str = BETWEEN) -> list[str]:
    """The three patterns that find `text` in Base64 of UTF-16LE on a raw command line.

    The text's first byte is the first, second or third byte of a group of three, and each place gives the
    Base64 characters different values. A Base64 character holds six bits, so one that holds bits of the text
    and bits of its neighbours, or the bit that tells a capital from a small letter, can take several values:
    each position is the set of characters it can be, which makes a pattern exact for the text in either
    letter case, whatever stands around it. `between` is allowed between two positions: the C runtime drops
    quotes and Convert.FromBase64String skips white space, so both can sit inside the text unnoticed.

    One more character is allowed before the last two positions when the text's last byte begins a group:
    Convert.FromBase64String of the .NET Framework takes three characters followed by `==` at the end and
    returns one byte made of the second and the third (seen on a lab host, detect/evasion/programs.yml), so
    a text that ends the command can have its last byte written after a character that means nothing."""
    if not text or any(not 0 < ord(c) < 0x100 for c in text):
        raise ValueError("search: a text of characters U+0001 to U+00FF")
    name: list[int | None] = []
    for c in text:
        for i in range(7, -1, -1):
            name.append(None if insensitive and c.isascii() and c.isalpha() and i == 5 else ord(c) >> i & 1)
        name += [0] * 8
    out = []
    for lead in range(3):
        bits: list[int | None] = [None] * (8 * lead)
        bits += name
        bits += [None] * (-len(bits) % 6)
        places = []
        for j in range(8 * lead // 6, len(bits) // 6):
            six = bits[6 * j:6 * j + 6]
            places.append(_class([v for v in range(64) if all(b is None or b == v >> (5 - k) & 1 for k, b in enumerate(six))]))
        tail = ""
        if (lead + 2 * len(text) - 1) % 3 == 0:
            tail = "(?:[A-Za-z0-9+/]" + between + ")?" + between.join(places[-2:])
            places = places[:-2]
        out.append(between.join(places) + (between + tail if tail else ""))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("text", nargs="+", help="what to find inside an encoded command, such as Clear-EventLog")
    ap.add_argument("--decode", action="store_true", help="read each argument as a value of -EncodedCommand and print its text")
    ap.add_argument("--exact-case", action="store_true", help="the text in the letter case given only")
    ap.add_argument("--unbroken", action="store_true", help="no quotes or white space allowed inside the Base64 text")
    args = ap.parse_args()
    for given in args.text:
        if args.decode:
            read = text(given)
            print("refused: not Base64 as Convert.FromBase64String takes it" if read is None else read)
            continue
        try:
            patterns = search(given, not args.exact_case, "" if args.unbroken else BETWEEN)
        except ValueError as e:
            print(f"{given}: {e}", file=sys.stderr)
            return 1
        print(f"# {given}")
        for p in patterns:
            print(f"- '{p}'")
    return 0


if __name__ == "__main__":
    sys.exit(main())

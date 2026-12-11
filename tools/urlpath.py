#!/usr/bin/env python3
"""
urlpath.py - a URL path as a web server routes it, and the pattern that finds every spelling of one.

A combined-format access log keeps the request line as the client sent it, and a rule that reads the path
of a request reads that text. The server routes the request by another text: the path after it has decoded
each %XX, dropped the empty segments and the self-references and resolved the parent references (nginx
documents exactly this for its location matching; Apache httpd does the same with MergeSlashes at its
default). So /api/v1/backup can be asked for as /api/v1/%62ackup, //api/./v1/backup or
/api/x7/../v1/backup: the server answers with the same resource and the log holds a path the rule does
not know. Scanners write paths this way on request (nikto -evasion 1, 2 and 4).

  spelled(path)   the pattern that finds a path under those spellings on the raw request line: each letter,
                  digit, hyphen, dot, underscore and tilde as itself or as its escape, any run of slashes
                  where one stands, self-references between segments, and a detour through one segment and
                  back. A rule written with it reads the path without decoding anything.
  routed(raw)     the path a server routes for a raw path, read directly. The tests hold spelled() to it.
  examples(path)  one spelling of each kind, made from the path: a spec's examples and a lab run's requests.
  numbered(names) the pattern of a path that ends at one object of a named kind by its number (/basket/7, the
                  name singular or plural), under any prefix and under the same spellings.

  rasd shadow path /api/v1/backup          print the pattern, ready for a rule's cs-uri-stem|re
  rasd shadow path --routed RAW            the path a server routes for a raw path
  rasd shadow path --numbered basket user  the pattern of an object of one of those kinds by its number

What the pattern leaves out, on purpose. A parent reference that undoes more than one segment
(/api/a/b/../../v1/backup): the spellings that climb back any number of segments are not a regular set, so no
pattern holds them all, and this one stops at one segment of letters, digits, hyphens and underscores, which
is what a scanner prepends; a detour through a segment with a dot in it (/api/a.b/../v1/backup) is left out
with the deeper ones. An escape of an escape (%2562): a server decodes once. A character outside the unreserved set of RFC 3986 written as an escape: whether that is the same
path is the server's choice, so such a character stays as written. The same holds for the pattern itself:
it matches the text a path begins with, as a startswith comparison does, so what follows the path is free.

What the lab's own web servers did with each spelling is kept in detect/evasion/programs.yml (web_servers), and
rasd fuzz tries the spellings against every rule that reads a logged path (again()).
"""
from __future__ import annotations

import argparse
import re
import sys

UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")   # RFC 3986, 2.3
SLASH = "/"
DOT = "(?:\\.|%2[eE])"
# the segment of a detour: letters, digits, hyphen, underscore, or an escape of a hyphen or from %30 to %7F,
# none of which decodes to a dot or a slash, so the segment is never a reference itself
WORD = "(?:[A-Za-z0-9_-]|%[3-7][0-9A-Fa-f]|%2[dD])+"
SLASHES = f"{SLASH}+"
SELF = f"{DOT}{SLASHES}"
DETOUR = f"{WORD}{SLASHES}(?:{SELF})*{DOT}{DOT}{SLASHES}"


def _escape(c: str) -> str:
    return "%" + "".join(f"[{d}{d.upper()}]" if d.isalpha() else d for d in f"{ord(c):02x}")


def character(c: str, insensitive: bool = True) -> str:
    """One character of a path as a request line can spell it: itself, or its escape with the hexadecimal digits in
    either case. A letter stands in either case when the comparison it answers for ignores case. A character
    outside the unreserved set stays as written."""
    if c not in UNRESERVED:
        return re.escape(c)
    if insensitive and c.isalpha():
        low, up = c.lower(), c.upper()
        second = f"{ord(low):02x}"[1]
        return f"(?:[{low}{up}]|%[{ord(up) >> 4:x}{ord(low) >> 4:x}]" + (f"[{second}{second.upper()}]" if second.isalpha() else second) + ")"
    return f"(?:{re.escape(c)}|{_escape(c)})"


def literal(text: str, insensitive: bool = True) -> str:
    """A text with each character as itself or as its escape: the spellings percent-encoding alone gives."""
    return "".join(character(c, insensitive) for c in text)


def between(detours: bool = True) -> str:
    """What can stand where one slash separates two segments: a run of slashes, then any number of self-references
    and, with detours, of detours through one plain segment and back."""
    noise = f"(?:{SELF}|{DETOUR})*" if detours else f"(?:{SELF})*"
    return SLASHES + noise


def ending(detours: bool = True) -> str:
    """What can follow the last segment of a path up to the end of the raw path and leave it the last one: nothing,
    or a run of slashes, then self-references and, with detours, detours through one plain segment and back, the
    last of them with or without the slash that closes it."""
    back = f"|{WORD}{SLASHES}(?:{SELF})*{DOT}{DOT}" if detours else ""
    return f"(?:{between(detours)}(?:{DOT}{back})?)?"


def numbered(names: list[str] | tuple[str, ...], insensitive: bool = True, detours: bool = True) -> str:
    """The pattern of every raw path that ends at one object of a named kind by its number: the name, singular or
    with a plural s, then the number as the last segment, with a slash after it or none. What stands before the
    name is free, as it is for a rule that looks for /basket/7 at the end of the text. A pattern that ignores case
    opens with (?i): each letter in it stands in both cases already, and the flag says so to whatever reads the
    rule."""
    if not names or any(not n or any(c not in UNRESERVED for c in n) for n in names):
        raise ValueError("a kind of object is named by letters, digits, hyphens, dots, underscores and tildes")
    kinds = "|".join(literal(n, insensitive) for n in names)
    return (("(?i)" if insensitive else "") + f"{SLASH}(?:{kinds})(?:{character('s', insensitive)})?{between(detours)}"
            f"(?:[0-9]|%3[0-9])+{ending(detours)}$")


def segments(path: str) -> list[str]:
    if not path.startswith("/") or "%" in path or "?" in path or "#" in path or not path.isascii():
        raise ValueError("a path starts with /, is written in ASCII and holds no escape, query or fragment")
    parts = path.split("/")[1:]
    if parts and parts[-1] == "":
        parts = parts[:-1]
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise ValueError("a path names at least one segment, and none of them is empty, . or ..")
    return parts


def spelled(path: str, insensitive: bool = True, detours: bool = True, anchored: bool = True) -> str:
    """The pattern of every raw path that begins with a spelling of `path`. A slash that ends `path` is kept, so
    /assets/t/ finds what lies under that folder and not /assets/tx."""
    sep = between(detours)
    body = "".join(sep + literal(part, insensitive) for part in segments(path))
    return ("^" if anchored else "") + body + (sep if path.endswith("/") else "")


def examples(path: str) -> dict[str, str]:
    """One spelling of each kind, made from the path alone: what a behaviour spec shows for each gap and what a
    lab run requests. `deep` is the kind the pattern leaves out. Made the same way for every path, so that a
    decoy path renamed in the inventory takes its examples with it (rasd deceive --rename)."""
    parts = segments(path)
    head, last = "".join("/" + part for part in parts[:-1]), parts[-1]
    at = next((i for i, c in enumerate(last) if c in UNRESERVED), None)
    if at is None:
        raise ValueError("the last segment holds no letter, digit, hyphen, dot, underscore or tilde to write as an escape")
    escaped = f"{last[:at]}%{ord(last[at]):02x}{last[at + 1:]}"
    whole = "".join("/" + "".join(f"%{ord(c):02x}" if c in UNRESERVED else c for c in part) for part in parts)
    return {"escape": f"{head}/{escaped}", "escape_all": whole, "empty_segment": "/" + path.rstrip("/"),
            "self_reference": f"{head}/./{last}", "detour": "/x7/.." + path.rstrip("/"), "detour_inside": f"{head}/qZ3k9/../{last}",
            "mixed": f"/{head}/./x7/%2e%2E/{escaped}", "deep": f"{head}/a/b/../../{last}"}


def routed(raw: str) -> str | None:
    """The path a server routes for a raw path: escapes decoded once, runs of slashes merged, self-references
    dropped, parent references resolved. None when the raw path climbs above the root, holds an escape that is
    cut short or decodes to a slash, a NUL or a character outside ASCII: servers differ on those or refuse them."""
    out = []
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == "%":
            digits = raw[i + 1:i + 3]
            if len(digits) < 2 or not all(d in "0123456789abcdefABCDEF" for d in digits):
                return None
            value = int(digits, 16)
            if value in (0x00, 0x2F) or value > 0x7E or value < 0x20:
                return None
            out.append(("lit", chr(value)))
            i += 3
        else:
            out.append(("raw", c))
            i += 1
    parts: list[str] = [""]
    for kind, c in out:
        if kind == "raw" and c == "/":
            parts.append("")
        else:
            parts[-1] += c
    if parts[0] != "":
        return None
    stack: list[str] = []
    for part in parts[1:]:
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return None
            stack.pop()
        else:
            stack.append(part)
    tail = "/" if parts[-1] in ("", ".", "..") and len(parts) > 1 else ""
    return "/" + "/".join(stack) + (tail if stack else "")


def again(raw: str) -> dict[str, str]:
    """A raw path written once more in each way the model names, whatever spelling it already has: one more slash
    at its start and one before its last segment, a self-reference before its last segment, a detour through one
    segment at its start, the first letter that is not part of an escape written as its escape, and the last digit
    likewise. A rule that reads how a path begins is tried by the forms at the start and one that reads how it ends
    (an object's number) by the forms at the end. Only the ones that still route to the same path are kept."""
    target = routed(raw)
    if target is None:
        return {}
    head, _, last = raw.rpartition("/")
    forms = {"empty_segment": f"/{raw}", "empty_inside": f"{head}//{last}", "self_reference": f"{head}/./{last}",
             "detour": f"/x7/..{raw}"}
    plain, i = [], 0
    while i < len(raw):
        if raw[i] == "%":
            i += 3
            continue
        plain.append(i)
        i += 1
    letter = next((i for i in plain if raw[i].isascii() and raw[i].isalpha()), None)
    digit = next((i for i in reversed(plain) if raw[i].isascii() and raw[i].isdigit()), None)
    for name, at in (("escape", letter), ("escape_number", digit)):
        if at is not None:
            forms[name] = f"{raw[:at]}%{ord(raw[at]):02x}{raw[at + 1:]}"
    return {name: new for name, new in forms.items() if new != raw and routed(new) == target}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="+", help="a URL path as the server routes it, such as /api/v1/backup")
    ap.add_argument("--numbered", action="store_true", help="read the arguments as kinds of object and print the pattern of one "
                    "of them by its number at the end of a path: /basket/7, /api/Users/12/")
    ap.add_argument("--routed", action="store_true", help="read each argument as a raw path and print the path a server routes for it")
    ap.add_argument("--exact-case", action="store_true", help="the letters in the case given only")
    ap.add_argument("--no-detours", action="store_true", help="leave out the detour through one segment and back")
    ap.add_argument("--examples", action="store_true", help="print one spelling of each kind for each path, and whether the pattern reads it")
    args = ap.parse_args()
    if args.numbered:
        try:
            print(f"# one of: {', '.join(args.path)}, by its number\n- '{numbered(args.path, not args.exact_case, not args.no_detours)}'")
        except ValueError as e:
            print(e, file=sys.stderr)
            return 1
        return 0
    for given in args.path:
        if args.routed:
            read = routed(given)
            print("refused or left to the server: above the root, a cut escape, or an escaped slash, NUL or control" if read is None else read)
            continue
        try:
            pattern = spelled(given, not args.exact_case, not args.no_detours)
            print(f"# {given}\n- '{pattern}'")
            for kind, raw in examples(given).items() if args.examples else ():
                print(f"#   {kind:<15} {raw:<50} {'read' if re.match(pattern, raw) else 'left out'}")
        except ValueError as e:
            print(f"{given}: {e}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

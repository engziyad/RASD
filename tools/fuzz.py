#!/usr/bin/env python3
"""
fuzz.py - evasion fuzzer: attack every detection with automatically generated variants.

Hand-written mutation tests check the evasions you thought of. The fuzzer checks
the ones you did not. It takes every true-positive event and rewrites it the way
real tradecraft and real log pipelines do, while keeping the behaviour identical,
then reports every variant that slips past the rule.

Transform categories
  semantic       Same action on Windows, different telemetry text
                 (case, quoting, parameter abbreviation, switch order, ordinals ...)
  normalization  Same event, represented differently by another log pipeline
                 (decimal vs hex codes, expanded registry hive names ...)
  plausible      Usually equivalent, but depends on the program or the shell
                 (forward slashes in paths, '-' instead of '/' switches ...)
  proven         A quoted part inside an argument, for the programs seen to accept it on a lab host; a
                 backtick inside a command name, a path, a URL or a braced variable of PowerShell code, where
                 Windows PowerShell was seen to accept one; and the code a command line gives PowerShell moved into
                 an encoded command, the way Windows PowerShell was seen to run one (detect/evasion/programs.yml). Quotes
                 or a backtick inside a word, and code moved into Base64, are an evasion and nothing else, so
                 RASD reads them with a shadow rule: a proven variant counts as caught when the rule or one
                 of its shadows fires. Every other variant has to be caught by the rule itself.
                 A logged URL path written another way that a web server routes to the same resource (one more
                 slash at its start or before its last segment, a self-reference, a detour through one segment
                 and back, a letter or its last digit as a percent escape) is proven the same way: a web server
                 of the lab answered each as it answers the path itself.

Wider reading
  rasd fuzz --wider adds rewritings that hold for most Windows command-line programs and not for
  every one: a quoted part inside an argument (the C runtime removes the quotes), / for - before a
  switch, a tab between arguments, and the backticked and encoded spellings for a PowerShell they were
  never run against (pwsh). Each is reported as plausible and stays out of the gate and the
  scores until it has been run against the program the rule names. Once a program has been run, the
  result is written in detect/evasion/programs.yml: a spelling it accepted moves into the gate as
  proven, and one it refused is no longer tried against it.

Regression gate
  detect/evasion/baseline.json records the bypasses that are known and accepted
  (each one is a documented blind spot). `--check` fails when a NEW bypass
  appears, so a tuning change can never silently open a hole. Run with
  `--update-baseline` after deliberately accepting or fixing bypasses.

Usage
  rasd fuzz                 # report
  rasd fuzz --check         # CI gate
  rasd fuzz --filter T1059 --verbose
  rasd fuzz --json out.json
"""
from __future__ import annotations

import argparse
import base64
import copy
import functools
import json
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sensor
import urlpath
from common import BOLD, DIM, EVASION_BASELINE, GREEN, RED, RESET, YELLOW, load_detections, write_output
from sigma_engine import SigmaError, matches

BASELINE = EVASION_BASELINE
PROGRAMS = EVASION_BASELINE.parent / "programs.yml"
QUOTE_FORMS = ("arg_empty_quotes", "arg_quoted_half", "arg_quoted_whole")
TICK_FORMS = ("ps_tick_cmdlet", "ps_tick_cmdlet_capital", "ps_tick_path", "ps_tick_path_capital", "ps_tick_url",
              "ps_tick_braced_variable")
ENCODED_FORMS = ("ps_encoded_command", "ps_encoded_quote_inside", "ps_encoded_blank_inside")
URL_FORMS = ("url_empty_segment", "url_empty_inside", "url_self_reference", "url_detour", "url_escape", "url_escape_number")
CASE_FIELDS = ("Image", "CommandLine", "ParentImage", "TargetObject", "Details",
               "ImagePath", "ServiceName", "TargetImage", "SourceImage", "OriginalFileName")
PS_NAMES = ("powershell.exe", "pwsh.exe", "pwsh.dll")
HEX_FIELDS = ("TicketEncryptionType", "Status", "GrantedAccess")


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _get(ev: dict, f: str) -> str:
    v = ev.get(f)
    return v if isinstance(v, str) else ""


def _is_ps(ev: dict) -> bool:
    return (_get(ev, "Image").lower().endswith(("\\powershell.exe", "\\pwsh.exe"))
            or _get(ev, "OriginalFileName").lower() in PS_NAMES)


def _image_is(ev: dict, name: str) -> bool:
    return _get(ev, "Image").lower().endswith("\\" + name)


def _split_lead(cmd: str) -> tuple[str, str]:
    """Split a command line into (program token, rest), honouring quotes."""
    cmd = cmd.lstrip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return (cmd[: end + 1], cmd[end + 1:]) if end > 0 else (cmd, "")
    m = re.match(r"(\S+)(.*)", cmd, re.S)
    return (m.group(1), m.group(2)) if m else (cmd, "")


def _outside_quotes(s: str, fn) -> str:
    parts = re.split(r'("[^"]*")', s)
    return "".join(p if p.startswith('"') else fn(p) for p in parts)


def _with(ev: dict, **changes) -> dict:
    out = copy.deepcopy(ev)
    out.update(changes)
    return out


# --------------------------------------------------------------------------- #
# transforms: each yields (name, category, mutated_event)
# --------------------------------------------------------------------------- #
ARGUMENT = re.compile(r'(?:[^\s"]|"[^"]*(?:"|$))+')
SWITCH_NAME = re.compile(r"(?i)[-/\u2013\u2014\u2015]{1,2}([a-z?]+)")


def _encoded_values(cmd: str) -> list[tuple[int, int]]:
    """Where the values of -EncodedCommand and -EncodedArguments stand on a PowerShell command line. The host reads
    its switches up to the code it is given, so a word after `-e` inside that code is no such value."""
    spans = [m.span() for m in ARGUMENT.finditer(cmd)]
    out, i = [], 1
    while i < len(spans):
        switch = SWITCH_NAME.fullmatch(cmd[spans[i][0]:spans[i][1]].replace('"', ""))
        if not switch:
            break
        name = switch.group(1).lower()
        if "command".startswith(name):
            break
        if name in ("ec", "ea") or "encodedcommand".startswith(name) or (len(name) > 7 and "encodedarguments".startswith(name)):
            out += spans[i + 1:i + 2]
            i += 2
        elif "file".startswith(name):
            break
        else:
            i += 2 if name in TAKES_A_VALUE_SHORT or any(word.startswith(name) for word in TAKES_A_VALUE) else 1
    return out


def _recased(text: str, fn, keep: list[tuple[int, int]]) -> str:
    out, at = [], 0
    for start, end in keep:
        out += [fn(text[at:start]), text[start:end]]
        at = end
    return "".join(out) + fn(text[at:])


def t_case(ev):
    """Every letter in the other case. On a PowerShell command line the value of an encoded command keeps its
    letters: Base64 in another letter case is other text, so changing it would change what runs."""
    cmd = ev.get("CommandLine")
    keep = _encoded_values(cmd) if isinstance(cmd, str) and _is_ps(ev) else []
    for name, fn in (("case_upper", str.upper),
                     ("case_alternating", lambda s: "".join(ch.upper() if i % 2 else ch.lower()
                                                            for i, ch in enumerate(s)))):
        changes = {f: fn(ev[f]) for f in CASE_FIELDS if isinstance(ev.get(f), str)}
        if keep:
            changes["CommandLine"] = _recased(cmd, fn, keep)
        if changes:
            yield name, "semantic", _with(ev, **changes)


def t_spacing(ev):
    cmd = _get(ev, "CommandLine")
    if " " in cmd:
        yield "cmd_double_space", "semantic", _with(ev, CommandLine=_outside_quotes(cmd, lambda p: p.replace(" ", "  ")))


def t_program_token(ev):
    cmd, image = _get(ev, "CommandLine"), _get(ev, "Image")
    if not cmd:
        return
    lead, rest = _split_lead(cmd)
    bare = lead.strip('"')
    if not lead.startswith('"'):
        yield "exe_quoted", "semantic", _with(ev, CommandLine=f'"{bare}"{rest}')
    if image and "\\" not in bare:
        yield "exe_full_path", "semantic", _with(ev, CommandLine=f'"{image}"{rest}')
    if bare.lower().endswith(".exe") and "\\" not in bare:
        yield "exe_no_extension", "semantic", _with(ev, CommandLine=bare[:-4] + rest)


def t_powershell(ev):
    if not _is_ps(ev):
        return
    cmd = _get(ev, "CommandLine")
    lead, rest = _split_lead(cmd)
    for name, prefix in (("ps_slash_prefix", "/"), ("ps_en_dash_prefix", "\u2013"), ("ps_em_dash_prefix", "\u2014"),
                         ("ps_horizontal_bar_prefix", "\u2015")):
        new = re.sub(r"(\s)[-/\u2013\u2014\u2015](?=[A-Za-z])", lambda m, p=prefix: m.group(1) + p, rest)
        if new != rest:
            yield name, "semantic", _with(ev, CommandLine=lead + new)
    m = re.search(r"(\s)([-/\u2013\u2014\u2015])(e|ec|en[a-z]*)(\s+)(\S+)", rest, re.I)
    if m:
        for alt in ("e", "ec", "enco", "EncodedCommand", "eNcOdEdCoMmAnD"):
            if alt.lower() != m.group(3).lower():
                new = rest[: m.start(3)] + alt + rest[m.end(3):]
                yield f"ps_param_{alt.lower()}", "semantic", _with(ev, CommandLine=lead + new)
        sw, blob = m.group(2) + m.group(3), m.group(5).strip('"')
        forms = (("ps_double_dash", f"--{m.group(3)}{m.group(4)}{blob}"),         # pwsh accepts --switch
                 ("ps_double_em_dash", f"\u2014\u2014{m.group(3)}{m.group(4)}{blob}"),
                 ("ps_quoted_switch", f'"{sw}"{m.group(4)}{blob}'),               # quotes are stripped by argv parsing
                 ("ps_quoted_blob", f'{sw}{m.group(4)}"{blob}"'),
                 ("ps_quoted_after_dash", f'{m.group(2)}"{m.group(3)}"{m.group(4)}{blob}'))
        for name, form in forms:
            yield name, "semantic", _with(ev, CommandLine=lead + rest[: m.start(2)] + form + rest[m.end(5):])


def t_rename(ev):
    if not _get(ev, "OriginalFileName") or not _get(ev, "Image"):
        return
    new_image = "C:\\Users\\Public\\wuauhelper.exe"
    _lead, rest = _split_lead(_get(ev, "CommandLine"))
    yield "binary_renamed", "semantic", _with(ev, Image=new_image, CommandLine=f'"{new_image}"{rest}')


def t_schtasks(ev):
    if not _image_is(ev, "schtasks.exe"):
        return
    cmd = _get(ev, "CommandLine")
    lead, rest = _split_lead(cmd)
    yield "switch_dash_prefix", "plausible", _with(
        ev, CommandLine=lead + _outside_quotes(rest, lambda p: re.sub(r"(^|\s)/(?=[A-Za-z])", r"\1-", p)))
    quoted = re.sub(r'(^|\s)([/-](?:create|change))(?=\s|$)', r'\1"\2"', rest, count=1, flags=re.I)
    if quoted != rest:
        yield "switch_quoted", "semantic", _with(ev, CommandLine=lead + quoted)
    tokens = re.findall(r'"[^"]*"|\S+', rest)
    pairs, i = [], 0
    while i < len(tokens):
        if tokens[i].startswith("/") and i + 1 < len(tokens) and not tokens[i + 1].startswith("/"):
            pairs.append(tokens[i:i + 2])
            i += 2
        else:
            pairs.append(tokens[i:i + 1])
            i += 1
    head = [p for p in pairs if p[0].lower() == "/create"]
    tail = [p for p in pairs if p[0].lower() != "/create"]
    if head and len(tail) > 1:
        reordered = head + tail[::-1]
        yield "switch_reordered", "semantic", _with(ev, CommandLine=lead + " " + " ".join(" ".join(p) for p in reordered))


def t_wevtutil(ev):
    if not _image_is(ev, "wevtutil.exe"):
        return
    cmd = _get(ev, "CommandLine")
    if re.search(r"\scl\s", cmd, re.I):
        yield "wevtutil_long_verb", "semantic", _with(ev, CommandLine=re.sub(r"\scl\s", " clear-log ", cmd, flags=re.I))
        m = re.search(r"\scl\s+(\S+)", cmd, re.I)
        if m and not m.group(1).startswith('"'):
            yield "wevtutil_quoted_log", "semantic", _with(
                ev, CommandLine=cmd[: m.start(1)] + f'"{m.group(1)}"' + cmd[m.end(1):])


def t_comsvcs(ev):
    cmd = _get(ev, "CommandLine")
    if re.search(r"comsvcs", cmd, re.I) and re.search(r"minidump", cmd, re.I):
        yield "comsvcs_ordinal_24", "semantic", _with(ev, CommandLine=re.sub(r"minidump", "#24", cmd, flags=re.I))
        yield "comsvcs_ordinal_padded", "semantic", _with(ev, CommandLine=re.sub(r"minidump", "#+0000024", cmd, flags=re.I))
        # rundll32 keeps only the low 16 bits of an ordinal: 65560 and -4294967272 both resolve to 24
        yield "comsvcs_ordinal_wrapped", "semantic", _with(ev, CommandLine=re.sub(r"minidump", "#65560", cmd, flags=re.I))
        yield "comsvcs_ordinal_negative", "semantic", _with(ev, CommandLine=re.sub(r"minidump", "#-4294967272", cmd, flags=re.I))


PATH_TOKEN = re.compile(r"[A-Za-z]:\\[^\s\"',]*")


def t_forward_slash(ev):
    """Windows APIs accept '/' as a path separator; rewrite file paths only (never account names)."""
    cmd = _get(ev, "CommandLine")
    if cmd:
        lead, rest = _split_lead(cmd)
        new = PATH_TOKEN.sub(lambda m: m.group(0).replace("\\", "/"), rest)
        if new != rest:
            yield "path_forward_slashes", "plausible", _with(ev, CommandLine=lead + new)
    details = _get(ev, "Details")
    new = PATH_TOKEN.sub(lambda m: m.group(0).replace("\\", "/"), details)
    if new != details:
        yield "registry_data_forward_slashes", "plausible", _with(ev, Details=new)
    image_path = _get(ev, "ImagePath")
    new = PATH_TOKEN.sub(lambda m: m.group(0).replace("\\", "/"), image_path)
    if new != image_path:
        yield "service_path_forward_slashes", "plausible", _with(ev, ImagePath=new)


def t_service_path(ev):
    path = _get(ev, "ImagePath")
    if re.match(r"(?i)%systemroot%\\", path):
        yield "service_path_expanded", "plausible", _with(ev, ImagePath=re.sub(r"(?i)%systemroot%", "C:\\\\Windows", path))


def t_normalization(ev):
    changes = {}
    for f in HEX_FIELDS:
        v = ev.get(f)
        if isinstance(v, str) and re.fullmatch(r"0x[0-9a-fA-F]+", v):
            changes[f] = str(int(v, 16))
    if changes:
        yield "hex_as_decimal", "normalization", _with(ev, **changes)
    tobj = _get(ev, "TargetObject")
    long_names = {"HKLM\\": "HKEY_LOCAL_MACHINE\\", "HKU\\": "HKEY_USERS\\", "HKCU\\": "HKEY_CURRENT_USER\\"}
    for short, full in long_names.items():
        if tobj.upper().startswith(short):
            yield "registry_long_hive", "normalization", _with(ev, TargetObject=full + tobj[len(short):])
    if isinstance(ev.get("EventID"), int):
        yield "eventid_as_string", "normalization", _with(ev, EventID=str(ev["EventID"]))
    ip = _get(ev, "IpAddress")
    if ip.startswith("::ffff:"):
        yield "ipv4_unmapped", "normalization", _with(ev, IpAddress=ip[7:])


TOKEN = re.compile(r'"[^"]*"|\S+')
SWITCH = re.compile(r"[-/][A-Za-z][A-Za-z0-9_-]*")


def _windows(ev: dict) -> bool:
    """A Windows process: its arguments were split by the program or its runtime, not by a shell before it ran."""
    return bool(re.match(r"(?i)[a-z]:\\|\\\\", _get(ev, "Image")))


def _tokens(rest: str, fn) -> str:
    """Rewrite each argument of a command line that is not already quoted, keeping the blanks between them."""
    return TOKEN.sub(lambda m: m.group(0) if m.group(0).startswith('"') else fn(m.group(0)), rest)


@functools.lru_cache(maxsize=1)
def programs() -> dict[str, dict[str, str]]:
    """program file name -> quoted form -> accepted or refused, as each was seen on a lab host."""
    if not PROGRAMS.exists():
        return {}
    doc = yaml.safe_load(PROGRAMS.read_text(encoding="utf-8")) or {}
    return {str(name).lower(): {form: str((row or {}).get("state")) for form, row in (forms or {}).items()}
            for name, forms in (doc.get("programs") or {}).items()}


def proven_lines() -> list[str]:
    """Which programs each kind of proven spelling is tried against, and which refused it, from the lab record."""
    out = []
    where = PROGRAMS.relative_to(PROGRAMS.parents[2]).as_posix()
    for what, forms in (("a quoted part inside an argument", QUOTE_FORMS),
                        ("a backtick inside a command name, a path, a URL or a braced variable", TICK_FORMS),
                        ("the code a command line gives PowerShell, moved into an encoded command", ENCODED_FORMS)):
        ran = {name: seen for name, seen in programs().items() if any(form in seen for form in forms)}
        took = sorted(name for name, seen in ran.items() if any(seen.get(form) == "accepted" for form in forms))
        refused = sorted(set(ran) - set(took))
        if ran:
            out.append(f"{what}, as each program took it on a lab host ({where}): tried against {', '.join(took) or 'none'}"
                       + (f"; not tried against {', '.join(refused)}, which refused it" if refused else ""))
    servers = web_servers()
    if servers:
        sent = {name: [seen[form] for form in URL_FORMS if form in seen] for name, seen in servers.items()}
        whole = sorted(name for name, states in sent.items() if states and all(state == "accepted" for state in states))
        partly = sorted(name for name, states in sent.items() if name not in whole and "accepted" in states)
        none = sorted(set(servers) - set(whole) - set(partly))
        out.append(f"a URL path written another way, as each web server answered it on a lab host ({where}): tried against every rule that "
                   f"reads a logged path, since a log does not say which server wrote it; every form sent was routed like the path itself by "
                   f"{', '.join(whole) or 'none'}" + (f", in part by {', '.join(partly)}" if partly else "")
                   + (f", in none of its forms by {', '.join(none)}" if none else ""))
    return out


def web_servers() -> dict[str, dict[str, str]]:
    """web server -> URL path form -> accepted or refused, as each was seen to answer on a lab host."""
    if not PROGRAMS.exists():
        return {}
    doc = yaml.safe_load(PROGRAMS.read_text(encoding="utf-8")) or {}
    return {str(name): {form: str(row.get("state")) for form, row in (forms or {}).items() if isinstance(row, dict)}
            for name, forms in (doc.get("web_servers") or {}).items()}


def _program(ev: dict) -> str:
    """The program an event starts: the name in its version resource when the file was renamed, else the file name."""
    known = programs()
    names = (_get(ev, "OriginalFileName").lower(), _get(ev, "Image").replace("/", "\\").rsplit("\\", 1)[-1].lower())
    return next((n for n in names if n in known), names[1])


def _quoted_arguments(ev):
    """The Microsoft C runtime builds argv from the command line: quotes are removed, and a quoted part may sit
    inside an argument, so `-url""cache`, `-url"cache"` and `"-urlcache"` all reach the program as `-urlcache`.
    The text that is logged keeps the quotes. Exact for a program that takes its arguments from the runtime."""
    cmd = _get(ev, "CommandLine")
    if not cmd or _is_ps(ev) or not _windows(ev):
        return
    lead, rest = _split_lead(cmd)
    forms = (("arg_empty_quotes", lambda t: t[: len(t) // 2] + '""' + t[len(t) // 2:] if len(t) >= 4 and '"' not in t else t),
             ("arg_quoted_half", lambda t: t[: len(t) // 2] + '"' + t[len(t) // 2:] + '"' if len(t) >= 4 and '"' not in t else t),
             ("arg_quoted_whole", lambda t: f'"{t}"' if SWITCH.fullmatch(t) else t))
    for name, form in forms:
        new = _tokens(rest, form)
        if new != rest:
            yield name, _with(ev, CommandLine=lead + new)


def t_proven_quotes(ev):
    """The quoted spellings the program was seen to accept (detect/evasion/programs.yml): they run, so they count."""
    seen = programs().get(_program(ev)) or {}
    for name, new in _quoted_arguments(ev):
        if seen.get(name) == "accepted":
            yield name, "proven", new


def t_argument_quotes(ev):
    """The same spellings for a program nobody has run them against yet: usually equivalent, to be confirmed."""
    seen = programs().get(_program(ev)) or {}
    for name, new in _quoted_arguments(ev):
        if name not in seen:
            yield name, "plausible", new


TICK_ESCAPES = frozenset("0abefnrtuv")     # after a backtick these begin an escape sequence (e and u from PowerShell 6 on)
CMDLET = re.compile(r"(?<![\w`$.:\\/\[-])[A-Za-z]{2,}-[A-Za-z]{2,}(?![\w`-])")
URL_SCHEME = re.compile(r"(?i)\b(https?)(://)")
BRACED_VARIABLE = re.compile(r"\$\{([A-Za-z]+:)([A-Za-z]{2,})\}")


def _outside_single_quotes(s: str, fn) -> str:
    parts = re.split(r"('[^']*')", s)
    return "".join(p if p.startswith("'") else fn(p) for p in parts)


def _tick(word: str, capital: bool = False) -> str:
    """One backtick inside a word, as near its middle as PowerShell takes it: before a character that begins no
    escape sequence. `capital` puts it before a letter that does begin one and writes that letter as a capital,
    which begins none (`n is a line feed, `N is an N). The word comes back unchanged when it has no such place."""
    def place(i: int) -> bool:
        c = word[i]
        return c.islower() and c in TICK_ESCAPES if capital else (c.isalpha() or c == "-") and c not in TICK_ESCAPES
    places = [i for i in range(1, len(word)) if place(i)]
    if not places:
        return word
    i = min(places, key=lambda i: (abs(i - len(word) // 2), i))
    return word[:i] + "`" + (word[i].upper() if capital else word[i]) + word[i + 1:]


def _tick_path(path: str, capital: bool) -> str:
    return "\\".join(seg if i == 0 else _tick(seg, capital) for i, seg in enumerate(path.split("\\")))


def _backticked(ev):
    r"""PowerShell's escape character is the backtick, and before a character that begins no escape sequence it
    stands for that character alone: Clear-`EventLog runs Clear-EventLog, C:\Users\Pub`lic is C:\Users\Public.
    The text that is logged keeps the backtick. Each form is written only where a lab host took it
    (detect/evasion/programs.yml): in a command name, in a path or a URL outside single quotes, and in a braced
    variable name. A parameter, a type, a member and the host's own switches take none, so none is written there."""
    cmd = _get(ev, "CommandLine")
    if not cmd or not _is_ps(ev):
        return
    lead, rest = _split_lead(cmd)
    first = CMDLET.search("".join(" " * len(p) if p.startswith("'") else p for p in re.split(r"('[^']*')", rest)))
    code = first.start() if first else len(rest)          # the host's own switches stand before the code
    forms = (
        ("ps_tick_cmdlet", lambda p: CMDLET.sub(lambda m: _tick(m.group(0)), p)),
        ("ps_tick_cmdlet_capital", lambda p: CMDLET.sub(lambda m: _tick(m.group(0), True), p)),
        ("ps_tick_path", lambda p: PATH_TOKEN.sub(lambda m: _tick_path(m.group(0), False), p)),
        ("ps_tick_path_capital", lambda p: PATH_TOKEN.sub(lambda m: _tick_path(m.group(0), True), p)),
        ("ps_tick_url", lambda p: URL_SCHEME.sub(lambda m: m.group(1) + "`" + m.group(2), p)),
        ("ps_tick_braced_variable", lambda p: BRACED_VARIABLE.sub(lambda m: "${" + m.group(1) + _tick(m.group(2)) + "}", p)),
    )
    for name, form in forms:
        new = rest[:code] + _outside_single_quotes(rest[code:], form)
        if new != rest:
            yield name, _with(ev, CommandLine=lead + new)


COMMAND_SWITCH = re.compile(r"(?i)[-/\u2013\u2014\u2015]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?")
HOST_SWITCH = re.compile(r"(?i)[-/\u2013\u2014\u2015]([a-z?]+)")
TAKES_A_VALUE = ("executionpolicy", "windowstyle", "version", "inputformat", "outputformat", "psconsolefile", "configurationname")
TAKES_A_VALUE_SHORT = ("ep", "ex", "if", "of")
NOT_CODE = ("file", "encodedcommand", "ec", "encodedarguments", "ea")


def _code_starts(argv: list[str]) -> int | None:
    """Where the code PowerShell is given on its command line begins: after -Command, or at the first argument that
    is no switch of the host and no value of one (Windows PowerShell reads the rest as its command). None when the
    command line gives a file or an encoded command instead."""
    i = 1
    while i < len(argv):
        if COMMAND_SWITCH.fullmatch(argv[i]):
            return i + 1 if i + 1 < len(argv) else None
        switch = HOST_SWITCH.fullmatch(argv[i])
        if not switch:
            return i
        name = switch.group(1).lower()
        if any(word.startswith(name) for word in NOT_CODE):
            return None
        i += 2 if name in TAKES_A_VALUE_SHORT or any(word.startswith(name) for word in TAKES_A_VALUE) else 1
    return None


def _encoded(ev):
    """PowerShell runs the text its -EncodedCommand value decodes to, Base64 of UTF-16LE text, so the code a
    command line gives, after -Command or as its first argument that is no switch, can be given encoded instead,
    and every name in it leaves the command line: the text that is logged is the Base64. Each form is written
    the way a lab host took it
    (detect/evasion/programs.yml): the value as it stands, with a quoted part inside it, and in quotes with a
    blank inside it."""
    cmd = _get(ev, "CommandLine")
    if not cmd or not _is_ps(ev):
        return
    import certify
    argv = certify.crt_argv(cmd) or []
    code = _code_starts(argv)
    if code is None:
        return
    at = code - 1 if COMMAND_SWITCH.fullmatch(argv[code - 1]) and code > 1 else code
    value = base64.b64encode(" ".join(argv[code:]).encode("utf-16-le")).decode()
    head = " ".join(f'"{a}"' if " " in a or "\t" in a else a for a in argv[:at])
    cut = len(value) // 2
    for name, written in (("ps_encoded_command", value),
                          ("ps_encoded_quote_inside", value[:cut] + '"' + value[cut:cut + 5] + '"' + value[cut + 5:]),
                          ("ps_encoded_blank_inside", '"' + value[:cut] + " " + value[cut:] + '"')):
        yield name, _with(ev, CommandLine=f"{head} -EncodedCommand {written}")


def t_proven_encoded(ev):
    """The encoded spellings PowerShell was seen to run on a lab host (detect/evasion/programs.yml)."""
    seen = programs().get(_program(ev)) or {}
    for name, new in _encoded(ev):
        if seen.get(name) == "accepted":
            yield name, "proven", new


def t_encoded(ev):
    """The same spellings for a PowerShell nobody has run them against yet (pwsh): to be confirmed."""
    seen = programs().get(_program(ev)) or {}
    for name, new in _encoded(ev):
        if name not in seen:
            yield name, "plausible", new


def t_proven_backticks(ev):
    """The backticked spellings PowerShell was seen to accept on a lab host (detect/evasion/programs.yml)."""
    seen = programs().get(_program(ev)) or {}
    for name, new in _backticked(ev):
        if seen.get(name) == "accepted":
            yield name, "proven", new


def t_backticks(ev):
    """The same spellings for a PowerShell nobody has run them against yet (pwsh): to be confirmed."""
    seen = programs().get(_program(ev)) or {}
    for name, new in _backticked(ev):
        if name not in seen:
            yield name, "plausible", new


def t_url_path(ev):
    """A logged URL path written another way that a web server routes to the same resource: one more slash at its
    start and one before its last segment, a self-reference before its last segment, a detour through one segment
    at its start, a letter as its percent escape and its last digit likewise (tools/urlpath.py). A web server of the
    lab answered each as it answers the path itself (detect/evasion/programs.yml), and an access log keeps the
    request line as it was sent."""
    raw = ev.get("cs-uri-stem")
    if isinstance(raw, str):
        for name, new in urlpath.again(raw).items():
            yield f"url_{name}", "proven", _with(ev, **{"cs-uri-stem": new})


def t_sensor(ev):
    """The record as the sensor writes it where that is not what the process received: Sysmon holds each percent
    sign of a command line twice (tools/sensor.py, seen on a lab host: detect/evasion/programs.yml). No intruder
    chooses this form and no shadow answers for it: a rule that misses it misses its own true positive on Sysmon."""
    new = sensor.written(ev)
    if new is not None:
        yield sensor.FORM, "sensor", new


def t_switch_prefix(ev):
    """Many Windows tools read `/switch` and `-switch` alike. Which do is a property of each program."""
    cmd = _get(ev, "CommandLine")
    if not cmd or _is_ps(ev) or _image_is(ev, "schtasks.exe") or not _windows(ev):
        return
    lead, rest = _split_lead(cmd)
    for name, was, now in (("switch_slash_to_dash", "/", "-"), ("switch_dash_to_slash", "-", "/")):
        new = _tokens(rest, lambda t, was=was, now=now: now + t[1:] if t.startswith(was) and SWITCH.fullmatch(t) else t)
        if new != rest:
            yield name, "plausible", _with(ev, CommandLine=lead + new)


def t_tab_separator(ev):
    """The runtime splits arguments on a space or a tab. A rule that expects a space between two words misses the tab."""
    cmd = _get(ev, "CommandLine")
    if not cmd or _is_ps(ev) or not _windows(ev):
        return
    lead, rest = _split_lead(cmd)
    new = _outside_quotes(rest, lambda p: p.replace(" ", "\t"))
    if new != rest:
        yield "arg_tab_separator", "plausible", _with(ev, CommandLine=lead + new)


TRANSFORMS = (t_case, t_spacing, t_program_token, t_powershell, t_rename, t_schtasks, t_wevtutil,
              t_comsvcs, t_forward_slash, t_service_path, t_normalization, t_url_path, t_sensor)
PROVEN = (t_proven_quotes, t_proven_backticks, t_proven_encoded)
WIDER = (t_argument_quotes, t_backticks, t_encoded, t_switch_prefix, t_tab_separator)


def variants(ev: dict, wider: bool = False, proven: bool = False):
    """Every rewriting of an event. TRANSFORMS are the ones a rule has to catch by itself. `proven` adds the
    quoted spellings a program was seen to accept on a lab host: the gate and the scores read them too, and
    judge them against the rule and its shadows together. `wider` adds those and the rewritings that hold
    for most command-line programs and not for every one: reported as plausible, for a person to confirm on
    the program the rule names."""
    seen = set()
    for t in (*TRANSFORMS, *PROVEN, *WIDER) if wider else (*TRANSFORMS, *PROVEN) if proven else TRANSFORMS:
        for name, cat, new in t(ev):
            key = json.dumps(new, sort_keys=True, ensure_ascii=False)
            if new != ev and key not in seen:
                seen.add(key)
                yield name, cat, new


# --------------------------------------------------------------------------- #
@functools.lru_cache(maxsize=1)
def shadow_rules() -> dict[str, list[tuple[str, dict]]]:
    """detection -> the shadow rules written beside it, each composed as it is deployed."""
    import shadow
    out: dict[str, list[tuple[str, dict]]] = {}
    for d in shadow.load():
        out[d["id"]] = [(sh["name"], shadow.compose(d["rule"], sh, d["id"])) for sh in d["doc"].get("shadows") or []]
    return out


def shadow_that_fires(detection: str, ev: dict) -> str | None:
    for name, rule in shadow_rules().get(detection, []):
        try:
            if matches(rule, ev):
                return name
        except SigmaError:
            continue
    return None


def fuzz(filter_: str | None = None, wider: bool = False) -> dict:
    report = {}
    for d in load_detections(filter_):
        tried, bypasses, shadowed = 0, [], []
        for i, ev in enumerate(d.tests("true_positive"), 1):
            for name, cat, new in variants(ev, wider, proven=True):
                tried += 1
                try:
                    hit = matches(d.rule, new)
                except SigmaError as e:
                    hit = False
                    name = f"{name} (error: {e})"
                # quotes or a backtick inside a word, and code moved into an encoded command, are an evasion whether or
                # not a given program takes them, so a shadow that reads the spelling answers for it; every other
                # rewriting is the rule's own to catch
                if not hit and (cat == "proven" or name in QUOTE_FORMS or name in TICK_FORMS or name in ENCODED_FORMS):
                    by = shadow_that_fires(d.id, new)
                    if by:
                        shadowed.append({"id": f"tp{i}:{name}", "shadow": by})
                        continue
                if not hit:
                    bypasses.append({"id": f"tp{i}:{name}", "category": cat, "case": ev.get("_case", f"tp{i}"),
                                     "variant": {k: v for k, v in new.items() if new.get(k) != ev.get(k)}})
        resistance = 100.0 if tried == 0 else round(100 * (tried - len(bypasses)) / tried, 1)
        report[d.id] = {"tried": tried, "bypasses": bypasses, "shadowed": shadowed, "resistance": resistance}
    return report


def load_baseline() -> dict:
    return json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--filter")
    ap.add_argument("--check", action="store_true", help="fail on bypasses not in detect/evasion/baseline.json")
    ap.add_argument("--update-baseline", action="store_true")
    ap.add_argument("--verbose", "-v", action="store_true")
    ap.add_argument("--json", help="write the full report to this file")
    ap.add_argument("--wider", action="store_true",
                    help="add the spellings that hold for most command-line programs and not for every one "
                         "(quotes inside an argument, / for -, a tab for a blank); never with --check or --update-baseline")
    args = ap.parse_args()
    if args.wider and (args.check or args.update_baseline):
        ap.error("--wider is a reading, not a gate: a plausible spelling is confirmed on the program before it counts")

    report = fuzz(args.filter, args.wider)
    baseline = load_baseline()
    new_total, fixed_total, tried_total, byp_total = 0, 0, 0, 0
    for det, r in report.items():
        known = set(baseline.get(det, []))
        ids = {b["id"] for b in r["bypasses"]}
        new, fixed = ids - known, known - ids
        new_total += len(new)
        fixed_total += len(fixed)
        tried_total += r["tried"]
        byp_total += len(ids)
        colour = GREEN if r["resistance"] == 100 else (YELLOW if not new else RED)
        print(f"{colour}{r['resistance']:5.1f}%{RESET}  {det:<48} {r['tried']:3d} variants  "
              f"{len(ids):2d} bypass{'es' if len(ids) != 1 else ''}"
              + (f"  {DIM}{len(r['shadowed'])} read by a shadow{RESET}" if r["shadowed"] else "")
              + (f"  {RED}{len(new)} NEW{RESET}" if new else "") + (f"  {GREEN}{len(fixed)} fixed{RESET}" if fixed else ""))
        if args.verbose or new:
            for b in r["bypasses"]:
                if args.verbose or b["id"] in new:
                    tag = f"{RED}NEW{RESET} " if b["id"] in new else f"{DIM}known{RESET} "
                    print(f"         {tag}{b['id']} [{b['category']}] {DIM}{json.dumps(b['variant'], ensure_ascii=False)[:110]}{RESET}")

    overall = 100.0 if tried_total == 0 else 100 * (tried_total - byp_total) / tried_total
    by_shadow = sum(len(r["shadowed"]) for r in report.values())
    print(f"\n{BOLD}{tried_total} evasion variants · {byp_total} bypasses · "
          f"overall resistance {overall:.1f}%{RESET}" + (f" · {by_shadow} read by a shadow" if by_shadow else "")
          + (f"  ·  {RED}{new_total} new{RESET}" if new_total else ""))

    for line in proven_lines():
        print(f"{DIM}{line}{RESET}")

    if args.json:
        write_output(args.json, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if args.update_baseline:
        BASELINE.parent.mkdir(exist_ok=True)
        data = {d: sorted(b["id"] for b in r["bypasses"]) for d, r in report.items() if r["bypasses"]}
        if args.filter:                       # keep untouched detections when filtering
            data = {**{k: v for k, v in baseline.items() if k not in report}, **data}
        BASELINE.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"[+] baseline updated ({sum(len(v) for v in data.values())} accepted bypasses)")
        return 0
    if args.check and new_total:
        print(f"{RED}New evasion bypasses detected. Fix the rule, or accept them with --update-baseline "
              f"and document the blind spot in contract.yml.{RESET}")
        return 1
    if fixed_total and args.check:
        print(f"{YELLOW}{fixed_total} accepted bypass(es) no longer reproduce - run --update-baseline to tighten.{RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

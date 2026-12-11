#!/usr/bin/env python3
"""
sensor.py - where a sensor's record differs from what the process did.

A rule is written for the command line a process received. The record a rule reads is what a sensor wrote, and
one sensor does not write it that way: Sysmon writes each percent sign of a command line twice in the CommandLine
of its process creation event (event 1). Security 4688 writes the same command line with each percent sign once,
and so does Sysmon itself in the ParentCommandLine of the process's children. Seen on a lab host with the same
process in all three places (detect/evasion/programs.yml, sensors).

So `%TEMP%\\x.exe` on a command line reaches the SIEM from Sysmon as `%%TEMP%%\\x.exe`. A rule that looks for
`%TEMP%` anywhere still finds it. A rule that needs what follows the sign (`%TEMP%\\`, an escaped character in
a URL) does not, on that sensor alone, and nothing in the rule's own tests says so.

  written(ev)    the record as Sysmon writes it, or None when it holds nothing Sysmon would write another way:
                 rasd fuzz holds every rule to this form of each of its true positives
  received(ev)   the command line of a record as the process received it: a Sysmon event 1 read back, any other
                 record as it is. `rasd evidence --steps` compares a step's command line with this too

A SIEM can change the text once more. A field it reads out of the event XML by a pattern holds the XML text as
written: &amp; for &, &gt; for >, &#xA; for a line feed. Where nothing decodes the field, a rule that looks for one
of those characters reads past its own behaviour.

  decoded(text)  a text with its XML entities and character references put back, once
  logged(ev)     the record as the host logged it, and what was undone to read it so. `rasd doctor` runs every
                 rule on both and names the records a rule matches only as the host logged them
"""
from __future__ import annotations

import re

FORM = "sensor_percent_doubled"
SYSMON = "microsoft-windows-sysmon/operational"
SIGNS = re.compile("%+")
WINDOWS_PATH = re.compile(r"(?i)[a-z]:\\|\\\\")
ENTITY = re.compile(r"&(amp|lt|gt|quot|apos|#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6});")
NAMED = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}
PERCENT = "percent signs"


def sysmon_process(ev: dict) -> bool:
    """A process creation as Sysmon wrote it: its channel and its event number, where the record says them."""
    return str(ev.get("Channel") or "").lower() == SYSMON and str(ev.get("EventID") or ev.get("EventCode") or "") == "1"


def written(ev: dict) -> dict | None:
    """The event with its command line as Sysmon's event 1 holds it. An event of another channel is left alone;
    one that names no channel is a process creation as a rule's tests write them, which either sensor delivers.
    Only a Windows process is written so: that is where the sensor was seen to do it."""
    line = ev.get("CommandLine")
    channel = str(ev.get("Channel") or "").lower()
    if not isinstance(line, str) or "%" not in line or (channel and channel != SYSMON):
        return None
    if not channel and not WINDOWS_PATH.match(str(ev.get("Image") or "")):
        return None
    return {**ev, "CommandLine": line.replace("%", "%%")}


def received(ev: dict) -> str:
    """The command line the process received, read back from the record. Only a Sysmon event 1 in which every run
    of percent signs is of even length is read back: a run of odd length was not written by doubling, so that
    record holds the command line as it is."""
    line = str(ev.get("CommandLine") or "")
    if sysmon_process(ev) and all(len(m.group(0)) % 2 == 0 for m in SIGNS.finditer(line)):
        return SIGNS.sub(lambda m: m.group(0)[:len(m.group(0)) // 2], line)
    return line


def _entity(m: re.Match) -> str:
    name = m.group(1)
    if name in NAMED:
        return NAMED[name]
    code = int(name[2:], 16) if name[1] in "xX" else int(name[1:])
    return chr(code) if 0 < code < 0x110000 and not 0xD800 <= code < 0xE000 else m.group(0)


def decoded(text: str) -> str:
    """The text with each XML entity and character reference put back once: &amp;lt; reads &lt;, as an XML reader
    would give it."""
    return ENTITY.sub(_entity, text)


def logged(ev: dict) -> tuple[dict, dict[str, list[str]]]:
    """The record as the host logged it, and what was undone to read it so: the fields that held XML entities, and
    the command line of a Sysmon event 1 that held each percent sign twice. An empty answer means the record is held
    as it was logged, as far as this module knows."""
    out, undone = dict(ev), {}
    coded = [k for k, v in ev.items() if isinstance(v, str) and "&" in v and decoded(v) != v]
    for k in coded:
        out[k] = decoded(ev[k])
    if coded:
        undone["entities"] = sorted(coded)
    if sysmon_process(out) and received(out) != str(out.get("CommandLine") or ""):
        out["CommandLine"] = received(out)
        undone[PERCENT] = ["CommandLine"]
    return out, undone

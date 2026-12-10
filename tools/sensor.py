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
"""
from __future__ import annotations

import re

FORM = "sensor_percent_doubled"
SYSMON = "microsoft-windows-sysmon/operational"
SIGNS = re.compile("%+")


def sysmon_process(ev: dict) -> bool:
    """A process creation as Sysmon wrote it: its channel and its event number, where the record says them."""
    return str(ev.get("Channel") or "").lower() == SYSMON and str(ev.get("EventID") or ev.get("EventCode") or "") == "1"


def written(ev: dict) -> dict | None:
    """The event with its command line as Sysmon's event 1 holds it. An event of another channel is left alone;
    one that names no channel is a process creation as a rule's tests write them, which either sensor delivers."""
    line = ev.get("CommandLine")
    channel = str(ev.get("Channel") or "").lower()
    if not isinstance(line, str) or "%" not in line or (channel and channel != SYSMON):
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

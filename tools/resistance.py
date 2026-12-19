#!/usr/bin/env python3
"""
resistance.py - the Evasion Resistance Score of every detection, with what slips past and the change that closes it.

Three kinds of rewriting are tried on every true positive of a detection:

  fuzz           every variant `rasd fuzz --wider` makes (case, quoting, abbreviation, switch order, encoding,
                 backticks, quotes inside an argument, / for -, a tab ...): caught when the rule or one of its
                 shadows fires
  encoding       the payload of an encoded PowerShell command decoded inside the script instead
                 (iex of FromBase64String), the way loaders hide it from -enc rules
  substitution   the same action done by another program the system ships (LOLBin substitution): rundll32's
                 javascript: run by mshta, PowerShell 5 replaced by pwsh, wevtutil cl replaced by Clear-EventLog,
                 schtasks replaced by Register-ScheduledTask, a /tmp script run by busybox sh or bash. An action
                 done by another program is caught when ANY rule of the library fires on it

Evasion Resistance Score = 100 x caught / tried, over all three. Each miss comes with a suggested change to the
Sigma rule (or a new rule, when the action left the rule's program behind).

Gate: detect/evasion/resistance.json records each detection's score and misses. `--check` (in `rasd ci`) fails
when a score falls below what is recorded or a miss appears that is not recorded, so a rule cannot weaken in
silence; `--write` records the current state after a deliberate change. A detection counts as ready only when
the mutation tests and the fuzz gate pass (both in `rasd ci`) and this gate holds.

Usage
  rasd fuzz resistance                    # score per detection, misses and suggestions
  rasd fuzz resistance --filter T1218 -v
  rasd fuzz resistance --json out.json
  rasd fuzz resistance --check | --write
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DIM, EVASION_BASELINE, GREEN, RED, RESET, YELLOW, load_detections, write_output
from fuzz import fuzz, shadow_that_fires
from sigma_engine import SigmaError, matches

RECORD = EVASION_BASELINE.parent / "resistance.json"
PS5 = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
PS7 = "C:\\Program Files\\PowerShell\\7\\pwsh.exe"
ENC = re.compile(r"(?i)\s-(?:e|ec|enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})")

SUGGEST = {
    "decoded_in_script": "The payload never meets -enc: read iex / Invoke-Expression together with FromBase64String "
                         "in the command line (or Script Block Logging 4104) as a rule of its own",
    "lolbin_mshta": "rundll32 is left behind: a rule on mshta.exe (OriginalFileName MSHTA.EXE) with javascript: or "
                    "vbscript: in its command line, ATT&CK T1218.005",
    "lolbin_pwsh": "Add pwsh.exe and OriginalFileName pwsh.dll beside powershell.exe in the rule's image selection",
    "lolbin_clear_eventlog": "Read Clear-EventLog, Remove-EventLog and EventLogSession ClearLog in PowerShell command "
                             "lines, beside wevtutil cl",
    "lolbin_register_task": "Read Register-ScheduledTask and New-ScheduledTaskAction with the same action filter as "
                            "schtasks /create",
    "lolbin_busybox": "Add /busybox (and /bash) as the image when the command runs a script under /tmp or /dev/shm",
    "lolbin_bash": "Add bash beside sh and dash for a script run from /tmp or /dev/shm",
    "arg_tab_separator": "Match \\s between words instead of a single space",
    "switch_dash_to_slash": "Accept [-/] before the switch",
    "switch_slash_to_dash": "Accept [-/] before the switch",
}


def _ps(cmd: str) -> bool:
    return bool(re.search(r"(?i)(?:^|[\\/\"\s])(powershell|pwsh)(\.exe)?(\"|\s|$)", cmd))


def _rest(cmd: str) -> str:
    """A command line after its program: the quoted first token, or the first word."""
    cmd = cmd.lstrip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[end + 1:] if end > 0 else ""
    _head, sep, tail = cmd.partition(" ")
    return sep + tail


def substitutions(ev: dict) -> list[tuple[str, str, dict]]:
    """(name, kind, event): the event's action rewritten by encoding or by another program."""
    out: list[tuple[str, str, dict]] = []
    img = str(ev.get("Image") or "")
    cmd = str(ev.get("CommandLine") or "")
    low = img.lower()
    if _ps(cmd) and (m := ENC.search(cmd)):
        try:
            base64.b64decode(m.group(1), validate=True)
            new = cmd[:m.start()] + (' -c "iex([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('
                                     f"'{m.group(1)}'))\")")
            out.append(("decoded_in_script", "encoding", {**ev, "CommandLine": new}))
        except ValueError:
            pass
    if low.endswith("\\powershell.exe"):
        out.append(("lolbin_pwsh", "substitution", {**ev, "Image": PS7, "OriginalFileName": "pwsh.dll",
                                                     "CommandLine": f'"{PS7}"' + _rest(cmd)}))
    if low.endswith("\\rundll32.exe") and "javascript:" in cmd.lower():
        js = cmd[cmd.lower().index("javascript:"):]
        out.append(("lolbin_mshta", "substitution", {**ev, "Image": "C:\\Windows\\System32\\mshta.exe",
                                                      "OriginalFileName": "MSHTA.EXE",
                                                      "CommandLine": f'"C:\\Windows\\system32\\mshta.exe" "{js}"'}))
    if low.endswith("\\wevtutil.exe") and (m := re.search(r"(?i)\b(?:cl|clear-log)\s+(\S+)", cmd)):
        out.append(("lolbin_clear_eventlog", "substitution",
                    {**ev, "Image": PS5, "OriginalFileName": "PowerShell.EXE",
                     "CommandLine": f'"{PS5}" -NoProfile -Command "Clear-EventLog -LogName {m.group(1)}"'}))
    if low.endswith("\\schtasks.exe") and (m := re.search(r'(?i)/tn\s+(\S+).*?/tr\s+"([^"]+)"', cmd)):
        prog, _, args = m.group(2).partition(" ")
        out.append(("lolbin_register_task", "substitution",
                    {**ev, "Image": PS5, "OriginalFileName": "PowerShell.EXE",
                     "CommandLine": f'"{PS5}" -NoProfile -Command "Register-ScheduledTask -TaskName {m.group(1)} '
                                    f"-Action (New-ScheduledTaskAction -Execute '{prog}' -Argument '{args}') "
                                    '-Trigger (New-ScheduledTaskTrigger -Once -At 23:59)"'}))
    if low.startswith("/") and (m := re.search(r"(/tmp/|/dev/shm/)\S+\.sh", cmd)):
        out.append(("lolbin_busybox", "substitution", {**ev, "Image": "/usr/bin/busybox", "CommandLine": f"busybox sh {m.group(0)}"}))
        out.append(("lolbin_bash", "substitution", {**ev, "Image": "/usr/bin/bash", "CommandLine": f"bash {m.group(0)}"}))
    return out


def _fires_anywhere(ev: dict, dets) -> list[str]:
    hit = []
    for d in dets:
        try:
            if matches(d.rule, ev) or shadow_that_fires(d.id, ev):
                hit.append(d.id)
        except SigmaError:
            continue
    return hit


def score(filter_: str | None = None) -> dict:
    dets = load_detections()
    mine = [d for d in dets if not filter_ or filter_.lower() in d.id.lower()]
    fz = fuzz(filter_, wider=True)
    report = {}
    for d in mine:
        f = fz[d.id]
        misses = [{"id": b["id"], "kind": "fuzz", "suggest": SUGGEST.get(b["id"].split(":", 1)[1],
                   f"Read this spelling in the rule's behaviour spec and run `rasd certify {d.id}`")} for b in f["bypasses"]]
        tried, caught = f["tried"], f["tried"] - len(f["bypasses"])
        for i, ev in enumerate(d.tests("true_positive"), 1):
            for name, kind, new in substitutions(ev):
                tried += 1
                by = _fires_anywhere(new, dets)
                if by:
                    caught += 1
                else:
                    misses.append({"id": f"tp{i}:{name}", "kind": kind, "suggest": SUGGEST[name],
                                   "event": {k: v for k, v in new.items() if new.get(k) != ev.get(k)}})
        # no rewriting reaches the fields the rule reads (a record the platform writes, such as a cloud activity log):
        # there is nothing to score, so the score is None, not a vacuous 100
        report[d.id] = {"score": None if tried == 0 else round(100 * caught / tried), "tried": tried, "caught": caught,
                        "misses": misses}
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--filter")
    ap.add_argument("--json")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    report = score(args.filter)
    record = json.loads(RECORD.read_text(encoding="utf-8")) if RECORD.exists() else {}
    problems = 0
    for det, r in report.items():
        was = record.get(det)
        new = sorted({m["id"] for m in r["misses"]} - set((was or {}).get("misses", [])))
        drop = was is not None and r["score"] is not None and was["score"] is not None and r["score"] < was["score"]
        drop = drop or (was is not None and was["score"] is not None and r["score"] is None)
        bad = args.check and (was is None or drop or new)
        problems += bool(bad)
        col = DIM if r["score"] is None else GREEN if r["score"] == 100 else YELLOW if r["score"] >= 80 else RED
        print(f"{col}{'n/a' if r['score'] is None else r['score']:>3}{RESET} {det:<46} "
              + ("no rewriting reaches the fields it reads" if r["score"] is None else f"{r['caught']}/{r['tried']} caught")
              + (f"  {RED}{'not recorded' if was is None else 'score fell from ' + str(was['score']) if drop else str(len(new)) + ' new miss(es)'}{RESET}" if bad else ""))
        for m in r["misses"]:
            if args.verbose or m["id"] in new:
                print(f"      {DIM}{m['id']} [{m['kind']}]{RESET} -> {m['suggest']}")
    total = sum(r["tried"] for r in report.values())
    print(f"\n{BOLD}{len(report)} detections · {total} rewritings · "
          f"{sum(len(r['misses']) for r in report.values())} slip past{RESET}")
    if args.json:
        write_output(args.json, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    if args.write:
        keep = record if args.filter else {}
        keep.update({d: {"score": r["score"], "misses": sorted(m["id"] for m in r["misses"])} for d, r in report.items()})
        RECORD.write_text(json.dumps(dict(sorted(keep.items())), indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"recorded {RECORD.name}")
        return 0
    if args.check and problems:
        print(f"{RED}A detection is weaker than recorded: fix the rule, or record the change with "
              f"`rasd fuzz resistance --write` and write the blind spot in its contract.{RESET}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""evasion_board.py - set an evasion board run beside what the lab's Splunk finds for it.

red/lab/Invoke-RasdEvasionBoard.ps1 runs, on a lab host, the spelling each rule names, the evasions its shadows name
and a benign twin, and records every step's exact command line and UTC window. This runs, on the lab's Splunk, the
rule's search (queries/spl) and every shadow's search (queries/shadows/spl) over the board's window, and marks each
step fired or missed by each search: a row of that search whose CommandLine is the step's, on the step's host, inside
its window (a step that writes a registry value or a service names it in `token`, and a row holding that name is
the step's). The verdict of each step is set against what it was meant to show (core: the rule fires; evasion: the rule
misses and its shadow fires; benign: neither fires; open, a known gap that no shadow closes: neither fires).
A shadow with a promoted part (queries/shadows/promoted/spl) has that search run beside it, and each step records under
`promoted` whether the part fired; the SHA-256 printed for each part goes into run.json with the other queries.

Usage
  SPLUNK_PASSWORD=... python3 red/lab/evasion_board.py --url https://127.0.0.1:8089 --board evasion-board.json \\
      --repo . --out evasion-board-result.json
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from splunk_lab import Splunk

MARGIN = timedelta(minutes=2)
FIELDS = ("CommandLine", "TargetObject", "Details", "ServiceName", "ImagePath")


def when(text: str) -> datetime:
    """A UTC time as PowerShell's 'o' format writes it (seven fractional digits, Z), timezone-aware."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?", text)
    if not m:
        raise ValueError(f"not a time: {text}")
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return base + timedelta(microseconds=int((m.group(2) or "0")[:6].ljust(6, "0")))


def norm(text: str) -> str:
    """A command line as it is compared: the character references of the event's XML read back (a quote, and the
    angle brackets and apostrophes of a task written inline), runs of white space as one, and without case."""
    return " ".join(html.unescape(str(text)).split()).lower()


def expected(step: dict) -> tuple[bool, bool | None]:
    """What the rule and the step's shadow should do: core fires the rule, an evasion its shadow, a twin neither."""
    return {"core": (True, None), "evasion": (False, True), "benign": (False, False), "open": (False, False)}[step["kind"]]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--board", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    steps = json.loads(Path(args.board).read_text(encoding="utf-8-sig"))
    splunk = Splunk(args.url, args.user, os.environ["SPLUNK_PASSWORD"])
    starts = [when(s["start_utc"]) for s in steps]
    ends = [when(s["end_utc"]) for s in steps]
    earliest, latest = (min(starts) - MARGIN).timestamp(), (max(ends) + MARGIN).timestamp()
    repo = Path(args.repo)
    searches: dict[tuple[str, str | None], list[dict]] = {}
    promoted: dict[tuple[str, str], list[dict]] = {}
    for rule in sorted({s["rule"] for s in steps}):
        names = [None, *sorted({s["shadow"] for s in steps if s["rule"] == rule and s["shadow"]})]
        for shadow in names:
            path = (repo / "queries" / "spl" / f"{rule}.spl" if shadow is None
                    else repo / "queries" / "shadows" / "spl" / f"{rule}.{shadow}.spl")
            spl = path.read_text(encoding="utf-8").strip() + "\n| eval rasd_epoch=_time | table rasd_epoch host " + " ".join(FIELDS)
            searches[(rule, shadow)] = splunk.search(spl, str(int(earliest)), str(int(latest) + 1))
            part = repo / "queries" / "shadows" / "promoted" / "spl" / f"{rule}.{shadow}.spl"
            if shadow is not None and part.is_file():         # the promoted part of that shadow: its own search, run beside it
                spl = part.read_text(encoding="utf-8").strip() + "\n| eval rasd_epoch=_time | table rasd_epoch host " + " ".join(FIELDS)
                promoted[(rule, shadow)] = splunk.search(spl, str(int(earliest)), str(int(latest) + 1))
                print(f"promoted part {rule}.{shadow}: sha256 {hashlib.sha256(part.read_bytes()).hexdigest()}")
    board = []
    for step in steps:
        lo, hi = when(step["start_utc"]) - timedelta(seconds=5), when(step["end_utc"]) + timedelta(seconds=5)
        host = step["host"].split(".")[0].lower()

        def hit(rows: list[dict], step: dict = step, lo: datetime = lo, hi: datetime = hi, host: str = host) -> bool:
            for row in rows:
                raw = str(row.get("rasd_epoch", ""))
                t = (datetime.fromtimestamp(float(raw), timezone.utc) if raw.replace(".", "").isdigit()
                     else datetime.fromisoformat(raw[:19]).replace(tzinfo=timezone.utc) if not raw[19:].strip(".0123456789")
                     else datetime.fromisoformat(re.sub(r"(\.\d{1,6})\d*", r"\1", raw)))
                token = (step.get("token") or "").lower()
                same = (any(token in str(row.get(f, "")).lower() for f in FIELDS) if token
                        else norm(row.get("CommandLine", "")) == norm(step["command_line"]))
                if str(row.get("host", "")).split(".")[0].lower() == host and lo <= t <= hi and same:
                    return True
            return False

        rule_fired = hit(searches[(step["rule"], None)])
        shadows = {name: hit(searches[(step["rule"], name)]) for (rule, name) in searches if rule == step["rule"] and name}
        shadow_fired = shadows.get(step["shadow"]) if step["shadow"] else None
        want_rule, want_shadow = expected(step)
        if step["kind"] in ("benign", "open"):
            ok = not rule_fired and not any(shadows.values())
        else:
            ok = rule_fired == want_rule and (want_shadow is None or shadow_fired == want_shadow)
        raised = {name: hit(rows) for (rule, name), rows in promoted.items() if rule == step["rule"]}
        board.append({**step, "rule_fired": rule_fired, "shadow_fired": shadow_fired, "shadows": shadows,
                      **({"promoted": raised} if raised else {}), "as_expected": ok})
        print(f"{'ok ' if ok else 'NO '} {step['id']:<26} rule {'fired' if rule_fired else 'missed':<6} "
              f"shadow {'-' if shadow_fired is None else 'fired' if shadow_fired else 'missed'}")
    Path(args.out).write_text(json.dumps({"window": [earliest, latest], "searches": {f"{r}.{s or 'rule'}": len(v) for (r, s), v in searches.items()},
                                          "steps": board}, indent=1) + "\n", encoding="utf-8", newline="\n")
    bad = [b["id"] for b in board if not b["as_expected"]]
    print(f"{len(board) - len(bad)} of {len(board)} step(s) as expected" + (f"; not: {', '.join(bad)}" if bad else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())

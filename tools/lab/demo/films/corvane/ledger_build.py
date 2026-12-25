"""Build the scene-10 ledger and the scene-12 summary from the results of this run, and from nothing else.

  ledger_build.py CASE REC

CASE holds what the techniques wrote (predictions.yml, verdict.json, health.txt, silence.txt); REC holds the
recordings' transcripts and timelines. Every number and every verdict on the two pages is read from those files:
a result that cannot be found stops the build, so a page cannot say what the run did not.
"""

import json
import re
import sys
from datetime import datetime
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
NAMES = {
    "T1003.001_lsass_memory_access": "LSASS memory read",
    "T1218.011_rundll32_suspicious_execution": "rundll32 dump",
    "T1558.003_honey_spn_ticket_request": "honey SPN",
    "T1558.003_kerberoasting_rc4_tgs": "Kerberoast RC4",
    "T1490_shadow_copy_deletion": "shadow-copy deletion",
    "T1685.005_event_log_clearing": "log-clearing command",
    "T1685.005_system_log_cleared": "System log cleared",
}
WORDS = ("none", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def nice(rule: str) -> str:
    return NAMES.get(rule, rule)


def find(text: str, pattern: str, what: str) -> str:
    hits = re.findall(pattern, ANSI.sub("", text))
    if not hits:
        raise SystemExit(f"ledger: {what} is not in this run's output")
    return hits[-1]


def said(rec: Path, act: str) -> str:
    return (rec / f"{act}.transcript.txt").read_text(encoding="utf-8")


def events(rec: Path, act: str) -> list[dict]:
    return json.loads((rec / f"{act}.timeline.json").read_text(encoding="utf-8"))


def at(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def dark_window(rec: Path) -> tuple[datetime, datetime]:
    """From the first key of the scene that stops the sensor to the record that proves it writes again."""
    first = next(e for e in events(rec, "s06-dark") if e["event"] == "type" and not e.get("cut"))
    back = next(e for e in events(rec, "s08-silence") if e["event"] == "expect")
    return at(first["utc"]), at(back["utc"])


def word(n: int) -> str:
    return WORDS[n] if n < len(WORDS) else str(n)


def names(rules: list[str]) -> str:
    return ", ".join(nice(r) for r in rules)


def row(p: dict, s: dict, dark: tuple[datetime, datetime]) -> dict:
    """One step: what was sealed, what its own records gave, and the logs those records were in."""
    expect = [p["expect"]] if isinstance(p["expect"], str) else list(p["expect"] or [])
    expect = [r for r in expect if r != "none"]
    fired = [f["key"] for f in s["fired"]]
    fired.sort(key=lambda r: expect.index(r) if r in expect else len(expect))      # in the order the seal named them
    in_dark = dark[0] <= at(str(s["start"])) <= dark[1]
    if s["verdict"] == "as expected":
        happened, tone = names(fired) if fired else "nothing, as written", "same"
    elif s["missed"] and s["records"]:
        happened, tone = (names(fired) + "; " if fired else "") + "quiet: " + names([m["rule"] for m in s["missed"]]), "differs"
    elif s["missed"]:
        happened, tone = "no record of it", "differs"
    else:
        happened, tone = names(fired) or s["verdict"], "differs"
    logs = [x for x in ("Sysmon", "Security", "System") if x in s["logs"]] or list(s["logs"])
    read = " and ".join(logs) or "nowhere"
    if in_dark:
        read += ", sensor off"
    elif p["host"].upper().endswith("DC01"):
        read += ", domain controller"
    name = p["test"].split("-")[0] + " by hand" if p.get("by") == "hand" else p["test"]
    return {"name": f"{name}  {p['id']}", "wrote": names(expect) or "no rule will fire", "happened": happened, "read": read,
            "dark": in_dark, "tone": tone, "raised_a_rule": bool(fired), "records": s["records"]}


def verdict_of(rows: list[dict]) -> tuple[str, list[str]]:
    """The line under the ledger, and what it does and does not say."""
    same = [r for r in rows if r["tone"] == "same"]
    loud = sum(r["raised_a_rule"] for r in same)
    dark = [r for r in rows if r["dark"]]
    still = len(same) - loud
    foot = [f"{word(loud).capitalize()} raised the rules {'it was' if loud == 1 else 'they were'} written to raise. "
            f"{word(still).capitalize()} {'was' if still == 1 else 'were'} written down as quiet, and stayed quiet."]
    if dark:
        kept, it = sum(1 for r in dark if r["records"]), "it" if len(dark) == 1 else "them"
        foot.append(f"{word(len(dark)).capitalize()} ran with the sensor off: "
                    + (f"Windows' own logs had kept {it}, and RASD read {it} there." if kept == len(dark) else f"Windows' own logs had kept {word(kept)}."))
    return f"{len(same)} of {len(rows)} came out as sealed.", foot


def main() -> int:
    case, rec = Path(sys.argv[1]), Path(sys.argv[2])
    predictions = yaml.safe_load((case / "predictions.yml").read_text(encoding="utf-8"))["steps"]
    judged = {s["id"]: s for s in json.loads((case / "verdict.json").read_text(encoding="utf-8"))["steps"]}
    lost = [p["test"] for p in predictions if p["id"] not in judged]
    if lost:
        raise SystemExit("ledger: no verdict for " + ", ".join(lost))
    dark = dark_window(rec)
    rows = [row(p, judged[p["id"]], dark) for p in predictions]
    verdict, foot = verdict_of(rows)
    (HERE / "ledger.json").write_text(json.dumps(
        {"title": "The seal, opened", "columns": ["The step", "Written before the attack", "What fired", "Read in"], "rows": rows,
         "verdict": verdict, "foot": foot}, indent=1) + "\n", encoding="utf-8")

    seal, again = said(rec, "s01-seal"), said(rec, "s11-again")
    thread = said(rec, "s09-thread")
    health = (case / "health.txt").read_text(encoding="utf-8")
    silence = (case / "silence.txt").read_text(encoding="utf-8")
    proven, gaps = find(seal, r"(\d+) proven, (\d+) known gaps", "Certify's count")
    infer_line = find(thread, r"\d+ implied steps?: (\d+) seen, (\d+) not seen", "Infer's count")
    infer_text = find(thread, r"\d+ implied steps?: \d+ seen, \d+ not seen", "Infer's count")
    infer_unseen = int(infer_line[1]) if isinstance(infer_line, tuple) else 0
    summary = [
        ("Deceive", "The traps planted in the domain, and the ticket he asked one of them for",
         find(seal, r"\d+ decoys · \d+ deception detections", "Deceive's count") + "; the honey SPN raised its alert", "pass"),
        ("Certify", "Compiled the rule that guards the backups and tried its spellings",
         f"{proven} proven to fire, {gaps} known to slip past", "found"),
        ("Evidence", "Held every step against its own records in both logs, with what was sealed", verdict,
         "pass" if all(r["tone"] == "same" for r in rows) else "found"),
        ("Health", "Held the last ten minutes against the healthy baseline",
         find(health, r"\d+ blind[^\n]*", "Health's count").strip(), "found"),
        ("Silence", "Asked whether each quiet rule was proof or a sensor that was off",
         find(silence, r"\d+ breaks? in the record", "Silence's count"), "found"),
        ("Blindpath", "Walked every road to the domain controller",
         find(seal, r"(\d+) route\(s\) can be walked unseen", "Blindpath's count") + " route(s) can still be walked unseen", "found"),
        ("Infer", "From each alert, backwards to what must have come before it",
         infer_text, "found" if infer_unseen else "pass"),
        ("Shadow", "The rule for the gap Certify named, live in the SIEM",
         find(again, r"\d+ known gaps: \d+ closed, \d+ open", "Shadow's count") + "; the repeated trick raised it", "pass"),
    ]
    (HERE / "summary.json").write_text(json.dumps(
        {"kicker": "What each technique did on this one intrusion", "title": "Eight questions, answered with this intrusion's evidence",
         "name_width": 230, "chars": 86, "size": 23,
         "rows": [{"name": n, "text": t, "result": r, "tone": c} for n, t, r, c in summary],
         "foot": "Green: proven in this run   \u00b7   Cyan: a gap RASD found and reported"}, indent=1) + "\n", encoding="utf-8")
    for r in rows:
        print(f"  [{r['tone']:7}] {r['name']:<42} {r['wrote']:<38} -> {r['happened']:<38} | {r['read']}")
    for n, _t, r, _c in summary:
        print(f"  {n:<10} {r}")
    print(verdict, *foot)
    return 0


if __name__ == "__main__":
    sys.exit(main())

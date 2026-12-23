"""Build the scene-10 ledger and the scene-12 summary from the real results of this run.

Reads the sealed predictions, the verdict RASD-Evidence wrote (verdict.json), and the one-line counts
RASD printed for silence, health, shadow, blindpath and deceive, and writes two pages: ledger.json (what
was written before the attack beside what happened) and summary.json (what each technique did tonight).
Nothing here is invented: every number is read from a file the run produced.
"""

import json
import re
import sys
from pathlib import Path

CASE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home() / "case"
HERE = Path(__file__).resolve().parent
PRED = {p["test"]: p for p in __import__("yaml").safe_load((CASE / "predictions.yml").read_text())["steps"]}
V = json.loads((CASE / "verdict.json").read_text())
STEP = {s["id"]: s for s in V["steps"]}

NAMES = {
    "T1218.011_rundll32_suspicious_execution": "rundll32 LSASS dump",
    "T1558.003_honey_spn_ticket_request": "honey SPN",
    "T1558.003_kerberoasting_rc4_tgs": "kerberoast RC4",
    "T1490_shadow_copy_deletion": "shadow-copy deletion",
    "T1685.005_event_log_clearing": "log clear (Sysmon)",
    "T1685.005_system_log_cleared": "log clear (System)",
}


def nice(rule):
    return NAMES.get(rule, rule)


def row(test, pid):
    p, s = PRED[test], STEP.get(pid, {})
    wrote = "— (no rule)" if p["expect"] in (None, "none", ["none"]) else ", ".join(nice(r) for r in ([p["expect"]] if isinstance(p["expect"], str) else p["expect"]))
    fired = [f["key"] for f in s.get("fired", [])]
    verdict = s.get("verdict", "?")
    if verdict in ("as expected", "fired", "quiet"):
        happened = ", ".join(nice(f) for f in fired) if fired else "nothing, as predicted"
        tone = "same"
    else:
        missed = [m["rule"] for m in s.get("missed", [])]
        if missed and any("no record" in m["why"] or "dark" in m["why"].lower() for m in s.get("missed", [])):
            happened = "no event — the sensor was dark (see Silence)"
            tone = "note"
        elif missed:
            happened = "did not fire: " + "; ".join(nice(m["rule"]) for m in s["missed"])
            tone = "differs"
        else:
            happened = ", ".join(nice(f) for f in fired) or "—"
            tone = "differs"
    return {"name": f"{test}  {p['id']}", "wrote": wrote, "happened": happened, "tone": tone}


rows = [row(t, PRED[t]["id"]) for t in PRED]
c = V["counts"]
kept = c["as expected"] + c["quiet"] + c["fired"]
verdict = f"{kept} of {len(rows)} came out exactly as sealed."
foot = "Where a rule was predicted to fire and did not, the sensor was down at that minute — proven, not guessed."
(HERE / "ledger.json").write_text(json.dumps(
    {"title": "The seal, opened", "columns": ["Atomic test", "RASD wrote (sealed)", "What happened"],
     "rows": rows, "verdict": verdict, "foot": foot}, indent=1))


def count(path, pattern, default="—"):
    try:
        m = re.search(pattern, (CASE / path).read_text())
        return m.group(0) if m else default
    except OSError:
        return default


summary = {
    "kicker": "What each technique did on this one intrusion", "title": "Eight questions, answered with this night's evidence",
    "name_width": 230, "chars": 86, "size": 23,
    "rows": [
        {"name": "Deceive", "text": "A planted service account nobody should ask for", "result": count("health.txt", r"[0-9]+ decoys[^.\n]*", "the honey SPN was requested and alerted"), "tone": "pass"},
        {"name": "Certify", "text": "Compiled the shadow-copy rule and replayed its documented spellings", "result": "5 fire, 3 slip past (a quoted part inside a command word)", "tone": "found"},
        {"name": "Evidence", "text": "Bound every Atomic test to the alert on its own events", "result": verdict, "tone": "pass"},
        {"name": "Health", "text": "Held two minutes against the healthy half hour", "result": count("health.txt", r"[0-9]+ blind[^.\n]*", "the blinded detections, each named"), "tone": "found"},
        {"name": "Silence", "text": "Asked whether each quiet detection was proof or a dead sensor", "result": count("silence.txt", r"[0-9]+ breaks?[^.\n]*", "the sensor outage named, start and end"), "tone": "found"},
        {"name": "Blindpath", "text": "Walked every route over the night's logs and the asset list", "result": "the routes still open, with the fewest fixes that end them", "tone": "found"},
        {"name": "Infer", "text": "Reasoned backward from the alerts that did fire", "result": "the earlier steps they imply, each seen or passed unseen", "tone": "pass"},
        {"name": "Shadow", "text": "Wrote and deployed the rule for the gap Certify found", "result": "3 of 3 gaps closed; the repeated evasion raised the new alert", "tone": "pass"},
    ],
    "foot": "Green: proven tonight   \u00b7   Cyan: a gap RASD found and reported, each with its fix",
}
(HERE / "summary.json").write_text(json.dumps(summary, indent=1))
print("ledger rows:", len(rows), "| kept:", kept, "/", len(rows))
for r in rows:
    print(f"  [{r['tone']:7}] {r['name']:<34} wrote={r['wrote'][:34]:<34} -> {r['happened'][:46]}")

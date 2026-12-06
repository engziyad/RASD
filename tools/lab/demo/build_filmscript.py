#!/usr/bin/env python3
"""build_filmscript.py - turn the recorded scenes into a filmscript for edit.py.

Reads each scene's timeline.json (the real UTC and video time of every command and mark) and places a
lower-third caption over the window of each important command, with text written here that says what
the capability does, why it matters and what it proves. Brand cards (title, act, closing) are inserted
between the acts. The result is filmscript.json, which edit.py renders.

  python3 build_filmscript.py --rec rec/ --out filmscript.json

Captions are matched to a command by a substring of the command (or the mark text), so the timing
always follows the real recording, never a guess.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

# For each scene: a list of (match, caption). `match` is a substring of a step's command or mark text.
# The caption shows from that step's start to the next captioned step (or scene end). status: PASS / ALERT / BLIND.
CAPTIONS = {
    "s1-intrusion": [
        ("foothold", {"label": "Scenario · Corvane Financial (simulated)", "text": "An intruder has a foothold on a Linux application host"}),
        ("red library", {"label": "Purple team", "text": "The attack is replayed from RASD's own lab-guarded emulation library"}),
        ("T1059.004", {"label": "Execution · T1059.004 / T1053.003 / T1046", "text": "Encoded shell, cron persistence, and a probe of the decoy — each writes real telemetry", "status": "ALERT"}),
        ("every step", {"label": "Telemetry", "text": "Every step is bound to the detection it is meant to raise"}),
        ("crosses into", {"label": "Headless Windows", "text": "The domain steps run on screenless hosts; their real alerts are read on the SIEM next"}),
    ],
    "s2-triage": [
        ("real event and a real alert", {"label": "SIEM result", "text": "Every step of the intrusion raised a real alert on the live Splunk", "status": "ALERT"}),
        ("alerts this intrusion raised", {"label": "Detection", "text": "The alerts this one intrusion produced, as the SIEM holds them", "status": "PASS"}),
        ("window out of the SIEM", {"label": "Threat hunting", "text": "The analyst takes the incident window out of the SIEM, every record whole"}),
        ("replays every detection", {"label": "Threat hunting · rasd replay", "text": "RASD replays every rule over the window: what fired, how noisy, the whole storyline", "status": "PASS"}),
        ("replay report", {"label": "ATT&CK storyline", "text": "Alerts ranked by risk and correlated into one kill-chain story"}),
        ("ticket that closes it", {"label": "Reporting", "text": "One case folder per storyline: summary, timeline, observables, pre-filled closure"}),
    ],
    "s3-assurance": [
        ("single-event alerts are only half", {"label": "Correlation · rasd correlate", "text": "Related events are tied into scenarios — a spray, a burst of tickets", "status": "PASS"}),
        ("verdict proven in code", {"label": "SIEM integration · rasd livediff", "text": "Every sample, mutation and witness sent through the generated SPL to the live Splunk", "status": "PASS"}),
        ("same corpus through the generated KQL", {"label": "Cross-SIEM · rasd kqllive", "text": "The same corpus against a real Microsoft Log Analytics workspace — identical verdicts", "status": "PASS"}),
        ("automata over every character", {"label": "Certification · rasd certify", "text": "Each rule as automata over every character — exact, not 'looks right'", "status": "PASS"}),
    ],
    "s4-blindspots": [
        ("unloaded the Sysmon driver", {"label": "Blind-spot proof · rasd silence", "text": "The intruder blinded a sensor; RASD proves the quiet was a blind spot, not safety", "status": "BLIND"}),
        ("routes no coverage map", {"label": "Unseen routes · rasd blindpath", "text": "The legs an intruder walks host-to-host with no alert, and the fewest fixes that close them", "status": "BLIND"}),
        ("from one real alert", {"label": "Investigation · rasd infer", "text": "From one alert, the steps before it — and for each silent one, why", "status": "PASS"}),
    ],
    "s5-decision": [
        ("one record per detection", {"label": "Decision · rasd status", "text": "One record per detection: its verdict, what proves it, every gap and the next action", "status": "PASS"}),
        ("not a screenshot to trust", {"label": "Evidence validation · rasd attest", "text": "The evidence is a bundle anyone can recompute, not a screenshot to trust", "status": "PASS"}),
        ("measured, from this run", {"label": "Measured results", "text": "Lab and SIEM latency measured across every run of this incident"}),
    ],
}

CARDS = {
    "pre": {
        "signature": [],
        "s1-intrusion": [{"card": "act", "no": "I", "title": "The intrusion", "summary": "One connected chain at a simulated financial institution", "seconds": 3.5}],
        "s2-triage": [{"card": "act", "no": "II", "title": "The SIEM answers", "summary": "Every step wrote a real event and a real alert", "seconds": 3.5}],
        "s3-assurance": [{"card": "act", "no": "III", "title": "Does the library actually work?", "summary": "Proven on two live SIEMs, exact to the character", "seconds": 3.5}],
        "s4-blindspots": [{"card": "act", "no": "III", "title": "And where is it blind?", "summary": "Absence is evidence only when the sensor was proven awake", "seconds": 3.5}],
        "s5-decision": [{"card": "act", "no": "IV", "title": "The decision", "summary": "One record, re-verifiable by anyone", "seconds": 3.5}],
    }
}

ORDER = ["signature", "s1-intrusion", "s2-triage", "s3-assurance", "s4-blindspots", "s5-decision"]


def _ev_start(e):
    # A scene timeline marks a command's video time as "enter" (and "done"/"finished"),
    # a mark/start/end as "t". Return whichever start time the event actually carries.
    for k in ("t", "enter", "typed", "started", "finished", "done"):
        v = e.get(k)
        if isinstance(v, (int, float)):
            return v
    return None


def captioned(scene: str, rec: Path):
    tl_path = rec / f"{scene}.timeline.json"
    if not tl_path.exists():
        return None
    tl = json.loads(tl_path.read_text())
    events = [e for e in tl if e.get("event") in ("cmd", "mark") and _ev_start(e) is not None]
    end = next((e["t"] for e in tl if e.get("event") == "end" and "t" in e), None)
    if end is None:
        end = (_ev_start(events[-1]) + 6) if events else 6
    caps = []
    specs = CAPTIONS.get(scene, [])
    for match, cap in specs:
        hit = None
        for i, e in enumerate(events):
            text = e.get("cmd", "") + " " + e.get("label", "") + " " + e.get("mark", "")
            if match.lower() in text.lower():
                hit = (i, e)
                break
        if not hit:
            continue
        i, e = hit
        at = max(0.0, _ev_start(e) + (0.4 if e["event"] == "cmd" else 0.1))
        until = _ev_start(events[i + 1]) - 0.2 if i + 1 < len(events) else end - 0.3
        if until - at < 2.2:
            until = min(end - 0.2, at + 4.0)
        caps.append({"at": round(at, 1), "until": round(until, 1), **cap})
    return {"scene": scene, "captions": caps}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rec", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    rec = Path(args.rec)
    script = [{"card": "title", "kicker": "Technical demonstration", "title": "The Silent Guardian",
               "subtitle": "Continuous Detection Assurance Framework — proven, not promoted", "seconds": 4.5}]
    for scene in ORDER:
        for card in CARDS["pre"].get(scene, []):
            script.append(card)
        item = captioned(scene, rec)
        if item is None:
            print(f"WARNING: no timeline for {scene}, skipping")
            continue
        script.append(item)
    script.append({"card": "closing", "seconds": 6})
    Path(args.out).write_text(json.dumps(script, indent=1) + "\n")
    n_caps = sum(len(s.get("captions", [])) for s in script if "scene" in s)
    print(f"{args.out}: {sum('scene' in s for s in script)} scenes, {sum('card' in s for s in script)} cards, {n_caps} captions")
    return 0


if __name__ == "__main__":
    main()

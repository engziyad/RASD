"""Author the 2026-12-22 film: one chapter per RASD technique, each a duel.

Each chapter follows the same rhythm but carries its own attack, its own RASD run and its
own engineering view, so the film reads as a documentary of a real intrusion rather than a
reel of commands. A beat is a small, named piece of a chapter (an attacker move on Kali or
over Remote Desktop, a hunt in Splunk, a RASD run in the analyst console, a rendered RASD
page opened in the browser, a caption). The generator turns the beats into the desk.py step
grammar so the mechanics stay identical across chapters while the content stays distinct.

Windows on the recording desktop: "kali - attacker console" (red, the attacker), "FreeRDP"
(the attacker's hands on the file server), "analyst@soc - RASD" and "Google Chrome" (blue,
the defender). Caption side "atk" paints the strip red, "def" paints it blue.
"""

import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
ANALYST = "analyst@soc - RASD"
KALI = "kali - attacker console"
CHROME = "Google Chrome"
RDP = "FreeRDP"
SEARCH = "127.0.0.1:8001/en-US/app/search/search"


def cue(label, text, side="def", status=None):
    s = {"do": "cue", "label": label, "text": text, "side": side}
    if status:
        s["status"] = status
    return [s]


def wait(s):
    return [{"do": "wait", "s": s}]


def clear(win):
    return [{"do": "focus", "win": win, "where": "body"}, {"do": "key", "keys": "ctrl+l"}]


def analyst(cmd, hold=9, timeout=900):
    return [{"do": "run", "session": "analyst", "cmd": cmd, "win": ANALYST, "hold": hold, "timeout": timeout}]


def kali(cmd, hold=7, timeout=600):
    return [{"do": "run", "session": "kali", "cmd": cmd, "win": KALI, "hold": hold, "timeout": timeout}]


def rdp(lines, settle=1.3):
    out = [{"do": "focus", "win": RDP, "where": "body"}, {"do": "wait", "s": 2.2}]
    for ln in lines:
        out += [
            {"do": "focus", "win": RDP, "where": "body"},
            {"do": "wait", "s": settle},
            {"do": "type", "text": ln},
            {"do": "key", "keys": "Return"},
            {"do": "wait", "s": 3.0},
        ]
    return out


def hunt(spl, hold=8):
    return [
        {"do": "focus", "win": CHROME, "where": "body"},
        {"do": "url", "url": SEARCH},
        {"do": "wait", "s": 5},
        {"do": "click", "sel": ".ace_editor"},
        {"do": "js", "expr": "(function(){const t=document.querySelector('.ace_text-input'); if(t){t.focus(); return 'focused'} return 'none'})()"},
        {"do": "wait", "s": 0.4},
        {"do": "key", "keys": "ctrl+a BackSpace"},
        {"do": "type", "text": spl, "speed": 1.4},
        {"do": "key", "keys": "Return"},
        {"do": "wait", "s": hold},
    ]


def hunt_wait(text, hold=8, timeout=720):
    return [
        {"do": "wait_page", "text": text, "rerun": "[aria-label=\"Search Button\"]", "every": 30, "timeout": timeout},
        {"do": "wait", "s": hold},
    ]


def page(url, scrolls=5, each=4):
    out = [{"do": "focus", "win": CHROME, "where": "body"}, {"do": "url", "url": url}, {"do": "wait", "s": 6}]
    for _ in range(scrolls):
        out += [{"do": "scroll", "n": 4}, {"do": "wait", "s": each}]
    return out


def write(name, steps):
    (HERE / f"{name}.json").write_text(json.dumps({"name": name, "steps": steps}, indent=1), encoding="utf-8")
    return name


def ch_prep():
    b = [
        {"do": "prep", "cmd": "true"},
        {"do": "focus", "win": CHROME, "where": "body"},
        {"do": "url", "url": SEARCH},
        {"do": "wait", "s": 8},
        {"do": "click", "text": "Skip", "timeout": 5, "optional": True},
        {"do": "click", "sel": "[aria-label=\"Close AI assistant popover\"]", "timeout": 5, "optional": True},
        {"do": "focus", "win": KALI, "where": "body"},
        {"do": "key", "keys": "ctrl+l"},
        {"do": "type", "text": "xfreerdp /v:192.168.56.132 /u:itadmin /p:\"$(cat ~/.loot/fs01)\" /cert:ignore /size:1600x840 >/dev/null 2>&1 &"},
        {"do": "key", "keys": "Return"},
        {"do": "wait", "s": 40},
        {"do": "focus", "win": RDP, "where": "body"},
        {"do": "wait", "s": 4},
    ]
    return write("c-prep", b)


def ch_open():
    b = []
    b += cue("RASD · the framework", "Foundation, Assurance, Decision — and how a technique is chosen", "def")
    b += clear(ANALYST) + analyst("python3 -m rasd --help", hold=11)
    b += cue("RASD · one, or all", "A technique runs on its own; rasd scan runs the framework end to end", "def")
    b += clear(ANALYST) + analyst("python3 -m rasd techniques certify | head -24", hold=10)
    return write("c0-open", b)


def ch_deceive():
    b = []
    b += cue("Deceive · the question", "Are the decoys real tripwires, each wired to a rule and a test?", "def")
    b += cue("Deceive · the attacker", "From Kali: a reach for the backup API and a knock on an unknown service", "atk")
    b += kali("curl -s -m5 -o /dev/null -w 'GET /api/v1/backup -> %{http_code}\\n' http://192.168.56.131/api/v1/backup", hold=4)
    b += kali("nc -vz -w3 192.168.56.131 8080 2>&1 | tail -1; echo 'knocked lab-canary-01'", hold=5)
    b += cue("Deceive · the tripwire fires", "Each touch raises its decoy alert in the SIEM", "def")
    b += hunt("index=rasd_alerts earliest=-6h (decoy OR honey OR canary) | stats count by detection | sort detection")
    b += cue("Deceive · RASD", "Every decoy, the rule that reads it, and the red test that proves it", "def")
    b += clear(ANALYST) + analyst("rasd deceive | head -28", hold=12)
    b += cue("Deceive · proof", "11 decoys, 7 detections, 6 red tests — inventory, rules and tests agree", "def", status="PASS")
    return write("c1-deceive", b)


def ch_evidence():
    b = []
    b += cue("Evidence · the question", "When the attack really ran, did the detections fire on its own events?", "def")
    b += cue("Evidence · the attacker", "On FS01: a recognised credential-dump test (Atomic Red Team T1003.001)", "atk")
    b += rdp([
        "Import-Module C:\\ART\\psyaml\\powershell-yaml.0.4.7\\powershell-yaml.psd1 -Force",
        "Import-Module C:\\ART\\invoke-atomicredteam-master\\Invoke-AtomicRedTeam.psd1 -Force",
        "Invoke-AtomicTest T1003.001 -TestNumbers 2 -PathToAtomicsFolder C:\\ART\\atomic-red-team-master\\atomics",
    ])
    b += cue("Evidence · the EDR answers", "Microsoft Defender blocked the dump — the real AV, not a claim", "def")
    b += rdp(["Get-MpThreatDetection | Select-Object -Last 3 InitialDetectionTime, ThreatID, ActionSuccess | Format-Table -Auto"])
    b += cue("Evidence · in the SIEM", "Defender's own detections, forwarded into Splunk", "def")
    b += hunt("index=defender (EventCode=1116 OR EventCode=1117) earliest=-2h | table _time host EventCode | sort - _time")
    b += cue("Evidence · RASD", "Each emulated step bound to the SIEM alert on its own events, by host, time and marker", "def")
    b += clear(ANALYST) + analyst("rasd evidence --run ~/case/run --siem-alerts ~/case/run/siem-alerts.csv | tail -22", hold=12)
    b += cue("Evidence · proof", "The steps fired on their own events; the blocked step is shown, not hidden", "def", status="PASS")
    return write("c2-evidence", b)


def ch_certify():
    b = []
    b += cue("Certify · the question", "A rule is written to catch shadow-copy deletion. Can an intruder walk around it?", "def")
    b += cue("Certify · the attacker", "On FS01: three real spellings of the same destructive action, thrown at the rule in turn", "atk")
    b += rdp([
        "vssadmin delete shadows /all /quiet",
        "wmic shadowcopy delete /nointeractive",
        "cmd /c 'vssadmin del\"\"ete sha\"dows\" /for=C: /oldest /quiet'",
    ])
    b += cue("Certify · in the telemetry", "Sysmon caught every attempt — but does the one rule match them all?", "def")
    b += hunt("index=sysmon host=FS01 earliest=-15m EventCode=1 (vssadmin OR shadowcopy OR WMIC.exe) | table _time Image CommandLine | sort _time")
    b += cue("Certify · RASD", "The rule compiled to an automaton, then every documented spelling replayed through it", "def")
    b += clear(ANALYST) + analyst("rasd certify --filter T1490_shadow_copy_deletion", hold=12)
    b += cue("Certify · the engineering", "12 atoms, 248 states, 28 classes — which spellings fire, which slip past", "def")
    b += clear(ANALYST) + analyst("rasd certify --filter T1490_shadow_copy_deletion --json 2>/dev/null | python3 -m json.tool | head -40", hold=12)
    b += cue("Certify · the verdict", "5 spellings fire, 3 slip past (a quoted part inside a command word), 2 exclusions stay quiet", "def", status="BLIND")
    return write("c3-certify", b)


def ch_shadow():
    b = []
    b += cue("Shadow · the question", "The evasion defeats the base rule. Can RASD still catch it?", "def")
    b += cue("Shadow · the attacker", "On FS01: the shadow copy removed with the command words broken by quotes", "atk")
    b += rdp(["cmd /c 'vssadmin del\"\"ete sha\"dows\" /for=C: /oldest /quiet'"])
    b += cue("Shadow · the base rule is blind", "Sysmon recorded it, but the base rule matches nothing", "def")
    b += hunt("index=sysmon host=FS01 earliest=-15m EventCode=1 vssadmin | table _time CommandLine")
    b += cue("Shadow · RASD", "A second rule that fires only where the base is proven blind — 358 states, SPL and KQL agree", "def")
    b += clear(ANALYST) + analyst("rasd shadow --filter T1490_shadow_copy_deletion -v | tail -16", hold=11)
    b += analyst("head -c 500 queries/shadows/spl/T1490_shadow_copy_deletion.quote_inside_recovery_words.spl; echo", hold=7)
    b += cue("Shadow · deployed", "The shadow's SPL goes into Splunk as a scheduled alert", "def")
    b += clear(ANALYST) + analyst("curl -sk -u admin:$SPLUNK_PASSWORD $SPLUNK_URL/servicesNS/admin/search/saved/searches -d name='RASD Shadow - T1490 quoted recovery words' --data-urlencode search@queries/shadows/spl/T1490_shadow_copy_deletion.quote_inside_recovery_words.spl -d is_scheduled=1 -d cron_schedule='*/5 * * * *' -d dispatch.earliest_time=-6m -d dispatch.latest_time=now -d alert_type='number of events' -d alert_comparator='greater than' -d alert_threshold=0 -d alert.track=1 -o /dev/null -w '%{http_code}\\n'", hold=5)
    b += cue("Shadow · the attacker tries again", "The same quoted trick, once more on FS01", "atk")
    b += rdp(["cmd /c 'vssadmin del\"\"ete sha\"dows\" /for=C: /oldest /quiet'"])
    b += cue("Shadow · caught", "The shadow's alert lands in Splunk's triggered alerts", "def", status="ALERT")
    b += hunt("| rest /servicesNS/-/-/alerts/fired_alerts splunk_server=local | search title=\"RASD Shadow*\" | table title triggered_alert_count")
    b += hunt_wait("RASD Shadow - T1490")
    return write("c4-shadow", b)


def ch_blindpath():
    b = []
    b += cue("Blindpath · the question", "Can the attacker reach the domain controller without raising one alert?", "def")
    b += cue("Blindpath · the attacker", "From Kali: a route probed toward the crown jewel", "atk")
    b += kali("for p in 88 135 389 445 3268; do nc -vz -w2 192.168.56.200 $p 2>&1 | tail -1; done", hold=6)
    b += cue("Blindpath · RASD", "Every route over the day's export and the asset list — the legs no rule would see", "def")
    b += clear(ANALYST) + analyst("rasd blindpath ~/case/today.jsonl --assets ~/case/assets.csv --html ~/case/blindpath.html | tail -20", hold=10)
    b += cue("Blindpath · the engineering", "RASD's own route map: per-leg sensor coverage, and the fewest fixes that close it", "def")
    b += page("file:///home/analyst/case/blindpath.html", scrolls=6)
    b += cue("Blindpath · proof", "2 routes can still be walked unseen; the plan ends them, tripwires guard the rest", "def", status="BLIND")
    return write("c5-blindpath", b)


def ch_silence():
    b = []
    b += cue("Silence · the question", "A detection stayed quiet. Is that proof nothing happened, or a dead sensor?", "def")
    b += cue("Silence · the attacker", "On FS01: Sysmon stopped, to go dark", "atk")
    b += rdp(["cmd /c 'net stop Sysmon64' 2>&1 | more"])
    b += cue("Silence · RASD", "Attested quiet separated from unattested — the outage read as a blind spot, not safety", "def")
    b += clear(ANALYST) + analyst("rasd silence ~/case/today.jsonl --profile auto --html ~/case/silence.html | tail -18", hold=11)
    b += cue("Silence · the engineering", "The attestation model over every detection-host pair, with the breaks in the record", "def")
    b += page("file:///home/analyst/case/silence.html", scrolls=6)
    b += cue("Silence · proof", "26 pairs attested, 16 quiet without proof — the real outage is flagged", "def", status="BLIND")
    b += rdp(["cmd /c 'net start Sysmon64' 2>&1 | more"])
    return write("c6-silence", b)


def ch_infer():
    b = []
    b += cue("Infer · the question", "Only the late alert fired. What came before it, and what passed unseen?", "def")
    b += cue("Infer · the attacker", "On FS01: the ransomware runs for real — shadow copies gone, files encrypted, a note dropped, a log cleared", "atk")
    b += [
        {"do": "focus", "win": RDP, "where": "body"}, {"do": "wait", "s": 2.2},
        {"do": "focus", "win": RDP, "where": "body"}, {"do": "wait", "s": 1.3},
        {"do": "type", "text": "cd C:\\RASD-camp; .\\run-film.ps1 -Campaign ransomware"},
        {"do": "key", "keys": "Return"}, {"do": "wait", "s": 95},
    ]
    b += cue("Infer · the one alert that fired", "In the SIEM, the late impact alert — the earlier steps stayed quiet", "def")
    b += hunt("index=rasd_alerts earliest=-20m (file_encryption OR ransom_note OR shadow_copy) | table _time detection | sort _time")
    b += cue("Infer · RASD", "Reasoning backward from the alert — the earlier steps it implies, each seen, unseen, or record-broken", "def")
    b += clear(ANALYST) + analyst("rasd infer ~/case/today.jsonl --assets ~/case/assets.csv | head -34", hold=12)
    b += cue("Infer · proof", "Every implied earlier step was seen — the story holds end to end", "def", status="PASS")
    return write("c7-infer", b)


def ch_health():
    b = []
    b += cue("Health · the question", "A feed dies in the night. Does anyone notice before the next attack?", "def")
    b += cue("Health · the attacker", "On FS01: the log forwarder disabled, to blind a feed quietly", "atk")
    b += rdp(["cmd /c 'net stop SplunkForwarder' 2>&1 | more"])
    b += cue("Health · the feed goes dark", "Given a couple of minutes, nothing new arrives from the file server", "def")
    b += wait(150)
    b += clear(ANALYST) + analyst("python3 /opt/rasd/tools/lab/demo/export-window.py --since=-1m --out /home/analyst/case/now.jsonl 2>&1 | tail -2", hold=6)
    b += cue("Health · RASD", "Is every detection still fed? The feeds RASD confirms live, and the ones it cannot vouch for", "def")
    b += clear(ANALYST) + analyst("rasd health /home/analyst/case/now.jsonl --baseline /home/analyst/case/today.jsonl | tail -18", hold=11)
    b += cue("Health · proof", "27 confirmed fed, 13 it cannot confirm — a quiet detection counts as safe only where its feed is proven live", "def")
    b += rdp(["cmd /c 'net start SplunkForwarder' 2>&1 | more"])
    return write("c8-health", b)


def ch_close():
    b = []
    b += cue("Decide · the whole framework", "All eight, once, over the day's logs — one decision per detection", "def")
    b += clear(ANALYST) + analyst("rasd scan ~/case/today.jsonl --assets ~/case/assets.csv | tail -30", hold=14, timeout=1200)
    b += cue("Decide · the loop closes", "A decision becomes an indicator; the SOC acts, and the next run checks it again", "def")
    b += clear(ANALYST) + analyst("rasd gap-analysis | head -24", hold=12)
    return write("c9-close", b)


BOARDS = {
    "about": {
        "kicker": "What RASD is", "title": "Continuous Detection Assurance Framework",
        "name_width": 300, "chars": 78,
        "rows": [
            {"name": "The question", "text": "Does a detection really work, or is it only written down?"},
            {"name": "Foundation", "text": "Each detection as a Sigma rule with its telemetry contract, the attack step that reaches it, and its triage, response and DFIR playbook."},
            {"name": "Assurance", "text": "Everything that tries to break it: tests, mutations, evasion spellings, public attack data, and lab runs read back from a live SIEM."},
            {"name": "Decision", "text": "One record per detection: its verdict, what proves it, the reason for every gap and the next action."},
        ],
        "foot": "Foundation \u2192 Assurance \u2192 Decision",
    },
    "menu": {
        "kicker": "Eight techniques, one framework", "title": "Each answers one question — run one, or run all",
        "name_width": 250, "chars": 80, "size": 30,
        "rows": [
            {"name": "Deceive", "text": "What catches whoever walks where the rules are blind?"},
            {"name": "Evidence", "text": "Did the alert fire when the attack really ran?"},
            {"name": "Certify", "text": "Can this rule be walked around?"},
            {"name": "Shadow", "text": "What closes a gap a rule is proven to have?"},
            {"name": "Blindpath", "text": "Where can an intruder walk with no alert?"},
            {"name": "Silence", "text": "Is this quiet evidence, or a sensor that was not recording?"},
            {"name": "Infer", "text": "An alert fired. What came before it, and what passed unseen?"},
            {"name": "Health", "text": "Is every detection still fed today?"},
        ],
        "foot": "rasd <technique> runs one  \u00b7  rasd scan runs the framework end to end",
    },
    "scenario": {
        "kicker": "The scenario", "title": "A duel at Corvane Financial (simulated)",
        "name_width": 190, "chars": 92, "size": 25,
        "rows": [
            {"name": "The board", "text": "An isolated Azure lab: a domain controller, the file server FS01 (Sysmon + Microsoft Defender), a web server carrying decoys, Kali as the intruder, a Suricata + Zeek sensor, and a Splunk SIEM fed by every host."},
            {"name": "Red", "text": "An attacker who, at each turn, throws a real move built to defeat one detection: a decoy probe, a credential dump, a rule evasion, a quiet route to the domain controller, a stopped sensor, a disabled feed."},
            {"name": "Blue", "text": "The defender, who answers each move with the RASD technique built for that question, shows its engineering, and proves the verdict against the live SIEM."},
            {"name": "The rule", "text": "Nothing is narrated over stored output. Every attack runs for real; every detection is proven, or its gap is found and closed, on screen."},
        ],
    },
    "summary": {
        "kicker": "What each technique did on this intrusion", "title": "Eight questions, answered with evidence",
        "name_width": 240, "chars": 84, "size": 23,
        "rows": [
            {"name": "Deceive", "text": "Listed every decoy with its rule and red test; Kali tripped the canary", "result": "11 decoys, 7 detections, 6 red tests — all aligned; the probe fired the decoy alerts", "tone": "pass"},
            {"name": "Evidence", "text": "Bound each emulated step to the SIEM alert on its own events", "result": "Steps fired on their own events; Microsoft Defender blocked the LSASS dump", "tone": "pass"},
            {"name": "Certify", "text": "Compiled the shadow-copy rule to a 248-state automaton and replayed 10 spellings", "result": "5 fire, 3 gaps (a quoted part inside a command word), 2 exclusions proven quiet", "tone": "found"},
            {"name": "Shadow", "text": "Wrote and shipped the rule that fires only where the base rule is blind", "result": "3 of 3 gaps closed; the evasion repeated and the new alert fired; SPL and KQL agree", "tone": "pass"},
            {"name": "Blindpath", "text": "Walked every route over the day's export and the asset list", "result": "2 routes still walkable unseen, each with the fewest fixes that end it", "tone": "found"},
            {"name": "Silence", "text": "Asked whether each quiet detection was proof or a dead sensor", "result": "26 of 57 pairs attested, 84% of the watched time; the stopped sensor flagged", "tone": "found"},
            {"name": "Infer", "text": "Reasoned backward from the late ransomware alert", "result": "Every implied earlier step was seen — the story holds end to end", "tone": "pass"},
            {"name": "Health", "text": "Checked every detection's feed against the baseline after the forwarder was cut", "result": "27 detections confirmed fed, 13 it cannot yet vouch for — quiet trusted only where the feed is proven live", "tone": "found"},
        ],
        "foot": "Green: proven on this run   \u00b7   Cyan: a gap RASD found and reported, each with the fix it proposes",
    },
}


def main():
    for name, spec in BOARDS.items():
        (HERE / f"{name}.json").write_text(json.dumps(spec, indent=1), encoding="utf-8")
    ch_prep()
    acts = [ch_open(), ch_deceive(), ch_evidence(), ch_certify(), ch_shadow(),
            ch_blindpath(), ch_silence(), ch_infer(), ch_health(), ch_close()]
    sig = "/var/lib/rasd-demo/2026-12-19/rec/signature.mp4"
    film = {"items": [
        {"clip": sig},
        {"board": "about.json", "seconds": 15},
        {"board": "menu.json", "seconds": 18},
        {"board": "scenario.json", "seconds": 26},
    ] + [{"act": a} for a in acts] + [
        {"board": "summary.json", "seconds": 34},
        {"card": "closing", "seconds": 6},
    ]}
    (HERE / "film.json").write_text(json.dumps(film, indent=1), encoding="utf-8")
    print("acts:", ", ".join(acts))
    print("boards:", ", ".join(BOARDS))


if __name__ == "__main__":
    main()

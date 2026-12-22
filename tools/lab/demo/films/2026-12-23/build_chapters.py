"""Author the 2026-12-23 film: one chapter per RASD technique, each a duel.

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


def analyst(cmd, hold=9, timeout=900, must=None):
    s = {"do": "run", "session": "analyst", "cmd": cmd, "win": ANALYST, "hold": hold, "timeout": timeout}
    if must:
        s["must"] = must
    return [s]


def kali(cmd, hold=7, timeout=600, must=None):
    s = {"do": "run", "session": "kali", "cmd": cmd, "win": KALI, "hold": hold, "timeout": timeout}
    if must:
        s["must"] = must
    return [s]


def expect(spl, timeout=60, least=1):
    return [{"do": "expect", "spl": spl, "timeout": timeout, "least": least}]


def shell():
    return [{"do": "rdp_shell"}]


def rdp(lines, settle=1.0, hold=3.5):
    out = [{"do": "focus", "win": RDP, "where": "title"}, {"do": "wait", "s": settle}]
    for ln in lines:
        out += [{"do": "type", "text": ln}, {"do": "key", "keys": "Return"}, {"do": "wait", "s": hold}]
    return out


def sysmon(words, timeout=60, least=1):
    return expect(f"index=sysmon host=FS01 EventCode=1 {words} _time>={{t0}}", timeout, least)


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


def hunt_wait(text, hold=8, timeout=900):
    return [
        {"do": "wait_page", "text": text, "rerun": "[aria-label=\"Search Button\"]", "every": 20,
         "timeout": timeout, "require": True},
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


QUOTED = "cmd /c 'vssadmin del\"\"ete sha\"dows\" /for=C: /oldest /quiet'"
EXPORT = "python3 /opt/rasd/tools/lab/demo/export-window.py"
SHADOW_SPL = "/opt/rasd/queries/shadows/spl/T1490_shadow_copy_deletion.quote_inside_recovery_words.spl"
INBOX = "/var/lib/rasd-demo/inbox"


def campaign(name, extra=""):
    return rdp(["cls", f"cd C:\\RASD-camp; .\\run-film.ps1 -Campaign {name}{extra}"], hold=1.5) + [
        {"do": "wait_file", "dir": INBOX, "glob": f"{name}-*.zip", "timeout": 600}, {"do": "wait", "s": 4}]


def ch_prep():
    b = [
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
        {"do": "focus", "win": RDP, "where": "title"},
        {"do": "wait", "s": 4},
    ]
    return write("c-prep", b + shell())


def ch_open():
    b = []
    b += clear(ANALYST)
    b += cue("RASD · the framework", "Foundation, Assurance, Decision — and how a technique is chosen", "def")
    b += analyst("rasd help", hold=12, must="rasd blindpath")
    b += cue("RASD · one, or all", "A technique runs on its own; rasd scan runs the framework end to end", "def")
    b += clear(ANALYST) + analyst("rasd techniques certify", hold=10, must="RASD-Certify")
    return write("c0-open", b)


def ch_deceive():
    b = []
    b += clear(KALI)
    b += cue("Deceive · the question", "Are the decoys real tripwires, each wired to a rule and a test?", "def")
    b += wait(3)
    b += cue("Deceive · the attacker", "From Kali: a reach for the backup API, then a sweep that knocks on an unknown server", "atk")
    b += kali("curl -s -m5 -o /dev/null -w 'GET /api/v1/backup -> %{http_code}\\n' http://192.168.56.131/api/v1/backup", hold=3, must="-> \\d{3}")
    b += kali("python3 red/run_red.py --lab-confirmed --target http://192.168.56.131 --test decoy_service_probe --out-dir ~/op/recon-$(date +%s)", hold=5)
    b += cue("Deceive · the tripwire fires", "The touch raises its decoy alert in the SIEM", "def")
    b += hunt("index=rasd_alerts earliest=-20m (decoy OR honey) | table _time detection | sort - _time", hold=3)
    b += hunt_wait("decoy_service_interaction", hold=6)
    b += expect("index=rasd_alerts decoy_service_interaction _time>={t0}", 30)
    b += cue("Deceive · RASD", "Every decoy, the rule that reads it, and the red test that proves it", "def")
    b += clear(ANALYST) + analyst("rasd deceive", hold=11, must="agree")
    b += cue("Deceive · proof", "11 decoys, 7 detections, 6 red tests — inventory, rules and tests agree", "def", status="PASS")
    b += wait(4)
    return write("c1-deceive", b)


def ch_evidence():
    b = shell()
    b += cue("Evidence · the question", "When the attack really ran, did the detections fire on its own events, and did the EDR answer?", "def")
    b += wait(3)
    b += cue("Evidence · the attacker", "On FS01: the intrusion chain — encoded PowerShell, persistence, a reach for LSASS, files staged", "atk")
    b += campaign("apt", " -IncludeCredentialAccess")
    b += cue("Evidence · the EDR answers", "Microsoft Defender's own block of the LSASS dump, on the host", "def")
    b += rdp(["cls", "Get-MpThreatDetection | Sort-Object InitialDetectionTime | Select-Object -Last 2 InitialDetectionTime, ThreatID, @{n='Blocked';e={$_.Resources}} | Format-List"], hold=4)
    b += expect("index=defender host=FS01 (EventCode=1116 OR EventCode=1117) _time>={t0}", 120)
    b += cue("Evidence · in the SIEM", "The same Defender detections, forwarded into Splunk", "def")
    b += hunt("index=defender (EventCode=1116 OR EventCode=1117) earliest=-10m | table _time host EventCode | sort - _time", hold=3)
    b += hunt_wait("1116", hold=6)
    b += cue("Evidence · the run comes back", "The run's own record of what it did, and the wait for every alert it should raise", "def")
    b += clear(ANALYST)
    b += analyst("rm -rf ~/case/live; mkdir -p ~/case/live; unzip -oq $(ls -t " + INBOX + "/apt-*.zip | head -1) -d ~/case/live 2>/dev/null; ls ~/case/live", hold=2, must="emulation-results.json")
    b += analyst("python3 /opt/rasd/red/lab/splunk_lab.py wait --url \"$SPLUNK_URL\" --results ~/case/live/emulation-results.json", hold=5, timeout=1500)
    b += cue("Evidence · the alerts", "The alerts raised on this run, in the SIEM", "def")
    b += hunt("index=rasd_alerts earliest=-15m | table _time detection | sort - _time", hold=3)
    b += hunt_wait("archive_staged", hold=6)
    b += expect("index=rasd_alerts schtasks _time>={t0}", 30) + expect("index=rasd_alerts archive_staged _time>={t0}", 30)
    b += cue("Evidence · RASD", "Each step of this run bound to the alert on its own events, by host, time and marker", "def")
    b += clear(ANALYST)
    b += analyst("python3 /opt/rasd/red/lab/splunk_lab.py export --url \"$SPLUNK_URL\" --results ~/case/live/emulation-results.json --out ~/case/live/siem-alerts.csv", hold=2)
    b += clear(ANALYST) + analyst("rasd evidence --run ~/case/live --siem-alerts ~/case/live/siem-alerts.csv --dry-run", hold=13, must="FIRED .*(\\n.*)?SIEM alert after")
    b += cue("Evidence · proof", "The steps that ran raised their alerts on their own events; the one Defender stopped is named, not hidden", "def", status="PASS")
    b += wait(4)
    return write("c2-evidence", b)


def ch_certify():
    b = shell()
    b += cue("Certify · the question", "A rule is written to catch shadow-copy deletion. Can an intruder walk around it?", "def")
    b += wait(3)
    b += cue("Certify · the attacker", "On FS01: three real spellings of the same destructive action, thrown at the rule in turn", "atk")
    b += rdp(["cls", "vssadmin create shadow /for=C:"], hold=6)
    b += rdp(["vssadmin delete shadows /all /quiet", "wmic shadowcopy delete /nointeractive"], hold=4)
    b += sysmon("vssadmin \"/all /quiet\"") + sysmon("shadowcopy nointeractive")
    b += shell()
    b += rdp([QUOTED], hold=4)
    b += sysmon("vssadmin \"/oldest /quiet\"")
    b += cue("Certify · in the telemetry", "Sysmon caught every attempt — but does the one rule match them all?", "def")
    b += hunt("index=sysmon host=FS01 earliest=-5m EventCode=1 (Image=*vssadmin.exe OR Image=*WMIC.exe) | table _time CommandLine | sort _time", hold=3)
    b += hunt_wait("/oldest /quiet", hold=7)
    b += cue("Certify · RASD", "The rule compiled to an automaton, then every documented spelling replayed through it", "def")
    b += clear(ANALYST) + analyst("rasd certify --filter T1490_shadow_copy_deletion", hold=13, must="slips? past|gap")
    b += cue("Certify · the engineering", "12 atoms, 248 states, 28 classes — which spellings fire, which slip past", "def")
    b += clear(ANALYST) + analyst("rasd certify --filter T1490_shadow_copy_deletion --json 2>/dev/null | python3 -m json.tool | sed -n 1,30p", hold=9)
    b += cue("Certify · the verdict", "5 spellings fire, 3 slip past (a quoted part inside a command word), 2 exclusions stay quiet", "def", status="BLIND")
    b += wait(4)
    return write("c3-certify", b)


def ch_shadow():
    b = shell()
    b += cue("Shadow · the question", "The evasion defeats the base rule. Can RASD still catch it?", "def")
    b += wait(3)
    b += cue("Shadow · the attacker", "On FS01: a shadow copy removed with the command words broken by quotes", "atk")
    b += rdp(["cls", "vssadmin create shadow /for=C:"], hold=6)
    b += rdp([QUOTED], hold=4)
    b += sysmon("vssadmin \"/oldest /quiet\"")
    b += cue("Shadow · the base rule is blind", "Sysmon recorded it, but the words the base rule looks for are broken", "def")
    b += hunt("index=sysmon host=FS01 earliest=-2m EventCode=1 Image=*vssadmin.exe | eval words=if(like(lower(CommandLine),\"%delete%shadows%\"),\"delete shadows\",\"broken or absent\") | table _time CommandLine words", hold=3)
    b += hunt_wait("/oldest /quiet", hold=7)
    b += cue("Shadow · RASD", "A second rule that fires only where the base is proven blind — 358 states, SPL and KQL agree", "def")
    b += clear(ANALYST) + analyst("rasd shadow --filter T1490_shadow_copy_deletion -v | tail -16", hold=11, must="3 closed, 0 open")
    b += clear(ANALYST) + analyst(f"head -c 700 {SHADOW_SPL}; echo", hold=6)
    b += cue("Shadow · deployed", "The shadow's SPL goes into Splunk as a scheduled alert — 201, created", "def")
    b += clear(ANALYST) + analyst(f"curl -sk -u admin:$SPLUNK_PASSWORD $SPLUNK_URL/servicesNS/admin/search/saved/searches -d name='RASD Shadow - T1490 quoted recovery words' --data-urlencode search@{SHADOW_SPL} -d is_scheduled=1 -d cron_schedule='*/5 * * * *' -d dispatch.earliest_time=-6m -d dispatch.latest_time=now -d alert_type='number of events' -d alert_comparator='greater than' -d alert_threshold=0 -d alert.track=1 -o /dev/null -w '%{{http_code}}\\n'", hold=5, must="^201\\s*$|\\n201")
    b += shell()
    b += cue("Shadow · the attacker tries again", "The same quoted trick, once more on FS01", "atk")
    b += rdp(["cls", "vssadmin create shadow /for=C:"], hold=6)
    b += rdp([QUOTED], hold=4)
    b += sysmon("vssadmin \"/oldest /quiet\"", least=2)
    b += cue("Shadow · caught", "The shadow's alert lands in Splunk's triggered alerts", "def", status="ALERT")
    b += hunt("| rest /servicesNS/-/-/alerts/fired_alerts/- splunk_server=local | search savedsearch_name=\"RASD Shadow*\" | where trigger_time>relative_time(now(),\"-9m\") | eval fired=strftime(trigger_time,\"%H:%M:%S\") | table savedsearch_name fired", hold=3)
    b += hunt_wait("RASD Shadow - T1490", hold=8)
    b += expect("| rest /servicesNS/-/-/alerts/fired_alerts/- splunk_server=local | search savedsearch_name=\"RASD Shadow*\" | where trigger_time>={t0}", 60)
    return write("c4-shadow", b)


def ch_blindpath():
    b = clear(KALI)
    b += cue("Blindpath · the question", "Can the attacker reach the domain controller without raising one alert?", "def")
    b += wait(3)
    b += cue("Blindpath · the attacker", "From Kali: the domain controller's own services, tried one by one", "atk")
    b += kali("for p in 88 135 389 445 3268; do nc -vz -w3 192.168.56.129 $p 2>&1 | tail -1; done", hold=5, must="succeeded|open")
    b += cue("Blindpath · RASD", "Every route over this session's logs and the asset list — the legs no rule would see", "def")
    b += clear(ANALYST) + analyst(f"{EXPORT} --since=-75m --out ~/case/today.jsonl", hold=3, must="records written")
    b += analyst("rasd blindpath ~/case/today.jsonl --assets ~/case/assets.csv --html ~/case/blindpath.html | tail -20", hold=11)
    b += cue("Blindpath · the engineering", "RASD's own route map: per-leg sensor coverage, and the fewest fixes that close it", "def")
    b += page("file:///home/analyst/case/blindpath.html", scrolls=5)
    b += cue("Blindpath · proof", "The routes still open are listed with the fewest fixes that end them; tripwires guard the rest", "def", status="BLIND")
    b += wait(4)
    return write("c5-blindpath", b)


def ch_silence():
    b = shell()
    b += cue("Silence · the question", "A detection stayed quiet. Is that proof nothing happened, or a dead sensor?", "def")
    b += wait(3)
    b += cue("Silence · the attacker", "On FS01: Sysmon's own log switched off, to go dark", "atk")
    b += rdp(["cls", "wevtutil sl Microsoft-Windows-Sysmon/Operational /e:false", "wevtutil gl Microsoft-Windows-Sysmon/Operational | Select-Object -First 3"], hold=5)
    b += wait(1080)
    b += rdp(["wevtutil sl Microsoft-Windows-Sysmon/Operational /e:true", "cmd /c echo recording again"], hold=6)
    b += sysmon("\"recording again\"", 180)
    b += cue("Silence · RASD", "The logs around the outage: quiet that is proven, kept apart from quiet that is not", "def")
    b += clear(ANALYST) + analyst(f"{EXPORT} --since=-50m --out ~/case/quiet.jsonl", hold=3, must="records written")
    b += analyst("rasd silence ~/case/quiet.jsonl --profile auto --html ~/case/silence.html > ~/case/silence.txt; sed -n '/Breaks in the record/,$p' ~/case/silence.txt | cut -c1-180 | tail -28", hold=13, must="[1-9]\\d* breaks? in the record")
    b += cue("Silence · the engineering", "The attestation model over every detection-host pair, with the breaks in the record", "def")
    b += page("file:///home/analyst/case/silence.html", scrolls=5)
    b += cue("Silence · proof", "Where the sensor was down, a quiet detection is not counted as proof", "def", status="BLIND")
    b += wait(4)
    return write("c6-silence", b)


def ch_infer():
    b = shell()
    b += cue("Infer · the question", "A late alert fires. What came before it, and what passed unseen?", "def")
    b += wait(3)
    b += cue("Infer · the attacker", "On FS01: the ransomware runs — shadow copy gone, files encrypted, notes dropped, a log cleared", "atk")
    b += campaign("ransomware")
    b += cue("Infer · the impact alert", "In the SIEM: files encrypted, notes dropped", "def")
    b += hunt("index=rasd_alerts earliest=-20m | table _time detection | sort - _time", hold=3)
    b += hunt_wait("file_encryption", hold=7)
    b += expect("index=rasd_alerts file_encryption _time>={t0}", 30)
    b += cue("Infer · RASD", "Reasoning backward from each alert — the earlier steps it implies, and whether they were seen", "def")
    b += clear(ANALYST) + analyst(f"{EXPORT} --since=-25m --out ~/case/impact.jsonl", hold=3, must="records written")
    b += clear(ANALYST) + analyst("rasd infer ~/case/impact.jsonl --assets ~/case/assets.csv | tail -32", hold=13)
    b += cue("Infer · proof", "Every step the alerts imply is named, with what the record says of it", "def", status="PASS")
    b += wait(4)
    return write("c7-infer", b)


def ch_health():
    b = shell()
    b += cue("Health · the question", "A feed dies in the night. Does anyone notice before the next attack?", "def")
    b += wait(3)
    b += cue("Health · what healthy looks like", "The last half hour out of the SIEM, kept as the baseline while every feed is up", "def")
    b += clear(ANALYST) + analyst(f"{EXPORT} --since=-30m --out ~/case/healthy.jsonl", hold=5, must="records written")
    b += cue("Health · the attacker", "On FS01: the log forwarder stopped, to blind the SIEM quietly", "atk")
    b += rdp(["cls", "Stop-Service SplunkForwarder -Force; Get-Service SplunkForwarder"], hold=8)
    b += cue("Health · the feed goes dark", "Nothing new arrives from the file server; the other hosts keep reporting", "def")
    b += wait(150)
    b += hunt("| tstats latest(_time) as last where index=sysmon earliest=-30m by host | eval seconds_ago=round(now()-last) | convert ctime(last) | table host last seconds_ago", hold=8)
    b += hunt_wait("FS01", hold=3)
    b += cue("Health · RASD", "Is every detection still fed? The last two minutes, held against that baseline", "def")
    b += clear(ANALYST) + analyst(f"{EXPORT} --since=-2m --out ~/case/now.jsonl", hold=3, must="records written")
    b += clear(ANALYST)
    b += analyst("rasd health ~/case/now.jsonl --baseline ~/case/healthy.jsonl > ~/case/health.txt; grep -A1 -E 'BLIND|DEGRADED' ~/case/health.txt | cut -c1-128 | sed -n 1,26p; tail -2 ~/case/health.txt", hold=13, must="[1-9]\\d* blind")
    b += cue("Health · proof", "One stopped service, and RASD names every detection it left blind or half fed", "def", status="BLIND")
    b += wait(4)
    b += rdp(["Start-Service SplunkForwarder; Get-Service SplunkForwarder"], hold=8)
    return write("c8-health", b)


def ch_close():
    b = clear(ANALYST)
    b += cue("Decide · the whole framework", "All eight, once, over the session's logs — one decision per detection", "def")
    b += analyst("rasd scan ~/case/today.jsonl --assets ~/case/assets.csv | tail -30", hold=14, timeout=1200, must="deploy")
    b += cue("Decide · what is still open", "The gaps, ranked: what to fix next, and why", "def")
    b += clear(ANALYST) + analyst("rasd gap-analysis | sed -n 1,24p", hold=12)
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
            {"name": "The rule", "text": "Every attack runs live on these machines and is read back from the SIEM before the chapter goes on; each detection is proven, or its gap is shown."},
        ],
    },
    "summary": {
        "kicker": "What each technique did on this intrusion", "title": "Eight questions, answered with evidence",
        "name_width": 240, "chars": 84, "size": 23,
        "rows": [
            {"name": "Deceive", "text": "Kali knocked on a decoy server; its alert reached the SIEM", "result": "11 decoys, 7 detections, 6 red tests: inventory, rules and tests agree", "tone": "pass"},
            {"name": "Evidence", "text": "Bound each step of the intrusion to the alert raised on its own events", "result": "4 steps raised their alerts, about 9 minutes after each; Microsoft Defender blocked the LSASS dump", "tone": "pass"},
            {"name": "Certify", "text": "Compiled the shadow-copy rule to a 248-state automaton and replayed 10 spellings", "result": "5 fire, 3 slip past (a quoted part inside a command word), 2 exclusions stay quiet", "tone": "found"},
            {"name": "Shadow", "text": "Wrote and deployed the rule that fires only where the base rule is blind", "result": "3 of 3 gaps closed; the same evasion, repeated, raised the new alert", "tone": "pass"},
            {"name": "Blindpath", "text": "Walked every route over the session's logs and the asset list", "result": "1 route can still be walked unseen, listed with the fewest fixes that end it", "tone": "found"},
            {"name": "Silence", "text": "Asked whether each quiet detection was proof or a dead sensor", "result": "The 18-minute Sysmon outage on FS01 named, start and end; 22 quiet pairs not taken as proof", "tone": "found"},
            {"name": "Infer", "text": "Reasoned backward from the ransomware alerts", "result": "The one earlier step they imply was seen on the same host", "tone": "pass"},
            {"name": "Health", "text": "Held two minutes of logs against a healthy half hour after the forwarder stopped", "result": "The silent server named; 2 detections blind, 16 degraded, each listed", "tone": "found"},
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

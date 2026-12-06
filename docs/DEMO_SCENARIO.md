# RASD — the comprehensive demo: one intrusion, one library, proven end to end

This is the shooting script for a single, unbroken demonstration of RASD. It is deliberately **one story**:
one intrusion in the isolated lab, one detection library, carried from Foundation to Assurance to Decision.
The attack is only the setting; the subject on screen is always RASD answering **"does this detection work,
and where is it blind?"** — the Continuous Detection Assurance Framework validating detection effectiveness
with evidence.

## Production notes
- Black background. No colours or fonts that resemble a chat assistant. Heavy, solid, corporate.
- Everything shown is real: a real Kali-vs-Windows run in the lab, real Splunk alerts, real navigation in
  RASD's own pages. Nothing is narration over stored output.
- Commands are typed like a person types: pauses, a cleared screen, a shortcut, an occasional correction.
- The signature opening (palm-and-swords banner, the knight on the loading track) plays once. The @ZiyadSOC
  credit appears once, at the end, not on every page.
- No inflated claims. Where a thing is not proven, the film says so — that honesty is the product.
- One through-line, no detours: if a scene does not move the intrusion forward or prove a detection, cut it.

## The range
One isolated lab: Kali (the attacker), a Windows domain (`lab-dc01`, `lab-fs01`), a Linux host carrying
Sysmon-for-Linux and a forwarder, and one SIEM (`lab-splunk`). A real Microsoft Log Analytics workspace
stands in for the cross-SIEM scene. Nothing leaves the range.

---

## Act I — Foundation (what a detection is made of)

**Scene 1 — the question.** Open on `rasd decision` — the front page, one record per detection: its verdict,
what proves it, the reason for every gap, the next action. Say the thesis once: most teams can list their
rules; almost none can show, with evidence, that each one fires on the attack and stays quiet on the twin,
and name exactly where it is blind. That is what the rest of the film does.

**Scene 2 — what each detection carries.** Open one detection record: its Sigma rule, its telemetry contract
(the exact events it needs), the offensive step that reaches it, its triage and response. Point out that the
evidence is bound to a fingerprint of the Sysmon config, the audit policy and the Splunk app version — change
the configuration and the evidence drops, not just the clock.

---

## Act II — the intrusion (Kali → Windows/AD → Linux), every step a real detection

One continuous attack. Each step fires a real alert on `lab-splunk`; the camera stays on the attack and the
alert, not on a tour of unrelated rules.

**Scene 3 — the crackable decoy, cracked for real (2.1).** From Kali's foothold, request a service ticket for
the decoy `svc_intranet_app` the way any Kerberoasting tool does. On the SIEM, the honey-SPN rule and the RC4
roasting rule fire. Extract the ticket, crack it with hashcat — **23.7 s** in the lab — and recover the
password. Present it once: the domain controller answers that it is right and refuses the logon by the decoy's
closed hours (4776, 0xC000006F, no session), and the crackable-decoy rule fires. Two catches stand on either
side of the one step the defender cannot see — the offline crack — and the film names that window for what it
is: seconds, because the decoy is weak on purpose.

**Scene 4 — tripwires that hold nothing (2.3–2.10).** The attacker, now moving, touches the deception layer:
a decoy share, a decoy directory object, a honey credential in the vault. Each writes its own real event and
its draft fires. Show the lure account that looks privileged and grants nothing (2.7), and the weekly rotation
that keeps the decoys from being fingerprinted (2.3). The decoy's value is that the attacker cannot tell it
from the real estate until it is too late.

**Scene 5 — credentials and persistence.** LSASS access (T1003.001) and a honey-account logon fire. The
attacker sets a run-key / scheduled-task persistence and then tries to cover the tracks: the Security log is
cleared (1102), and the Sysmon minifilter driver is unloaded — the service keeps running and sees nothing.
Hold on that last move; it returns in Act III.

**Scene 6 — across the operating systems.** The attacker pivots to the Linux host. Sysmon-for-Linux and the
forwarder carry its telemetry to the same index; a suspicious shell execution (T1059.004) fires, then cron
persistence (T1053.003), then a probe of the decoy service (T1046). One attacker, two operating systems, one
detection library — the automation between them is the point.

---

## Act III — Assurance (everything that tests the library)

Now the film turns from the attack to the proof. Same library, same run.

**Scene 7 — the engine against the SIEM, twice.** `rasd livediff`: the engine's verdict on every sample,
mutation, fuzzer variant and certificate witness — **17,519 events** — against the live Splunk's own answer.
Zero divergent. Then the same corpus against a real Microsoft Log Analytics workspace through the generated
KQL: **17,519 events, zero divergent**. The rule that is proven in code behaves identically on two real SIEMs.

**Scene 8 — exact to the character.** `rasd certify` and the regex-dialect parity: each rule as automata over
every character, a firing event and its nearest quiet event built and replayed; the PCRE/RE2/KQL differences
(case folding, `$` before CRLF, ASCII classes) found and closed. The claim is not "it looks right" — it is
"it is exactly this, and here is the shortest event that proves it."

**Scene 9 — is anything dead or blind right now.** `rasd health` / the canary liveness check: a synthetic
event walks the whole pipeline for every source and host; every detection replays its own witness in an
isolated index. Break one on purpose — it is caught within the hour and restored. A detection can be alive in
code and dead in production; this is the difference.

**Scene 10 — the silence that is really a blind spot (7.3).** Return to Scene 5's driver unload. `rasd silence`
reads the export: the Sysmon channel went quiet for the cut even though its record numbers run unbroken, and
because the host kept writing on its other channels throughout, RASD breaks the run and names the blind window
— it does not accept "the numbers are whole" as proof the sensor was recording. An idle host, quiet
everywhere, is not flagged. Absence is only evidence when something proves the sensor was awake.

**Scene 11 — the routes no one would see (3.x).** `rasd blindpath`: from each origin to each target, the legs
an attacker can walk with no alert, each proven by a witness the engine replays or by a sensor the export does
not hold, and the fewest changes that close them. Then `rasd shadow`: for a known gap, a second rule composed
to fire only where the first is blind — proven to close the gap and stay quiet on the first rule's exclusions.

**Scene 12 — from an alert, the steps before it (5.x).** `rasd infer`: take one of the alerts this run
produced and show the steps the route puts before it; each step that raised no alert is answered — a break in
the record, a dark sensor, a way past the rules and whether its shadow fires, or "no way known." This is how
an analyst reads a single alert as a storyline, not a dot.

---

## Act IV — Decision (one record, one verdict, offline-verifiable)

**Scene 13 — the score and the gaps.** Back to `rasd decision`: the model's score against this run, the
coverage, what is proven versus blind, and for every gap the reason and the next action — including the parts
this lab cannot prove (no cloud trail, no Elastic cluster), stated plainly, not hidden.

**Scene 14 — anyone can re-check it.** `rasd verify` on the signed evidence bundle: the whole judgement
recomputed on a clean machine, printing the hash of its own conclusion. The evidence is not a screenshot to be
trusted; it is a package to be re-run.

**Close.** The three words on black: **Foundation → Assurance → Decision.** Then, once: *By @ZiyadSOC.*

---

## The one line for the description
RASD — Continuous Detection Assurance Framework. It takes a detection library and one real intrusion and
shows, with evidence anyone can re-verify, that every detection fires on the attack, stays quiet on the twin,
and — where it is blind — says so.

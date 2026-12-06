# RASD — the comprehensive demo: one intrusion, proven step by step

This is the shooting script. It is **one story told once**: a single attacker breaks into the lab, and RASD
accounts for every move — which detection caught it, where it was blind, and what the evidence is. The attack
is only the thread; the subject on screen is always RASD, the Continuous Detection Assurance Framework,
answering **"does this detection work, and where is it blind?"**

The film has one spine: **first we commit the whole intrusion (Act II), then we make RASD account for every
step of it (Act III), then we decide (Act IV).** Nothing appears that does not belong to that one intrusion.

## Production notes
- Black background; heavy, solid, corporate; no colours or fonts that resemble a chat assistant.
- Everything is real: one Kali-vs-Windows-and-Linux run in the lab, real Splunk alerts, real navigation in
  RASD's own pages. Never narration over stored output.
- Commands are typed like a person types — pauses, a cleared screen, a shortcut, the odd correction.
- The signature opening (palm-and-swords banner, the knight on the loading track) plays once; the @ZiyadSOC
  credit appears once, at the very end.
- Where something is not proven, the film says so. That honesty is the product. No inflated claims.

## The cast (one range, shown once)
- **Attacker:** Kali.
- **Victim:** a Windows domain — `lab-dc01` (DC), `lab-fs01` (member server) — and one Linux host.
- **The library under test:** RASD's detections, on one SIEM, `lab-splunk`. A real Microsoft Log Analytics
  workspace appears once, for the cross-SIEM proof.
- Nothing leaves the range.

---

## Act I — the question (Foundation)

**Scene 1.** Open on `rasd decision`. One record per detection: its verdict, what proves it, the reason for
every gap, the next action. Say the thesis once, plainly: most teams can list their rules; almost none can
show, with evidence, that each rule fires on the attack, stays quiet on the harmless twin, and name exactly
where it is blind. *That gap is what this film closes.*

**Scene 2.** Open one record. Show the four things a detection is made of: its rule, its telemetry contract
(the exact events it needs), the offensive step that reaches it, its triage and response. Note once that the
evidence is bound to a fingerprint of the Sysmon config, the audit policy and the Splunk app version — change
the setup and the evidence drops, not just the clock. **Now we go and earn that evidence.**

---

## Act II — the intrusion, committed in full (one continuous session)

One attacker, one unbroken session, a running clock. Each step writes a real event and fires a real alert on
`lab-splunk`. We commit the whole chain first; we prove it in Act III. The camera stays on the attacker's
screen and the alert that answers it — nothing else.

- **Step A — the roast.** From the foothold, request a service ticket for the decoy service account the way
  any Kerberoasting tool does. On the SIEM, the honey-SPN rule and the RC4-roasting rule fire.
- **Step B — the crack.** Take the ticket offline to Kali and crack it with hashcat. It falls in seconds,
  because the decoy's password is weak on purpose. Keep the recovered password; it is the thread into Step C.
- **Step C — the trap closes.** Present that password once. The domain controller answers that it is *right*
  and refuses the logon by the decoy's closed hours — no session is ever created — and the crackable-decoy
  rule fires. Two catches now stand on either side of the one move no defender can see: the offline crack.
- **Step D — the other tripwires.** Still moving, the attacker brushes the rest of the deception: a decoy
  share, a decoy directory object, a honey credential in the vault. Each writes its own event; each draft
  fires. Show the lure that looks privileged and grants nothing.
- **Step E — credentials.** LSASS access, and a honey-account logon. The alerts stack up.
- **Step F — cover the tracks.** Set a run-key / scheduled-task persistence, clear the Security log, and
  unload the Sysmon driver so the sensor — still "running" — goes blind. Mark this moment; it returns in
  Act III as the hardest thing to prove.
- **Step G — across the OS boundary.** Pivot to the Linux host. Its Sysmon-for-Linux and forwarder carry
  telemetry into the same index; a suspicious shell execution fires, then cron persistence, then a probe of
  the decoy service. One attacker, two operating systems, **one library.**

The whole intrusion is now on the table. Cut to black, then: *now make RASD account for all of it.*

---

## Act III — RASD accounts for every step (Assurance)

Same run, same library. Each scene names the step from Act II it is answering, so the two halves lock
together.

- **Scene 3 — the verdict is the same on a real SIEM, twice (answers A–G).** `rasd livediff`: the engine's
  verdict on every sample, mutation, fuzzer variant and certificate witness — **17,519 events** — against the
  live Splunk's own answer. Zero divergent. Then the same corpus through the generated KQL against a real
  Microsoft Log Analytics workspace: **17,519 events, zero divergent.** What is proven in code behaves
  identically on two real SIEMs.
- **Scene 4 — exact to the character (answers A, E).** `rasd certify` and the regex-dialect parity: each rule
  as automata over every character, a firing event and its nearest quiet event built and replayed; the
  PCRE/RE2/KQL differences found and closed. Not "it looks right" — "it is exactly this, and here is the
  shortest event that proves it."
- **Scene 5 — is any of this dead right now (answers all).** `rasd health` / the canary liveness check: a
  synthetic event walks the whole pipeline for every source and host; every detection replays its own witness
  in an isolated index. Break one on purpose — it is caught within the hour and restored. Alive in code is not
  alive in production; this is the difference.
- **Scene 6 — the silence that was really a blind spot (answers F).** Back to the driver unload. `rasd
  silence` reads the export: the Sysmon channel went quiet across the cut even though its record numbers run
  unbroken, and because the host kept writing on its *other* channels throughout, RASD breaks the run and
  names the blind window — it refuses "the numbers are whole" as proof the sensor was recording. An idle host,
  quiet everywhere, is not flagged. Absence is evidence only when something proves the sensor was awake.
- **Scene 7 — the routes no one would have seen (answers D, F, G).** `rasd blindpath`: from each origin to
  each target, the legs an attacker can walk with no alert, each proven by a witness the engine replays or by
  a sensor the export does not hold, and the fewest changes that close them. Then `rasd shadow`: for one of
  those gaps, a second rule composed to fire *only* where the first is blind — proven to close the gap and
  stay quiet on the first rule's exclusions.
- **Scene 8 — from one alert, the whole story (answers C, E).** `rasd infer`: take one alert this run produced
  and show the steps the route puts before it; each step that raised no alert is answered — a break in the
  record, a dark sensor, a way past the rules and whether its shadow fires, or "no way known." This is how an
  analyst reads a single alert as a storyline instead of a dot.

---

## Act IV — the decision (one record, re-verifiable)

**Scene 9.** Back to `rasd decision`: the model's score against this run, the coverage, what is proven versus
blind, and for every gap the reason and the next action — including the parts this lab cannot prove (no cloud
trail, no Elastic cluster), stated plainly, not hidden.

**Scene 10.** `rasd verify` on the signed evidence bundle: the whole judgement recomputed on a clean machine,
printing the hash of its own conclusion. The evidence is not a screenshot to be trusted; it is a package to be
re-run.

**Close.** On black: **Foundation → Assurance → Decision.** Then, once: *By @ZiyadSOC.*

---

## The one line for the description
RASD — Continuous Detection Assurance Framework. It takes a detection library and one real intrusion and
shows, with evidence anyone can re-verify, that every detection fires on the attack, stays quiet on the twin,
and — where it is blind — says so.

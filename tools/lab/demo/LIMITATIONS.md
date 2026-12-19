# RASD live demonstration — technical limitations and honest gaps

The point of the film is to prove capabilities with reproducible evidence, so where a capability could
not be exercised, or an environment constraint shaped how it was filmed, it is named here rather than
hidden. Every claim in the film is backed by the capability matrix and the incident evidence; nothing
is reused from an earlier run without being reproduced and verified in this one.

## Recording constraints

- **Headless Windows, no Windows UI is filmed.** lab-dc01 and lab-fs01 have no desktop session, Bastion
  or RDP in this lab. Their steps run through RASD's committed runner over the Azure VM agent; the film
  shows the **genuine remote-execution evidence** — the invocation, the host name, the UTC timestamps,
  the events written and the resulting Splunk alerts — and never a re-created Windows screen. The
  attacker console that *is* filmed (lab-kali) is a real Linux terminal.
- The Microsoft Defender portal is not captured (no interactive browser session to that tenant); where
  Defender acted (see below) it is shown through the host's own result and the SIEM.

## Capabilities not fully exercised in this environment

- **LSASS credential access (T1003.001).** Microsoft Defender on lab-fs01 blocked the LSASS-dump
  emulation at execution (AMSI: "this script contains malicious content and has been blocked"). That is
  a real defensive outcome, not a RASD failure: the step produced no dump, so the detection has no event
  to fire on in this run. The rule itself remains proven against samples (`rasd test`, `rasd prove`).
- **Credential-gated AD steps.** The volume Kerberoast, password-spray and WinRM-lateral steps need a
  lab SPN list, a user list and a WinRM target respectively; run without them they skip by design. The
  single-SPN RC4 Kerberoast of the decoy **did** run and fire.
- **document_beacon decoy class** needs a web-access-log pipeline into Splunk; **cloud_token** needs a
  cloud trail (no cloud control plane in this lab). Both are marked `planned` in `docs/DECEPTION.md` and
  are shown as such, not as working.
- **Elastic as a third differential backend.** `rasd livediff` (Splunk) and `rasd kqllive` (Microsoft
  Log Analytics) run against two real SIEMs; there is no Elasticsearch cluster in the lab, so the Elastic
  backend is generated and unit-proven but not live-validated here.
- **90-day health ledger.** The liveness ledger accrues real history only while lab-splunk is running on
  its hourly schedule; a full 90-day window cannot be produced inside one session, so the ledger is shown
  with its real (short) history and that horizon is stated.

## What this does not limit

Detection engineering, Sigma support, correlation, ATT&CK mapping, SPL/KQL generation, threat hunting,
security validation, mutation testing, evasion resilience, dataset replay, certification, SIEM
integration on two live SIEMs, health/liveness, silence (blind-spot proof), blindpath, trace, infer,
evidence validation and reporting are all exercised live against this run's data, each with a checked
outcome in the capability matrix.

## Found later by the quality gate (19 December 2026)

`qa.py` measures each caption with the brand's own font. Four captions of the 6 December films that
carry a status chip run into the chip (its box starts at x=1560): Act I's execution caption ends at
x=1575, two of Act III's at x=1553 and x=1577, and Act III's blind-route caption at x=1619, over the
chip's left edge. The films stay as delivered; `films/2026-12-06.json` keeps their captions as they
were. A film cut after that date passes the gate before it is delivered.

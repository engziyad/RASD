# Review of the 70 improvements (5 December 2026)

What each group stands on after the lab runs, and what is still not shown. Written from the evidence in the repository and on the lab storage, not from the intent of the work.

| Group | State | Proven against the real thing | Still not shown |
|---|---|---|---|
| 1 Evidence | 10 of 10 | latency over 30 runs, sensor disabled, benign twins, evasion board (12 of 13 shadows fired), forwarder stopped | the 90-day number of 6.10 needs the check scheduled hourly |
| 2 Decoys | 10 of 10 | real hashcat crack of the decoy ticket in 23.7 s (request 4769 → roast alert in ~9.5 min → cracked → used → crackable-decoy alert), rotation, carriers walked live (alert in 6 min 44 s), no-rights check on the live directory, three of the five planned classes against real events | document beacon and cloud key not run (no web index, no cloud) |
| 3 Blindpath | 10 of 10 | all six witnesses replayed on the deployed searches, assets from AD and Splunk, model scored (61% lower bound, held down by six witnesses) | more witnesses would raise the model score |
| 4 Shadow | 10 of 10 | shadows fired live | the one LSASS step Defender blocks |
| 5 Infer | 10 of 10 | calibration tool, tested | no real analyst verdicts yet, so shipped weights are defaults |
| 6 Health | 10 of 10 | canaries on the Windows hosts, every detection alive on Splunk, a broken search caught | Linux process and syslog canaries alive and T1059.004 alert fired from a Kali run; Linux cron and decoy steps not run; ledger needs time |
| 7 Silence and gates | 10 of 10 | 17519 witnesses equal on Splunk 10.6.2.5, 109 regex patterns found and fixed 523 divergences, a real Sysmon cut seen | KQL and Elastic untested (no workspace); the audit-policy cut needs a workload writing 4663 |

Corrections the live runs forced, each now in the code: the verifier accepted a token from the wrong channel; the Application channel was not collected; Silence read the wrong field; `fltmc load` could leave a host blind; the regex model differed from PCRE in five ways; two decoy draft rules would never have fired.

Wired and documented in this pass: `livediff`, `liveness`, `silencelive`, `assets`, `modelscore` and `draftlive` are now `rasd` commands and appear in the command list.

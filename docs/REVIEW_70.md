# Review of the 70 improvements (5 December 2026, revised 6 December)

What each group stands on after the lab runs, and what is still not shown. Written from the evidence in the repository and on the lab storage, not from the intent of the work.

| Group | State | Proven against the real thing | Still not shown |
|---|---|---|---|
| 1 Evidence | 10 of 10 | latency over 30 runs, sensor disabled, benign twins, evasion board (12 of 13 shadows fired), forwarder stopped | the 90-day number of 6.10 needs the check scheduled hourly |
| 2 Decoys | 10 of 10 | real hashcat crack of the decoy ticket in 23.7 s (request 4769 → roast alert in ~9.5 min → cracked → used → crackable-decoy alert), rotation, carriers walked live (alert in 6 min 44 s), no-rights check on the live directory, three of the five planned classes against real events, and the document beacon built and proven end to end (document opened on FS01 18:50:01, beacon logged 18:50:26, alert 19:00:07) | the cloud key: it needs a live cloud credential created and presented, which waits for the owner's go-ahead, and RASD maps no cloud audit log; a Word (.docx) beacon is not claimed (no Office in the lab) |
| 3 Blindpath | 10 of 10 | all six witnesses replayed on the deployed searches, assets from AD and Splunk, model scored (61% lower bound, held down by six witnesses) | more witnesses would raise the model score |
| 4 Shadow | 10 of 10 | shadows fired live | the one LSASS step Defender blocks |
| 5 Infer | 10 of 10 | calibration tool, tested | no real analyst verdicts yet, so shipped weights are defaults |
| 6 Health | 10 of 10 | canaries on the Windows and Linux hosts, every detection alive on Splunk, a broken search caught, Linux cron persistence and the decoy probe alerted from Kali | the 90-day ledger: the hourly check records only while the SIEM host is up, so it holds hours, not 90 days |
| 7 Silence and gates | 10 of 10 | three live backends: 17519 witnesses equal on Splunk 10.6.2.5, 17519 of 17519 on a Log Analytics workspace (Kusto), 14717 of 14717 on Elasticsearch 8.17.0 (ES\|QL, controls exact); 109 regex patterns found and fixed 523 divergences on PCRE; Silence re-run after its fix saw both judgeable cuts (Sysmon blind 20 min, File System auditing off) | four rules have no Elastic form (`\b` in their patterns); the regex-dialect differential ran on PCRE only; the Sysmon driver still does not reload by itself after the cut |

Corrections the live runs forced, each now in the code: the verifier accepted a token from the wrong channel; the Application channel was not collected; Silence read the wrong field; `fltmc load` could leave a host blind; the regex model differed from PCRE in five ways; two decoy draft rules would never have fired, and the document beacon draft read field names no web log mapping has; ES\|QL refused line breaks in triple-quoted strings and Lucene a trailing dash in a class; the lab scripts queried whichever container started first.

Wired and documented: `livediff`, `kqllive`, `elasticlive`, `liveness`, `silencelive`, `assets`, `modelscore` and `draftlive` are `rasd` commands and appear in the command list. Full check of this revision: `rasd ci` passes (1029 tests, 8 skipped), ruff and mypy clean.

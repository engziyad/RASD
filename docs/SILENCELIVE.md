# RASD-Silence against real cuts (item 7.3)

`tools/silencelive.py` cuts logs on a lab Windows host on purpose, exports what Splunk holds, runs
RASD-Silence on it and compares what Silence says with what was done.

Host: lab-fs01 (Windows Server, Sysmon64, forwarder to Splunk 10.6.2.5). Run on 2026-12-05.
Evidence on lab-splunk, /var/lib/rasd-lab: `silence2-fs01.jsonl` (sha256 a49bf199417a8c9c...),
`silence2-compare.json` (cb5435e9b9f9c2ba...), `silence2-cuts.json`.

## Result

| Cut | What was done | What Silence said | Verdict |
|---|---|---|---|
| sysmon | Sysmon driver unloaded for 152 s (`fltmc unload`) | Sysmon channel quiet from 17:38:38, severity high | seen |
| clear | Security log cleared (1102) after its records were forwarded | no loss reported | correct: nothing was lost |
| audit | File System audit off for 150 s (4719 twice) | the rule reading 4663 is graded unattested: the export holds no 4663 | not judgeable on this workload |

One of one judgeable cut was seen. Two were not judgeable, and the reasons are findings, not excuses.

## What the first two attempts taught

1. `Stop-Service Sysmon64` does not stop Sysmon: the service answers and stays Running. The first run cut
   nothing, and the comparison said 0 of 3. The tool now unloads the minifilter driver, which is what blinds
   Sysmon, and checks the cut took effect (`effective`) before judging anything.
2. The comparison read `channel`, but Silence merges the channels of one stretch into `channels`. Silence had
   seen the Sysmon cut and the reader missed it. Fixed.
3. `fltmc load SysmonDrv` fails with 0x80070420 once the filter has left the list, and leaves the host blind
   (Sysmon wrote event 255 and then nothing for 20 minutes). The tool now restarts the driver service and
   reports `restored`; if it is still blind it prints a warning. The lab host was restarted to recover.

## Limits

- Clearing a log already forwarded loses nothing, and Silence is right to say so. Testing a loss needs a
  clear before the forwarder has sent the records.
- The audit cut needs a workload that writes 4663 (a touched file under a SACL) before and after the cut.
  Not run: it is the next step if 7.3 is repeated.
- A break at the edge of the window (quiet from the first record) is not a cut; it is counted as "no cut
  explains" and reads as an export boundary.
- Sysmon unload leaves record numbers whole, so only the rhythm of the channel betrays it. A host that is
  quiet on a channel by nature would not be flagged the same way.

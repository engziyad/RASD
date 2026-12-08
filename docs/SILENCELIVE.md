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

## Re-run after the fix (lab-fs01, 6 December 2026)

The run above ended with Silence missing both cuts: the Sysmon driver unload leaves record numbers whole, and
Silence only broke a channel on a missing record number. Silence now also breaks a channel's run on a quiet
far beyond its own rhythm when the host's other channels show it awake throughout, and the tool judges the
audit cut by the honey-file rule losing its 4663 proof. The same three cuts were made again on the same host
(Sysmon blind 1,206 s from 19:16:17, the Security log cleared at 19:37:24 after forwarding, File System
auditing off 150 s from 19:38:24, all UTC), 5,279 records of FS01 were exported from the lab Splunk for
19:11:46 to 19:46:36, and Silence was run on them:

| Cut | What Silence said | Verdict |
|---|---|---|
| sysmon | Sysmon channel stopped at 19:16:17 | seen |
| clear | cleared after forwarding: nothing lost, and Silence reported no loss | correct, not judged |
| audit | the rule reading 4663 unproven from 19:38:24 | seen |

Two of two judgeable cuts seen. The two breaks no cut explains are both the host's start-up at 19:11:46, when
the VM was started for this run: 13 System records missing (#7484 to #7498) at 19:11:55, and Sysmon starting at
19:12, before which the export holds nothing. Both are real gaps in the record, not false alarms.

What the re-run did not fix: the Sysmon driver again did not come back after `fltmc load` (the tool warned and
restarted the host), so the restore step is still a lab nuisance, not a Silence defect. Evidence in
/var/lib/rasd-lab on the lab SIEM host: cuts6.json (sha256 prefix c40d59b1f1a3d4e4), silence6-fs01.jsonl
(e7a28d0bbc10a2c9), silence6-compare.json (93e1daee1e3de6a0).

## Limits

- Clearing a log already forwarded loses nothing, and Silence is right to say so. Testing a loss needs a
  clear before the forwarder has sent the records.
- The audit cut needs a workload that writes 4663 (a touched file under a SACL) before and after the cut.
  The tool now creates one (a file under a SACL read every 6 s) and the export held 177 4663 records. That
  run, on lab-fs01, ended with Silence not flagging either cut: `MISSED` for the Sysmon unload and for the
  audit cut, and 2 breaks no cut explains (the host restart, and a quiet PowerShell/System stretch before the
  first cut). It is not a pass. Two things stand out: the Sysmon driver again came back not restored (the host
  was restarted), and the export carries Sysmon records without the process fields (Image), so Silence grades
  the process rules unreadable and cannot tell a quiet channel from a quiet process source. The earlier run
  that saw the Sysmon cut had those fields. Silence not detecting these two cuts on this export is an open
  defect of the evidence, not of the lab; the cut and export are in /var/lib/rasd-lab (cuts4663.json,
  silence3-fs01.jsonl, silence3-compare.json d30fe9c347d1d61f). The re-run after the fix (above) saw both.
- A break at the edge of the window (quiet from the first record) is not a cut; it is counted as "no cut
  explains" and reads as an export boundary.
- Sysmon unload leaves record numbers whole, so only the rhythm of the channel betrays it. A host that is
  quiet on a channel by nature would not be flagged the same way.

## The restore, run again (lab-fs01, 8 December 2026)

The Sysmon cut was repeated on Sysmon 15.22 with a restore that counts only a fresh event 1 and climbed three
rungs. None brought the driver back, and the third did damage.

| Rung | What happened |
|---|---|
| `fltmc load SysmonDrv` | no event 1 |
| stop and start the driver service, then load | no event 1 |
| reinstall in place (`-u force`, then `-i`) | the uninstaller removed the driver and the event channel and was refused the service: `DeleteService failed: Access is denied` (the service runs protected, `LaunchProtected` 3). The installer then refused to install: `The service Sysmon64 is already registered` |

The host restarted itself as the tool arranges, and came back with no Sysmon at all: a restart no longer helps
once the driver is gone and the service entry is left behind. Sysmon was blind on the host from 03:41:45 to
04:37:57 UTC. It was repaired by deleting the service's registry key as SYSTEM, restarting, and installing again
from the lab's own copy with [`red/lab/sysmon-rasd.xml`](../red/lab/sysmon-rasd.xml).

What stands after this run:

- After `fltmc unload`, Sysmon 15.22 on this host comes back only with a restart. No command was found that
  restores it in place.
- The reinstall rung is removed from the tool. The restore is now the first two rungs, then the restart.
- The cut ran during the [lab pilot](PILOT.md)'s first day, so that hour of the pilot holds a deliberate gap.

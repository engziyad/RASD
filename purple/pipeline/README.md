# The SIEM pipeline, measured

How long one detection's alert takes, measured many times over, and what a forwarder outage does to it. Each step is a real process on a lab host, and each time is what the lab's Splunk recorded: when the event happened, when it was indexed, and when the scheduled search triggered the alert that holds it. Written by `rasd pipeline --write`.

## azure-20261205

2026-12-05 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 · `T1059.001_powershell_encoded_command`. red/lab/Invoke-RasdPipelineRun.ps1 run through the Azure VM run command (as SYSTEM): thirty steps a minute apart from 09:14 UTC, then the forwarder stopped from 09:44:49 to 09:59:59 with three steps; red/lab/pipeline_lab.py on the Splunk host at 10:33.

### Event to alert

30 steps, 60 s apart: 30 indexed, 30 alerted.

| | n | min | median | 95th | max |
|---|---|---|---|---|---|
| Event to alert | 30 | 5.4 min | 7.5 min | 9.6 min | 9.9 min |
| Event to indexed | 30 | -0.2 s | 0.7 s | 1.2 s | 1.3 s |

The search runs every 5 minutes over the window from 10 to 5 minutes before it starts, so an event can wait from 5 to 10 minutes for it, plus the search's own run time. Every measured step fell inside that.

### Forwarder stopped

The forwarder was stopped at 09:44:49 UTC and started again 15.2 minutes later; the sensor and its log were left running.

| Step | Indexed after | Alert |
|---|---|---|
| outage 1 | 14.8 min | none |
| outage 2 | 13.8 min | none |
| outage 3 | 12.8 min | none |

All 3 reached Splunk once the forwarder was back, and none raised an alert: by then the scheduled searches whose windows held them had already run, over an index that did not have them yet.

`RASD Health - delay`, run at 10:33 UTC, 33 minutes after the forwarder came back: 3 row(s).

| carrier | host | events | late | p95_lag |
|---|---|---|---|---|
| Security log | FS01 | 1222 | 57 | 103 |
| Sysmon | FS01 | 1429 | 116 | 882 |
| System log | FS01 | 33 | 8 | 910 |

- Splunk keeps the index time in whole seconds and the event time in milliseconds, so an event indexed within the same second can show a lag just under zero.
- The watchdog counts every late event of the hour on the host, not only these steps: the forwarder sent everything the host logged while it was stopped.

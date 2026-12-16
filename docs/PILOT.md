# The lab pilot

**This is a lab pilot, not production.** Every machine in it exists for testing, the users are accounts made for the pilot, and the activity is generated. Nothing on this page is a production reading, and nothing here lifts a detection to "watched where it runs" in the [status record](../status/README.md).

## Why it exists

A lab run shows the Delivered link held once: the record reached the SIEM in time for the alert, on the day of the run ([the model](MODEL.md)). It says nothing about whether the link keeps holding. The pilot leaves the lab running for a week under ordinary activity and reads it every hour, so that each detection has a record of hours fed and hours not.

## What runs

| Machine | Role in the pilot |
|---|---|
| the lab router | started first: the lab subnet routes through it |
| the domain controller | the pilot users' logons, tickets and directory reads |
| the file server | the pilot users' sessions: files opened, everyday programs, pages fetched |
| the web server | the pages they fetch; the decoy service and the beacon server |
| the SIEM host | Splunk, the deployed searches, and the hourly reading |

The attacker machine is not part of the pilot, so the two Linux detections it feeds are expected to read as not fed. That is a statement about the pilot's size, not about those detections.

**Activity.** [`Install-RasdPilotActivity.ps1`](../tools/lab/pilot/Install-RasdPilotActivity.ps1) creates three domain users with no rights and registers one scheduled task for each on the file server. Every seven to eleven minutes a task logs its user on, reads one to three ordinary documents, runs `whoami`, `ipconfig`, `tasklist` and `findstr`, lists the logon share on the domain controller and fetches one to three pages from the lab web server. It touches nothing outside its own folder and none of the decoys. It is a small, regular noise, far short of an estate's, and the page says so wherever a number from the pilot is quoted.

**Reading.** [`rasd-pilot-hourly.sh`](../tools/lab/pilot/rasd-pilot-hourly.sh) runs from cron at seven minutes past each hour on the SIEM host. `rasd pilot export` takes the last closed hour of every index the library reads; `rasd pilot read` keeps the hour and appends one reading. During the first 24 hours the reading is what `rasd doctor` says of the hour, and at the end of them the baseline is saved from those hours. From then on each reading is `rasd health` against that baseline.

## Standing, in the pilot

A detection reaches **standing in the pilot** when all four hold:

1. hourly health readings cover seven days after the baseline day;
2. at least 95% of those hours were read;
3. it was healthy in at least 95% of the hours read;
4. it was healthy in every one of the last 24.

Until then it is "watched, day N of 7". `rasd pilot report` prints the count for each detection. The word standing is always written with "in the pilot" beside it: the [glossary](GLOSSARY.md) keeps plain standing for a detection watched where it runs.

## Cost and the end date

The pilot's machines are stopped by the SIEM host itself: [`rasd-pilot-stop.sh`](../tools/lab/pilot/rasd-pilot-stop.sh) runs hourly, and on the end date it deallocates every pilot machine through the host's managed identity, itself last. The nightly auto-shutdown is off for the pilot's duration.

[`pilot.sh`](../tools/lab/pilot/pilot.sh) is the whole procedure from a cloud shell: `up`, `activity`, `hourly`, `first`, `stop-on DATE`, `status`, `down`.

## The pilot now running

Started 8 December 2026, 02:05 UTC. Five machines: the router, the domain controller, the file server, the web server and the SIEM host. Ends 16 December 2026 (UTC): the SIEM host's stop job was checked on the first day by reading the lab's machine list through its managed identity (HTTP 200) with the end date and the four machine names in place.

| When (UTC) | What was read | Result |
|---|---|---|
| 8 Dec 03:05 | the last 30 minutes, `rasd adopt` | 2,914 events · 14 deploy · 2 deploy silent · 0 fix first · 8 hold |
| 8 Dec 03:07 | hour 1 (02:00 to 03:00), `rasd doctor` | 5,927 events (Sysmon 2,982 · Windows logs 2,925 · web 20 · decoy service 0 · Linux 0) · 16 READY · 8 BLIND |
| 8 Dec 04:07 | hour 2 (03:00 to 04:00), `rasd doctor` | 3,684 events (Sysmon 1,811 · Windows logs 1,834 · web 39) · 17 READY · 7 BLIND; the file server's Sysmon was cut for part of it (below) |
| 8 Dec 10:07 | hour 8 (09:00 to 10:00), `rasd doctor` | 3,505 events (Sysmon 2,125 · Windows logs 1,339 · web 41) · 16 READY · 8 BLIND |
| 8 Dec 11:05 | the last 30 minutes, with the QUIET verdict | 2,007 events · 16 READY · 5 QUIET · 3 BLIND |
| 9 Dec 03:07 | first health reading (02:00 to 03:00), `rasd health` against the baseline day | 22 healthy · 2 unknown (the two Linux rules: no Linux host in the pilot) |
| 9 Dec 04:07 | health, 03:00 to 04:00 | 3,552 events · 17 healthy · 4 degraded · 1 blind · 2 unknown; none of the five was a break (below) |
| 9 Dec 05:07 | health, 04:00 to 05:00 | 3,895 events · 21 healthy · 1 degraded · 2 unknown; the same cause |
| 9 Dec 06:07 | health, 05:00 to 06:00 | 3,479 events (Sysmon 2,141 · Windows logs 1,294 · web 44) · 22 healthy · 2 unknown |
| 9 Dec 07:07 to 10:07 | four health readings | 3,786 · 3,574 · 3,617 · 3,604 events · 22 healthy · 2 unknown in each |
| 9 Dec 11:07 to 10 Dec 07:07 | twenty-one health readings, none missed | 3,500 to 5,206 events an hour · 22 healthy · 2 unknown in each |
| 10 Dec 06:13 | the 24 hours before, with the other tools (`pilot.sh day`) | 93,960 records ([not the 168,756 first written](#the-day-exports-repeated-rows)) · Silence: 22 attested · 7 fired · 8 unattested of 37 detection-host pairs, 82.8% of the watched time attested, 0 breaks in the record (below) |
| 10 Dec 08:07 to 11 Dec 05:07 | twenty-two health readings, none missed | 22 healthy · 2 unknown in each; 51 readings since the baseline day |
| 11 Dec 05:20 | the 23 hours before, with every technique (`rasd scan`) | 87,832 records · Health: 23 healthy · 2 unknown · Silence: 28 attested · 1 fired · 8 unattested of 37 detection-host pairs, 82.8% of the watched time attested, 0 breaks in the record, [after four corrections](#the-third-day-read-by-the-scan) |

The baseline day closes with the reading of 9 December 02:07. Health readings run from 9 December 03:07 to 16 December 00:07, 166 of them if none is missed. Standing in the pilot needs 160, so the earliest a detection can reach it is the reading of 15 December 21:07.

### How the pilot ended

The stop job deallocated the five machines at 00:37:02 UTC on 16 December, as planned (the Azure API answered 202 for each; all six lab machines read "Stopped (deallocated)" at 07:19). None of the 166 health readings was missed. **0 of 24 detections reached standing in the pilot**, and not because a detection failed: from 12 December 00:07 the lab SIEM refused every search.

| Readings | When (UTC) | What they held |
|---|---|---|
| 69 | 9 Dec 03:07 to 11 Dec 23:07 | 3,479 to 5,206 records an hour; 17 detections healthy in all 69, four in 68 and one in 67 (the false readings of 9 Dec 04:07 and 05:07, above), the two Linux rules unknown (no Linux host in the pilot) |
| 97 | 12 Dec 00:07 to 16 Dec 00:07 | no record at all: 24 unknown each hour |

The cause, read from the SIEM itself on 16 December 11:04: the lab Splunk runs on a trial licence of 500 MB a day (524,288,000 bytes). The pilot indexed 0.500 to 0.540 GB a day from 8 December, so the licence recorded an over-quota warning at each midnight from 9 December; with the one of 30 November that made five in 30 days at 12 December 00:00, and from that moment Splunk refused every search of an event index ("Your Splunk license expired or you have exceeded your license limit too many times"). It kept indexing; it would not search. Its export endpoint answers such a search with HTTP 200 and an empty body, the same answer it gives a search that found nothing, so the hourly export wrote 0 records and `rasd health` read an hour of nothing as unknown for every detection. Its scheduled alerts were refused the same way.

That was a fault in RASD's reading, not only in the lab: the export now runs an empty answer again as a oneshot job, which names the refusal, and stops with it (`SplunkRefused` in [`livediff.py`](../tools/livediff.py), the same check in the lab kit), so an hour the SIEM will not search is an hour not read; `rasd pilot report` leaves readings that held no record out of every count and says how many there were. Read that way the pilot holds 69 hours: about three days of the seven, so "watched, day 3 of 7" for each detection, with the record above.

### Each detection, on the lab's live SIEM

`rasd adopt` on the first export. No rule returned an alert.

| Decision | Detections |
|---|---|
| **deploy** (14) | `T1021.006_wsmprovhost_suspicious_child`, `T1053.005_powershell_scheduled_task_creation`, `T1053.005_schtasks_suspicious_creation`, `T1059.001_powershell_encoded_command`, `T1078.002_honey_account_authentication`, `T1110.002_crackable_decoy_correct_password`, `T1110.003_password_spray_burst`, `T1190_object_id_enumeration`, `T1218.011_rundll32_suspicious_execution`, `T1558.003_honey_spn_ticket_request`, `T1558.003_kerberoasting_rc4_tgs`, `T1558.003_kerberoasting_volume`, `T1595.003_api_auth_probing`, `T1685.005_event_log_clearing` |
| **deploy silent** (2) | `T1003.001_lsass_memory_access`, `T1039_decoy_document_beacon`: every field arrives, and the library has not witnessed the whole chain for either |
| **hold** (8) | see below |

### What ordinary activity cannot show

Eight detections read as BLIND in the first hour. For five of them the log was arriving in thousands of records and only the kind of record the rule reads was missing, because nothing happened that writes it.

| Detection | What the hour lacked | Why |
|---|---|---|
| `T1552.001_honey_file_access` | event 4663 | nobody opened a decoy file |
| `T1547.001_registry_run_key_persistence` | a registry record | the sensor records only the keys the rule watches, and nobody wrote one |
| `T1569.002_suspicious_service_installation` | event 7045 | no service was installed |
| `T1685.005_security_log_cleared`, `T1685.005_system_log_cleared` | events 1102 and 104 | no log was cleared |
| `T1046_decoy_service_interaction` | a decoy service record | nobody touched the decoy in that hour |
| `T1053.003_crontab_noninteractive_install`, `T1059.004_linux_suspicious_shell_execution` | any Linux process record | the attacker machine is not in the pilot |

Calling the first five BLIND was wrong, and the pilot is what showed it. `rasd doctor` now gives them their own verdict, QUIET: the log arrives, the record does not, and listening cannot tell "nothing happened" from "the sensor does not record it". `rasd adopt` turns QUIET into a fifth decision, **prove first**: make the thing happen once on a test host and see the record arrive. BLIND is kept for a source whose log is not there at all, and for a log that lacks what every live host writes.

After the baseline day `rasd health` judges these five by the log that carries them, so they can read healthy and reach standing in the pilot. That standing says the pipe held for a week. It does not say the record is written: on this lab that was witnessed separately, by the lab runs that cleared a log, installed a service and opened a decoy.

### What the first hour found

- **The pilot users could not log on.** A scheduled task logs its user on as a batch job, and a plain domain user does not hold that right on a member server: every run ended in a 4625 with status 0xC000015B and no task started. The installer now grants the right on that one server and withdraws it on removal.
- **A dash was read as a lost field.** Seven detections came back fix first because `OriginalFileName` was "empty" in 23% of process records and `IpAddress` in 36% of logons. Both were the sensor's own answer: Sysmon writes `-` for a binary with no version resource (the forwarder's helpers), Windows writes `-` for a logon from the host itself. `rasd doctor` now counts a field as lost only when it is absent or empty, and reports a field that is `-` in every record on its own line.
- **The export routed records by Splunk's `source`.** Web and decoy records were read as Windows channels and Security 4688 as a half-empty process record. The export now drops Splunk's own metadata and leaves 4688 to the rules that read it.

### The first day read by the other tools

`pilot.sh day` exports the day once (55,701 records over 12 h 49 min) and gives the same file to `rasd silence`, `rasd replay`, `rasd blindpath` and `rasd infer`. `pilot.sh prove` makes each rare record once with `rasd canary --rare`: 16 of 16 canaries arrived from both Windows hosts through the right log. What the day showed:

- **Silence attested half an hour in which Sysmon was dead.** The driver was unloaded at 03:41 and the host restarted at 04:10. With whole record numbers and a shutdown on record, only the restart was a stretch. `rasd silence` now treats a channel quiet beyond its rhythm on a host that is awake as a break up to a stop and after a start. Read again, the day shows the whole stretch: no Sysmon record for 55 minutes.
- **A canary's clear of its own log read as three real logs cleared.** The export dropped the name a 104 carries, and a clear that names no log is read as a clear of every log. It dropped the record number too. Both are kept now, and the false breaks are gone.
- **The rules fired on the canaries and `rasd adopt` counted that as alerts to read.** An alert on a canary record is now counted apart, as Matched seen on the estate's own data.
- **The LSASS rule fired 135 times on ordinary activity.** 104 times on the Defender for Endpoint sensor (`MsSense.exe`, access `0x1450`), 29 on `netstat -b` run by the Azure VM agent on the domain controller (`0x1410`), twice on Sysmon's own installer. The first two are now excepted, each only by its full path, Local System, its one mask and its whole call stack ([the measurement](../detect/detections/T1003.001_lsass_memory_access/tuning_evidence/pilot_day_2026-12-08.json)); `rasd certify` proves that any other mask, account or stack from those paths still fires. Writing the tests for it, the fuzzer found that `0x1450` stored in decimal passed the rule unseen from any process, and that is closed. Read again, the day gives 2 alerts from this rule, both Sysmon's installer, which is left to alert.
- **A decoy service is quiet until it is touched, and the route walk called it dark.** `rasd canary --decoy` makes one login attempt on the decoy's portal with the token as the user name. It arrived from both hosts, and `rasd blindpath` now reads all six tripwires as armed.
- **`rasd infer` read the canary alerts as steps of an intrusion** (17 alerts "implying" 60 earlier steps). It leaves alerts on canary records out now.
- After the second round of canaries (18 of 18 arrived), the 30 minutes around them read 19 deploy · 2 deploy silent · 1 prove first · 2 hold. Deploy silent: the LSASS rule and the decoy document, whose Raised link the library has not witnessed. Prove first: `T1685.005_security_log_cleared`, since only clearing the Security log writes event 1102 and no canary does that. Hold: the two Linux rules, with the attacker machine out of the pilot.

- **The lab SIEM was still running the old LSASS search.** `rasd liveness` asked the lab Splunk for every deployed search and compared it with the repository: 19 alive, 1 not, the one whose rule had just changed. With the app redeployed it reads 20 of 20 alive.

- **The report of breaks hid the hour that mattered.** Any two quiet stretches of a host that touched were merged, so the Application log, which the forwarder ships two event ids of, swallowed Sysmon's 55 minutes into one row from morning to afternoon. Two stretches are now one row only when they cover much the same time, and the cut reads as its own row: Sysmon stopped 03:41:45 to 04:37:44.
- **Every start of a host read as records missing, then as a log replaced.** At a start Windows writes the last records of the shutdown before it, numbered after the start's own and stamped with the old time. An export by event time leaves them out; read by number they run backwards. The day export now takes what the SIEM indexed in the window, and `rasd silence` reads a short run of old times right behind a start record as the end of the previous session. A longer run, or one with no start before it, still breaks.
- **No shadow rule fired.** `rasd shadow ops price` on the day: 13 of 13 shadows, 0 hits in the day's 70,513 records ([the file held most of them twice](#the-day-exports-repeated-rows)).

What the day's report still shows as breaks and is not one: the Application log on both hosts and the PowerShell log on the domain controller are quiet for hours because nothing writes to them, and the decoy's log is quiet between touches. Listening cannot tell that from a dead channel, so they stay listed.

The whole day read again after these changes: 21 alerts in 70,513 records, of which 18 on canary records, 2 on Sysmon's installer and 1 on the Security log cleared on purpose. That is the count of 10 December from a clean export; the reading of 8 December gave 31 and 28 from a file that held rows twice ([below](#the-day-exports-repeated-rows)). No shadow rule fired on any ordinary record. The route from the file server to the domain controller is seen at its third leg.

### What the first health readings found

The baseline day closed with 26 hours kept. The second health reading called `T1685.005_security_log_cleared` blind and four logon and file-audit detections degraded: the file server was said to have sent no Security event of their kinds, with "about 45 events" missing.

The hour's file says otherwise. The file server's Security log holds 313 events in it, the last at 04:00:57, and the export ends at 04:01:49. Nothing was missing but one minute. The baseline day held the deliberate cut and the restarts of that server in those hours (below), so its rate there was many times the usual one, and one minute at that rate passed the threshold of 20 events. The next reading repeated it for event 4663 over ten minutes.

A baseline of one day holds each hour of the day once or twice, and one sample is not a rhythm. `rasd health` now reads such an hour at no more than the flow's usual hour; an hour the baseline holds three times or more is read as before. The five kept hours of 9 December read again with the change: 22 healthy and 2 unknown in every one.

The two readings stay in the pilot's record as they were taken. Standing allows one hour in twenty to be other than healthy, so they cost no detection its standing by themselves; they are counted, not erased.

### A pulse on the quiet channels

The first day's report listed the Application log of both hosts, the domain controller's PowerShell log and the decoy's log as breaks hours long, because nothing writes to them. From 07:07 UTC on 9 December `rasd canary pulse` beats on each every twenty minutes ([how](LIVE_PIPELINE_CHECKS.md)). At 10:54 `verify --pulse` read all five beats alive, twelve arrivals from each host. The pulse changes what the pilot's hosts send from that hour on: one Application record, one script block record and one decoy touch per beat, every one carrying a canary token. The eight health readings taken up to 10:07 were 22 healthy and 2 unknown from 06:07 on.

### The second day read by the other tools

Read on 10 December at 06:13 UTC over the 24 hours before: 93,960 records from four hosts. With the pulse beating, Silence finds no break in the record, and the Application logs, the domain controller's PowerShell log and the decoy's log are no longer listed. Eight detection-host pairs stay quiet without proof, and the pulse does not reach them: the two Linux rules (no Linux process record in the pilot), the three rules that read a failed logon (no 4625, 4771 or 4776 was written on the domain controller or the file server in those hours) and the Run-key rule on both Windows hosts (no Sysmon 13 in the export).

The replay counts 198 alerts from 7 detections, and none of them is ordinary activity. 72 are the pulse's own touches of the decoy from the file server. The other 126 fall inside the four sessions of that day in which evasion probes and boards were run on the file server, each under a canary token ([the boards](../purple/evasion_board/README.md)). The library's shadow rules, replayed over the same day, hit nothing outside canary records: 19 shadows, 0 hits, 80 on canary records. These are the counts of a clean export, read on the evening of 10 December with the library as pushed that day; the reading of 06:13 gave 406, 129, 277 and 178 from a file that held rows twice ([below](#the-day-exports-repeated-rows)).

### The second day read again, and what its records hold

The same 24 hours were read again on 10 December at 12:30 UTC with the library as it stood by then. Silence now sets a canary's own alerts apart ([how](SILENCE.md)), so the day reads 30 attested · 0 fired · 8 unattested of 38 detection-host pairs, 83.3% of the watched time attested and no break, with 198 alerts counted apart as a canary's. The seven pairs the first reading called fired had fired on nothing but the lab's own tagged runs and the pulse. The replay counts no alert outside those 198.

Three things were then read from the pilot's own hour files, each after a tagged, harmless run on the lab that day:

- A client that walks single-owner objects with each number written another way was counted by nothing; the correlation's search now alerts on it ([the walk](CORRELATIONS.md#a-path-written-another-way-lab-of-2026-12-10)). `rasd correlate --logs` on the hour that holds the walks gives the same two alerts as the lab's Splunk.
- Sysmon on the file server writes each percent sign of a command line twice, and Security 4688 writes it once ([what a sensor writes](CERTIFY.md#what-a-sensor-writes)). `rasd evidence --steps` ties each of the twelve commands of that walk to its Sysmon record in the hour that holds them; before, it tied none, because every one of them carries a percent sign.
- `rasd doctor` on the hour after reads 4,189 records: 12 field values are held with XML entities (10 of them the task XML in scheduled-task records, 2 a `ParentCommandLine`) and 2 Sysmon command lines hold the sign twice. Two rules written for the test miss two records each because of it and are told which; no rule of the library misses one.

### The second day read by the rest, and a run of one's own

The same 24 hours were read on 10 December by the techniques that had not yet read them, read only, on the lab's SIEM host:

- `rasd health` against the pilot's own baseline: 23 detections healthy and 2 with nothing to compare, the two Linux rules, since no Linux host runs in the pilot. The saved baseline and the same 24 hour files given as an export give the same verdicts. With three Sigma rules given as rules of one's own (`--rules`), each read healthy beside the library's: against the saved baseline two of them were told that it had not counted a field they read, against the export none, and a fourth rule on a firewall log was listed as not read.
- `rasd infer`: no alert to read, all 198 being a canary's.
- `rasd blindpath --shadows` from the file server to the domain controller, with the library as pushed at 19:10 UTC: the one route is unseen end to end through the rules alone, 24 of 30 steps unseen; with the 19 shadows deployed it can no longer be walked unseen, 18 of 30 steps unseen. The reading of the same day before that push called the route seen at its third leg, 20 steps unseen and 14 with the shadows. The two rules of that leg, the service installation and the WinRM child, had no behaviour spec then, and the leg was written "held on rules with no behaviour spec". Both have one now, with the ways past each, and the leg reads open. Nothing in the pilot changed between the two readings: the map lost a hold that rested on tests alone.

Two harmless steps were then run by hand on the file server, at 19:01 and 19:28 UTC, and read with rules and a decoy given as one's own ([what was read](OWN_RULES.md#read-once-in-the-lab), [the records](../purple/own_runs/azure-20261210-own-run/)). No rule of the library reads those records.

### The day exports repeated rows

Splunk's export endpoint sends the rows of a long search more than once: while the search runs it repeats what it has so far, each row marked `"preview": true`, and the final rows come last. The reader behind `pilot.sh day` kept every row. Found on 10 December at 20:12 UTC, when a hunt run on the lab's SIEM answered 27 rows for 3 results. The two day files kept on the SIEM host were then counted:

| File | Lines | Records |
|---|---|---|
| the day of 8 December, written 18:45 UTC | 144,317 | 70,513 |
| the day of 10 December, written 06:13 UTC | 168,756 | 93,960 |

An hour's export ends before the first preview. Of the 66 hour files kept by then, none from 8 December 15:00 UTC on holds a line twice. The twelve before it hold 2,333 repeated lines, all of kinds written in bursts (Security 4660, 4672, 4673, 4674 and 5379, and Sysmon 10) and from before the export kept the record number, so the file cannot say whether two such lines are two records of one second or one record twice. The files of 04:00 and 05:00 that day share 2,038 records. Those hours belong to the baseline day, which is left as it was saved: changing it would change what the remaining readings are compared with.

The reader now drops preview rows ([the change](../CHANGELOG.md)). Both days were exported again on 10 December at 20:23 UTC and read with the library as pushed that day:

| | Written first | Read again |
|---|---|---|
| Second day, records | 168,756 | 93,960 in that file; 93,956 in the export made again, of what arrived from 9 December 06:00:00 to 10 December 06:13:30 UTC |
| Second day, alerts, every one on a canary record | 406, then 410 | 198: 72 touches of the decoy by the pulse, 126 on the records of that day's tagged probes and boards |
| Second day, shadow rules | 16 shadows, 0 hits, 178 on canary records | 19 shadows, 0 hits, 80 on canary records |
| First day, records | 144,317 | 70,513 |
| First day, alerts after that day's changes | 31, of which 28 on canary records | 21, of which 18 on canary records; the 2 on Sysmon's installer and the 1 on the Security log cleared on purpose are the same |
| First day, shadow rules | 13 shadows, 0 hits | 19 shadows, 1 hit and none on a canary record: the shadow added on 10 December for a service whose program sits directly in the Windows folder reads Sysmon's own service, installed again on the file server at 04:37 after the cut |

The first day's one shadow hit is the false positive the shadow's own text names, and it is left to fire: the name of the service and of its program is the one thing a remote-execution tool is free to choose, so an exception for Sysmon's would be a name to hide under. The scan showed the hit as `7045`, the number of the event, and now shows the program and the service the rule read.

What the repeats did not change. Read from the clean file, each of these is what the file with repeats gave earlier that day: `rasd silence` gives the second day 30 attested · 0 fired · 8 unattested of 38 detection-host pairs, 83.3% of the watched time attested and no break; `rasd health` gives 23 healthy and 2 with nothing to compare; the route from the file server to the domain controller is unseen end to end through the rules alone, 24 of 30 steps unseen, and 18 with the shadows; `rasd infer` finds no alert to read. The verdicts of the reading of 06:13 (22 attested · 7 fired · 8 unattested) were not read again with the library of that morning.

The LSASS measurement of the first day was counted again in its window from a clean export: 96 and 8 alerts on the Defender sensor, 29 on `netstat` and 2 on Sysmon's installer, one on each host as the pilot started, 135 as measured. The window holds 55,701 records; the 72,285 first written were the lines of that hour's export, which is not kept.

The pilot's own checkout keeps the reader it started with, so that nothing in the pilot changes while it runs. Its hour exports have held no preview so far. A day is now exported with the corrected reader from a second checkout on the SIEM host.

### The second day read by the scan whole

`rasd scan` was run on the clean export of the second day on 11 December at 00:47 UTC, with the first day as the earlier export and the library as pushed on 10 December, every technique chosen: 14 detections leave with deploy, 3 with deploy silent (the LSASS rule, the decoy document and the decoy web path, whose alert the library has not seen raised), 6 with prove first (the three rules that read a failed logon, the Run key, the service installation and the cleared Security log: the day holds no record of their kind) and 2 with hold (the Linux rules). Health reads 23 healthy and 2 unknown, Silence and the shadows as above, and no decoy was touched.

Two answers of that scan were wrong, and both are corrected:

- **A decoy host was taken for the end of a route.** With no assets file the walk takes the hosts that record for others as targets, and the decoy service's node, which sends nothing but its own records, was one of them. Of three routes the one to the decoy was the one still walked unseen with the shadows deployed. A host that sends only a decoy's records is now neither origin nor target unless it is named: the day reads two routes from the web server, both unseen through the rules alone and neither with the shadows, 24 of 30 steps unseen and 18 with them.
- **The decoys' answer did not say the pulse had touched one, and could not say which decoy a touch was of.** One rule reads both honey accounts and the crackable account, another the three honey files, and each decoy was given every alert of its rule. Each touch is now given to the decoy its record names: the day reads 11 decoys armed, none touched, and the decoy service seen to fire on 72 touches by the pulse (2 on the first day). The pilot holds no touch of an account or a file, so the division between them is held by a test.

The walk took 260 of that scan's 336 seconds, on a library version the host had not seen: the certificate of the library is worked out once for a version and kept. How much of the 260 seconds it was is not measured on the lab; on a workstation it is all but half a second of a walk over 15,720 records.

### The third day read by the scan

`rasd scan` was run on the third day on 11 December at 05:25 UTC, every technique chosen: 87,832 records that arrived between 10 December 06:13 and 11 December 05:20 UTC (Sysmon 52,987 · Windows logs 33,770 · web 1,006 · decoy service 69), the first day as the earlier export and the watch stated, the library as pushed at 04:17 UTC. 837 of the records carry a canary token: the day holds the lab runs of 10 and 11 December beside the pulse.

Four of its answers were wrong, and each is corrected:

- **A day without a burst read as a silent host.** Health gave the honey-file rule as degraded, `windows/security event 4663: 1 of 2 hosts silent`, about 52 events expected, and Evidence gave it fix first. The file server had written 581 records of that kind in four hours of one night of the first day's export and six in two other hours; on the third day it had written none by the time of the export, and the domain controller 108 in one minute at 02:45. A kind that is absent from most hours was read at its mean, and that one night set the mean. It is now read by its usual stretch: each unbroken stretch of hours the kind filled counts for no more than the usual one, and a kind that came in one stretch only counts once. The kind is then too rare to judge by its own volume and is judged by its channel, which arrives from both hosts.
- **A correlation's alert on a canary's records was read as activity.** The replay counted 6 alerts from 3 detections as ordinary. Five were counted on requests that each carried a token: four of the object-id rule on the two walks kept as its proof, one of the probing rule on the decoy path's board. A canary's alert was told by the record it fired on, and a correlation's alert holds none; it is now the canary's when every record it counted is.
- **The one alert left was a board's own.** The System log's record of a log removed, on the file server at 04:05:49: the evasion board's script made an event log for the sets that write to one and removed it at the end of every run, and that record carries no token. The script now makes the log only for those sets: the board of the short name ran with it at 05:58, and at 06:50 the rule's search returned the one record of 04:05 and none after it.
- **A test's record was shown as the trace of a step.** Under that one alert `rasd infer` showed three hits of the service shadow beside the steps the alert implies. Each was a service of the board of 10 December, its token in the name: a shadow's hits on a canary's own records are now counted beside the answer and not shown as hits. It also named a paced witness by the correlation's own true positive (`AES-256 service ticket for a SQL service account`), which the rule reads; the witness is now named by its pace, four tickets in each window under a count of five.

Read again at 06:38 UTC with the first two corrections on the same library: Health 23 healthy and 2 unknown, and no detection leaves with fix first: 14 with deploy, 4 with deploy silent, 5 with prove first, 2 with hold. Silence gives 28 attested · 1 fired · 8 unattested of 37 detection-host pairs, 82.8% of the watched time attested and no break in the record, with 94 alerts on a canary's own records counted apart, 69 of them the pulse's touches of the decoy service. The 19 shadows have no hit and 17 on canary records. The two routes from the web server are unseen through the rules alone, 24 of 30 steps, and neither with the shadows, 18 steps. 11 decoys stand armed, none was touched, and 3 were seen to fire on a canary's touch. `rasd infer` reads the one alert, the board's own, and with the fourth correction, at 08:41 UTC, no shadow hit beside its steps and three on canary records left out.

At 09:48 UTC on 11 December one more board ran on the file server while it was being read ([azure-20261211-short-paths](../purple/evasion_board/README.md)): nine steps that each made and removed a task, a Run value or a service named with the token rasd-canary-6a9275d8c43f. The fourth day's export holds their records, and an alert on one of them is a canary's.

Read once more at 12:42 UTC with the library as it was pushed that day, the third day gives 19 rules with a behaviour spec, 49 ways past them, 39 closed by a shadow and 10 left open; the 26 shadows have no hit and 28 on canary records. Health, the decisions and Silence read as they did at 06:38, with 97 alerts counted apart as a canary's where the morning's library counted 94. The two routes from the web server are unseen through the rules alone, 26 of 30 steps where the morning's library read 24, and neither with the shadows, 18 steps.

The hour that holds the board of 09:48 was read from the pilot's own hour file at 12:48 UTC: 4,143 records, 45 of them with the board's token. It gives 6 alerts, each on a canary's record and none ordinary: three touches of the decoy service by the pulse, and one each from the schtasks, Run key and service rules. The shadows have no hit there and 3 on canary records. The pilot's health reading of that hour was 22 healthy and 2 unknown.

### The first day read with the watch stated

The first day's export, taken by arrival, begins with records stamped 6 December 19:02 UTC, 31 hours before the pilot: the last records of logs written before the collection began. Read from the first record, Silence gives the day 70.1% of the watched time attested and 14 breaks; with the watch stated (`--from 2026-12-08T02:00:00Z`) it gives 89.3% and 11, and the pairs read the same either way: 31 attested · 3 fired · 4 unattested of 38, with 18 alerts counted apart as a canary's. `rasd scan` and `rasd infer` did not take the start of the watch and now do.

`rasd infer` on that day reads three alerts that are not a canary's. The LSASS rule fired on each Windows host at 02:00, when Sysmon's installer opened LSASS as the pilot started; it implies nothing earlier, the taking of credentials being the first leg of the route there. The Security log cleared on the file server at 04:03, in the deliberate cut, implies four earlier steps and none was seen: each has a break in the record, three also a proven way past the rules, and one stage has no rule that watches it there. The shadow for a service program in the Windows folder was quoted under that alert as quiet on the export, though it fired on the same host 34 minutes later; it is quiet in the window before the alert, and the answer now says so.

### A deliberate gap on the first day

On 8 December the file server's Sysmon was cut on purpose for [the Silence test](SILENCELIVE.md) and the restore failed: Sysmon was blind there from 03:41:45 to 04:37:57 UTC, the Security log was cleared once, File System auditing was off for 150 seconds, and the server restarted twice. Those hours belong to the baseline day. The cut also made two of the quiet sources speak once (event 1102, and the 4663 of a decoy document read at 03:38:58).

### Cost

Spent on the lab since 1 November, as Cost Management held it on 16 December 10:49 UTC, after the pilot: 244.23 USD (38.38 in November, 205.85 in December), all of it in the lab's resource group, under the 400 USD ceiling. Before the pilot it was 84.64 USD; the pilot's eight days cost about 160 USD, about 20 USD a day, a little above the 18.4 USD a day estimated on 11 December. Earlier readings: 84.78 USD on 8 December 04:48 UTC, 110.08 on 9 December 15:24, 121.76 on 10 December 07:13, 142.70 on 11 December 08:15.

## The same commands on the pinned public data

`rasd adopt` over the extracts the repository keeps of the pinned public datasets ([how they are pinned](REPRODUCE.md)): 1,604 events in 181 files, recorded between 2020 and 2026 by other people's labs. Result: 3 deploy · 8 deploy silent · 1 prove first · 8 fix first · 4 hold.

| Detection | Decision | Alerts | Why |
|---|---|---:|---|
| `T1078.002_honey_account_authentication` | deploy | 0 | every field it reads is in the export, its chain is witnessed, and it stayed quiet |
| `T1110.002_crackable_decoy_correct_password` | deploy | 0 | every field it reads is in the export, its chain is witnessed, and it stayed quiet |
| `T1558.003_honey_spn_ticket_request` | deploy | 0 | every field it reads is in the export, its chain is witnessed, and it stayed quiet |
| `T1003.001_lsass_memory_access` | deploy silent | 197 | the library has not witnessed its chain: Raised is open |
| `T1053.003_crontab_noninteractive_install` | deploy silent | 1 | 1 alert in the export: read each one, it is an intrusion or a tuning case |
| `T1059.004_linux_suspicious_shell_execution` | deploy silent | 4 | 4 alerts in the export: read each one, it is an intrusion or a tuning case |
| `T1110.003_password_spray_burst` | deploy silent | 7 | 7 alerts in the export: read each one, it is an intrusion or a tuning case |
| `T1547.001_registry_run_key_persistence` | deploy silent | 7 | 7 alerts in the export: read each one, it is an intrusion or a tuning case |
| `T1558.003_kerberoasting_rc4_tgs` | deploy silent | 13 | 13 alerts in the export: read each one, it is an intrusion or a tuning case |
| `T1558.003_kerberoasting_volume` | deploy silent | 1 | 1 alert in the export: read each one, it is an intrusion or a tuning case |
| `T1685.005_security_log_cleared` | deploy silent | 4 | 4 alerts in the export: read each one, it is an intrusion or a tuning case |
| `T1552.001_honey_file_access` | prove first | 0 | EventID 4663 never appears among 297 events of its log |
| `T1021.006_wsmprovhost_suspicious_child` | fix first | 438 | 'ParentImage' empty in 14% of events (those events carry it as 'ParentProcessName') |
| `T1053.005_powershell_scheduled_task_creation` | fix first | 2 | 'Image' empty in 14% of events (those events carry it as 'NewProcessName') |
| `T1053.005_schtasks_suspicious_creation` | fix first | 12 | 'Image' empty in 14% of events (those events carry it as 'NewProcessName') |
| `T1059.001_powershell_encoded_command` | fix first | 455 | 'Image' empty in 14% of events (those events carry it as 'NewProcessName') |
| `T1218.011_rundll32_suspicious_execution` | fix first | 13 | 'Image' empty in 14% of events (those events carry it as 'NewProcessName') |
| `T1569.002_suspicious_service_installation` | fix first | 7 | 'Provider_Name' empty in 36% of events (those events carry it as 'SourceName') |
| `T1685.005_event_log_clearing` | fix first | 4 | 'Image' empty in 14% of events (those events carry it as 'NewProcessName') |
| `T1685.005_system_log_cleared` | fix first | 5 | 'Provider_Name' empty in 72% of events (those events carry it as 'SourceName') |
| `T1039_decoy_document_beacon` | hold | 0 | no events for log source 'webserver' in the sample |
| `T1046_decoy_service_interaction` | hold | 0 | no events for log source 'opencanary/honeypot' in the sample |
| `T1190_object_id_enumeration` | hold | 0 | no events for log source 'webserver' in the sample |
| `T1595.003_api_auth_probing` | hold | 0 | no events for log source 'webserver' in the sample |

Read it for what it is. These files are recordings of attacks, so the alerts are the rules finding them, and "deploy silent" here means "it fired", which is the wanted result on such data. Six of the eight "fix first" have one cause: several datasets carry process creation as Security 4688, whose fields have other names. The other two read `Provider_Name` where some files write `SourceName`. The report names the mapping to add for each. The four held detections read web and decoy-service records no public dataset in the catalogue holds. The honey-file rule is "prove first": the Security log is there in hundreds of records, and none of them is a 4663.

`rasd health` was run on the same files against a baseline saved from them: 0 blind · 12 degraded · 8 healthy · 4 unknown. That reading is not a Delivered result and is not used as one. Health asks whether today's feed still looks like the baseline's, and a set of recordings from 53 hosts across six years has no today: every host that last wrote in 2020 reads as silent. Delivered can only be read where records keep arriving, which is what the pilot above is for.

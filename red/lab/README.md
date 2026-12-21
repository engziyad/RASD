# RASD lab kit · real evidence from a lab and Splunk

Synthetic samples prove the rule logic. Only a real run proves the rest: the technique runs, Windows writes the event, the forwarder ships it, Splunk raises the alert, and the host is clean afterwards. This kit turns that run into one command and one workstation zip; with the DC export (for Kerberoasting and the password spray), the WinRM target's export and the Splunk alert export, `rasd evidence` turns them into committed `evidence.md` files.

> Use a personal, isolated lab only. Never a work machine, a work SIEM or work logs: the repository holds synthetic data and lab evidence, nothing else.

## Lab layout

| Machine | Role | Needs |
|---|---|---|
| Windows 10/11 or Server VM | Runs the tests | Sysmon with [`sysmon-rasd.xml`](sysmon-rasd.xml) (lab only - see below); Splunk Universal Forwarder with the `rasd_forwarder` app; domain-joined for the Active Directory tests |
| Windows Server DC (for the AD tests) | Logs Kerberos 4768, 4769, 4771 and NTLM 4776 | The audit policy `Test-LabReadiness.ps1 -Fix` sets; the forwarder with `rasd_forwarder` |
| Second Windows VM (for the WinRM test) | WinRM target: logs what the remote session starts | WinRM enabled (`Enable-PSRemoting`), Sysmon with `sysmon-rasd.xml`, the forwarder with `rasd_forwarder` |
| Linux VM (for the Linux and web tests) | Runs the cron and shell tests; hosts the lab web application | Sysmon for Linux; Splunk Universal Forwarder with the Splunk Add-on for Sysmon for Linux and the `rasd_forwarder_linux` app; a lab copy of a web application (for example OWASP Juice Shop) on localhost |
| Splunk Enterprise (60-day trial) | SIEM | Splunk Add-on for Microsoft Windows, Splunk Add-on for Sysmon, Splunk Add-on for Sysmon for Linux, the [`rasd`](../../queries/splunk_app/) app, receiving on port 9997 |

Splunk Free cannot run scheduled alerts, so it cannot produce the SIEM part of the evidence; use the Enterprise trial.

## A lab you do not have to build

The workflow [`lab-run.yml`](../../.github/workflows/lab-run.yml) runs the same kit on GitHub-hosted runners: machines that exist for one run and are discarded after it. Start it from the Actions tab (**RASD lab run** → **Run workflow**). Each job marks its runner as a lab host, so the lab guard below is satisfied the same way as on your own VM, and then:

| Job | Lab host | What runs |
|---|---|---|
| Windows lab host | Windows Server with Sysmon and [`sysmon-rasd.xml`](sysmon-rasd.xml) | the default Windows steps, the file decoys, and the WinRM step through a session on the host itself |
| Linux lab host | Ubuntu with Sysmon for Linux and [`sysmon-rasd-linux.xml`](sysmon-rasd-linux.xml), and an OpenCanary decoy in a container beside it, running [`deceive/opencanary/settings.json`](../../deceive/opencanary/settings.json) as committed | the cron and shell steps and the decoy probe |
| Lab web application | Ubuntu with OWASP Juice Shop on localhost | the web steps, with a lab account made for the run |
| Evidence from the runs | - | `rasd evidence` on each run, the raw runs kept in [`purple/lab_runs`](../../purple/lab_runs/README.md), `rasd build`, `rasd evidence --check`, and the result pushed as a branch `lab-evidence/run-<id>` for a person to read and merge |

**A live SIEM in the same run.** Type `accept` in the workflow's **splunk** box and a Splunk Enterprise stands beside each lab host for the length of the run: a container on the Linux hosts ([`start_splunk.sh`](start_splunk.sh)), the service on the Windows host. It gets the RASD apps of [`queries/splunk_app`](../../queries/splunk_app/README.md) and no vendor add-on, so the fields are read by `rasd_fields`. The host's events reach it as they are written, and Splunk's own scheduler raises the alerts; nothing in the job runs a detection search for it. [`splunk_lab.py`](splunk_lab.py) then waits for every alert the run expects and leaves three files beside the run:

| File | What it holds | To `rasd evidence` it is |
|---|---|---|
| `siem-alerts.csv` | the report **RASD - alert export** over the run: one row per alert, with the alerting host | the alerts: SIEM result and latency of the Operational Score |
| `siem.json` | which Splunk this was: version, build, licence, the RASD apps in it, the vendor add-ons (none) | part of the evidence: written into each `evidence.md` that carries an alert |
| `siem-searches.json` | what Splunk answered when every saved search of the app, the health watchdogs included, was run once | a record kept with the run, compared with its hash, never read as evidence |

An expected alert that does not come, or a search Splunk refuses, ends the job red after the run is uploaded, with what Splunk itself can say of the reason: how often the scheduler ran the search, whether it finds the events now, which fields it reads there, and what the index holds under any other name.

That word is yours to type and nobody else's. Starting Splunk Enterprise is accepting its licence and the [Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html), which allow it for your own internal use, and a fresh install runs on a trial licence. The workflow fetches Splunk from Splunk for the run, one release pinned by digest (the Windows installer also by its signature); this repository holds none of it and passes none of it on. Left empty, the box means a lab without a SIEM, and evidence without an alert.

What a hosted runner is not: joined to a domain. The Active Directory steps are skipped there, and the detections that read a domain controller's log stay pending. **The opt-in steps never run there**: dumping LSASS memory and clearing the Security log belong on a machine that is yours. For those, for the domain controller and for a Splunk of your own with the vendor add-ons, the rest of this page is the way.

## Lab guard

`-LabConfirmed` is something you type; it cannot tell a lab VM from a work laptop. Every runner and every emulation script therefore also checks the machine itself and refuses to run unless its owner marked it as a lab:

| Tests | Guard | The machine must have |
|---|---|---|
| Windows and Active Directory (both PowerShell runners, every `emulate_*.ps1`) | [`RasdLabGuard.ps1`](RasdLabGuard.ps1) | the machine variable `RASD_LAB_HOST` equal to the computer's name and, when it is domain-joined, its domain in `RASD_LAB_DOMAINS` |
| Linux (every `emulate_*.sh`) | [`lab_guard.sh`](../linux/lab_guard.sh) | `/etc/rasd-lab-host`, owned by root, naming the host |
| Web (every `emulate_*.py`), and `run_red.py` before any web or Linux step | `lab_host_problems` in [`rasd_web.py`](../web/rasd_web.py) | `/etc/rasd-lab-host` as above on Linux and macOS, `RASD_LAB_HOST` as above on Windows |

Every domain listed in `RASD_LAB_DOMAINS` must end in a lab or reserved suffix (`.lab` `.test` `.example` `.invalid` `.localhost` `.local` `.internal` `.lan` `.home.arpa`). That keeps a public company domain out, but it cannot tell a lab `corp.local` from a real one: `.local`, `.lan` and `.internal` are common on company networks too, so the marking itself is what matters - set it on lab machines only.

Set them once, on each Windows lab VM only, from an elevated PowerShell (never on a work machine):

```powershell
[Environment]::SetEnvironmentVariable('RASD_LAB_HOST', $env:COMPUTERNAME, 'Machine')
[Environment]::SetEnvironmentVariable('RASD_LAB_DOMAINS', 'lab.local', 'Machine')   # your lab domain; skip on a workgroup VM
```

On each Linux lab VM (the Linux tests, and the web tests run from it):

```bash
hostname -s | sudo tee /etc/rasd-lab-host >/dev/null
```

Machine-level variables are read from the registry, so a value set only in one session or inherited from a parent shell does not count. `-DryRun` and `--dry-run` preview the plan without refusing; `run_red.py --dry-run` says whether a real run would pass the guard.

**The isolated lab only.** A step of the impact tactic deletes or encrypts (the shadow copy steps of `shadow_copy_removal`, the files of `file_encryption`): it is marked `isolated_lab_only` in its `test.yml` and runs only in the isolated lab you own. Its script refuses a hosted CI runner after the lab guard (`Assert-RasdIsolatedLab`, `rasd_assert_isolated_lab`), and the runners skip it there and record why. A hosted runner is `GITHUB_ACTIONS=true` on a runner that is not self-hosted, or a machine whose image sets `ImageOS`; the hosted lab run (`.github/workflows/lab-run.yml`) marks its runners as lab hosts for the other steps, and these never run on them. A self-hosted runner you keep in the lab runs them like any lab VM.

**Lab settings.** A cloud or cluster test names the lab's own resource in environment variables (`lab_settings` in its `test.yml`: `RASD_AZURE_LAB_SUBSCRIPTION`, `RASD_ENTRA_LAB_TENANT`, `RASD_AWS_LAB_ACCOUNT`, `RASD_K8S_LAB_CONTEXT` ...). Each script refuses any other subscription, tenant, account or context than the one named; `run_red.py` skips a step while one of its settings is unset and its dry run says which.

## Steps

**1 · Splunk.** Install Splunk Enterprise and the three add-ons (Microsoft Windows, Sysmon, Sysmon for Linux), or, on a Splunk without them, copy `queries/splunk_app/rasd_fields` beside the app: it reads the same fields out of the event XML (one or the other, never both). Copy `queries/splunk_app/rasd` to `$SPLUNK_HOME/etc/apps/`, enable receiving on 9997 (Settings › Forwarding and receiving), restart. The app creates every index the queries read (`sysmon`, `wineventlog`, `linux`, `web`) and `rasd_alerts` (where the alerts are written), plus one scheduled alert per detection and per correlation, named `RASD - <detection id>` - see [queries/splunk_app](../../queries/splunk_app/README.md).

**2 · Lab VM and DC.** On each machine, from an elevated Windows PowerShell:

```powershell
Sysmon64.exe -accepteula -i .\red\lab\sysmon-rasd.xml          # the test VM
# Universal Forwarder: point it at <splunk-host>:9997 during setup, then
Copy-Item .\queries\splunk_app\rasd_forwarder "$env:ProgramFiles\SplunkUniversalForwarder\etc\apps\" -Recurse
Restart-Service SplunkForwarder
```

**3 · Readiness.** Run on the VM and on the DC until nothing FAILs. `-Fix` turns on the audit policy and PowerShell logging it checks; it never installs software.

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\red\lab\Test-LabReadiness.ps1 -Fix
```

The probe starts a harmless `cmd.exe /c rem rasd-readiness-…` and confirms Sysmon logged it, so a PASS means the sensor really works, not only that it is installed.

**4 · Snapshot the VM**, so it can be reverted after the run.

**5 · Run.**

```powershell
.\red\lab\Invoke-RasdLabRun.ps1 -LabConfirmed -DryRun        # which tests run or are skipped, and why

# Safe default: skips credential access (LSASS dump) and the Security-log clear
.\red\lab\Invoke-RasdLabRun.ps1 -LabConfirmed -FixReadiness -Spn MSSQLSvc/sql01.lab.local:1433 -SpnList .\lab-spns.txt -UserList .\lab-users.txt

# Full validation attempt for every Windows detection
.\red\lab\Invoke-RasdLabRun.ps1 -LabConfirmed -IncludeCredentialAccess -IncludeSecurityLogClear -Spn MSSQLSvc/sql01.lab.local:1433 -SpnList .\lab-spns.txt -UserList .\lab-users.txt
```

The safe default leaves `T1003.001_lsass_memory_access` and `T1685.005_security_log_cleared` without a step, so they stay pending; the full run attempts every Windows detection. Without `-Spn` the Kerberoasting step is skipped too, without `-SpnList <file of lab SPNs>` its volume step, and without `-Target <second VM>` the WinRM step; the WinRM event is logged on the target, so export that VM's logs as well (`.\red\Export-LabTelemetry.ps1 -Since '<start>' -OutFile target-export.jsonl`). The script checks readiness, runs every test, waits for Splunk's alerts (15 minutes, or 25 when a correlation step such as the password spray ran), exports the run's events and packs everything into `red\results\lab-<time>.zip`. The zip holds the workstation side only; the script then prints the commands for the rest:

- on the DC, when an Active Directory test ran (Kerberoasting, the password spray, the honey account, the crackable decoy): `Export-LabTelemetry.ps1 -LogName Security -EventId 4768,4769,4771,4776,4624,4625 -Since '<start>' -OutFile dc-export.jsonl`
- in Splunk: the report **RASD - alert export** over the run window, exported as `siem-alerts.csv` - preferred, because it carries the alerting host; the `(audit)` and `(scheduler)` variants are acceptable fallbacks without a host. On the first run, confirm the host is written: `index=rasd_alerts | table _time rasd_alert alert_host alert_hosts first_event last_event`. When the Splunk is on the lab host or on a private address, [`splunk_lab.py`](splunk_lab.py) does this for you, with the admin password of that lab Splunk in `SPLUNK_PASSWORD`: `wait --results <emulation-results.json>` returns when every expected alert is there or says why one is not (it waits as long as the slowest expected search can take by its schedule - up to 24 minutes for a correlation over ten - and an alert over the events of an earlier run is named, not counted), `export` writes the same `siem-alerts.csv`, and `about --out siem.json` records which Splunk it was, to give to `rasd evidence` with it

**5b · Linux and web.** On the Linux VM, after a snapshot (and the [lab guard](#lab-guard) marking, once):

```bash
hostname -s | sudo tee /etc/rasd-lab-host >/dev/null                      # once, on the lab VM only
export RASD_LAB_EMAIL=<lab test account> RASD_LAB_PASSWORD=<its password>   # the IDOR and JWT tests log in; never a real account
python3 red/run_red.py --platform linux web --lab-confirmed --target http://127.0.0.1:3000 --dry-run
python3 red/run_red.py --platform linux web --lab-confirmed --target http://127.0.0.1:3000
python3 red/linux/export_sysmon_linux.py --since '<started: time printed by the runner>' --out linux-export.jsonl
python3 red/web/export_access_log.py --input <the application's access log> --marker <run marker> --out web-export.jsonl
```

The runner writes its own `emulation-results.json` and artifacts under `red/results/<timestamp>`; give that folder to `rasd evidence --run` with the two exports: `rasd evidence --run red/results/<timestamp> linux-export.jsonl web-export.jsonl`.

**6 · Evidence.**

```bash
rasd doctor red/results/lab-<timestamp>/lab-export.jsonl   # fields intact? anything truncated?
rasd evidence --run red/results/lab-<timestamp>.zip dc-export.jsonl target-export.jsonl siem-alerts.csv   # leave out an export you did not make
rasd build
git add detect/detections/*/evidence.md detect/correlations/*/evidence.md
```

Each detection is reported **FIRED** (and gets `evidence.md`) or **MISSED** (and the command fails); a miss is never written down. An event counts only when it is bound to the run - right host or client address, inside the step's window, carrying the run marker where the test declares one ([details](../../docs/OPERATIONAL_VALIDATION.md)). The Operational Score, maturity levels and matrices then update from the committed evidence.

**7 · Revert the VM snapshot.**

## What goes into the repository

The `evidence.md` files under `detect/detections/` and `detect/correlations/`, always. Each records the run, host, user, marker, matching event, latencies, cleanup status and the SHA-256 of every raw file.

The raw files - results, exports, the alert CSV, collected artifacts - go in only when everything in them may be public:

| The run was made on | Raw files | Its evidence is |
|---|---|---|
| machines that existed for the run and accounts that mean nothing (the hosted lab above) | kept: `rasd evidence --run … --keep <name>` copies them into [`purple/lab_runs`](../../purple/lab_runs/README.md) | **recomputed on every build**: `rasd evidence --check` fails unless each `evidence.md` is, byte for byte, what the run gives with today's rules |
| your own lab VMs | stay with you (`red/results/` is ignored by git) | taken as written; anyone you give the raw files to can re-run `rasd evidence --dry-run` and get the same verdict |

After a rule's title or fields change, `rasd evidence --refresh` rewrites the evidence of the kept runs. When a later run fires the same detections, the latest one stands for each, and the earlier run stays as each detection's second witness: [purple/lab_runs/WITNESSES.md](../../purple/lab_runs/WITNESSES.md) lists which detections two independent labs fire. `rasd evidence --prune` removes only the kept runs that fire nothing today. A rule edited until it no longer fires on its run fails the check: fix the rule, or delete its `evidence.md` and let the detection return to SIEM-Ready.

> **Privacy.** `evidence.md` carries the lab VM's host name and the Windows account that ran the tests (`DOMAIN\user`), and the run records its IP addresses. Give the VMs and accounts neutral lab names (`LAB-WS01`, `LAB\labuser`) before the run, never your laptop's name or your own account, and read every `evidence.md` before you commit it.

## Files

| File | Purpose |
|---|---|
| [`Test-LabReadiness.ps1`](Test-LabReadiness.ps1) | Sysmon, live probe, audit policy, PowerShell logging, forwarder and connection, lab context; `-Fix` |
| [`RasdLabGuard.ps1`](RasdLabGuard.ps1) | Refuses to run anywhere but a machine marked as a lab (`RASD_LAB_HOST`, `RASD_LAB_DOMAINS`) |
| [`Invoke-RasdLabRun.ps1`](Invoke-RasdLabRun.ps1) | Readiness → tests → SIEM wait → export → zip, then the remaining commands |
| [`start_splunk.sh`](start_splunk.sh) | A Splunk Enterprise container beside a Linux lab host, with the RASD apps in it and no port published; starts nothing until `SPLUNK_TERMS=accept` |
| [`splunk_lab.py`](splunk_lab.py) | Asks a lab Splunk over its management port: wait for the alerts a run expects, export them, run every saved search once, say which Splunk it was. Talks to this host or a private address only; the password comes from the environment |
| [`Invoke-RasdEvasionBoard.ps1`](Invoke-RasdEvasionBoard.ps1) | The evasion board's steps on a lab host: for each rule with shadows, the spelling the rule names, every evasion a shadow reads and a harmless twin, on objects made for the run and removed after it; `-Set twins` does the same for three rules without shadows (rundll32, Run key, service installation), the rule's spelling beside a harmless twin; writes each step's command line and UTC window; `-Set quoted` runs schtasks with quotes around and inside its switches and action, every task named with a canary token; `-Set backtick` runs PowerShell with a backtick inside the cmdlet names, folder, URL scheme and variable that the event-log and scheduled-task rules read, on a log and tasks named with a canary token; `-Set encoded` runs PowerShell with its code given as an encoded command, the event-log and scheduled-task names at each of the three places a first byte can take, in another letter case, with a quoted part and a blank inside the Base64 text and once with the last byte written as three characters and `==`, every step started in a folder named with a canary token; `-Set service` installs services the way remote-execution tools do and deletes each at once, every service named with a canary token: the command interpreter and PowerShell 7 as the service's command, a command line written to fit the rule's filter, a program in the Windows folder under names of the caller's, one in System32 that nothing reads, and a harmless twin; `-Set rundll32` starts rundll32 the ways its rule misses, every step started in a folder named with a canary token: an INF section through each of the four setup exports, a library named in each of the four Windows folders users can write, a class named after `-sta`, MiniDump by three numbers that are all its 24th export and from a copy of comsvcs.dll under another name (the process written out is a ping of the run's own), a library named through the short name of ProgramData, and three harmless twins; `-Set shortname` runs that last step with the same library named in the public folder and, by its long name, under Program Files; `-Set shortpaths` hands the schtasks, Run key and service rules a program through the short name of ProgramData, as a task's action, a Run value's data and a new service's command, each beside the same program there by its long name and one under Program Files, every task, value and service named with a canary token; a step that waits on a message nobody can see is stopped after its limit |
| [`Test-RasdQuotedArguments.ps1`](Test-RasdQuotedArguments.ps1) | Runs schtasks, wevtutil, wmic and rundll32 with a quoted part inside an argument, harmless commands only, and prints what each did; the answers are kept in `detect/evasion/programs.yml`, which decides what `rasd fuzz` tries against each program |
| [`Test-RasdBackticks.ps1`](Test-RasdBackticks.ps1) | Gives Windows PowerShell code with a backtick inside a command name, a parameter, a type, a member, a path, a URL, a variable and its own switches, harmless reads only, each case ending in an exit code that depends on the result; the answers are kept in `detect/evasion/programs.yml`, which decides where `rasd fuzz` writes a backtick |
| [`Test-RasdEncoded.ps1`](Test-RasdEncoded.ps1) | Gives Windows PowerShell an encoded command written every way the decoding might take or refuse: quotes and white space inside the Base64 text, loose padding bits, blanks around the padding, missing padding, three characters and `==`, an odd last byte, a wide character and U+0000; the text is `exit 7` or a date read, and each case ends in an exit code; the answers are kept in `detect/evasion/programs.yml`, which `tools/encoded.py` models and `rasd fuzz` writes from |
| [`evasion_board.py`](evasion_board.py) | Runs the rule's search and every shadow's search on the lab's Splunk over the board's window and marks each step fired or quiet by each; the result is kept in [`purple/evasion_board`](../../purple/evasion_board/README.md) |
| [`Invoke-RasdPipelineRun.ps1`](Invoke-RasdPipelineRun.ps1) | One step run many times, a minute apart, then again while the host's Splunk forwarder is stopped (the sensor is left alone, and the forwarder is started again whatever happens); writes each step's command line and UTC time and when the forwarder stopped and started |
| [`pipeline_lab.py`](pipeline_lab.py) | Finds each of those steps on the lab's Splunk: when its event happened and was indexed, and when the alert that holds it was triggered; runs the `RASD Health - delay` watchdog once. The result is kept in [`purple/pipeline`](../../purple/pipeline/README.md) |
| [`sysmon-rasd.xml`](sysmon-rasd.xml) | Sysmon configuration covering what the rules, hunts and playbooks read. **Do not deploy sysmon-rasd.xml to production. It is intentionally verbose for validation.** |
| [`sysmon-rasd-linux.xml`](sysmon-rasd-linux.xml) | Sysmon for Linux configuration for the Linux lab host: every process creation, nothing else |
| [`../../.github/workflows/lab-run.yml`](../../.github/workflows/lab-run.yml) | The same kit on hosted runners that exist for one run |
| [`../../queries/splunk_app`](../../queries/splunk_app/) | The Splunk apps, generated from the rules on every build |

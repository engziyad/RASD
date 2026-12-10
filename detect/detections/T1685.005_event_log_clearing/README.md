# Windows Event Log Clearing via Command Line

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) Disable or Modify Tools: Clear Windows Event Logs (defense-impairment) |
| **Severity** | `high` |
| **Maturity** | **Reference** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 90/100 |
| **Tests** | 15 true positive · 8 true negative · 4 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 159 variants (20 of them read by a shadow rule, not by the rule) |
| **Behaviour proof** | 5 of 12 variants proven for every event · 7 known gaps, each with an engine-confirmed event ([certificate](../../../docs/CERTIFICATES.md#t1685005-windows-event-log-clearing-via-command-line)) |
| **Parity** | KQL and SPL identical to the rule on 1742 events · Defender advanced hunting identical on the same events (RASD's offline KQL / SPL model) · the Splunk alert was raised by a live Splunk's own scheduler in the lab ([evidence](evidence.md)) |
| **Public data** | fires on 1 of 1 public recordings of its behaviour · held-out: 2 of 2 · 2 alerts · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1685.005_event_log_clearing.kql) · [SPL](../../../queries/spl/T1685.005_event_log_clearing.spl) · [Defender](../../../queries/mde/T1685.005_event_log_clearing.kql) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [event_log_clearing](../../../red/windows/event_log_clearing/) · DFIR: [event_log_clearing](../../../dfir/playbooks/event_log_clearing.md) · purple: [T1685.005_event_log_clearing](../../../purple/scenarios/T1685.005_event_log_clearing.md) |
<!-- rasd:facts:end -->

## Telemetry required
Sysmon **EID 1** - the generated KQL and SPL read Sysmon. Security **4688** (with command-line auditing) works after remapping `NewProcessName` / `ParentProcessName` in `tools/mappings.yml`; it has no `OriginalFileName`, so the renamed-binary branch goes blind. The resulting artifacts are Security **1102** and System **104** - forward both to the SIEM as an independent detection.

## How the detection works
Covers the command-line methods for clearing a log:

| Selection | Method |
|---|---|
| `selection_wevtutil_*` | `wevtutil cl` / `clear-log` - binary matched by path **or** `OriginalFileName`, so a renamed copy still fires |
| `selection_ps_*` | `Clear-EventLog`, `Remove-EventLog`, `Limit-EventLog` (shrinking a log so evidence is overwritten) and the .NET `EventLogSession.ClearLog()` from Windows PowerShell or PowerShell 7, renamed or not |
| `selection_wmi` | The WMI `ClearEventLog` method from **any** client: `wmic nteventlog ... call cleareventlog`, `Invoke-CimMethod -MethodName ClearEventLog` or `.ClearEventlog()` |

Detecting at process creation records **who** ran it, and still alerts when the attacker cleared the local log but forwarding had already shipped the command.

## Evasion & coverage gaps
- Clearing through the Event Viewer GUI or the Win32 API (`ClearEventLogW`) from a custom binary - only 1102/104 will show.
- PowerShell calling the .NET `System.Diagnostics.EventLog` `.Clear()` method - the string is too generic to match on a command line alone; 1102/104 still fire. Proven by `rasd certify` together with quotes the C runtime drops (`wevtutil c"l"`, `Clear-Eve"nt"Log`) and a cmdlet name built at run time, each with a replayed event ([certificate](../../../docs/CERTIFICATES.md#t1685005-windows-event-log-clearing-via-command-line)).
- Clearing a remote host (`wevtutil cl <log> /r:<host>`) records the process on the source host, not on the host whose log was cleared; the target's 1102/104 still fire.
- Silencing the log without clearing it (Mimikatz `event::drop` patching the service, Invoke-Phant0m killing its threads) and deleting individual records - detect via **gaps in log volume** (heartbeat monitoring) instead.

## False positives & tuning
VDI / golden-image sealing scripts. These run in maintenance windows on known build hosts - filter by host group.

Every tuning - applied, proposed or rejected - is recorded in [`tuning.yml`](tuning.yml). `rasd tune --filter T1685.005` measures each proposal before it is applied: how many attack variants it would hide against how many corpus alerts it would remove.

## Offensive validation
[`red/windows/event_log_clearing`](../../../red/windows/event_log_clearing/) is built to produce the telemetry this rule reads, and its expected event is one of this rule's true positives (CI proves it matches). Run it on a lab VM, export the logs and turn the run into evidence:

```powershell
.\red\Invoke-RasdEmulation.ps1 -Test event_log_clearing -LabConfirmed
.\red\Export-LabTelemetry.ps1 -Since (Get-Date).AddHours(-1) -OutFile .\lab-export.jsonl
```

```bash
rasd evidence --results <results>/emulation-results.json --logs lab-export.jsonl
```

## Test locally
```bash
rasd test --filter T1685.005
rasd prove --filter T1685.005
rasd parity --filter T1685.005
rasd explain T1685.005_event_log_clearing --tp 1
```

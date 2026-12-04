# Event log clearing (dedicated test log, optional Security log)

| | |
|---|---|
| **ATT&CK technique** | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) Disable or Modify Tools: Clear Windows Event Logs |
| **Tactics** | defense-impairment |
| **Platform** | windows · runner: powershell |
| **Status** | Detect: **covered** |
| **Requires** | administrator · opt-in `IncludeSecurityLogClear, IncludeSensorTampering` |

## Objective

Clear an event log with wevtutil the way intruders do and prove all three log-clearing detections fire: the wevtutil process, the System 104 record of the clear and - only when you opt in - the Security 1102 record. The default step clears a log this test creates for itself, so no real evidence is ever destroyed.

## Prerequisites

- Windows 10/11 or Windows Server lab VM, elevated PowerShell (Windows PowerShell 5.1 for New-EventLog)
- Sysmon (Event ID 1) installed; System and Security logs forwarded to the SIEM

## Safety notes

- Runs only with -LabConfirmed on a disposable lab VM you own
- The default step creates a log named R&lt;hex&gt; (the marker's random part; classic log names are unique on 8 characters), writes one entry and clears only that log
- The Security-log step runs only with -IncludeSecurityLogClear, backs the log up with wevtutil /bu first, and refuses to overwrite an existing backup
- Forward logs to the SIEM before using the Security-log step; the local Security log is emptied
- The sensor-tampering steps run only with -IncludeSensorTampering. Each log is backed up with wevtutil /bu before it is cleared, the audit policy is backed up with auditpol /backup and restored by cleanup, and Sysmon is stopped for 60 seconds and started again by cleanup. Run them on a VM you restore from a snapshot

## Execution

1. Step 1: New-EventLog -LogName R&lt;hex&gt; -Source &lt;marker&gt;; Write-EventLog ...; wevtutil cl R&lt;hex&gt;
2. Step 2 (opt-in): wevtutil cl Security /bu:%TEMP%\\security-before-clear-&lt;marker&gt;.evtx
3. Steps 3-6 (opt-in -IncludeSensorTampering): wevtutil cl System, the Sysmon log, the two PowerShell logs and the Task Scheduler and WinRM logs, each with /bu:%TEMP%\\&lt;log&gt;-before-clear-&lt;marker&gt;.evtx
4. Step 7 (opt-in): auditpol /backup /file:%TEMP%\\auditpol-before-clear-&lt;marker&gt;.csv; auditpol /clear /y
5. Step 8 (opt-in): Stop-Service Sysmon64 for 60 seconds
6. collect\_artifacts.ps1 saves the 104 (and 1102, 4719, Sysmon 4 and 7036) records as JSON
7. cleanup.ps1 removes the test log; the Security backup stays on disk as evidence

### Steps and the detections they must trigger

| Step | Script | Needs | Expected detections |
|---|---|---|---|
| wevtutil cl on a dedicated test log (writes System 104) | [`emulate_clear_test_log.ps1`](emulate_clear_test_log.ps1) | admin | [`T1685.005_event_log_clearing`](../../../detect/detections/T1685.005_event_log_clearing/)<br>[`T1685.005_system_log_cleared`](../../../detect/detections/T1685.005_system_log_cleared/) |
| wevtutil cl Security with a backup first (writes Security 1102) | [`emulate_clear_security_log.ps1`](emulate_clear_security_log.ps1) | admin, `-IncludeSecurityLogClear` | [`T1685.005_event_log_clearing`](../../../detect/detections/T1685.005_event_log_clearing/)<br>[`T1685.005_security_log_cleared`](../../../detect/detections/T1685.005_security_log_cleared/) |
| wevtutil cl System with a backup first (writes System 104) | [`emulate_clear_system_log.ps1`](emulate_clear_system_log.ps1) | admin, `-IncludeSensorTampering` | [`T1685.005_event_log_clearing`](../../../detect/detections/T1685.005_event_log_clearing/)<br>[`T1685.005_system_log_cleared`](../../../detect/detections/T1685.005_system_log_cleared/) |
| wevtutil cl the Sysmon log with a backup first (writes System 104) | [`emulate_clear_sysmon_log.ps1`](emulate_clear_sysmon_log.ps1) | admin, `-IncludeSensorTampering` | [`T1685.005_event_log_clearing`](../../../detect/detections/T1685.005_event_log_clearing/)<br>[`T1685.005_system_log_cleared`](../../../detect/detections/T1685.005_system_log_cleared/) |
| wevtutil cl the PowerShell logs with a backup first (writes System 104) | [`emulate_clear_powershell_logs.ps1`](emulate_clear_powershell_logs.ps1) | admin, `-IncludeSensorTampering` | [`T1685.005_event_log_clearing`](../../../detect/detections/T1685.005_event_log_clearing/)<br>[`T1685.005_system_log_cleared`](../../../detect/detections/T1685.005_system_log_cleared/) |
| wevtutil cl the Task Scheduler and WinRM logs with a backup first (writes System 104) | [`emulate_clear_operational_logs.ps1`](emulate_clear_operational_logs.ps1) | admin, `-IncludeSensorTampering` | [`T1685.005_event_log_clearing`](../../../detect/detections/T1685.005_event_log_clearing/)<br>[`T1685.005_system_log_cleared`](../../../detect/detections/T1685.005_system_log_cleared/) |
| auditpol /clear with a backup first (writes Security 4719; no rule, read by RASD-Silence) | [`emulate_clear_audit_policy.ps1`](emulate_clear_audit_policy.ps1) | admin, `-IncludeSensorTampering` | gap |
| Stop Sysmon for 60 seconds (writes Sysmon 4; no rule, read by RASD-Silence) | [`emulate_stop_sysmon.ps1`](emulate_stop_sysmon.ps1) | admin, `-IncludeSensorTampering` | gap |

## Links

| | |
|---|---|
| Expected telemetry | [expected_telemetry.md](expected_telemetry.md) |
| Detections | [detection_links.md](detection_links.md) |
| DFIR artifacts | [dfir_artifacts.md](dfir_artifacts.md) |
| Sample output | [sample_output.md](sample_output.md) |
| DFIR playbook | [event_log_clearing.md](../../../dfir/playbooks/event_log_clearing.md) |
| Purple scenario | [T1685.005_event_log_clearing.md](../../../purple/scenarios/T1685.005_event_log_clearing.md) |

## Cleanup

- Removes the test log R&lt;hex&gt; (Remove-EventLog)
- Leaves the log backup files in place on purpose (they are the evidence of the opt-in steps)
- Restores the audit policy from its backup and starts Sysmon again, when the sensor-tampering steps ran

**Verification:** The test log no longer exists; the audit policy matches its backup; Sysmon is running

Script: [`cleanup.ps1`](cleanup.ps1) (exit code 0 only when the host is verified clean).

## Run

```powershell
.\red\Invoke-RasdEmulation.ps1 -Test event_log_clearing -LabConfirmed    # default: opt-in steps skipped
.\red\Invoke-RasdEmulation.ps1 -Test event_log_clearing -LabConfirmed -IncludeSecurityLogClear -IncludeSensorTampering    # adds the opt-in steps, on a VM you restore from a snapshot afterwards
```

---

<sub>Generated by tools/red.py from test.yml · RASD · Continuous Detection Assurance Framework</sub>

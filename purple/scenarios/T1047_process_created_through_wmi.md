---
scenario: T1047_process_created_through_wmi
technique: T1047
detections: [T1047_process_created_through_wmi]
red_test: wmi_process_create
dfir_playbook: lateral_movement
---

# Purple Scenario: Command Run Through WMI (T1047 Windows Management Instrumentation)

## Objective
Validate that a command started through `Win32_Process.Create`, the call remote WMI execution makes on its target, fires the detection on the command interpreter running under the WMI provider host.

## Red
Run `wmi_process_create`: `Invoke-CimMethod -ClassName Win32_Process -MethodName Create` with `cmd.exe /c echo <marker>` writing into the marker's own folder. It is also the second stage of the living-off-the-land campaign (`rasd campaign show lotl`).

Test folder: [`red/windows/wmi_process_create`](../../red/windows/wmi_process_create/) · expected telemetry: [expected_telemetry.md](../../red/windows/wmi_process_create/expected_telemetry.md)

## Telemetry
- Sysmon 1 - cmd.exe with ParentImage WmiPrvSE.exe, command line and logon id
- Microsoft-Windows-WMI-Activity/Operational - the provider that carried out the call, when collected

## Detect
- [`T1047_process_created_through_wmi`](../../detect/detections/T1047_process_created_through_wmi/) - rule, tests, mutation tests, behaviour spec, KQL and SPL

Run the full gate for this detection:

```bash
rasd test --filter T1047
rasd prove --filter T1047
rasd parity --filter T1047
```

## DFIR
Playbook: [lateral_movement.md](../../dfir/playbooks/lateral_movement.md). Collect:
- The child of the provider host with its logon id
- The network logon (4624 type 3) that carried a remote call
- WMI activity records

## Intel
WMI is how ransomware operators run commands on other hosts with a signed tool. Groups: Wizard Spider (G0102) - [actor tradecraft map](../../intel/mappings/actor_tradecraft_map.md).

## Success Criteria
- Required telemetry exists (every event in expected_telemetry.md arrived with its fields)
- Detection triggers (`rasd evidence` reports FIRED for every detection above)
- Triage steps are actionable (the triage card answered the analyst's first questions)
- Response guidance is available (the response card and the DFIR playbook were usable)
- Cleanup is complete (the runner recorded cleanup: verified)
- Evidence is documented (evidence.md committed for every detection above)

## Status
Live status for this scenario is in the [validation matrix](../validation_matrix.md).

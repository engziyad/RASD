---
scenario: T1490_shadow_copy_deletion
technique: T1490
detections: [T1490_shadow_copy_deletion, T1490_shadow_copy_removed_from_powershell]
red_test: shadow_copy_removal
dfir_playbook: recovery_inhibition
---

# Purple Scenario: Recovery Removed Before Encryption (T1490 Inhibit System Recovery)

## Objective
Validate that deleting a shadow copy with vssadmin, the command ransomware runs before it encrypts, fires the recovery-removal detection, with nothing on the host lost that existed before the run.

## Red
Run `shadow_copy_removal`: one shadow copy of the system volume made through `Win32_ShadowCopy`, then `vssadmin delete shadows /shadow={<id>} /quiet` on exactly that copy; its second step removes another copy of its own from a PowerShell command line with `Remove-CimInstance`. It is also the second stage of the ransomware-style campaign (`rasd campaign show ransomware`).

Test folder: [`red/windows/shadow_copy_removal`](../../red/windows/shadow_copy_removal/) · expected telemetry: [expected_telemetry.md](../../red/windows/shadow_copy_removal/expected_telemetry.md)

## Telemetry
- Sysmon 1 / Security 4688 - vssadmin.exe with the delete shadows command line, account and parent
- Application log, source VSS - the service's own records after the deletion

## Detect
- [`T1490_shadow_copy_deletion`](../../detect/detections/T1490_shadow_copy_deletion/) - rule, tests, mutation tests, behaviour spec, KQL and SPL
- [`T1490_shadow_copy_removed_from_powershell`](../../detect/detections/T1490_shadow_copy_removed_from_powershell/) - the same removal from a PowerShell command line through Win32_ShadowCopy (the test's second step)

Run the full gate for this detection:

```bash
rasd test --filter T1490
rasd prove --filter T1490
rasd parity --filter T1490
```

## DFIR
Playbook: [recovery_inhibition.md](../../dfir/playbooks/recovery_inhibition.md). Collect:
- The deleting command and its parent
- The shadow copies that remain
- File activity on the host and its shares after the deletion

## Intel
Deleting shadow copies with vssadmin and WMIC is how ransomware operators prepare a host for encryption. Groups: Wizard Spider (G0102) - [actor tradecraft map](../../intel/mappings/actor_tradecraft_map.md).

## Success Criteria
- Required telemetry exists (every event in expected_telemetry.md arrived with its fields)
- Detection triggers (`rasd evidence` reports FIRED for every detection above)
- Triage steps are actionable (the triage card answered the analyst's first questions)
- Response guidance is available (the response card and the DFIR playbook were usable)
- Cleanup is complete (the runner recorded cleanup: verified)
- Evidence is documented (evidence.md committed for every detection above)
- No shadow copy that existed before the run was touched

## Status
Live status for this scenario is in the [validation matrix](../validation_matrix.md).

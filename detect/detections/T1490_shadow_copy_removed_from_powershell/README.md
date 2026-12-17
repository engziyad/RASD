# Shadow Copies Deleted From PowerShell

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1490](https://attack.mitre.org/techniques/T1490/) Inhibit System Recovery (impact) |
| **Severity** | `high` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational pending - [run the lab](../../../docs/OPERATIONAL_VALIDATION.md) |
| **Tests** | 7 true positive · 5 true negative · 4 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 91 variants (11 of them read by a shadow rule, not by the rule) |
| **Behaviour proof** | 1 of 4 variants proven for every event · 2 known gaps, each with an engine-confirmed event · 1 exclusion proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1490-shadow-copies-deleted-from-powershell)) |
| **Parity** | KQL and SPL identical to the rule on 1844 events · Defender advanced hunting identical on the same events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | fires on 1 of 1 public recordings of its behaviour · 1 alert · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1490_shadow_copy_removed_from_powershell.kql) · [SPL](../../../queries/spl/T1490_shadow_copy_removed_from_powershell.spl) · [Defender](../../../queries/mde/T1490_shadow_copy_removed_from_powershell.kql) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [shadow_copy_removal](../../../red/windows/shadow_copy_removal/) · DFIR: [recovery_inhibition](../../../dfir/playbooks/recovery_inhibition.md) · purple: [T1490_shadow_copy_deletion](../../../purple/scenarios/T1490_shadow_copy_deletion.md) |
<!-- rasd:facts:end -->

## Why this rule exists
Ransomware does not need vssadmin to remove the shadow copies a host would be restored from: PowerShell reads the
`Win32_ShadowCopy` class and deletes every instance in one line, and each deleted instance is a deleted copy. The
one-liner ships in ransomware loaders and in Atomic Red Team, and it runs from the same administrator session that
encrypts a minute later. The command-line tools are read by `T1490_shadow_copy_deletion`.

## Telemetry required
Process creation with the full command line: Sysmon event 1 (the generated KQL and SPL read Sysmon), or Security
4688 with command-line auditing on and `NewProcessName` remapped (it has no `OriginalFileName`). Script block logging
(4104) records the same code when it runs from a file.

## How the detection works
Selects Windows PowerShell or PowerShell 7 (by path, or by PE name when copied and renamed) whose command line names
`Win32_ShadowCopy` and removes instances: `.Delete(` (the object's own method, as `ForEach-Object {$_.Delete()}` calls
it), `Remove-CimInstance` or `Remove-WmiObject`.

## Evasion & coverage gaps
- The class and the method inside an encoded command: the shadow `class_and_removal_inside_encoded_command` reads
  both names inside the Base64 text, through quotes and blanks; `T1059.001_powershell_encoded_command` fires on the
  same process.
- A backtick inside the cmdlet name (`Remove-Cim`Instance`): the shadow `backtick_inside_cmdlet_name` reads it.
- The same code run from a script file, or built at run time, keeps the names off the command line.
- Deletion through the VSS API or WMI from a program of the intruder's own.

## False positives & tuning
Backup scripts that remove the copies they made themselves through WMI. Suppress in the SIEM by host, parent and the
exact command line with its change record; never by user or parent alone.

## Offensive validation
`red/windows/shadow_copy_removal`, step `shadow_copy_removal_powershell`, makes one shadow copy and deletes exactly that
copy with `Get-CimInstance Win32_ShadowCopy -Filter "ID='<id>'" | Remove-CimInstance` in a PowerShell command line. The
step has not been run on a lab host yet; the public Atomic Red Team T1490 recording holds the same one-liner.

## Test locally
```bash
rasd test --filter T1490_shadow_copy_removed
rasd certify --filter T1490_shadow_copy_removed
rasd shadow --filter T1490_shadow_copy_removed
```

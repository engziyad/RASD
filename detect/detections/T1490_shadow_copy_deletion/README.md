# Shadow Copies, Backup Catalog or Boot Recovery Removed

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1490](https://attack.mitre.org/techniques/T1490/) Inhibit System Recovery (impact) |
| **Severity** | `high` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 45/100 |
| **Tests** | 13 true positive · 15 true negative · 10 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 89 variants |
| **Behaviour proof** | 5 of 10 variants proven for every event · 3 known gaps, each with an engine-confirmed event · 2 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1490-shadow-copies-backup-catalog-or-boot-recovery-removed)) |
| **Parity** | KQL and SPL identical to the rule on 1976 events · Defender advanced hunting identical on the same events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | fires on 2 of 2 public recordings of its behaviour · 10 alerts · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1490_shadow_copy_deletion.kql) · [SPL](../../../queries/spl/T1490_shadow_copy_deletion.spl) · [Defender](../../../queries/mde/T1490_shadow_copy_deletion.kql) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [shadow_copy_removal](../../../red/windows/shadow_copy_removal/) · DFIR: [recovery_inhibition](../../../dfir/playbooks/recovery_inhibition.md) · purple: [T1490_shadow_copy_deletion](../../../purple/scenarios/T1490_shadow_copy_deletion.md) |
<!-- rasd:facts:end -->

## Why this rule exists
Before ransomware encrypts a host it removes what the host could be restored from: the Volume Shadow Copy
snapshots that Previous Versions and most restore tools read, the Windows Server Backup catalog and its backups,
and the boot manager's recovery environment. Each of these is one command with a tool Windows ships, run from the
same administrator session that will encrypt a minute later. Seen early, it is the last moment to isolate the host
before the files are gone.

## Telemetry required
Process creation with the full command line: Sysmon event 1 (the generated KQL and SPL read Sysmon), or Security
4688 with command-line auditing on and `NewProcessName` remapped (it has no `OriginalFileName`).

## How the detection works
Four branches, each a program and the command words that remove something:

- `vssadmin` with `delete shadows` (any options: `/all`, `/oldest`, `/shadow=`, `/for=`) or `delete shadowstorage`,
  each word optionally quoted, any letter case;
- `wmic` with `shadowcopy` and `delete` (the alias, alone or with a where clause);
- `wbadmin delete catalog`, `delete systemstatebackup` or `delete backup`;
- `bcdedit` setting `recoveryenabled` to any boolean spelling of false, or `bootstatuspolicy ignoreallfailures`.

Each program is read by its path or, when it was copied and renamed, by its PE name (`OriginalFileName`).

## Evasion & coverage gaps
- PowerShell removing `Win32_ShadowCopy` instances: `T1490_shadow_copy_removed_from_powershell` reads it.
- A quoted part inside a command word (`del""ete sha"dows"`, `recovery""enabled No`): the shadow
  `quote_inside_recovery_words` reads it. Whether vssadmin, wbadmin and bcdedit take such spellings has not been run on a
  lab host.
- Deletion through the VSS API or WMI from a program of the intruder's own writes no command line that names it.
- `diskshadow /s script.txt`: the delete command is in the script file.
- `vssadmin resize shadowstorage /maxsize=` shrinks the storage until the oldest copies are dropped; resizing is also
  routine administration, so it is not read here.

## False positives & tuning
Backup or imaging software that removes the shadow copies it made itself through `vssadmin` (most use the VSS API
and start no process), administrators freeing disk space, and kiosk images built with recovery turned off. Suppress
in the SIEM by host, parent and the copy's ID with its change record; never by user or parent alone.

## Offensive validation
`red/windows/shadow_copy_removal` creates one shadow copy of the system volume through `Win32_ShadowCopy`, records
its ID under the run marker's folder, and deletes exactly that copy with `vssadmin delete shadows /shadow={id}
/quiet`, the command ransomware runs on every copy. It is the second stage of the ransomware-style campaign
(`purple/campaigns/ransomware.yml`).

## Test locally
```bash
rasd test --filter T1490
rasd prove --filter T1490
rasd certify --filter T1490
rasd shadow --filter T1490
```

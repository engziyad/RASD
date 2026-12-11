# Suspicious Service Installation (PsExec-style / Command Services)

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1569.002](https://attack.mitre.org/techniques/T1569/002/) System Services: Service Execution (execution) · related: [T1021.002](https://attack.mitre.org/techniques/T1021/002/) Remote Services: SMB/Windows Admin Shares (lateral-movement) |
| **Severity** | `high` |
| **Maturity** | **Reference** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 90/100 |
| **Tests** | 26 true positive · 8 true negative · 7 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 94 variants |
| **Behaviour proof** | 5 of 9 variants proven for every event · 3 known gaps, each with an engine-confirmed event · 1 exclusion proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1569002-suspicious-service-installation-psexec-style--command-services)) |
| **Parity** | KQL and SPL identical to the rule on 491 events (RASD's offline KQL / SPL model) · the Splunk alert was raised by a live Splunk's own scheduler in the lab ([evidence](evidence.md)) |
| **Public data** | fires on 7 of 9 public recordings of its behaviour · held-out: 2 of 2 · 10 alerts · 0 labelled false positives · in-sample (changed after replaying them) · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1569.002_suspicious_service_installation.kql) · [SPL](../../../queries/spl/T1569.002_suspicious_service_installation.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [service_creation](../../../red/windows/service_creation/) · DFIR: [lateral_movement](../../../dfir/playbooks/lateral_movement.md) · DFIR: [service_installation](../../../dfir/playbooks/service_installation.md) · purple: [T1569.002_service_execution](../../../purple/scenarios/T1569.002_service_execution.md) |
<!-- rasd:facts:end -->

## Telemetry required
Windows **System log Event ID 7045** (Service Control Manager - new service installed). Enabled by default. Security **4697** (*Audit Security System Extension*) records the same installation but is not read by this rule, which would need its own rule on the Security log; use it during investigation.

## How the detection works
Most SMB lateral movement (PsExec, Impacket `psexec.py` / `smbexec.py`, CrackMapExec, many C2 `jump` commands) creates a service on the target. The rule matches **tool fingerprints** rather than one tool (`1 of susp_*`):

| Selection | Fingerprint |
|---|---|
| `susp_path` | `%COMSPEC%`, PowerShell, mshta or rundll32, or a share path (`\ADMIN$\`, or `\127.0.0.1\`: the IPv4 loopback literal only) in the ImagePath |
| `susp_shell` | The command interpreter itself as the service binary - `cmd.exe`, `cmd /c ...`, `"C:\Windows\System32\cmd.exe" /Q /c ...` - with or without arguments |
| `susp_writable_path` | AppData, ProgramData, Users\Public, any Temp folder or Downloads, with `\` or `/` separators. Defender's own kernel drivers under `ProgramData\Microsoft\Windows Defender` are filtered (`filter_defender_driver`: a `.sys` file in its Definition Updates or Platform folder) |
| `susp_script` | A `.bat` / `.cmd` service binary - CreateProcess runs it through cmd.exe implicitly |
| `susp_name` | Default service names of PsExec (`PSEXESVC`), PAExec, RemCom, CSExec and Impacket smbexec (`BTOBTO`) |
| `susp_random_exe` | Impacket psexec's `%SystemRoot%\<8 random letters>.exe` |

Rule mutation testing marks two of the names as *equivalent* (default PsExec and smbexec also match another selection); they stay for attribution, with the reason recorded in `tests/mutations.yml`.

## Evasion & coverage gaps
- **A tool told which names to use** - `psexec -r <name>` and Impacket's `psexec.py -service-name <name> -remote-binary-name <file>` leave the rule nothing it knows them by. The component still lands in the Windows folder, which the shadow [`program_in_the_windows_folder`](../../shadows/T1569.002_suspicious_service_installation/program_in_the_windows_folder.yml) reads under any name.
- **A program copied into `System32`** and installed under a name of the caller's (`sc.exe \\host create ... binPath= C:\Windows\System32\<file>.exe`). One 7045 record of it reads like a service of Windows itself; a first-seen service name or program per host closes it, or the file's creation in System32 over the network (Sysmon event 11 by the System process).
- Modifying an **existing** service's `ImagePath` (`sc config`) - no 7045; cover with Sysmon EID 13 on `Services\*\ImagePath`.
- WMI / WinRM / DCOM lateral movement - different telemetry entirely.
- A UNC path to the loopback written as `\\localhost\` or another 127.x address (`\\127.0.0.2\`) does not match the share fingerprint.
- A writable folder reached through its 8.3 short name (`C:\PROGRA~3\...`): the path branch reads long names only, and Program Files answers to the same letters with another digit, so the rule cannot tell them apart. The shadow `short_name_in_the_path` reads any alias in a new service's command.

## False positives & tuning
Administrators using Sysinternals PsExec. Correlate with change management and the source host (Security 4624 logon type 3 just before).

Every tuning - applied, proposed or rejected - is recorded in [`tuning.yml`](tuning.yml). `rasd tune --filter T1569.002` measures each proposal before it is applied: how many attack variants it would hide against how many corpus alerts it would remove.

## Offensive validation
[`red/windows/service_creation`](../../../red/windows/service_creation/) is built to produce the telemetry this rule reads, and its expected event is one of this rule's true positives (CI proves it matches). Run it on a lab VM, export the logs and turn the run into evidence:

```powershell
.\red\Invoke-RasdEmulation.ps1 -Test service_creation -LabConfirmed
.\red\Export-LabTelemetry.ps1 -Since (Get-Date).AddHours(-1) -OutFile .\lab-export.jsonl
```

```bash
rasd evidence --results <results>/emulation-results.json --logs lab-export.jsonl
```

## Test locally
```bash
rasd test --filter T1569.002
rasd prove --filter T1569.002
rasd parity --filter T1569.002
rasd explain T1569.002_suspicious_service_installation --tp 1
```

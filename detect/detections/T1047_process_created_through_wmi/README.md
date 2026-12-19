# Process Created Through WMI, by wmic or as a Shell Under the WMI Provider Host

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1047](https://attack.mitre.org/techniques/T1047/) Windows Management Instrumentation (execution) |
| **Severity** | `high` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 45/100 |
| **Tests** | 27 true positive · 12 true negative · 10 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 239 variants |
| **Behaviour proof** | 4 of 5 variants proven for every event · 1 known gap, each with an engine-confirmed event ([certificate](../../../docs/CERTIFICATES.md#t1047-process-created-through-wmi-by-wmic-or-as-a-shell-under-the-wmi-provider-host)) |
| **Parity** | KQL and SPL identical to the rule on 2270 events · Defender advanced hunting identical on the same events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | fires on 2 of 2 public recordings of its behaviour · 3 alerts · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1047_process_created_through_wmi.kql) · [SPL](../../../queries/spl/T1047_process_created_through_wmi.spl) · [Defender](../../../queries/mde/T1047_process_created_through_wmi.kql) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [wmi_process_create](../../../red/windows/wmi_process_create/) · DFIR: [lateral_movement](../../../dfir/playbooks/lateral_movement.md) · purple: [T1047_process_created_through_wmi](../../../purple/scenarios/T1047_process_created_through_wmi.md) |
<!-- rasd:facts:end -->

## Why this rule exists
`Win32_Process.Create` starts a program on any Windows host whose WMI an account can reach: on the host itself, or
from another host over DCOM with `wmic /node`, `Invoke-WmiMethod`, `Invoke-CimMethod` or Impacket's `wmiexec`. The
program always starts under `WmiPrvSE.exe`, the provider host that carries out the call, whoever sent it. A command
interpreter, PowerShell, a script host or a signed proxy binary there is how commands sent over WMI run, and it is
rarely how a host is administered.

## Telemetry required
Process creation with the parent's path: Sysmon event 1 (the generated KQL and SPL read Sysmon), or Security 4688
with `NewProcessName` and `ParentProcessName` remapped (it has no `OriginalFileName`). The network logon that
carried a remote call (Security 4624, type 3) shares its logon id with the child, which is how its source is found.

## How the detection works
Two ends of one call. On the target, a process whose parent ends in `\WmiPrvSE.exe` (the 64-bit and the 32-bit
provider host) and that is one of `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`,
`rundll32.exe`, `regsvr32.exe`, `certutil.exe` or `bitsadmin.exe`, by its path or, when it was copied and renamed, by
its PE name. On the caller, `wmic` (by path or PE name) with `process`, `call` and `create` on its command line:
`process call create` and `path win32_process call create`, locally or with `/node`.

## Evasion & coverage gaps
- A program started directly through the method (`whoami.exe`, `net.exe`, a tool copied to the host first): the hunt
  `queries/hunts/wmi_provider_host_children` lists every child of the provider host with the account and the source
  of the logon that carried the call, ranked by the host's own history.
- WMI event subscriptions whose consumers run without `Win32_Process.Create`, and code that stays inside a provider.
- A caller that is not wmic (`Invoke-CimMethod`, `Invoke-WmiMethod`, Impacket, a program of its own) leaves no
  command line naming the call on its host; its target side is what the rule reads.

## False positives & tuning
Management agents that run their commands through `Win32_Process.Create`, and PowerShell DSC configurations whose
resources start a shell (the Local Configuration Manager runs inside the provider host). Allow such a product in the
SIEM by the source of the network logon that carried the call, with its change record; never by parent or user.

## Offensive validation
`red/windows/wmi_process_create` asks WMI on the lab host to start `cmd.exe /c echo <marker>` through
`Invoke-CimMethod -ClassName Win32_Process -MethodName Create`, writing only into the run marker's folder, which its
cleanup removes. It is the second stage of the living-off-the-land campaign (`purple/campaigns/lotl.yml`).

## Test locally
```bash
rasd test --filter T1047
rasd prove --filter T1047
rasd certify --filter T1047
```

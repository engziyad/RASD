# Rundll32 Proxy Execution From Suspicious Context

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1218.011](https://attack.mitre.org/techniques/T1218/011/) System Binary Proxy Execution: Rundll32 (stealth) |
| **Severity** | `high` |
| **Maturity** | **Verified** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 75/100 |
| **Tests** | 24 true positive · 9 true negative · 7 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 205 variants |
| **Behaviour proof** | 10 of 15 variants proven for every event · 5 known gaps, each with an engine-confirmed event ([certificate](../../../docs/CERTIFICATES.md#t1218011-rundll32-proxy-execution-from-suspicious-context)) |
| **Parity** | KQL and SPL identical to the rule on 1921 events · Defender advanced hunting identical on the same events (RASD's offline KQL / SPL model) · the Splunk alert was raised by a live Splunk's own scheduler in the lab ([evidence](evidence.md)) |
| **Public data** | fires on 17 of 19 public recordings of its behaviour · held-out: 2 of 2 · 32 alerts · 0 labelled false positives · in-sample (changed after replaying them) · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1218.011_rundll32_suspicious_execution.kql) · [SPL](../../../queries/spl/T1218.011_rundll32_suspicious_execution.spl) · [Defender](../../../queries/mde/T1218.011_rundll32_suspicious_execution.kql) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [lsass_memory_access](../../../red/windows/lsass_memory_access/) · red: [rundll32_execution](../../../red/windows/rundll32_execution/) · DFIR: [lsass_access](../../../dfir/playbooks/lsass_access.md) · DFIR: [rundll32_proxy_execution](../../../dfir/playbooks/rundll32_proxy_execution.md) · purple: [T1218.011_rundll32](../../../purple/scenarios/T1218.011_rundll32.md) |
<!-- rasd:facts:end -->

## Telemetry required
Sysmon **EID 1** - the generated KQL and SPL read Sysmon. Security **4688** (with command-line auditing) works after remapping `NewProcessName` / `ParentProcessName` in `tools/mappings.yml`; it has no `OriginalFileName`, so the renamed-binary branch goes blind.

## How the detection works
`rundll32.exe` is signed by Microsoft and therefore often trusted by application control. The rule combines the image (path **or** `OriginalFileName`, so renaming does not help) with **any one of eight abuse patterns** (`1 of susp_*`):

| Selection | Abuse |
|---|---|
| `susp_script` | `javascript:` / `vbscript:` / `RunHTMLApplication` proxying script execution through mshtml |
| `susp_path` | AppData, ProgramData, Users\Public, Windows\Temp or Downloads anywhere in the command line - the DLL, or a file or path handed to its export (`\` or `/` separators) |
| `susp_minidump` | comsvcs.dll MiniDump LSASS dumping, by export name or by any number after `#`: rundll32 keeps the low 16 bits of the number and ignores what follows its digits, so `#24x`, `#65560`, `#131096` and `#-65512` are all MiniDump |
| `susp_noargs` | rundll32 with **no arguments**, a classic sacrificial process for injection (Cobalt Strike's default `spawnto`) |
| `susp_proxy_export` | Windows DLL exports that start another program: zipfldr `RouteTheCall`, advpack `RegisterOCX`, pcwutl `LaunchApplication` |
| `susp_shell_launch` | shell32 `ShellExec_RunDLL` and url.dll `FileProtocolHandler` / `OpenURL`, which hand any path or URL to the shell |
| `susp_unc` | a DLL loaded straight from a share (`rundll32 \\host\share\x.dll,Entry`), never copied to disk |
| `susp_profile_root` | a DLL, CPL or OCX dropped straight into a user profile (`C:\Users\bob\x.dll`) |

## Evasion & coverage gaps
- DLLs copied into `System32` first (requires admin) - cover with file-creation monitoring.
- Export called by ordinal from a legitimately-located but malicious DLL. (Any ordinal of comsvcs is covered, and a copy of comsvcs.dll under another name is not: its command line holds nothing of comsvcs; the mshtml ordinal `#135` is covered when the command line carries `javascript:` or `vbscript:`, and an ordinal call that hands mshtml a remote `.hta` without them is a gap.)
- A writable folder reached through its 8.3 short name (`C:\PROGRA~3\...`): the path branch reads long names only, and Program Files answers to the same letters with another digit, so the rule cannot tell them apart. The shadow `short_name_in_the_path` reads any alias in a path handed to rundll32.
- An INF section run through a setup export (`LaunchINFSection` of advpack and ieadvpack, `InstallHinfSection` of setupapi, `SetupInfObjectInstallAction` of syssetup), a DLL in a Windows folder users can write (`Windows\Tasks`, `Windows\tracing`, `Windows\Registration\CRMLog`, `System32\spool\drivers\color`) and a COM class named after `-sta`: the rule misses each and a shadow reads each ([`shadows.yml`](shadows.yml), proven in [`behavior.yml`](behavior.yml) and run on a lab host in `purple/evasion_board/azure-20261211-rundll32`).
- rundll32 with no arguments matches only when the command line is captured exactly (no trailing space or quotes).
- Network beaconing from rundll32 (Sysmon EID 3) is a powerful complement for the no-args case.

## False positives & tuning
Old installers that unpack DLLs into `%TEMP%`. Validate the parent process and the signer of the loaded DLL (Sysmon EID 7).

Every tuning - applied, proposed or rejected - is recorded in [`tuning.yml`](tuning.yml). `rasd tune --filter T1218.011` measures each proposal before it is applied: how many attack variants it would hide against how many corpus alerts it would remove.

## Offensive validation
[`red/windows/rundll32_execution`](../../../red/windows/rundll32_execution/) is built to produce the telemetry this rule reads, and its expected event is one of this rule's true positives (CI proves it matches). Run it on a lab VM, export the logs and turn the run into evidence:

```powershell
.\red\Invoke-RasdEmulation.ps1 -Test rundll32_execution -LabConfirmed
.\red\Export-LabTelemetry.ps1 -Since (Get-Date).AddHours(-1) -OutFile .\lab-export.jsonl
```

```bash
rasd evidence --results <results>/emulation-results.json --logs lab-export.jsonl
```

## Test locally
```bash
rasd test --filter T1218.011
rasd prove --filter T1218.011
rasd parity --filter T1218.011
rasd explain T1218.011_rundll32_suspicious_execution --tp 1
```

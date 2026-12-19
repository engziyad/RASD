# Files Packed by an Archive Tool Into a Staging Folder, With a Password or in Volumes

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1560.001](https://attack.mitre.org/techniques/T1560/001/) Archive Collected Data: Archive via Utility (collection) |
| **Severity** | `medium` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 45/100 |
| **Tests** | 16 true positive · 9 true negative · 8 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 124 variants |
| **Behaviour proof** | 4 of 7 variants proven for every event · 2 known gaps, each with an engine-confirmed event · 1 exclusion proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1560001-files-packed-by-an-archive-tool-into-a-staging-folder-with-a-password-or-in-volumes)) |
| **Parity** | KQL and SPL identical to the rule on 1989 events · Defender advanced hunting identical on the same events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | fires on 1 of 1 public recordings of its behaviour · 5 alerts · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1560.001_archive_staged_for_collection.kql) · [SPL](../../../queries/spl/T1560.001_archive_staged_for_collection.spl) · [Defender](../../../queries/mde/T1560.001_archive_staged_for_collection.kql) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [archive_staging](../../../red/windows/archive_staging/) · DFIR: [data_staging](../../../dfir/playbooks/data_staging.md) · purple: [T1560.001_archive_staged_for_collection](../../../purple/scenarios/T1560.001_archive_staged_for_collection.md) |
<!-- rasd:facts:end -->

## Why this rule exists
Before collected data leaves a host it is packed: one archive is easier to move than a folder of documents, a
password keeps its content from whatever inspects the traffic, and volumes pass size limits. Intruders use the tools
at hand, the `tar.exe` Windows ships since 2018 or a 7-Zip or RAR they bring, and write the archive where every
account can write and nobody looks. Packing is also ordinary work, so the rule reads the shape of staging: the folder,
the password, the volumes.

## Telemetry required
Process creation with the full command line: Sysmon event 1 (the generated KQL and SPL read Sysmon), or Security
4688 with command-line auditing on and `NewProcessName` remapped (it has no `OriginalFileName`).

## How the detection works
- `tar.exe` (or a copy by its PE name `bsdtar`) in any mode but extract and list (`-x`, `-t` alone or in a bundle,
  `--extract`, `--list`), with a staging folder on its command line;
- 7-Zip (`7z`, `7za`, `7zr`) or RAR (`rar`, `WinRAR`), or a copy by its PE name, running its add or update command
  (`a`, `u`) with a staging folder on its command line, a password (`-p`, or `-hp`, which hides the file names too) or
  volumes (`-v<size>`).

The staging folders are ProgramData, the public profile, the user's and Windows' temporary folders, PerfLogs and the
recycle bin, written with either slash.

## Evasion & coverage gaps
- An archive written by a relative path from a working folder the command line does not name, in the clear and whole.
- A quoted part inside the folder name, the add command or the password or volume switch (`C:\Pro""gramData\x.tar`,
  `-hp""secret`): the shadow `quote_inside_staged_archive_words` reads it; not run on a lab host.
- A slash before 7-Zip's or RAR's switch (`/p`, `/v`) is not read: whether they take it has not been run on a lab host
  (detect/evasion/resistance.json lists the seven spellings).
- Archives built inside PowerShell (`Compress-Archive`, `System.IO.Compression`) or the intruder's own program.
- Other archivers (WinZip, `makecab`, `compact`, a tool the intruder brings under its own name and PE name).
- An archive written to a folder of the intruder's choosing outside the staging folders, in the clear and whole.

## False positives & tuning
Administrators and support scripts that pack logs into a temporary folder before collecting them, and software that
ships or backs up its own data as password-protected archives. Suppress in the SIEM by host, parent and the exact
command line with its change record; never by folder alone.

## Offensive validation
`red/windows/archive_staging` writes five documents under the run marker's folder in ProgramData and packs them with
`tar.exe -a -c -f`, the collection step before exfiltration; nothing leaves the host and cleanup removes the folder.
It is the last stage of the APT-style campaign (`purple/campaigns/apt.yml`).

## Test locally
```bash
rasd test --filter T1560.001
rasd prove --filter T1560.001
rasd certify --filter T1560.001
```

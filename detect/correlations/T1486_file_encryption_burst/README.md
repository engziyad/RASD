# File Encryption Burst - One Process Writing Many Documents Under an Appended Extension

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1486](https://attack.mitre.org/techniques/T1486/) Data Encrypted for Impact (impact) |
| **Severity** | `high` |
| **Type** | Sigma correlation · >= 10 distinct TargetFilename per Computer, Image in 5m windows · base rule [`document_written_under_appended_extension`](base.yml) |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational pending - [run the lab](../../../docs/OPERATIONAL_VALIDATION.md) |
| **Tests** | base rule: 10 true positive · 25 true negative · 9 technique mutations · 10 scenarios (4 fire, 6 silent) |
| **Proof** | base rule: 100% of 26 mutants killed · fuzzer resistance 100% over 30 variants · correlation: 6/6 parameter mutants killed |
| **Behaviour proof** | base rule: 1 of 6 variants proven for every event · 1 known gap, each with an engine-confirmed event · 4 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1486-document-written-under-an-appended-extension)) |
| **Parity** | base filter identical on 164 events · aggregation identical in SPL and KQL on 1120 runs (160 sequences × 7 parameter sets) |
| **Guarantee** | a burst of 19+ always alerts, whatever the window alignment (checked with the engine at 120 alignments × 3 spreads); 18 can be split by a boundary |
| **Public data** | no public dataset records it yet · [why](public_evidence.md) |
| **Rule** | [`correlation.yml`](correlation.yml) · [`base.yml`](base.yml) · [KQL](../../../queries/kql/correlations/T1486_file_encryption_burst.kql) · [SPL](../../../queries/spl/correlations/T1486_file_encryption_burst.spl) · [scenarios](tests/scenarios.yml) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [file_encryption](../../../red/windows/file_encryption/) · DFIR: [file_encryption](../../../dfir/playbooks/file_encryption.md) · purple: [T1486_file_encryption_burst](../../../purple/scenarios/T1486_file_encryption_burst.md) |
<!-- rasd:facts:end -->

## Telemetry required
Sysmon **11** (FileCreate) for files whose name carries a document's extension followed by another, from every host that holds documents, file servers first. The lab's configuration [`red/lab/sysmon-rasd.xml`](../../../red/lab/sysmon-rasd.xml) logs exactly those: common public Sysmon configurations log FileCreate for a few folders and executable extensions only, and would leave this correlation blind. Defender for Endpoint's `DeviceFileEvents` (`ActionType` `FileCreated`) carries the same record without a Sysmon configuration. `Computer`, `Image` and `TargetFilename` are the fields the correlation groups and counts.

## How the detection works
Ransomware that writes each encrypted copy as a new file and then removes the original leaves one file creation per document, named after the document with the family's marker appended: `doc01.txt.rasdlock`, `budget.xlsx.locked`, `invoice.pdf.id-1A2B.[mail].dharma`, `.medusa` ([ATT&CK T1486](https://attack.mitre.org/techniques/T1486/)). One such file is an accident; many from one process within minutes are an encryptor at work.

This is a [Sigma correlation rule](correlation.yml) (`value_count`) over a [base rule](base.yml):

| Part | What it does |
|---|---|
| Base rule `document_written_under_appended_extension` | Keeps a file creation whose name ends with a document's extension (Office, PDF, text, images, archives, databases, mail stores, virtual disks) followed by one more extension of any form. Drops the suffixes editors, browsers, backup, archive and signing tools add (`.tmp`, `.crdownload`, `.part`, `.bak`, `.old`, `.gz`, `.zip`, `.7z`, `.lnk`, `.sig`, `.sha256`, a number). Never alerts on its own. |
| Correlation | Counts **distinct `TargetFilename`** per **`Computer` and `Image`** in tumbling **5-minute** windows and alerts at **10 or more**. |

Grouping by process image keeps the many workers of one encryptor together, and a file server encrypted over SMB from another host is counted under the server's own `System` process, which writes every file an SMB client sends.

## What RASD proves about it
`rasd correlate --filter T1486 -v` checks, on every commit:

- **Base rule** - true positives fire, true negatives stay silent, every value of every filter is held in place by a test, fuzzer variants still fire, and its KQL and SPL filters equal the rule. `rasd certify` proves the base rule fires on every file name its behaviour spec describes and stays quiet on every working copy, backup copy, packed or signed copy and numbered volume.
- **Scenarios** - the lab emulation, exactly the threshold, one below it, a slow encryptor, one file rewritten many times, two processes and two hosts each below the threshold, a file server encrypted over SMB, a burst of downloads, and one pinned known limit.
- **Correlation mutants** - threshold +1 and -1, window x2, each group-by field dropped, events counted instead of files: each one gets at least one scenario wrong.
- **Aggregation parity** - the generated [SPL](../../../queries/spl/correlations/T1486_file_encryption_burst.spl) and [KQL](../../../queries/kql/correlations/T1486_file_encryption_burst.kql) are parsed back and run with each SIEM's semantics on every scenario and on seeded random sequences.
- **Burst guarantee** - **19 or more documents within 5 minutes always alert**, whatever the window alignment.

## Evasion & coverage gaps
- **Encryption in place, then a rename** - Sysmon writes no record for a rename; Defender's `FileRenamed` record would carry it, and this correlation does not read it.
- **The name kept, or replaced by a random one** - nothing of the document's extension is left to read.
- **A left-out suffix** - a family that appends `.bak`, `.zip`, `.old` or a number writes exactly what a backup or archive tool writes (a known gap of the base rule's behaviour spec).
- **Slow or spread encryption** - under ten documents per process in 5 minutes, many process images or many hosts each below the threshold, or 10 to 18 documents split by a window boundary.
- **No sensor where the files are** - a file server without Sysmon or Defender sees its shares encrypted and records nothing.

## False positives & tuning
A sanctioned tool that encrypts or signs documents in bulk under an extension of its own (GnuPG, AxCrypt, AES Crypt), and migration or archiving jobs that write each document again under a suffix of their own. The [tuning guide](tuning.yml) suppresses such a job by host, process path and folder in the SIEM rather than by extension.

## Offensive validation
The [file encryption red test](../../../red/windows/file_encryption/) writes twenty documents of its own under its run marker, encrypts each with AES-256 into `<name>.rasdlock`, removes the plain copy, leaves a note, and keeps the key so its cleanup decrypts every file and checks its hash before removing anything. It is the encryption stage of the [ransomware-style campaign](../../../purple/campaigns/ransomware.yml).

## Test locally
```bash
rasd correlate --filter T1486 -v
rasd certify --filter T1486 -v
```

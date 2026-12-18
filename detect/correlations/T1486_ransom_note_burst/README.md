# Ransom Note Burst - One Process Leaving a Note in Many Folders

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1486](https://attack.mitre.org/techniques/T1486/) Data Encrypted for Impact (impact) |
| **Severity** | `high` |
| **Type** | Sigma correlation · >= 10 distinct TargetFilename per Computer, Image in 5m windows · base rule [`ransom_note_written`](base.yml) |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 45/100 |
| **Tests** | base rule: 16 true positive · 16 true negative · 9 technique mutations · 10 scenarios (4 fire, 6 silent) |
| **Proof** | base rule: 100% of 0 mutants killed · fuzzer resistance 100% over 48 variants · correlation: 6/6 parameter mutants killed |
| **Behaviour proof** | base rule: 1 of 5 variants proven for every event · 2 known gaps, each with an engine-confirmed event · 2 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1486-file-named-like-a-ransom-note-written)) |
| **Parity** | base filter identical on 220 events · aggregation identical in SPL and KQL on 1120 runs (160 sequences × 7 parameter sets) |
| **Guarantee** | a burst of 19+ always alerts, whatever the window alignment (checked with the engine at 120 alignments × 3 spreads); 18 can be split by a boundary |
| **Public data** | fires on 1 of 1 public recordings of its behaviour · 1 alert · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`correlation.yml`](correlation.yml) · [`base.yml`](base.yml) · [KQL](../../../queries/kql/correlations/T1486_ransom_note_burst.kql) · [SPL](../../../queries/spl/correlations/T1486_ransom_note_burst.spl) · [scenarios](tests/scenarios.yml) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [file_encryption](../../../red/windows/file_encryption/) · DFIR: [file_encryption](../../../dfir/playbooks/file_encryption.md) · purple: [T1486_file_encryption_burst](../../../purple/scenarios/T1486_file_encryption_burst.md) |
<!-- rasd:facts:end -->

## Telemetry required
Sysmon **11** (FileCreate) for `.txt`, `.hta`, `.html`, `.htm` and `.rtf` files whose name reads like a ransom note, from every host that holds documents, file servers first. The lab's configuration [`red/lab/sysmon-rasd.xml`](../../../red/lab/sysmon-rasd.xml) logs exactly those: common public Sysmon configurations log FileCreate for a few folders and executable extensions only, and would leave this correlation blind. Defender for Endpoint's `DeviceFileEvents` (`ActionType` `FileCreated`) carries the same record without a Sysmon configuration. `Computer`, `Image` and `TargetFilename` are the fields the correlation groups and counts.

## How the detection works
Ransomware leaves its note in every folder it reaches, named so the victim opens it: `cHpfiXA9s.README.txt`, `HOW_TO_DECRYPT.txt`, `Restore-My-Files.txt`, `RECOVER-FILES.txt` ([ATT&CK T1486](https://attack.mitre.org/techniques/T1486/)). It does so whether it writes each encrypted copy as a new file, which the file encryption burst [`T1486_file_encryption_burst`](../T1486_file_encryption_burst/) reads, or encrypts each file in place and renames it, which leaves no file creation of the documents at all. LockBit's run in the Splunk attack range is the second kind: its recording holds no encrypted file and 749 notes, one per folder, in under three minutes.

This is a [Sigma correlation rule](correlation.yml) (`value_count`) over a [base rule](base.yml):

| Part | What it does |
|---|---|
| Base rule `ransom_note_written` | Keeps a file creation whose own name (never its folder's) carries `readme` (also `read me`, `read_me`, `read-me`), `crypt` (`decrypt`, `encrypted`), `restore`, `recover`, `ransom`, `how to`, `instruction` or `unlock`, and ends in `.txt`, `.hta`, `.html`, `.htm` or `.rtf`. Never alerts on its own. |
| Correlation | Counts **distinct `TargetFilename`** per **`Computer` and `Image`** in tumbling **5-minute** windows and alerts at **10 or more**. |

A note of one name in ten folders is ten distinct files. Grouping by process image keeps the many workers of one encryptor together, and a file server encrypted over SMB from another host is counted under the server's own `System` process.

## What RASD proves about it
`rasd correlate --filter T1486 -v` checks, on every commit:

- **Base rule** - true positives fire, true negatives stay silent, fuzzer variants still fire, and its KQL and SPL filters equal the rule. `rasd certify` proves the base rule fires on every note name its behaviour spec describes, stays quiet on the words in a folder's name and on Markdown and log files, and confirms its two known gaps with the engine.
- **Scenarios** - the lab emulation, an encryptor that renames in place, exactly the threshold, one below it, one note rewritten in one folder, two processes and two hosts each below the threshold, a file server encrypted over SMB, a package install writing Markdown readmes, and one pinned known limit.
- **Correlation mutants** - threshold +1 and -1, window x2, each group-by field dropped, events counted instead of files: each one gets at least one scenario wrong.
- **Aggregation parity** - the generated SPL and KQL are parsed back and run with each SIEM's semantics on every scenario and on seeded random sequences.
- **Burst guarantee** - **19 or more notes within 5 minutes always alert**, whatever the window alignment.

## Evasion & coverage gaps
- **A note named without the words** - `info.hta`, a family tag and an id, a sentence about a security event (a known gap of the base rule's behaviour spec).
- **A note left as a PDF or a picture**, or no note at all (a known gap).
- **Few notes** - a family that leaves one note on the desktop or one per share root, under ten per process in 5 minutes, or 10 to 18 notes split by a window boundary.
- **Spread writing** - notes written from many process images or many hosts, each below the threshold.
- **No sensor where the files are** - a file server without Sysmon or Defender records nothing.

## False positives & tuning
An installer, an archive extraction or a source checkout that writes a readme into ten or more folders of one tree. The [tuning guide](tuning.yml) suppresses a known build host's checkouts in the SIEM by host group, process path and folder rather than by the note's name.

## Offensive validation
The [file encryption red test](../../../red/windows/file_encryption/) writes one document of its own into each of twenty folders under its run marker, encrypts each with AES-256 into `<name>.rasdlock`, removes the plain copy and leaves a note in each folder, and keeps the key so its cleanup decrypts every file and checks its hash before removing anything. It is the encryption stage of the [ransomware-style campaign](../../../purple/campaigns/ransomware.yml) and raises this correlation and the file encryption burst together.

## Test locally
```bash
rasd correlate --filter T1486_ransom -v
rasd certify --filter T1486 -v
```

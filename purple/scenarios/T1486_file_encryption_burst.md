---
scenario: T1486_file_encryption_burst
technique: T1486
detections: [T1486_file_encryption_burst, T1486_ransom_note_burst]
red_test: file_encryption
dfir_playbook: file_encryption
---

# Purple Scenario: Documents Encrypted in a Burst (T1486 Data Encrypted for Impact)

## Objective
Validate that encrypting documents the way ransomware that writes each encrypted copy as a new file does, and leaving a note in every folder, raises the file encryption burst and the ransom note burst correlations, with every file the run touched recovered exactly afterwards.

## Red
Run `file_encryption`: twenty documents the run writes one per folder under `C:\ProgramData\<marker>\file_encryption\data`, each encrypted with AES-256 into `<name>.rasdlock`, the plain copy removed and a note of one name left in each of the twenty folders; the key and every file's hash are kept for cleanup. It is also the third stage of the ransomware-style campaign (`rasd campaign show ransomware`).

Test folder: [`red/windows/file_encryption`](../../red/windows/file_encryption/) · expected telemetry: [expected_telemetry.md](../../red/windows/file_encryption/expected_telemetry.md)

## Telemetry
- Sysmon 11 - one file creation per document, named after it with `.rasdlock` appended, with the writing process
- Sysmon 11 - one file creation per note, `README-<marker>.txt` in each folder, with the writing process
- Sysmon 1 / Security 4688 - the process that wrote them

## Detect
- [`T1486_file_encryption_burst`](../../detect/correlations/T1486_file_encryption_burst/) - correlation, base rule, scenarios, parameter mutants, behaviour spec, KQL and SPL
- [`T1486_ransom_note_burst`](../../detect/correlations/T1486_ransom_note_burst/) - correlation, base rule, scenarios, parameter mutants, behaviour spec, KQL and SPL

Run the full gate for this detection:

```bash
rasd correlate --filter T1486 -v
rasd certify --filter T1486 -v
```

## DFIR
Playbook: [file_encryption.md](../../dfir/playbooks/file_encryption.md). Collect:
- The file creation records of the burst and of the notes
- A sample of the written files and one note
- The writing process and its parent chain

## Intel
Ransomware families write each encrypted file under a marker of their own; Medusa Group appends `.medusa` to the files it encrypts. Groups: Medusa Group (G1051) - [actor tradecraft map](../../intel/mappings/actor_tradecraft_map.md).

## Success Criteria
- Required telemetry exists (every event in expected_telemetry.md arrived with its fields)
- Detection triggers (`rasd evidence` reports FIRED for both correlations above)
- Triage steps are actionable (the triage card answered the analyst's first questions)
- Response guidance is available (the response card and the DFIR playbook were usable)
- Cleanup is complete (the runner recorded cleanup: verified, every file recovered to its hash)
- Evidence is documented (evidence.md committed for both correlations above)

## Status
Live status for this scenario is in the [validation matrix](../validation_matrix.md).

---
rasd_evidence: 1
detection: T1486_file_encryption_burst
technique: T1486
result: fired
run_utc: '2026-12-18T11:37:14.946450Z'
host: FS01
test: file_encryption
step: encrypt_run_files
marker: rasd_77b7a542
bound_by: host and time window; client address
latency_seconds: 0.573
matched_events: 20
correlation:
  condition: '>= 10 distinct TargetFilename per Computer, Image in 5m windows'
  window_start: '2026-12-18T11:35:00.000Z'
  group:
    Computer: FS01.lab.local
    Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
  value_count: 20
  event_count: 20
  first_event: '2026-12-18T11:37:15.481Z'
  last_event: '2026-12-18T11:37:15.601Z'
  threshold_reached: '2026-12-18T11:37:15.519Z'
  values:
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share01\doc01.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share02\doc02.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share03\doc03.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share04\doc04.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share05\doc05.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share06\doc06.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share07\doc07.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share08\doc08.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share09\doc09.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share10\doc10.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share11\doc11.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share12\doc12.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share13\doc13.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share14\doc14.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share15\doc15.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share16\doc16.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share17\doc17.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share18\doc18.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share19\doc19.txt.rasdlock
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share20\doc20.txt.rasdlock
cleanup: verified
artifacts: []
siem: null
inputs:
  results:
    file: emulation-results.json
    sha256: 9d770f33a6ca35df8eb40dd556e35a64b89c9f79cd71bd5d0c2b9c9eaee530a7
  telemetry:
  - file: lab-export.jsonl
    sha256: 3789a4c7c7733839c192b610bd291fb14e35273285e99314c068275a81422d73
  profile: sysmon-native
  run:
    file: lab-20261218-113713.zip
    sha256: a63da0c11485b30c4cc370bee752459ee4dafed83c41cefba08438caff30b58d
    sha256_file: matched
  verification: standard
operational_score: 45
---

# Lab evidence · File Encryption Burst - One Process Writing Many Documents Under an Appended Extension

| | |
|---|---|
| Emulation step | Files the run created encrypted with AES-256, key kept for recovery |
| Host · user | FS01 · LAB\FS01$ |
| Step window (UTC) | 2026-12-18T11:37:14.9464503Z → 2026-12-18T11:37:15.7277137Z |
| Correlation | >= 10 distinct TargetFilename per Computer, Image in 5m windows |
| Alert | 20 distinct TargetFilename from FS01.lab.local|C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe in the window from 2026-12-18T11:35:00.000Z |
| Events counted | 20 (2026-12-18T11:37:15.481Z → 2026-12-18T11:37:15.601Z) |
| Threshold reached (UTC) | 2026-12-18T11:37:15.519Z |
| SIEM alert | not provided |
| Telemetry latency | 0.6 s - step start → the event that reached the threshold |
| SIEM alert latency | - |
| SIEM pipeline delay | - |
| DFIR artifacts | 0 collected and hashed |
| Cleanup | verified |

## Operational Score

| Area | Points |
|---|---:|
| Lab evidence | 35 / 35 |
| SIEM result | 0 / 25 |
| Detection latency | 0 / 15 |
| DFIR evidence | 0 / 15 |
| Cleanup | 10 / 10 |
| **Total** | **45 / 100** |

## Events counted (first 10 of 20, fields the correlation reads)

```json
[
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.4817255Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share01\\doc01.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.5194720Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share02\\doc02.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.5195200Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share03\\doc03.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.5195691Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share04\\doc04.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.5196223Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share05\\doc05.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.5196702Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share06\\doc06.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.5197569Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share07\\doc07.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.5198062Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share08\\doc08.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.5198513Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share09\\doc09.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.5198991Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share10\\doc10.txt.rasdlock"
  }
]
```

## Verify

Hash the raw files and compare them with `inputs` above, then re-run:

```bash
rasd evidence --run lab-20261218-113713.zip --dry-run
rasd evidence --results emulation-results.json --logs lab-export.jsonl --dry-run
rasd correlate --filter T1486_file_encryption_burst --logs lab-export.jsonl
```

<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>

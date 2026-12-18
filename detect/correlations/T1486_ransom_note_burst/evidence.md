---
rasd_evidence: 1
detection: T1486_ransom_note_burst
technique: T1486
result: fired
run_utc: '2026-12-18T11:37:14.946450Z'
host: FS01
test: file_encryption
step: encrypt_run_files
marker: rasd_77b7a542
bound_by: host and time window; client address
latency_seconds: 0.699
matched_events: 20
correlation:
  condition: '>= 10 distinct TargetFilename per Computer, Image in 5m windows'
  window_start: '2026-12-18T11:35:00.000Z'
  group:
    Computer: FS01.lab.local
    Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
  value_count: 20
  event_count: 20
  first_event: '2026-12-18T11:37:15.645Z'
  last_event: '2026-12-18T11:37:15.646Z'
  threshold_reached: '2026-12-18T11:37:15.645Z'
  values:
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share01\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share02\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share03\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share04\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share05\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share06\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share07\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share08\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share09\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share10\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share11\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share12\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share13\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share14\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share15\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share16\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share17\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share18\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share19\README-rasd_77b7a542.txt
  - C:\ProgramData\rasd_77b7a542\file_encryption\data\share20\README-rasd_77b7a542.txt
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

# Lab evidence · Ransom Note Burst - One Process Leaving a Note in Many Folders

| | |
|---|---|
| Emulation step | Files the run created encrypted with AES-256, key kept for recovery |
| Host · user | FS01 · LAB\FS01$ |
| Step window (UTC) | 2026-12-18T11:37:14.9464503Z → 2026-12-18T11:37:15.7277137Z |
| Correlation | >= 10 distinct TargetFilename per Computer, Image in 5m windows |
| Alert | 20 distinct TargetFilename from FS01.lab.local|C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe in the window from 2026-12-18T11:35:00.000Z |
| Events counted | 20 (2026-12-18T11:37:15.645Z → 2026-12-18T11:37:15.646Z) |
| Threshold reached (UTC) | 2026-12-18T11:37:15.645Z |
| SIEM alert | not provided |
| Telemetry latency | 0.7 s - step start → the event that reached the threshold |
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
    "TimeCreated": "2026-12-18T11:37:15.6450110Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share01\\README-rasd_77b7a542.txt"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.6450966Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share02\\README-rasd_77b7a542.txt"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.6451775Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share03\\README-rasd_77b7a542.txt"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.6452560Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share04\\README-rasd_77b7a542.txt"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.6453357Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share05\\README-rasd_77b7a542.txt"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.6454153Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share06\\README-rasd_77b7a542.txt"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.6454926Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share07\\README-rasd_77b7a542.txt"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.6455719Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share08\\README-rasd_77b7a542.txt"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.6456509Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share09\\README-rasd_77b7a542.txt"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-18T11:37:15.6457312Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_77b7a542\\file_encryption\\data\\share10\\README-rasd_77b7a542.txt"
  }
]
```

## Verify

Hash the raw files and compare them with `inputs` above, then re-run:

```bash
rasd evidence --run lab-20261218-113713.zip --dry-run
rasd evidence --results emulation-results.json --logs lab-export.jsonl --dry-run
rasd correlate --filter T1486_ransom_note_burst --logs lab-export.jsonl
```

<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>

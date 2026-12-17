---
rasd_evidence: 1
detection: T1486_file_encryption_burst
technique: T1486
result: fired
run_utc: '2026-12-17T19:45:12.432215Z'
host: FS01
test: file_encryption
step: encrypt_run_files
marker: rasd_cb711959
bound_by: host and time window; client address
latency_seconds: 0.864
matched_events: 20
correlation:
  condition: '>= 10 distinct TargetFilename per Computer, Image in 5m windows'
  window_start: '2026-12-17T19:45:00.000Z'
  group:
    Computer: FS01.lab.local
    Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
  value_count: 20
  event_count: 20
  first_event: '2026-12-17T19:45:13.215Z'
  last_event: '2026-12-17T19:45:13.334Z'
  threshold_reached: '2026-12-17T19:45:13.296Z'
  values:
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc01.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc02.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc03.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc04.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc05.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc06.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc07.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc08.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc09.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc10.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc11.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc12.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc13.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc14.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc15.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc16.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc17.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc18.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc19.txt.rasdlock
  - C:\ProgramData\rasd_cb711959\file_encryption\data\doc20.txt.rasdlock
cleanup: verified
artifacts: []
siem: null
inputs:
  results:
    file: emulation-results.json
    sha256: 46b39691c565f2bad1aa8e76926da5f5f10483785fa5091ba3516f5f48d504d1
  telemetry:
  - file: lab-export.jsonl
    sha256: 0943c6c655741ea576478d905ebfbb7a4e34d403cd45bb3a15bf010749b3f23e
  profile: sysmon-native
  run:
    file: ransomware-20261217-194504.zip
    sha256: 47290efd93bf12de39fb4f1c1f2605816a96c2f1be359218cfa259b9a8fe9714
    sha256_file: matched
  verification: standard
operational_score: 45
---

# Lab evidence · File Encryption Burst - One Process Writing Many Documents Under an Appended Extension

| | |
|---|---|
| Emulation step | Files the run created encrypted with AES-256, key kept for recovery |
| Host · user | FS01 · LAB\FS01$ |
| Step window (UTC) | 2026-12-17T19:45:12.4322156Z → 2026-12-17T19:45:13.4322152Z |
| Correlation | >= 10 distinct TargetFilename per Computer, Image in 5m windows |
| Alert | 20 distinct TargetFilename from FS01.lab.local|C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe in the window from 2026-12-17T19:45:00.000Z |
| Events counted | 20 (2026-12-17T19:45:13.215Z → 2026-12-17T19:45:13.334Z) |
| Threshold reached (UTC) | 2026-12-17T19:45:13.296Z |
| SIEM alert | not provided |
| Telemetry latency | 0.9 s - step start → the event that reached the threshold |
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
    "TimeCreated": "2026-12-17T19:45:13.2158689Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc01.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-17T19:45:13.2540255Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc02.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-17T19:45:13.2540934Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc03.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-17T19:45:13.2541428Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc04.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-17T19:45:13.2541918Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc05.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-17T19:45:13.2542409Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc06.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-17T19:45:13.2543346Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc07.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-17T19:45:13.2543843Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc08.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-17T19:45:13.2965265Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc09.txt.rasdlock"
  },
  {
    "EventID": 11,
    "TimeCreated": "2026-12-17T19:45:13.2966191Z",
    "Computer": "FS01.lab.local",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "TargetFilename": "C:\\ProgramData\\rasd_cb711959\\file_encryption\\data\\doc10.txt.rasdlock"
  }
]
```

## Verify

Hash the raw files and compare them with `inputs` above, then re-run:

```bash
rasd evidence --run ransomware-20261217-194504.zip --dry-run
rasd evidence --results emulation-results.json --logs lab-export.jsonl --dry-run
rasd correlate --filter T1486_file_encryption_burst --logs lab-export.jsonl
```

<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>

---
rasd_evidence: 1
detection: T1110.003_password_spray_burst
technique: T1110.003
result: fired
run_utc: '2026-12-05T05:36:14.206349Z'
host: FS01
test: password_spray_simulation
step: spray
marker: rasd_4019db16
bound_by: host and time window; client address
latency_seconds: 0.777
matched_events: 10
correlation:
  condition: '>= 5 distinct TargetUserName per IpAddress in 10m windows'
  window_start: '2026-12-05T05:30:00.000Z'
  group:
    IpAddress: 192.168.56.132
  value_count: 10
  event_count: 10
  first_event: '2026-12-05T05:36:14.893Z'
  last_event: '2026-12-05T05:36:15.099Z'
  threshold_reached: '2026-12-05T05:36:14.982Z'
  values:
  - lab_user01
  - lab_user02
  - lab_user03
  - lab_user04
  - lab_user05
  - lab_user06
  - lab_user07
  - lab_user08
  - lab_user09
  - lab_user10
cleanup: verified
artifacts: []
siem:
  alerts: 1
  first_alert_utc: '2026-12-05T05:50:09Z'
  alert_name: RASD - T1110.003_password_spray_burst
  latency_seconds: 834.794
  pipeline_seconds: 834.017
  platform: 'Splunk Enterprise 10.6.2.5 (build b07ce3b48d58), Trial licence; apps:
    rasd 2.0.0, rasd_fields 2.0.0, rasd_shadow_lab; vendor add-ons: none'
inputs:
  results:
    file: emulation-results.json
    sha256: f684e7fa54a2afd6552e23a095f2092b4d53c1fd933b2ca70c234c0ce5a85693
  telemetry:
  - file: lab-export.jsonl
    sha256: b1f79a3f39f34d4ea570a38265c3a59c04637a372479c411bc2ccd38523cbd9e
  - file: dc-export.jsonl
    sha256: 7c8f608c5bb8cf218b0769f8444f8f7970b0bdcfab5dddcadf54fd001f815ac0
  profile: sysmon-native
  manifest:
    file: lab-run-manifest.json
    sha256: 0c7e9a7dece57239f694685029132e60ad9d93dcba52a06b96ce66f1a1a406c6
    verified:
    - emulation-results.json
    - lab-export.jsonl
  run:
    file: lab-20261205-053556.zip
    sha256: c42f3b400f4ed8b47d76248d672354be8c65f060615940d960288816ca93cd68
    sha256_file: matched
  verification: strict
  siem:
  - file: siem-alerts.csv
    sha256: ec23a998a318ec5670bac41ef868c81b33e62ff93fdcba16e871e0fcd0a8339e
  - file: siem.json
    sha256: 17e8e4a8f6cf115fe83c4b33452060ffe4b4847e2d64501f9cb4c4fcd02b4e4d
operational_score: 75
---

# Lab evidence · Password Spray - One Source Failing Authentication for Many Accounts

| | |
|---|---|
| Emulation step | One failed LDAP bind per lab account with a random password |
| Host · user | FS01 · LAB\FS01$ |
| Step window (UTC) | 2026-12-05T05:36:14.2063491Z → 2026-12-05T05:36:15.0998414Z |
| Correlation | >= 5 distinct TargetUserName per IpAddress in 10m windows |
| Alert | 10 distinct TargetUserName from 192.168.56.132 in the window from 2026-12-05T05:30:00.000Z |
| Events counted | 10 (2026-12-05T05:36:14.893Z → 2026-12-05T05:36:15.099Z) |
| Threshold reached (UTC) | 2026-12-05T05:36:14.982Z |
| SIEM alert | RASD - T1110.003_password_spray_burst at 2026-12-05T05:50:09Z |
| SIEM | Splunk Enterprise 10.6.2.5 (build b07ce3b48d58), Trial licence; apps: rasd 2.0.0, rasd_fields 2.0.0, rasd_shadow_lab; vendor add-ons: none |
| Telemetry latency | 0.8 s - step start → the event that reached the threshold |
| SIEM alert latency | 835 s - step start → the SIEM alert (scored) |
| SIEM pipeline delay | 834 s - threshold reached → alert: forwarding, indexing and the wait for the window to close |
| DFIR artifacts | 0 collected and hashed |
| Cleanup | verified |

## Operational Score

| Area | Points |
|---|---:|
| Lab evidence | 35 / 35 |
| SIEM result | 25 / 25 |
| Detection latency | 5 / 15 |
| DFIR evidence | 0 / 15 |
| Cleanup | 10 / 10 |
| **Total** | **75 / 100** |

## Events counted (first 10 of 10, fields the correlation reads)

```json
[
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:14.8932920Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user01",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:14.9191410Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user02",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:14.9397576Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user03",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:14.9607823Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user04",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:14.9829702Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user05",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:15.0050098Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user06",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:15.0290486Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user07",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:15.0514016Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user08",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:15.0749494Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user09",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-05T05:36:15.0994256Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user10",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  }
]
```

## Verify

Hash the raw files and compare them with `inputs` above, then re-run:

```bash
rasd evidence --run lab-20261205-053556.zip dc-export.jsonl siem-alerts.csv siem.json siem-searches.json --strict --dry-run
rasd evidence --results emulation-results.json --logs lab-export.jsonl dc-export.jsonl --siem-alerts siem-alerts.csv siem.json --dry-run
rasd correlate --filter T1110.003_password_spray_burst --logs lab-export.jsonl dc-export.jsonl
```

<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>

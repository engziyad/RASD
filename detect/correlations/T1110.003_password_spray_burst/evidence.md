---
rasd_evidence: 1
detection: T1110.003_password_spray_burst
technique: T1110.003
result: fired
run_utc: '2026-12-01T22:41:02.662782Z'
host: FS01
test: password_spray_simulation
step: spray
marker: rasd_05a7a600
bound_by: host and time window; client address
latency_seconds: 0.614
matched_events: 10
correlation:
  condition: '>= 5 distinct TargetUserName per IpAddress in 10m windows'
  window_start: '2026-12-01T22:40:00.000Z'
  group:
    IpAddress: 192.168.56.132
  value_count: 10
  event_count: 10
  first_event: '2026-12-01T22:41:03.204Z'
  last_event: '2026-12-01T22:41:03.363Z'
  threshold_reached: '2026-12-01T22:41:03.276Z'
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
  first_alert_utc: '2026-12-01T23:00:05Z'
  alert_name: RASD - T1110.003_password_spray_burst
  latency_seconds: 1142.337
  pipeline_seconds: 1141.723
  platform: 'Splunk Enterprise 10.6.2.5 (build b07ce3b48d58), Trial licence; apps:
    rasd 2.0.0, rasd_fields 2.0.0; vendor add-ons: none'
inputs:
  results:
    file: emulation-results.json
    sha256: 0b3da9525da1771587ebfe02f0424896b5471887c10aa1b4670291c00d8fdaaf
  telemetry:
  - file: lab-export.jsonl
    sha256: ca98a376124cfc198e4e9f1e1f85adbb091267bdb3f98f656eb0e2ea7e5a86ff
  - file: dc-export.jsonl
    sha256: 76b077152115dddd8c8a290f0047526df9fec58496acdf0caf33f1d1d38538c3
  profile: sysmon-native
  manifest:
    file: lab-run-manifest.json
    sha256: f43066eb4876b18ff14a2d002116c91989da5c9741c7f7935e3b6e808c2b05a7
    verified:
    - emulation-results.json
    - lab-export.jsonl
  run:
    file: lab-20261201-224040.zip
    sha256: 7704c446e08b1041fbd747074cd7f1285bc2d6c78f8dfb75176a5727002a6aa0
    sha256_file: matched
  verification: strict
  siem:
  - file: siem-alerts.csv
    sha256: 21093184e09da0477595b8f28fc099ddfaf2f227df8ce318c27b85d04fc664cc
  - file: siem.json
    sha256: 14664d155ab5b21d950292131c8218461c5e13591ccb5cb3936c9f51b68b82d3
operational_score: 70
---

# Lab evidence · Password Spray - One Source Failing Authentication for Many Accounts

| | |
|---|---|
| Emulation step | One failed LDAP bind per lab account with a random password |
| Host · user | FS01 · LAB\FS01$ |
| Step window (UTC) | 2026-12-01T22:41:02.6627823Z → 2026-12-01T22:41:03.3659250Z |
| Correlation | >= 5 distinct TargetUserName per IpAddress in 10m windows |
| Alert | 10 distinct TargetUserName from 192.168.56.132 in the window from 2026-12-01T22:40:00.000Z |
| Events counted | 10 (2026-12-01T22:41:03.204Z → 2026-12-01T22:41:03.363Z) |
| Threshold reached (UTC) | 2026-12-01T22:41:03.276Z |
| SIEM alert | RASD - T1110.003_password_spray_burst at 2026-12-01T23:00:05Z |
| SIEM | Splunk Enterprise 10.6.2.5 (build b07ce3b48d58), Trial licence; apps: rasd 2.0.0, rasd_fields 2.0.0; vendor add-ons: none |
| Telemetry latency | 0.6 s - step start → the event that reached the threshold |
| SIEM alert latency | 1142 s - step start → the SIEM alert (scored) |
| SIEM pipeline delay | 1142 s - threshold reached → alert: forwarding, indexing and the wait for the window to close |
| DFIR artifacts | 0 collected and hashed |
| Cleanup | verified |

## Operational Score

| Area | Points |
|---|---:|
| Lab evidence | 35 / 35 |
| SIEM result | 25 / 25 |
| Detection latency | 0 / 15 |
| DFIR evidence | 0 / 15 |
| Cleanup | 10 / 10 |
| **Total** | **70 / 100** |

## Events counted (first 10 of 10, fields the correlation reads)

```json
[
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.2042465Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user01",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.2222799Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user02",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.2449635Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user03",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.2607458Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user04",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.2769852Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user05",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.2926276Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user06",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.3092104Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user07",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.3294543Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user08",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.3462378Z",
    "Computer": "LAB-DC01.lab.local",
    "TargetUserName": "lab_user09",
    "Status": "0xc000006d",
    "SubStatus": "0xc000006a",
    "IpAddress": "192.168.56.132"
  },
  {
    "EventID": 4625,
    "TimeCreated": "2026-12-01T22:41:03.3639883Z",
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
rasd evidence --run lab-20261201-224040.zip dc-export.jsonl siem-alerts.csv siem.json siem-searches.json --strict --dry-run
rasd evidence --results emulation-results.json --logs lab-export.jsonl dc-export.jsonl --siem-alerts siem-alerts.csv siem.json --dry-run
rasd correlate --filter T1110.003_password_spray_burst --logs lab-export.jsonl dc-export.jsonl
```

<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>

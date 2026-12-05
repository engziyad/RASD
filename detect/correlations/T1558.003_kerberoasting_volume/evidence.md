---
rasd_evidence: 1
detection: T1558.003_kerberoasting_volume
technique: T1558.003
result: fired
run_utc: '2026-12-05T05:36:07.332437Z'
host: FS01
test: kerberoasting
step: request_tgs_burst
marker: rasd_4019db16
bound_by: host and time window; client address
latency_seconds: 1.835
matched_events: 6
correlation:
  condition: '>= 5 distinct ServiceName per IpAddress in 10m windows'
  window_start: '2026-12-05T05:30:00.000Z'
  group:
    IpAddress: 192.168.56.132
  value_count: 6
  event_count: 6
  first_event: '2026-12-05T05:36:07.529Z'
  last_event: '2026-12-05T05:36:09.569Z'
  threshold_reached: '2026-12-05T05:36:09.166Z'
  values:
  - svc_app01
  - svc_intranet_app
  - svc_sql01
  - svc_sql02
  - svc_sqlreport
  - svc_web01
cleanup: verified
artifacts:
- file: klist.txt
  sha256: a5ad0692d63324e40f02f3567b87c49a8a557c0ecb24f572c5c7823debd06174
siem:
  alerts: 1
  first_alert_utc: '2026-12-05T05:50:07Z'
  alert_name: RASD - T1558.003_kerberoasting_volume
  latency_seconds: 839.668
  pipeline_seconds: 837.833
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
operational_score: 90
---

# Lab evidence · Kerberoasting - One Client Requesting Tickets for Many Service Accounts

| | |
|---|---|
| Emulation step | Request a service ticket for each lab SPN of a list (no export, no cracking) |
| Host · user | FS01 · LAB\FS01$ |
| Step window (UTC) | 2026-12-05T05:36:07.3324377Z → 2026-12-05T05:36:09.9680300Z |
| Correlation | >= 5 distinct ServiceName per IpAddress in 10m windows |
| Alert | 6 distinct ServiceName from 192.168.56.132 in the window from 2026-12-05T05:30:00.000Z |
| Events counted | 6 (2026-12-05T05:36:07.529Z → 2026-12-05T05:36:09.569Z) |
| Threshold reached (UTC) | 2026-12-05T05:36:09.166Z |
| SIEM alert | RASD - T1558.003_kerberoasting_volume at 2026-12-05T05:50:07Z |
| SIEM | Splunk Enterprise 10.6.2.5 (build b07ce3b48d58), Trial licence; apps: rasd 2.0.0, rasd_fields 2.0.0, rasd_shadow_lab; vendor add-ons: none |
| Telemetry latency | 1.8 s - step start → the event that reached the threshold |
| SIEM alert latency | 840 s - step start → the SIEM alert (scored) |
| SIEM pipeline delay | 838 s - threshold reached → alert: forwarding, indexing and the wait for the window to close |
| DFIR artifacts | 1 collected and hashed |
| Cleanup | verified |

## Operational Score

| Area | Points |
|---|---:|
| Lab evidence | 35 / 35 |
| SIEM result | 25 / 25 |
| Detection latency | 5 / 15 |
| DFIR evidence | 15 / 15 |
| Cleanup | 10 / 10 |
| **Total** | **90 / 100** |

## Events counted (first 6 of 6, fields the correlation reads)

```json
[
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-05T05:36:07.5299684Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_app01",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-05T05:36:07.9337901Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_intranet_app",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-05T05:36:08.3450740Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_sql01",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-05T05:36:08.7563827Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_sql02",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-05T05:36:09.1669634Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_sqlreport",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-05T05:36:09.5699682Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_web01",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  }
]
```

## Verify

Hash the raw files and compare them with `inputs` above, then re-run:

```bash
rasd evidence --run lab-20261205-053556.zip dc-export.jsonl siem-alerts.csv siem.json siem-searches.json --strict --dry-run
rasd evidence --results emulation-results.json --logs lab-export.jsonl dc-export.jsonl --siem-alerts siem-alerts.csv siem.json --dry-run
rasd correlate --filter T1558.003_kerberoasting_volume --logs lab-export.jsonl dc-export.jsonl
```

<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>

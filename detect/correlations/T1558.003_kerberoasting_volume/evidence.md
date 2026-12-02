---
rasd_evidence: 1
detection: T1558.003_kerberoasting_volume
technique: T1558.003
result: fired
run_utc: '2026-12-01T22:40:57.899577Z'
host: FS01
test: kerberoasting
step: request_tgs_burst
marker: rasd_05a7a600
bound_by: host and time window; client address
latency_seconds: 1.881
matched_events: 6
correlation:
  condition: '>= 5 distinct ServiceName per IpAddress in 10m windows'
  window_start: '2026-12-01T22:40:00.000Z'
  group:
    IpAddress: 192.168.56.132
  value_count: 6
  event_count: 6
  first_event: '2026-12-01T22:40:58.137Z'
  last_event: '2026-12-01T22:41:00.187Z'
  threshold_reached: '2026-12-01T22:40:59.780Z'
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
  sha256: 0ee72cd2705d6eed46173accf36865b3ccc184d1e7ef91a24367d25429e6943f
siem:
  alerts: 1
  first_alert_utc: '2026-12-01T23:00:05Z'
  alert_name: RASD - T1558.003_kerberoasting_volume
  latency_seconds: 1147.1
  pipeline_seconds: 1145.22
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
operational_score: 85
---

# Lab evidence · Kerberoasting - One Client Requesting Tickets for Many Service Accounts

| | |
|---|---|
| Emulation step | Request a service ticket for each lab SPN of a list (no export, no cracking) |
| Host · user | FS01 · LAB\FS01$ |
| Step window (UTC) | 2026-12-01T22:40:57.8995777Z → 2026-12-01T22:41:00.5968357Z |
| Correlation | >= 5 distinct ServiceName per IpAddress in 10m windows |
| Alert | 6 distinct ServiceName from 192.168.56.132 in the window from 2026-12-01T22:40:00.000Z |
| Events counted | 6 (2026-12-01T22:40:58.137Z → 2026-12-01T22:41:00.187Z) |
| Threshold reached (UTC) | 2026-12-01T22:40:59.780Z |
| SIEM alert | RASD - T1558.003_kerberoasting_volume at 2026-12-01T23:00:05Z |
| SIEM | Splunk Enterprise 10.6.2.5 (build b07ce3b48d58), Trial licence; apps: rasd 2.0.0, rasd_fields 2.0.0; vendor add-ons: none |
| Telemetry latency | 1.9 s - step start → the event that reached the threshold |
| SIEM alert latency | 1147 s - step start → the SIEM alert (scored) |
| SIEM pipeline delay | 1145 s - threshold reached → alert: forwarding, indexing and the wait for the window to close |
| DFIR artifacts | 1 collected and hashed |
| Cleanup | verified |

## Operational Score

| Area | Points |
|---|---:|
| Lab evidence | 35 / 35 |
| SIEM result | 25 / 25 |
| Detection latency | 0 / 15 |
| DFIR evidence | 15 / 15 |
| Cleanup | 10 / 10 |
| **Total** | **85 / 100** |

## Events counted (first 6 of 6, fields the correlation reads)

```json
[
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-01T22:40:58.1374112Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_app01",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-01T22:40:58.5499264Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_intranet_app",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-01T22:40:58.9633724Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_sql01",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-01T22:40:59.3702185Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_sql02",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-01T22:40:59.7803925Z",
    "Computer": "LAB-DC01.lab.local",
    "ServiceName": "svc_sqlreport",
    "IpAddress": "::ffff:192.168.56.132",
    "Status": "0x0"
  },
  {
    "EventID": 4769,
    "TimeCreated": "2026-12-01T22:41:00.1876878Z",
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
rasd evidence --run lab-20261201-224040.zip dc-export.jsonl siem-alerts.csv siem.json siem-searches.json --strict --dry-run
rasd evidence --results emulation-results.json --logs lab-export.jsonl dc-export.jsonl --siem-alerts siem-alerts.csv siem.json --dry-run
rasd correlate --filter T1558.003_kerberoasting_volume --logs lab-export.jsonl dc-export.jsonl
```

<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>

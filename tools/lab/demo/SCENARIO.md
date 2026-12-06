# RASD — live demonstration: scenario and architecture

**One sentence.** A simulated financial institution, *Corvane Financial Group* (fictional — no real
organization, and nothing of the author's employer, appears anywhere), is intruded through one
connected chain; RASD accounts for every step of it with evidence anyone can re-verify, and says
plainly where it is blind.

This is the shooting record for the live demonstration. Everything on screen is a real terminal on
the lab, recorded as it runs (`tools/lab/demo/stage.py`); nothing is drawn, narrated over stored
output, or reused from an earlier run.

## The lab (isolated, single-tenant, on the author's own Azure subscription)

```
                        192.168.56.0/24  (routed through lab-ndr)
  lab-kali  ──────────▶ lab-web01 ──────▶ lab-fs01 ──────▶ lab-dc01
  attacker console       Linux app          member server     domain controller
  (Kali, Sysmon-Linux    + OpenCanary        (Windows)         (Windows, AD)
   + forwarder)           decoy
        │                                                          │
        └──────────── all telemetry ───────────────▶ lab-splunk ◀─┘
                       (index: sysmon, wineventlog,    SIEM + RASD + recording
                        linux, deception)              station; 192.168.57.5
                                                       └▶ Microsoft Log Analytics
                                                          (rasd-kql-lab) for the
                                                          cross-SIEM proof
```

- **Endpoints:** Windows domain (`lab-dc01` DC, `lab-fs01` member server) and Linux (`lab-web01`
  application host with an OpenCanary decoy, `lab-kali` attacker).
- **Telemetry:** Sysmon + Windows Security/System/PowerShell on Windows; Sysmon-for-Linux + auditd
  on Linux; OpenCanary for the decoy — all forwarded to Splunk.
- **SIEM:** Splunk Enterprise on `lab-splunk`, with RASD's generated app (scheduled alerts into
  `index=rasd_alerts`). A real Microsoft Log Analytics workspace is used once, for the cross-SIEM
  verdict.
- **RASD:** the checkout at `/opt/rasd` on the station.

## The incident, step by step

The attack is only the thread; the subject on screen is always RASD.

| # | Step | ATT&CK | Telemetry | Detection |
|---|------|--------|-----------|-----------|
| 1 | Foothold on the Linux app host; encoded shell + script from /tmp | T1059.004 | Sysmon-Linux / auditd execve | `T1059.004_linux_suspicious_shell_execution` |
| 2 | Cron persistence | T1053.003 | crontab write, syslog | `T1053.003_crontab_noninteractive_install` |
| 3 | Probe the decoy service | T1046 | OpenCanary | `T1046_decoy_service_interaction` |
| 4 | Kerberoast the decoy SPN (RC4) from the domain side | T1558.003 | 4769 on the DC | `T1558.003_honey_spn_ticket_request`, `…_kerberoasting_rc4_tgs` |
| 5 | Offline crack of the decoy ticket (the one step no sensor sees) | — | — | — (proven blind on purpose) |
| 6 | Present the cracked password → DC refuses by closed logon hours | T1110.002 | 4776 on the DC | `T1110.002_crackable_decoy_correct_password` |
| 7 | LSASS access; honey-account logon | T1003.001 / T1078.002 | Sysmon 10 / 4624 | `T1003.001_lsass_memory_access`, `T1078.002_honey_account_authentication` |
| 8 | Clear the Security log; unload the Sysmon driver | T1070.001 / T1562.001 | 1102; the silence itself | `T1685.005_security_log_cleared`; **RASD-Silence** |

Steps 1–3 are filmed live on the Kali console, run from RASD's own Linux emulation library
(`red/run_red.py`, lab-guarded, inert payloads). Steps 4–8 run on the headless Windows hosts through
RASD's committed `red/lab/Invoke-RasdLabRun.ps1`; those hosts have no screen to film (see the
limitations report), so their **real alerts** are read back on the station in Act II and accounted
for in Acts III–IV.

## The ten questions the film answers

1. what happened — Act I (the intrusion) and Act II (`rasd replay` storyline).
2. what telemetry — the export window; Act II.
3. how RASD processed it — `rasd replay`.
4. which rules identified it — the `rasd_alerts` table and the replay.
5. how events were correlated — `rasd correlate`.
6. ATT&CK mapping — the replay storyline / `rasd coverage`.
7. how the analyst investigated — the case folder; `rasd infer`.
8. how detection was validated — `rasd livediff`, `rasd kqllive`, `rasd certify`.
9. how evidence supported the response — `rasd silence`, `rasd blindpath`, `rasd attest verify`.
10. measurable value — `rasd status`, `rasd attest latency`.

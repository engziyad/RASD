# Hunting queries

Hand-written hunts that complement the detections and correlations. They are **not** generated from Sigma, so CI does not overwrite them. Thresholds are starting points: baseline your environment before alerting on them.

| Hunt | Complements | Logic |
|---|---|---|
| `kerberoasting_volume_hunt` | [`T1558.003_kerberoasting_rc4_tgs`](../../detect/detections/T1558.003_kerberoasting_rc4_tgs/) | One client requesting service tickets for distinct user-based SPNs within 10 minutes, any encryption type: 3+ when any ticket is RC4, 5+ when all are AES. The alerting, tested version is the correlation [`T1558.003_kerberoasting_volume`](../../detect/correlations/T1558.003_kerberoasting_volume/); keep this hunt for its lower RC4 threshold and per-user split |
| `kerberoasting_contextual_hunt` | [`T1558.003_kerberoasting_rc4_tgs`](../../detect/detections/T1558.003_kerberoasting_rc4_tgs/) | Volume hunt plus asset type and account type enrichment, producing a risk score (RC4 adds 10) |
| `lsass_access_precheck` | [`T1003.001_lsass_memory_access`](../../detect/detections/T1003.001_lsass_memory_access/) | Pre-deployment profile of every process that opens LSASS, to build the allow-list from your own estate |
| `password_spray_hunt` | [`T1110.003_password_spray_burst`](../../detect/correlations/T1110.003_password_spray_burst/) | One source failing Kerberos authentication (4771 0x18, 4768 0x6 or 0x12) or NTLM validation (4776 0xc000006a or 0xc0000064) for 5+ distinct accounts within 10 minutes. The alerting, tested version is the correlation (4771, 4768 and 4625 per client address); this hunt adds 4776 grouped by the workstation name the client claims, which public data shows for sprays run on the host itself |
| `powershell_encoded_with_network_or_child` | [`T1059.001_powershell_encoded_command`](../../detect/detections/T1059.001_powershell_encoded_command/) | Encoded PowerShell escalated from medium to high when it makes network connections or spawns children |
| `winrm_session_programs` | [`T1021.006_wsmprovhost_suspicious_child`](../../detect/detections/T1021.006_wsmprovhost_suspicious_child/) | Every program started under a WinRM session host (`wsmprovhost.exe`, `winrshost.exe`) in the last day, with the account and the address of the network logon that opened its session (Security 4624, type 3, joined on the host and the logon id both records carry). It reads the rule's two known gaps, another program and PowerShell with its command in the clear, and ranks them by the session: an account and a source seen together for the first time that day are high, a pair that reaches one host only is medium, a recurring pair is low. Cmdlets sent over remoting run inside the session host and start no process: script block logging records those, this hunt does not |
| `wmi_provider_host_children` | [`T1047_process_created_through_wmi`](../../detect/detections/T1047_process_created_through_wmi/) | Every program started under the WMI provider host (`WmiPrvSE.exe`) in the last day, with the account and the address of the network logon that carried the call (Security 4624, type 3, joined on the host and the logon id both records carry). It reads the rule's known gap, a program started directly through `Win32_Process.Create` rather than a shell, and ranks each by the host's own history over 30 days: a program never started this way on the host is high, one started before by another account or source is medium, a recurring one is low. A local call carries no network logon and is shown as such. Neither query has been run against a SIEM |
| `powershell_scheduled_job_rarity` | [`T1053.005_powershell_scheduled_task_creation`](../../detect/detections/T1053.005_powershell_scheduled_task_creation/) | Register-ScheduledJob command lines with no payload the rule reads as suspicious (its known gap), ranked by rarity over 30 days: a job name never seen before for the user is high, one seen on a single host is medium |
| `entra_federated_credential_added` | [`T1098.001_entra_application_credential_added`](../../detect/detections/T1098.001_entra_application_credential_added/) | Federated identity credentials added to an application or a service principal in Microsoft Entra ID in the last day: Update application or Update service principal records whose changed properties hold more FederatedIdentityCredentials entries after the change than before, each with the object, who changed it and the issuer and subject the new entry trusts. It reads the rule's known gap, which a rule's flat fields cannot select: the credential is an entry of a list inside the record. Neither query has been run against a SIEM; the SPL counts the entries by their `"issuer"` keys |

Every hunt ships as `.spl` (Splunk) and `.kql` (Sentinel: it reads `SecurityEvent` and the `Sysmon` parser function, so it does not run as-is in Defender XDR advanced hunting; Defender versions of the detection queries are in [`queries/mde`](../mde/)).

## Optional enrichment

The contextual Kerberoasting hunt uses two lookups. Keys are normalised on both sides before the join: 4769 logs the client as `::ffff:10.0.0.5` and the user as `user@DOMAIN`, while inventories usually hold `10.0.0.5` and `user`.

- **Sentinel:** the hunt runs without the watchlists (`column_ifexists`); risk then falls back to volume.
- **Splunk:** `lookup` fails when the lookup definition does not exist. Create both lookups (a CSV with only the header row is enough) or delete the two `lookup` lines. Lookups match case-sensitively by default and the hunt lowercases the user, so define `privileged_accounts` with `case_sensitive_match = false` (transforms.conf) or keep its `user` column in lowercase.

The Kerberoasting hunts and the DFIR Kerberos query read `TicketEncryptionType`, `ServiceName` and `Status` from `EventData` when the `SecurityEvent` table has no such column, like the generated detections.

| Lookup | Splunk | Sentinel | Fields |
|---|---|---|---|
| Asset inventory | lookup `asset_inventory` | watchlist `asset_inventory` | `ip`, `asset_type` (workstation / server), `owner`, `criticality` |
| Privileged accounts | lookup `privileged_accounts` | watchlist `privileged_accounts` | `user`, `account_type` (service / admin / user) |

The `powershell_encoded_with_network_or_child` hunt uses `join`, which Splunk caps by subsearch limits. On large estates, schedule it over short windows or rewrite it with `stats` on `ProcessGuid`.

The `winrm_session_programs` hunt joins too, and keeps the joined side small: its subsearch reads only the logons whose id a session's program carries. A logon id is unique on a host until it restarts, so a session and a logon from before a restart can share one.

The SPL of `winrm_session_programs` was run on the lab's Splunk on 2026-12-10, after two harmless sessions opened on the file server from itself under a canary token: three rows, one for each program the sessions started (`cmd.exe`, `where.exe`, `powershell.exe`), each with the machine account and the loopback address of the session's logon. Its KQL has not been run against a workspace.

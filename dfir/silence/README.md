# RASD-Silence: Evidence of Absence

A rule that raised nothing is read as "nothing happened". It says that only when the sensor it reads was recording the whole time, no record is missing, and nothing emptied or stopped the log in between. Otherwise the quiet is a blind spot that looks like safety. RASD-Silence decides, for every detection and every host of an export, whether its quiet is evidence, and lists every stretch where it is not.

| File | Contents |
|---|---|
| [`model.yml`](model.yml) | What proves each sensor was recording the record a rule reads, the records that end that proof (a log cleared, a service stopped, a policy changed), the records between which a host was off, and the limits printed with every certificate |

`rasd silence <export>` gives each detection on each host one of three verdicts: **fired**, **attested** (quiet between two proofs that the sensor was recording, with every record between them present) or **unattested** (quiet, and nothing shows the sensor could have spoken), and writes a certificate with `--certificate`. On Windows, `rasd silence` with no export reads the host's own event logs. The model, the verdicts and their limits are described in [SILENCE](../../docs/SILENCE.md).

The entries of the model are documented behaviour, each with its basis; none is lab evidence, and no result here raises a detection's maturity.

## Results on the sample fleet

`samples/silence/fleet.jsonl` is one invented day of eight hosts as a SIEM would hold it, written by [`samples/silence/generate.py`](../../samples/silence/generate.py). Most of the fleet is quiet and provably so; each of the other hosts shows one way a quiet rule stops being evidence. `rasd silence samples/silence/fleet.jsonl --assets samples/silence/assets.csv` prints what follows, and `--html` draws it:

<img src="../../docs/assets/silence-map.png" alt="RASD-Silence page for the sample fleet: one bar per channel of each host, green where the proof holds, hatched where the host was off, red where the record breaks" width="760">

<!-- rasd:silence:start -->
**Sample fleet:** `samples/silence/fleet.jsonl`, 2221 records from 8 hosts over 23 h 59 min (2026-11-02 06:00:05 to 2026-11-03 05:59:15 UTC).

159 detection-host pairs: 108 attested (104 by record sequence, 4 by rhythm), 5 fired, 46 unattested · 75.8% of the watched time attested · 3 breaks in the record (3 high).

| Detection | Reads | Hosts | Attested | Fired | Unattested | Watched time attested |
|---|---|---|---|---|---|---|
| `T1003.001_lsass_memory_access` | Sysmon 10 (ProcessAccess) | 8 | 5 | 1 | 2 | 70.8% |
| `T1021.006_wsmprovhost_suspicious_child` | Sysmon 1 (ProcessCreate) | 8 | 7 | 0 | 1 | 84.2% |
| `T1039_decoy_document_beacon` | webserver records | 0 | 0 | 0 | 1 |  |
| `T1046_decoy_service_interaction` | OpenCanary record of the decoy host | 0 | 0 | 0 | 1 |  |
| `T1047_process_created_through_wmi` | Sysmon 1 (ProcessCreate) | 8 | 7 | 0 | 1 | 84.2% |
| `T1053.003_crontab_noninteractive_install` | linux/process_creation records | 0 | 0 | 0 | 1 |  |
| `T1053.005_powershell_scheduled_task_creation` | Sysmon 1 (ProcessCreate) | 8 | 7 | 0 | 1 | 84.2% |
| `T1053.005_schtasks_suspicious_creation` | Sysmon 1 (ProcessCreate) | 8 | 7 | 0 | 1 | 84.2% |
| `T1059.001_powershell_encoded_command` | Sysmon 1 (ProcessCreate) | 8 | 6 | 1 | 1 | 84.2% |
| `T1059.004_linux_suspicious_shell_execution` | linux/process_creation records | 0 | 0 | 0 | 1 |  |
| `T1078.002_honey_account_authentication` | Security 4768, 4771 and 4776 on the domain controller (authentication) | 1 | 1 | 0 | 0 | 100% |
| `T1098.001_aws_login_profile_created` | aws/cloudtrail records | 0 | 0 | 0 | 1 |  |
| `T1098.001_entra_application_credential_added` | azure/auditlogs records | 0 | 0 | 0 | 1 |  |
| `T1098.003_azure_privileged_role_assigned` | azure/activitylogs records | 0 | 0 | 0 | 1 |  |
| `T1098.003_entra_directory_role_assigned` | azure/auditlogs records | 0 | 0 | 0 | 1 |  |
| `T1098.006_kubernetes_cluster_admin_binding` | kubernetes/audit records | 0 | 0 | 0 | 1 |  |
| `T1110.002_crackable_decoy_correct_password` | Security 4768, 4771 and 4776 on the domain controller (authentication) | 1 | 0 | 0 | 1 | 0.0% |
| `T1218.011_rundll32_suspicious_execution` | Sysmon 1 (ProcessCreate) | 8 | 6 | 1 | 1 | 84.2% |
| `T1490_shadow_copy_deletion` | Sysmon 1 (ProcessCreate) | 8 | 7 | 0 | 1 | 84.2% |
| `T1490_shadow_copy_removed_from_powershell` | Sysmon 1 (ProcessCreate) | 8 | 7 | 0 | 1 | 84.2% |
| `T1547.001_registry_run_key_persistence` | Sysmon 13 (registry value set) | 8 | 6 | 1 | 1 | 84.2% |
| `T1552.001_honey_file_access` | Security 4663 on the file server (object access) | 1 | 1 | 0 | 0 | 100% |
| `T1552.007_kubernetes_secret_read` | kubernetes/audit records | 0 | 0 | 0 | 1 |  |
| `T1558.003_honey_spn_ticket_request` | Security 4769 on the domain controller (service ticket requested) | 1 | 1 | 0 | 0 | 100% |
| `T1558.003_kerberoasting_rc4_tgs` | Security 4769 on the domain controller (service ticket requested) | 1 | 1 | 0 | 0 | 100% |
| `T1560.001_archive_staged_for_collection` | Sysmon 1 (ProcessCreate) | 8 | 7 | 0 | 1 | 84.2% |
| `T1569.002_suspicious_service_installation` | System 7045 (service installed) | 8 | 8 | 0 | 0 | 98.0% |
| `T1595.003_decoy_web_path_request` | webserver records | 0 | 0 | 0 | 1 |  |
| `T1609_kubernetes_pod_exec` | kubernetes/audit records | 0 | 0 | 0 | 1 |  |
| `T1685.002_aws_cloudtrail_logging_stopped` | aws/cloudtrail records | 0 | 0 | 0 | 1 |  |
| `T1685.002_azure_diagnostic_setting_deleted` | azure/activitylogs records | 0 | 0 | 0 | 1 |  |
| `T1685.005_event_log_clearing` | Sysmon 1 (ProcessCreate) | 8 | 7 | 0 | 1 | 84.2% |
| `T1685.005_security_log_cleared` | Security 1102 (audit log cleared) | 8 | 8 | 0 | 0 | 97.5% |
| `T1685.005_system_log_cleared` | System 104 (event log cleared) | 8 | 7 | 1 | 0 | 98.0% |
| `T1110.003_password_spray_burst` | Security 4768, 4771 and 4776 on the domain controller (authentication) | 1 | 1 | 0 | 0 | 100% |
| `T1190_object_id_enumeration` | webserver records | 0 | 0 | 0 | 1 |  |
| `T1486_file_encryption_burst` | Sysmon 11 (FileCreate) | 8 | 0 | 0 | 8 | 0.0% |
| `T1486_ransom_note_burst` | Sysmon 11 (FileCreate) | 8 | 0 | 0 | 8 | 0.0% |
| `T1558.003_kerberoasting_volume` | Security 4769 on the domain controller (service ticket requested) | 1 | 1 | 0 | 0 | 100% |
| `T1595.003_api_auth_probing` | webserver records | 0 | 0 | 0 | 1 |  |

<sub>attested: quiet, between two proofs that the sensor was recording, with every record between them present · fired: the rule raised an alert · unattested: quiet, and nothing shows the sensor could have spoken.</sub>

### Breaks in the record

Every stretch a sensor's proof does not cover, the gravest first.

| Severity | Host | Channel | From | To | What the records say | The host meanwhile |
|---|---|---|---|---|---|---|
| high | WS03.corp.lab | Microsoft-Windows-Sysmon/Operational | 2026-11-02 15:05:02 | 2026-11-02 15:40:31 | 10 records gone between #44088 and #44099: the channel was cleared at 11-02 15:40 |  |
| high | WS05.corp.lab | 3 channels | 2026-11-03 00:54:50 | 2026-11-03 04:40:20 | no record for 3 h 42 min, then the previous shutdown was unexpected, the Event Log service started and the Sysmon service started, and no record of a stop before it | DC01.corp.lab recorded 4 events naming it meanwhile |
| high | WS04.corp.lab | Security | 2026-11-03 02:02:33 | 2026-11-03 02:50:32 | 21 records missing between #305061 and #305083, and no record says why |  |

Not counted for or against any detection: WS01.corp.lab shut down for 11 h 53 min (2026-11-02 18:02:05 to 2026-11-03 05:55:20).

### Quiet that proves nothing

| Detection | Host | Why | What would make it evidence |
|---|---|---|---|
| `T1003.001_lsass_memory_access` | SRV-FS01.corp.lab | no Sysmon 10 (ProcessAccess) from this host is in the export | Add a ProcessAccess rule for lsass.exe to the Sysmon configuration |
| `T1003.001_lsass_memory_access` | WS06.corp.lab | Microsoft-Windows-Sysmon/Operational is in the export and no Sysmon 10 (ProcessAccess) is in it: nothing shows the sensor was set to write one | Add a ProcessAccess rule for lsass.exe to the Sysmon configuration |
| `T1021.006_wsmprovhost_suspicious_child` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1039_decoy_document_beacon` | none | no host in the export writes what this rule reads: webserver records | Export the webserver records |
| `T1046_decoy_service_interaction` | none | no host in the export writes what this rule reads: OpenCanary record of the decoy host | Ship the decoy host's log, and touch the decoy on a schedule from a known address so its quiet can be told from its absence |
| `T1047_process_created_through_wmi` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1053.003_crontab_noninteractive_install` | none | no host in the export writes what this rule reads: linux/process_creation records | Export the linux/process_creation records |
| `T1053.005_powershell_scheduled_task_creation` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1053.005_schtasks_suspicious_creation` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1059.001_powershell_encoded_command` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1059.004_linux_suspicious_shell_execution` | none | no host in the export writes what this rule reads: linux/process_creation records | Export the linux/process_creation records |
| `T1098.001_aws_login_profile_created` | none | no host in the export writes what this rule reads: aws/cloudtrail records | Export the aws/cloudtrail records |
| `T1098.001_entra_application_credential_added` | none | no host in the export writes what this rule reads: azure/auditlogs records | Export the azure/auditlogs records |
| `T1098.003_azure_privileged_role_assigned` | none | no host in the export writes what this rule reads: azure/activitylogs records | Export the azure/activitylogs records |
| `T1098.003_entra_directory_role_assigned` | none | no host in the export writes what this rule reads: azure/auditlogs records | Export the azure/auditlogs records |
| `T1098.006_kubernetes_cluster_admin_binding` | none | no host in the export writes what this rule reads: kubernetes/audit records | Export the kubernetes/audit records |
| `T1110.002_crackable_decoy_correct_password` | DC01.corp.lab | the sensor writes the record and the rule cannot read it: required field 'AuthenticationPackageName' missing | Turn on Audit Kerberos Authentication Service and Audit Credential Validation (success and failure) on the domain controllers |
| `T1218.011_rundll32_suspicious_execution` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1490_shadow_copy_deletion` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1490_shadow_copy_removed_from_powershell` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1547.001_registry_run_key_persistence` | SRV-FS01.corp.lab | no Sysmon 13 (registry value set) from this host is in the export | Add a RegistryEvent rule for the Run keys to the Sysmon configuration |
| `T1552.007_kubernetes_secret_read` | none | no host in the export writes what this rule reads: kubernetes/audit records | Export the kubernetes/audit records |
| `T1560.001_archive_staged_for_collection` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1595.003_decoy_web_path_request` | none | no host in the export writes what this rule reads: webserver records | Export the webserver records |
| `T1609_kubernetes_pod_exec` | none | no host in the export writes what this rule reads: kubernetes/audit records | Export the kubernetes/audit records |
| `T1685.002_aws_cloudtrail_logging_stopped` | none | no host in the export writes what this rule reads: aws/cloudtrail records | Export the aws/cloudtrail records |
| `T1685.002_azure_diagnostic_setting_deleted` | none | no host in the export writes what this rule reads: azure/activitylogs records | Export the azure/activitylogs records |
| `T1685.005_event_log_clearing` | SRV-FS01.corp.lab | no Sysmon 1 (ProcessCreate) from this host is in the export | Install Sysmon with a configuration that records process creation, and forward its channel |
| `T1190_object_id_enumeration` | none | no host in the export writes what this rule reads: webserver records | Export the webserver records |
| `T1486_file_encryption_burst` | DC01.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_file_encryption_burst` | SRV-FS01.corp.lab | no Sysmon 11 (FileCreate) from this host is in the export | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_file_encryption_burst` | WS01.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_file_encryption_burst` | WS02.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_file_encryption_burst` | WS03.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_file_encryption_burst` | WS04.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_file_encryption_burst` | WS05.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_file_encryption_burst` | WS06.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_ransom_note_burst` | DC01.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_ransom_note_burst` | SRV-FS01.corp.lab | no Sysmon 11 (FileCreate) from this host is in the export | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_ransom_note_burst` | WS01.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_ransom_note_burst` | WS02.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_ransom_note_burst` | WS03.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_ransom_note_burst` | WS04.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_ransom_note_burst` | WS05.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1486_ransom_note_burst` | WS06.corp.lab | the sensor writes the record and the rule cannot read it: required field 'TargetFilename' missing | Add FileCreate rules for document names followed by another extension and for text, HTML, HTA and RTF files named like a ransom note to the Sysmon configuration (red/lab/sysmon-rasd.xml) |
| `T1595.003_api_auth_probing` | none | no host in the export writes what this rule reads: webserver records | Export the webserver records |

### Sensors

| Host | Channel | Records | Record numbers | Grade | Quiet after | Breaks | Off | Note |
|---|---|---|---|---|---|---|---|---|
| DC01.corp.lab | Microsoft-Windows-Sysmon/Operational | 145 | 40001 to 40145 | sequence | 72 min | 0 |  |  |
| DC01.corp.lab | Security | 311 | 300001 to 300311 | sequence | 20 min | 0 |  |  |
| DC01.corp.lab | System | 50 | 12001 to 12050 | sequence | 2 h 13 min | 0 |  |  |
| SRV-FS01.corp.lab | Security | 117 |  | rhythm | 59 min | 0 |  | the export carries no record numbers |
| SRV-FS01.corp.lab | System | 51 |  | rhythm | 2 h 12 min | 0 |  | the export carries no record numbers |
| WS01.corp.lab | Microsoft-Windows-Sysmon/Operational | 113 | 42001 to 42113 | sequence | 29 min | 0 | 11 h 53 min |  |
| WS01.corp.lab | Security | 39 | 302001 to 302039 | sequence | 89 min | 0 | 11 h 53 min |  |
| WS01.corp.lab | System | 30 | 14001 to 14030 | sequence | too few records to say | 0 | 11 h 53 min |  |
| WS02.corp.lab | Microsoft-Windows-Sysmon/Operational | 160 | 43001 to 43160 | sequence | 73 min | 0 |  |  |
| WS02.corp.lab | Security | 72 | 303001 to 303072 | sequence | 89 min | 0 |  |  |
| WS02.corp.lab | System | 49 | 15001 to 15049 | sequence | 2 h 11 min | 0 |  |  |
| WS03.corp.lab | Microsoft-Windows-Sysmon/Operational | 155 | 44001 to 44165 | sequence | 71 min | 1 |  |  |
| WS03.corp.lab | Security | 73 | 304001 to 304073 | sequence | 89 min | 0 |  |  |
| WS03.corp.lab | System | 49 | 16001 to 16049 | sequence | 2 h 14 min | 0 |  |  |
| WS04.corp.lab | Microsoft-Windows-Sysmon/Operational | 157 | 45001 to 45157 | sequence | 68 min | 0 |  |  |
| WS04.corp.lab | Security | 72 | 305001 to 305093 | sequence | 2 h 23 min | 1 |  |  |
| WS04.corp.lab | System | 43 | 17001 to 17043 | sequence | 2 h 14 min | 0 |  |  |
| WS05.corp.lab | Microsoft-Windows-Sysmon/Operational | 143 | 46001 to 46143 | sequence | 73 min | 1 |  |  |
| WS05.corp.lab | Security | 65 | 306001 to 306065 | sequence | 89 min | 1 |  |  |
| WS05.corp.lab | System | 47 | 18001 to 18047 | sequence | 2 h 13 min | 1 |  |  |
| WS06.corp.lab | Microsoft-Windows-Sysmon/Operational | 154 | 47001 to 47154 | sequence | 73 min | 0 |  |  |
| WS06.corp.lab | Security | 76 | 307001 to 307076 | sequence | 89 min | 0 |  |  |
| WS06.corp.lab | System | 50 | 19001 to 19050 | sequence | 2 h 14 min | 0 |  |  |
<!-- rasd:silence:end -->

# RASD-DFIR: Investigation & Response

RASD-DFIR turns an alert into an investigation: what to check in the first fifteen minutes, which evidence to collect and why, when to escalate, and how to close. Every playbook is linked from the detections and offensive tests it serves, so the analyst who receives an alert lands on the right procedure.

| Folder | Contents |
|---|---|
| [`playbooks/`](playbooks/) | One playbook per behaviour, in a fixed format: Trigger, Required Data, First 15 Minutes, Deep Investigation, Evidence to Collect, Escalate If, Closure Guidance |
| [`queries/`](queries/) | Pivot queries (KQL and SPL) the playbooks call: process tree, user-host window, persistence sweep, Kerberos client activity |
| [`templates/`](templates/) | Incident summary, evidence table, timeline, containment plan, closure note |
| [`models/`](models/) | Investigation flow and the timeline model every investigation follows |
| [`trace/`](trace/) | RASD-Trace: the artifacts each technique writes, the anti-forensic actions that remove them, and for every detection whether its evidence is out of reach, evident or exposed (`rasd trace`) |
| [`silence/`](silence/) | RASD-Silence: what proves each sensor was recording, the records that end that proof, and for every detection on every host of an export whether its quiet is evidence that nothing happened (`rasd silence`) |

Each playbook starts with a small front matter block (`techniques`, `detections`, `red_tests`) that `tools/chain.py` reads to build the attack-to-defense matrix; CI fails when a playbook has no evidence table or points at a detection or test that does not exist.

## Playbooks

<!-- rasd:dfir-catalog:start -->
| Playbook | Techniques | Detections | Red tests |
|---|---|---|---|
| [ad_reconnaissance](playbooks/ad_reconnaissance.md) | T1087.002, T1069.002, T1018 | none yet | ldap_enumeration |
| [cloud_account_manipulation](playbooks/cloud_account_manipulation.md) | T1098.001, T1098.003 | `T1098.001_aws_login_profile_created`, `T1098.001_entra_application_credential_added`, `T1098.003_entra_directory_role_assigned`, `T1098.003_azure_privileged_role_assigned` | aws_iam_login_profile, entra_app_credential, entra_directory_role, azure_role_assignment |
| [cloud_logging_tampering](playbooks/cloud_logging_tampering.md) | T1685.002 | `T1685.002_azure_diagnostic_setting_deleted`, `T1685.002_aws_cloudtrail_logging_stopped` | azure_diagnostic_setting_removal, aws_cloudtrail_logging_stop |
| [container_account_manipulation](playbooks/container_account_manipulation.md) | T1098.006 | `T1098.006_kubernetes_cluster_admin_binding` | k8s_cluster_admin_binding |
| [container_credential_access](playbooks/container_credential_access.md) | T1552.007 | `T1552.007_kubernetes_secret_read` | k8s_secret_read |
| [container_execution](playbooks/container_execution.md) | T1609 | `T1609_kubernetes_pod_exec` | k8s_pod_exec |
| [crackable_decoy_use](playbooks/crackable_decoy_use.md) | T1110.002, T1558.003 | `T1110.002_crackable_decoy_correct_password`, `T1558.003_honey_spn_ticket_request` | crackable_decoy_use, kerberoasting |
| [data_staging](playbooks/data_staging.md) | T1560.001 | `T1560.001_archive_staged_for_collection` | archive_staging |
| [decoy_document_beacon](playbooks/decoy_document_beacon.md) | T1039, T1005 | `T1039_decoy_document_beacon` | decoy_document_open |
| [decoy_service_interaction](playbooks/decoy_service_interaction.md) | T1046, T1110.001, T1021.004 | `T1046_decoy_service_interaction` | decoy_service_probe |
| [decoy_web_path_request](playbooks/decoy_web_path_request.md) | T1595.003, T1594 | `T1595.003_decoy_web_path_request` | decoy_web_path_probe |
| [event_log_clearing](playbooks/event_log_clearing.md) | T1685.005 | `T1685.005_event_log_clearing`, `T1685.005_security_log_cleared`, `T1685.005_system_log_cleared` | event_log_clearing |
| [file_encryption](playbooks/file_encryption.md) | T1486 | `T1486_file_encryption_burst`, `T1486_ransom_note_burst` | file_encryption |
| [honey_account_use](playbooks/honey_account_use.md) | T1078.002, T1558.003, T1558.004, T1110.003 | `T1078.002_honey_account_authentication`, `T1558.003_honey_spn_ticket_request` | honey_account_use, kerberoasting, password_spray_simulation |
| [honey_file_access](playbooks/honey_file_access.md) | T1552.001, T1083, T1039 | `T1552.001_honey_file_access`, `T1078.002_honey_account_authentication` | honey_file_access, honey_account_use |
| [kerberoasting](playbooks/kerberoasting.md) | T1558.003, T1110.002 | `T1558.003_kerberoasting_rc4_tgs`, `T1558.003_kerberoasting_volume` | kerberoasting, ldap_enumeration |
| [lateral_movement](playbooks/lateral_movement.md) | T1021.002, T1021.006, T1569.002, T1053.005, T1047 | `T1569.002_suspicious_service_installation`, `T1053.005_schtasks_suspicious_creation`, `T1021.006_wsmprovhost_suspicious_child`, `T1047_process_created_through_wmi` | service_creation, scheduled_task_creation, winrm_access_validation, wmi_process_create |
| [linux_persistence](playbooks/linux_persistence.md) | T1053.003, T1059.004, T1083, T1548.001 | `T1053.003_crontab_noninteractive_install`, `T1059.004_linux_suspicious_shell_execution` | cron_persistence, suspicious_shell_execution, privilege_escalation_checks |
| [lsass_access](playbooks/lsass_access.md) | T1003.001 | `T1003.001_lsass_memory_access`, `T1218.011_rundll32_suspicious_execution` | lsass_memory_access |
| [password_spray](playbooks/password_spray.md) | T1110.003 | `T1110.003_password_spray_burst` | password_spray_simulation |
| [phishing_triage](playbooks/phishing_triage.md) | T1566.001, T1204.002, T1059.001 | `T1059.001_powershell_encoded_command` | powershell_encoded_command |
| [recovery_inhibition](playbooks/recovery_inhibition.md) | T1490 | `T1490_shadow_copy_deletion`, `T1490_shadow_copy_removed_from_powershell` | shadow_copy_removal |
| [run_key_persistence](playbooks/run_key_persistence.md) | T1547.001, T1112 | `T1547.001_registry_run_key_persistence` | run_key_persistence |
| [rundll32_proxy_execution](playbooks/rundll32_proxy_execution.md) | T1218.011 | `T1218.011_rundll32_suspicious_execution` | rundll32_execution |
| [scheduled_task_persistence](playbooks/scheduled_task_persistence.md) | T1053.005 | `T1053.005_schtasks_suspicious_creation`, `T1053.005_powershell_scheduled_task_creation` | scheduled_task_creation |
| [service_installation](playbooks/service_installation.md) | T1569.002, T1543.003, T1021.002 | `T1569.002_suspicious_service_installation` | service_creation |
| [suspicious_powershell](playbooks/suspicious_powershell.md) | T1059.001, T1027 | `T1059.001_powershell_encoded_command`, `T1053.005_powershell_scheduled_task_creation` | powershell_encoded_command |
| [web_application_attack](playbooks/web_application_attack.md) | T1190, T1595.003, T1505.003, T1606 | `T1595.003_api_auth_probing`, `T1190_object_id_enumeration` | api_auth_testing, idor_testing, jwt_testing, file_upload_testing, security_headers_testing |
<!-- rasd:dfir-catalog:end -->

## From replayed logs to a case

`rasd replay <export> --assets assets.csv --case-dir reports/cases` writes one folder per attack storyline, filled only with what the logs show:

| File | Fills | Contents |
|---|---|---|
| `case_summary.md` | [Incident summary](templates/incident_summary.md) | Host, UTC window, storyline score, tactics, the alert timeline, other hosts in the same window, open risk questions, the detection cards |
| `timeline.json` | [Timeline](templates/timeline_template.md) | Every alert in order with the event fields its rule read; correlations with their window, group and counted values; the SHA-256 of each log file |
| `observables.csv` | [Evidence table](templates/evidence_table.md) | Hosts, accounts, processes, command lines, registry keys, services, addresses and hashes seen in the alerts, first and last seen |
| `analyst_closure.md` | [Closure note](templates/closure_note.md) | The escalation, benign positive and false positive notes, pre-filled with the observed facts |
| `evidence_request.md` | [Evidence table](templates/evidence_table.md) | What to collect for the detections that fired, the stores that roll over first at the top; the log clears the storyline's own alerts record, with what each took and whether the SIEM copy remains; the answers that rest on a single artifact ([RASD-Trace](trace/README.md)) |

The replay never sets a disposition: `timeline.json` carries `"disposition": null` and the notes leave every judgement to the analyst. A value that starts with `=`, `+`, `-` or `@` gets a leading apostrophe in `observables.csv`, so a spreadsheet cannot run a logged command line as a formula. `reports/` is ignored by git.

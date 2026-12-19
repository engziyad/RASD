---
playbook: crackable_decoy_use
techniques: [T1110.002, T1558.003]
detections: [T1110.002_crackable_decoy_correct_password, T1558.003_honey_spn_ticket_request]
red_tests: [crackable_decoy_use, kerberoasting]
---

# DFIR Playbook: Crackable Decoy Use

## Trigger
The correct password of the crackable decoy account from [`deceive/decoys.yml`](../../deceive/decoys.yml) was presented to Windows authentication: an NTLM validation refused by the account's logon hours (4776 with `0xC000006F`), the 4625 of the host that was logged on to, or, if the lock was lost, a granted validation or logon. The password is written nowhere, so a service ticket of the decoy was cracked offline or the directory database was read ([T1110.002_crackable_decoy_correct_password](../../detect/detections/T1110.002_crackable_decoy_correct_password/)).

## Required Data
- The alert event with `TargetUserName`, `Status` or `SubStatus`, `Workstation` (4776) or `WorkstationName` and `IpAddress` (4625)
- DC Security 4769 with the decoy in `ServiceName`, as far back as the logs go
- DC Security 4769 from the same requester in the hours around its request for the decoy (the other tickets taken in the same run)
- DC Security 4624 / 4625 / 4768 / 4771 / 4776 from the source of the attempt, one hour either side
- The deception log (who deployed the decoy, when its password was last set, declared tests)
- The decoy's attributes now: `logonHours`, `lastLogon`, `badPwdCount` (`Test-RasdDecoys.ps1`)

## First 15 Minutes
1. Confirm the account is in the inventory and that no declared deception test covers the time. Nobody else knows the password.
2. Read the outcome. `0xC000006F` on 4776 or as the sub status of 4625 means the password was right and the lock held: nothing was opened. A 4624, or a 4776 with status `0x0`, means the lock is gone and the password now grants a session: disable the decoy first, then continue.
3. Find the request. Search 4769 for the decoy before the alert ([`kerberos_client_activity`](../queries/kql/kerberos_client_activity.kql)). The requesting account and address are the foothold the intruder already holds. No request in the retained logs points at the directory database instead, which is the more serious case.
4. Measure the gap. The time from the first request to this alert is the longest the cracking can have taken. A gap of minutes means a wordlist or a short mask on capable hardware, and every other weak service account requested in the same run should be treated as cracked by now.
5. Resolve the source of the attempt: `IpAddress` on the 4625 to a host, `Workstation` on the 4776 as the name the client sent (it can be invented), then the user logged on there ([`user_host_window`](../queries/kql/user_host_window.kql)).

## Deep Investigation
- Every service account whose ticket the same requester took in the same run: the decoy was cracked with whatever cracked it, and so were the real accounts with passwords of the same strength. List them with their privileges and their `pwdLastSet`.
- Authentications of those real service accounts from unusual sources since the request. This is the use of cracked passwords that the decoy cannot see.
- The requesting host's timeline at the time of the request: the process that asked for the tickets, the LDAP query for `(servicePrincipalName=*)` before it, how the host was reached.
- The host the password was tried from. It is often not the host that requested the ticket: the ticket leaves the network to be cracked and the password comes back through whatever access the intruder kept.
- Kerberos requests for the decoy refused with `0x12` (4768) around the alert: the same password tried with a Kerberos client, which the lock refuses before the password is read.

## Evidence to Collect
| Evidence | Source | Purpose |
|---|---|---|
| The alert event (4776, 4625 or 4624) | DC or server Security log | The password was right; from which workstation name and address |
| 4769 for the decoy before the alert | DC Security log | Who requested the ticket, from where, when: the foothold and the start of the cracking time |
| 4769 burst of the same requester | DC Security log | The real service accounts roasted in the same run |
| Authentications from the source of the attempt | DC and server Security logs | What else the intruder tried with recovered passwords |
| Decoy attributes | Active Directory, `Test-RasdDecoys.ps1` | Whether the lock held (`logonHours`, `lastLogon`) |
| Decoy inventory entry and deception log | deceive/decoys.yml, the operator's log | When the decoy was planted and its password last set |

## Escalate If
- Always: a right password for the decoy is an intrusion that has already taken tickets off the network or read the directory database
- The outcome is a granted logon or validation (the lock was lost)
- Real service accounts were requested in the same run, above all privileged ones
- No 4769 for the decoy exists in the retained logs (the password did not come from a ticket)

## Closure Guidance
Close as a declared test only when the deception log names the test, the host and the time before the alert fired. There is no benign mistake to close against: unlike a lure's password, this one is written nowhere. For an incident, rotate every service account requested in the same run to a long random password or move it to a managed service account, reset the decoy's password with `Deploy-RasdDecoys.ps1 -Accounts -CrackableSecret`, confirm the lock with `Test-RasdDecoys.ps1`, and record the measured time from request to use in the incident: it is the organisation's own figure for how long a weak service account password lasts.

<!-- rasd:operational:start -->

## Operational section

Generated by `rasd playbook --write` from each detection's contract, its offensive test, its kept lab run and its generated queries; do not edit by hand.

### T1110.002_crackable_decoy_correct_password

DFIR readiness **100/100** · severity critical · contract [`T1110.002_crackable_decoy_correct_password/contract.yml`](../../detect/detections/T1110.002_crackable_decoy_correct_password/contract.yml), fields the rule needs: `EventID`, `TargetUserName`, `Status`, `SubStatus`, `AuthenticationPackageName`

**Evidence checklist**

- [ ] Security Event ID 4776 on domain controllers (Audit Credential Validation, success and failure) · SIEM / host log · collect: the queries below
- [ ] Security Event ID 4625 and 4624 on domain controllers and member servers (Audit Logon, success and failure) · SIEM / host log · collect: the queries below
- [ ] Decoy attributes at run time · Active Directory (badPwdCount, lastLogon, servicePrincipalName, description, logonHours) · collect: `collect_artifacts.ps1 saves crackable-decoy.json`
- [ ] Ticket cache · Workstation logon session · collect: `klist`
- [ ] 4769 for the decoy · DC Security log · collect: `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769} on the DC, filtered on ServiceName`
- [ ] 4776 and 4625 for the decoy · DC Security log · collect: `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4776,4625} on the DC, filtered on the decoy's name`

**Expected timeline** (the kept lab run)

- T+0 s: the emulation step started on FS01 (2026-12-01T22:40:48.857648Z, test `crackable_decoy_use`)
- T+0.4 s: the matching event was written on the host (2 event(s))
- T+553.142 s: the SIEM raised `RASD - T1110.002_crackable_decoy_correct_password` (pipeline 552.743 s: forwarding, indexing and the scheduled search)
- cleanup: verified

**Commands**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4776; StartTime=(Get-Date).AddHours(-24)} |
    Select-Object TimeCreated, Id, MachineName, @{n='Data';e={$_.Properties.Value -join ' | '}} |
    Export-Csv -NoTypeInformation "$env:TEMP\rasd-evidence-$env:COMPUTERNAME.csv"
```

```bash
jq -c 'select(.EventID as $e | [4624, 4625, 4776] | index($e))' export.jsonl  # the alert's records in an export
rasd replay export.jsonl --filter T1110.002_crackable_decoy_correct_password
```

```spl
index=wineventlog source="XmlWinEventLog:Security"
| where ((lower('TargetUserName')="svc_intranet_app" OR match('TargetUserName', "(?i)^svc_intranet_app@.*$")) AND (('EventCode'=4776 AND (lower('Status')="0xc000006f" OR lower('Status')="3221225583" OR lower('Status')="0x0" OR lower('Status')="0")) OR ('EventCode'=4625 AND (lower('SubStatus')="0xc000006f" OR lower('SubStatus')="3221225583") AND (lower('AuthenticationPackageName')="ntlm" OR lower('AuthenticationPackageName')="microsoft_authentication_package_v1_0")) OR 'EventCode'=4624))
```

```kql
// Deception - Correct Password Presented for the Crackable Decoy Account | 1e230a52-0a3b-4baa-a612-29b9e6738d90
SecurityEvent
| extend TargetUserName = coalesce(tostring(column_ifexists("TargetUserName", "")), extract(@'Name="TargetUserName">([^<]*)<', 1, EventData))
| extend Status = coalesce(tostring(column_ifexists("Status", "")), extract(@'Name="Status">([^<]*)<', 1, EventData))
| extend SubStatus = coalesce(tostring(column_ifexists("SubStatus", "")), extract(@'Name="SubStatus">([^<]*)<', 1, EventData))
| extend AuthenticationPackageName = coalesce(tostring(column_ifexists("AuthenticationPackageName", "")), extract(@'Name="AuthenticationPackageName">([^<]*)<', 1, EventData))
| where ((TargetUserName =~ @"svc_intranet_app" or TargetUserName matches regex @"(?i)^svc_intranet_app@.*$") and ((EventID == 4776 and (Status =~ @"0xc000006f" or Status =~ @"3221225583" or Status =~ @"0x0" or Status =~ @"0")) or (EventID == 4625 and (SubStatus =~ @"0xc000006f" or SubStatus =~ @"3221225583") and (AuthenticationPackageName =~ @"NTLM" or AuthenticationPackageName =~ @"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0")) or EventID == 4624))
```

**Escalation**

- **L1**: Confirm the account is in the inventory and that no declared deception test covers the time. Nobody else knows the password; Read the outcome. `0xC000006F` on 4776 or as the sub status of 4625 means the password was right and the lock held: nothing was opened. A 4624, or a 4776 with status `0x0`, means the lock is gone and the password now grants a session: disable the decoy first, then continue; Find the request. Search 4769 for the decoy before the alert ([`kerberos_client_activity`](../queries/kql/kerberos_client_activity.kql)). The requesting account and address are the foothold the intruder already holds. No request in the retained logs points at the directory database instead, which is the more serious case; Measure the gap. The time from the first request to this alert is the longest the cracking can have taken. A gap of minutes means a wordlist or a short mask on capable hardware, and every other weak service account requested in the same run should be treated as cracked by now; Resolve the source of the attempt: `IpAddress` on the 4625 to a host, `Workstation` on the 4776 as the name the client sent (it can be invented), then the user logged on there ([`user_host_window`](../queries/kql/user_host_window.kql)). Close only as its Closure Guidance says.
- **L2** when: Always: a right password for the decoy is an intrusion that has already taken tickets off the network or read the directory database; The outcome is a granted logon or validation (the lock was lost); Real service accounts were requested in the same run, above all privileged ones; No 4769 for the decoy exists in the retained logs (the password did not come from a ticket).
- **L3** when: Always: a decoy has no legitimate use, so a confirmed touch is an intruder until proven otherwise; Always on a confirmed alert: the technique is credential-access; A second detection on the same host or account within 24 hours (`rasd replay --case-dir` builds the storyline).
- **A lab run?** A run marker (`rasd_` and 8 hex characters) in a command line, path, task, service, account or object name marks a sanctioned RASD run: close it only against the kept run that carries the same marker (`purple/lab_runs`); a marker that matches no kept run is escalated like any other alert, since anyone can type one.

### T1558.003_honey_spn_ticket_request

DFIR readiness **100/100** · severity high · contract [`T1558.003_honey_spn_ticket_request/contract.yml`](../../detect/detections/T1558.003_honey_spn_ticket_request/contract.yml), fields the rule needs: `EventID`, `ServiceName`

**Evidence checklist**

- [ ] Security Event ID 4769 on domain controllers (Audit Kerberos Service Ticket Operations, success and failure) · SIEM / host log · collect: the queries below
- [ ] Decoy attributes at run time · Active Directory (badPwdCount, lastLogon, servicePrincipalName, description, logonHours) · collect: `collect_artifacts.ps1 saves crackable-decoy.json`
- [ ] Ticket cache · Workstation logon session · collect: `klist`
- [ ] 4769 for the decoy · DC Security log · collect: `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769} on the DC, filtered on ServiceName`
- [ ] 4776 and 4625 for the decoy · DC Security log · collect: `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4776,4625} on the DC, filtered on the decoy's name`

**Expected timeline** (the kept lab run)

- T+0 s: the emulation step started on FS01 (2026-12-19T12:08:41.373100Z, test `honey_account_use`)
- T+10.279 s: the matching event was written on the host (2 event(s))
- T+385.627 s: the SIEM raised `RASD - T1558.003_honey_spn_ticket_request` (pipeline 375.348 s: forwarding, indexing and the scheduled search)
- cleanup: verified

**Commands**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769; StartTime=(Get-Date).AddHours(-24)} |
    Select-Object TimeCreated, Id, MachineName, @{n='Data';e={$_.Properties.Value -join ' | '}} |
    Export-Csv -NoTypeInformation "$env:TEMP\rasd-evidence-$env:COMPUTERNAME.csv"
```

```bash
jq -c 'select(.EventID == 4769)' export.jsonl  # the alert's records in an export
rasd replay export.jsonl --filter T1558.003_honey_spn_ticket_request
```

```spl
index=wineventlog source="XmlWinEventLog:Security"
| where ('EventCode'=4769 AND (lower('ServiceName')="svc_sqlreport" OR match('ServiceName', "(?i)^svc_sqlreport@.*$") OR lower('ServiceName')="svc_intranet_app" OR match('ServiceName', "(?i)^svc_intranet_app@.*$")))
```

```kql
// Deception - Service Ticket Requested for a Honey SPN Account | ae95a035-3ae6-48b7-8168-384f29612940
SecurityEvent
| extend ServiceName = coalesce(tostring(column_ifexists("ServiceName", "")), extract(@'Name="ServiceName">([^<]*)<', 1, EventData))
| where (EventID == 4769 and (ServiceName =~ @"svc_sqlreport" or ServiceName matches regex @"(?i)^svc_sqlreport@.*$" or ServiceName =~ @"svc_intranet_app" or ServiceName matches regex @"(?i)^svc_intranet_app@.*$"))
```

**Escalation**

- **L1**: Confirm the account is in the inventory and that no declared deception test covers the time. Nobody else knows the password; Read the outcome. `0xC000006F` on 4776 or as the sub status of 4625 means the password was right and the lock held: nothing was opened. A 4624, or a 4776 with status `0x0`, means the lock is gone and the password now grants a session: disable the decoy first, then continue; Find the request. Search 4769 for the decoy before the alert ([`kerberos_client_activity`](../queries/kql/kerberos_client_activity.kql)). The requesting account and address are the foothold the intruder already holds. No request in the retained logs points at the directory database instead, which is the more serious case; Measure the gap. The time from the first request to this alert is the longest the cracking can have taken. A gap of minutes means a wordlist or a short mask on capable hardware, and every other weak service account requested in the same run should be treated as cracked by now; Resolve the source of the attempt: `IpAddress` on the 4625 to a host, `Workstation` on the 4776 as the name the client sent (it can be invented), then the user logged on there ([`user_host_window`](../queries/kql/user_host_window.kql)). Close only as its Closure Guidance says.
- **L2** when: Always: a right password for the decoy is an intrusion that has already taken tickets off the network or read the directory database; The outcome is a granted logon or validation (the lock was lost); Real service accounts were requested in the same run, above all privileged ones; No 4769 for the decoy exists in the retained logs (the password did not come from a ticket).
- **L3** when: Always: a decoy has no legitimate use, so a confirmed touch is an intruder until proven otherwise; Always on a confirmed alert: the technique is credential-access; A second detection on the same host or account within 24 hours (`rasd replay --case-dir` builds the storyline).
- **A lab run?** A run marker (`rasd_` and 8 hex characters) in a command line, path, task, service, account or object name marks a sanctioned RASD run: close it only against the kept run that carries the same marker (`purple/lab_runs`), or the manifest of the per-run decoys it touched (`rasd deceive lifecycle --manifest`); a marker that matches no kept run is escalated like any other alert, since anyone can type one.
<!-- rasd:operational:end -->

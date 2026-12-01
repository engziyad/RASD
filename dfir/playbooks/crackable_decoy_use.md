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

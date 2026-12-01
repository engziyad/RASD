# Deception - Correct Password Presented for the Crackable Decoy Account

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1110.002](https://attack.mitre.org/techniques/T1110/002/) Brute Force: Password Cracking (credential-access) · related: [T1558.003](https://attack.mitre.org/techniques/T1558/003/) Steal or Forge Kerberos Tickets: Kerberoasting (credential-access) |
| **Severity** | `critical` |
| **Maturity** | **Reference** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 90/100 |
| **Tests** | 9 true positive · 14 true negative · 16 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 17 variants |
| **Behaviour proof** | 5 of 12 variants proven for every event · 2 known gaps, each with an engine-confirmed event · 5 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1110002-deception---correct-password-presented-for-the-crackable-decoy-account)) |
| **Parity** | KQL and SPL identical to the rule on 695 events (RASD's offline KQL / SPL model) · the Splunk alert was raised by a live Splunk's own scheduler in the lab ([evidence](evidence.md)) |
| **Public data** | no public dataset records it yet · [why](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1110.002_crackable_decoy_correct_password.kql) · [SPL](../../../queries/spl/T1110.002_crackable_decoy_correct_password.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [crackable_decoy_use](../../../red/active_directory/crackable_decoy_use/) · DFIR: [crackable_decoy_use](../../../dfir/playbooks/crackable_decoy_use.md) · DFIR: [kerberoasting](../../../dfir/playbooks/kerberoasting.md) · purple: [T1110.002_crackable_decoy](../../../purple/scenarios/T1110.002_crackable_decoy.md) |
<!-- rasd:facts:end -->

Part of [RASD-Deceive](../../../deceive/): the decoy this rule watches is defined once in [`deceive/decoys.yml`](../../../deceive/decoys.yml), planted by [`Deploy-RasdDecoys.ps1`](../../../deceive/Deploy-RasdDecoys.ps1), and `rasd deceive --check` fails the build when the inventory, this rule and its tests disagree.

## Telemetry required
Security **4776 (The computer attempted to validate the credentials for an account)** on **domain controllers**, success and failure (*Audit Credential Validation*), and Security **4625 / 4624** on domain controllers and member servers (*Audit Logon*). The decoy account `svc_intranet_app` must exist as the inventory describes it: a service principal name (`HTTP/intranet01.lab.local` in the shipped inventory), a password that is weak on purpose, and **no permitted logon hours**.

## How the detection works
Password cracking ([T1110.002](https://attack.mitre.org/techniques/T1110/002/)) happens on the attacker's own hardware. It sends no packet and writes no event, so it is detected, if at all, by what the attacker does with the result. This decoy is built so that the result can be recognised.

1. **The ticket is requested.** The account has an SPN, so Kerberoasting tools request its ticket with every other one. That request is the honey SPN rule's event ([T1558.003_honey_spn_ticket_request](../T1558.003_honey_spn_ticket_request/)).
2. **The ticket cracks.** The usual decoy has a long random password and its ticket is worthless. This one has a weak password, written nowhere, so the offline work succeeds and the attacker comes back with a password.
3. **The password opens nothing.** The account's `logonHours` deny every hour of the week. No logon of any type is granted, with any password.
4. **The domain controller says the password was right.** For an NTLM logon the domain controller checks the password first and the logon hours second. A wrong password is refused with `0xC000006A`; the right one is refused with `0xC000006F` (*account logon outside authorized hours*). The rule reads that code on 4776, and on the 4625 of the host that was logged on to.

The rule fires on any of these for the decoy:

| Event | Condition | Meaning |
|---|---|---|
| 4776 | `Status` `0xC000006F` | NTLM validation: right password, refused by the lock |
| 4625 | `SubStatus` `0xC000006F`, package `NTLM` or `MICROSOFT_AUTHENTICATION_PACKAGE_V1_0` | the same refusal on the host logged on to, with the client address; the second package is an LDAP simple bind |
| 4776 | `Status` `0x0` | right password and no lock in the way |
| 4624 | any | a logon was granted: the lock is gone |

**What the alert means.** Someone holds the decoy's password. The password is stored nowhere outside the directory database, so it was recovered from a cracked service ticket or read from the database itself. The 4769 events for the decoy before the alert say which, name the account and address that requested the ticket, and bound the time the cracking took: it cannot be longer than the time from the first request to the alert.

The honey account rule [T1078.002_honey_account_authentication](../T1078.002_honey_account_authentication/) names the same account and alerts on **every** attempt, right or wrong. This rule alerts only when the password was right, so its alert is the one to work.

## Observed in the lab
The status codes were read from the Security log of the lab domain controller (lab.local, 1 December 2026) with a throwaway account that carried an SPN and no logon hours:

| Attempt | Events on the domain controller |
|---|---|
| NTLM bind, wrong password | 4776 `0xC000006A` · 4625 `0xC000006D` / sub `0xC000006A` |
| NTLM bind, right password | 4776 `0xC000006F` · 4625 `0xC000006E` / sub `0xC000006F` |
| LDAP simple bind, wrong password | 4776 `0xC000006A` · 4625 sub `0xC000006A`, package `MICROSOFT_AUTHENTICATION_PACKAGE_V1_0` |
| LDAP simple bind, right password | 4776 `0xC000006F` · 4625 sub `0xC000006F`, same package |
| Kerberos, wrong password | 4768 result `0x12`, pre-authentication type `-` |
| Kerberos, right password | 4768 result `0x12`, pre-authentication type `-` |
| Service ticket for the SPN | 4769 result `0x0`, encryption `0x17` |

No attempt created a session, the right password did not raise `badPwdCount`, and the ticket for the SPN was still issued. These are observations from one domain controller; the rule becomes Verified only when the red test below runs in a lab and a live SIEM raises the alert ([status](../../../status/)).

## Evasion & coverage gaps
- **Kerberos while the lock is in place.** The KDC refuses the account by its logon hours before it reads a password, so a right and a wrong password write the same 4768 (`0x12`). The honey account rule alerts on the request; this rule cannot call it a crack. The client is refused before it learns whether the password works, so it learns nothing either.
- **A ticket-granting ticket after the lock is lost.** The rule does not read 4768; the reason and the planned fix are in the [behaviour spec](behavior.yml). The logon that follows is read as 4624.
- **A password that is cracked and never tried**, or an attacker who notices the closed logon hours in the directory and skips the account. The ticket request still fires the honey SPN rule.
- **A directory dump instead of a crack.** An NT hash taken from a replica or with DCSync passes the same NTLM check. The alert is true (the secret is known) and the missing 4769 before it tells the two apart.
- **Online guessing** cannot stay quiet: every wrong guess is a honey account alert. Where a lockout policy is set, it also stops the guessing long before the candidate space is covered.
- **A domain that refuses NTLM.** Not tested. Where NTLM is denied for domain accounts, the validation this rule reads may never take place, and only a simple bind would still reach the password check. The honey account and honey SPN rules are not affected.
- **Drift.** A decoy whose logon hours were reopened grants a session with a weak password. `Test-RasdDecoys.ps1` reports the lock, and `rasd deceive --check` holds the inventory, the rule and the tests together.

## False positives & tuning
Nobody legitimate knows the password, so the only expected source is the deception operator testing the decoy. Declare the test and close the alert against it. Do not filter a host: the workstation name on 4776 is sent by the client. Every tuning is recorded in [`tuning.yml`](tuning.yml).

## Triage query
The requests that came before the alert, with the time since each one (Splunk; the KQL equivalent joins `SecurityEvent` 4769 on the same account):

```spl
index=wineventlog EventCode=4769 ServiceName="svc_intranet_app"
| stats min(_time) as first_request max(_time) as last_request values(TargetUserName) as requested_by values(IpAddress) as from by ServiceName
| eval longest_possible_crack = tostring(now() - first_request, "duration")
```

## Offensive validation
[`red/active_directory/crackable_decoy_use`](../../../red/active_directory/crackable_decoy_use/) requests the decoy's service ticket, then presents the decoy's password once over NTLM and expects the refusal. It cracks nothing: the operator supplies the password, either the one chosen at deployment or one recovered in a lab exercise. It refuses to run against an account that is not the decoy or that has any logon hour open.

```powershell
.\deceive\Deploy-RasdDecoys.ps1 -LabConfirmed -Accounts -CrackableSecret (Read-Host -AsSecureString 'decoy password')   # on the domain controller
.\red\Invoke-RasdEmulation.ps1 -Test crackable_decoy_use -LabConfirmed -DecoyCredential (Get-Credential svc_intranet_app)   # on a lab workstation
.\red\Export-LabTelemetry.ps1 -LogName Security -EventId 4624,4625,4768,4769,4771,4776 -Since (Get-Date).AddHours(-1) -OutFile .\dc-export.jsonl   # on the domain controller
```

```bash
rasd evidence --results <results>/emulation-results.json --logs dc-export.jsonl
```

## Test locally
```bash
rasd test --filter T1110.002
rasd prove --filter T1110.002
rasd certify --filter T1110.002 -v
rasd parity --filter T1110.002
rasd explain T1110.002_crackable_decoy_correct_password --tp 1
rasd deceive --check
```

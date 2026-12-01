# Crackable decoy use - request the decoy's service ticket, then present its password

| | |
|---|---|
| **ATT&CK technique** | [T1110.002](https://attack.mitre.org/techniques/T1110/002/) Brute Force: Password Cracking |
| **Related** | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) · [T1078.002](https://attack.mitre.org/techniques/T1078/002/) |
| **Tactics** | credential-access |
| **Platform** | active directory · runner: powershell |
| **Status** | Detect: **covered** |
| **Requires** | standard user |

## Objective

Produce the two events that stand on either side of an offline crack: the service ticket request for the crackable decoy (svc\_intranet\_app, as every Kerberoasting tool does for each SPN it enumerates) and, afterwards, one authentication with the decoy's correct password. The cracking in between happens on the attacker's own hardware and is not part of this test: the operator supplies the password, the one chosen at deployment or one recovered in a lab exercise. The decoy has no permitted logon hours, so the right password is refused and opens no session; the domain controller records that it was right, which is the crackable decoy rule's event.

## Prerequisites

- Domain-joined lab workstation and a lab domain controller
- The decoys deployed in the lab domain: deceive\\Deploy-RasdDecoys.ps1 -LabConfirmed -Accounts (svc\_intranet\_app with its SPN, a weak password and no logon hours)
- For the second step, the decoy's password: deploy it with -CrackableSecret, or recover it in a lab exercise of your own; without -DecoyCredential the step is skipped
- DC audit policy: Account Logon &gt; Audit Kerberos Service Ticket Operations = Success and Failure (4769), Audit Credential Validation = Success and Failure (4776); Logon/Logoff &gt; Audit Logon = Failure (4625)
- A lockout threshold that leaves the decoy one failure of room, or none; the second step refuses otherwise

## Safety notes

- Runs only with -LabConfirmed on a machine its owner marked as a lab (red/lab/README.md, Lab guard)
- One ticket request; the ticket is not exported, saved or cracked, and klist purge runs first so the DC really logs it
- The second step presents a password only for the decoy, and refuses unless the account carries the decoy's description from deceive/decoys.yml and has every logon hour closed, so the bind can never open a session
- The second step refuses when one more failure could lock the decoy, in case the password supplied is wrong

## Execution

1. Invoke-RasdEmulation.ps1 -Test crackable\_decoy\_use -LabConfirmed -DecoyCredential (Get-Credential svc\_intranet\_app)
2. The first step reads the decoy's servicePrincipalName, purges the session's ticket cache and requests one service ticket (System.IdentityModel KerberosRequestorSecurityToken)
3. The second step checks the decoy's description and logon hours and binds once to LDAP over NTLM with the supplied password (System.DirectoryServices.Protocols); the domain controller answers that the password is right and the hours are closed
4. collect\_artifacts.ps1 saves klist output and the decoy's AD attributes at run time
5. Export the domain controller's Security log (Export-LabTelemetry.ps1 -LogName Security -EventId 4769,4776,4625,4624,4768) and pass it to evidence: the events are logged on the DC about this workstation

### Steps and the detections they must trigger

| Step | Script | Needs | Expected detections |
|---|---|---|---|
| Request a service ticket for the crackable decoy (no export, no cracking) | [`emulate_crackable_ticket_request.ps1`](emulate_crackable_ticket_request.ps1) | - | [`T1558.003_honey_spn_ticket_request`](../../../detect/detections/T1558.003_honey_spn_ticket_request/) |
| Present the crackable decoy's password once over NTLM (supplied by the operator) | [`emulate_crackable_decoy_use.ps1`](emulate_crackable_decoy_use.ps1) | `DecoyCredential` | [`T1110.002_crackable_decoy_correct_password`](../../../detect/detections/T1110.002_crackable_decoy_correct_password/) |

## Links

| | |
|---|---|
| Expected telemetry | [expected_telemetry.md](expected_telemetry.md) |
| Detections | [detection_links.md](detection_links.md) |
| DFIR artifacts | [dfir_artifacts.md](dfir_artifacts.md) |
| Sample output | [sample_output.md](sample_output.md) |
| DFIR playbook | [crackable_decoy_use.md](../../../dfir/playbooks/crackable_decoy_use.md) |
| Purple scenario | [T1110.002_crackable_decoy.md](../../../purple/scenarios/T1110.002_crackable_decoy.md) |

## Cleanup

- Nothing persists on disk or in the registry; the bind is refused and opens no session, a right password adds no badPwdCount, and the ticket lives in the session cache until it expires

**Verification:** No files or registry values are created; klist purge drops the ticket early; the decoy's lastLogon stays empty

Script: [`cleanup.ps1`](cleanup.ps1) (exit code 0 only when the host is verified clean).

## Run

```powershell
.\red\Invoke-RasdEmulation.ps1 -Test crackable_decoy_use -LabConfirmed -DecoyCredential <decoycredential>
```

---

<sub>Generated by tools/red.py from test.yml · RASD · Continuous Detection Assurance Framework</sub>

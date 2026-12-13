# Microsoft Entra ID Credential Added to an Application or Service Principal

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) Account Manipulation: Additional Cloud Credentials (persistence, privilege-escalation) |
| **Severity** | `medium` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational pending - [run the lab](../../../docs/OPERATIONAL_VALIDATION.md) |
| **Tests** | 10 true positive · 17 true negative · 9 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 0 variants |
| **Behaviour proof** | 4 of 7 variants proven for every event · 1 known gap, each with an engine-confirmed event · 2 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1098001-microsoft-entra-id-credential-added-to-an-application-or-service-principal)) |
| **Parity** | KQL and SPL identical to the rule on 119 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | fires on 1 of 2 public recordings of its behaviour · 1 alert · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1098.001_entra_application_credential_added.kql) · [SPL](../../../queries/spl/T1098.001_entra_application_credential_added.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [entra_app_credential](../../../red/linux/entra_app_credential/) · DFIR: [cloud_account_manipulation](../../../dfir/playbooks/cloud_account_manipulation.md) · purple: [T1098.001_aws_login_profile](../../../purple/scenarios/T1098.001_aws_login_profile.md) · purple: [T1098.001_entra_application_credential](../../../purple/scenarios/T1098.001_entra_application_credential.md) |
<!-- rasd:facts:end -->

## Why this rule exists
An intruder who has taken an account that may manage applications wants a way in that outlives that account. A
secret or a certificate of their own on an existing application is one: the application signs in as itself with every
permission it was granted, from anywhere, and keeps working after the users reset their passwords and lose their
sessions. Applications with mail or directory permissions are the prize, and the change is one audit record.

## Telemetry required
Microsoft Entra ID's audit log exported by a diagnostic setting of the tenant (Microsoft Sentinel's `AuditLogs`,
Splunk's `azure:monitor:aad` from an event hub, the Elastic Azure integration's `logs-azure.auditlogs-*`). The records
come from the tenant, not from a host: a tenant whose audit log is not exported is not covered.

## How the detection works
Selects the audit records of `Update application - Certificates and secrets management` (with the en dash and the
trailing space Entra ID writes, or the hyphen the activity reference writes) and `Add service principal credentials`
whose `properties.result` is `success`: a key added to an application or a service principal, in any letter case, by
any client. A change that failed added nothing; `Remove service principal credentials` takes a way in away.

## Evasion & coverage gaps
- A federated identity credential (an issuer and a subject the application trusts, with no secret at all) is written as
  `Update application` or `Update service principal`, like every other change to the object: the rule does not read
  it. The hunt `queries/hunts/entra_federated_credential_added` expands the changed properties and does.
- A credential removed from an application is recorded under the same activity as one added and fires the rule:
  `KeyDescription` before and after tells them apart in triage.
- A new application registered with its credential, consent granted to an application the intruder controls, and the
  credentials of managed identities are not read.

## False positives & tuning
Owners rotating the secrets of their own applications, removals, and pipelines or secrets managers that rotate keys on
a schedule. The rule is not tuned by application or actor; a rotation is told apart by its schedule or change record.

## Offensive validation
`red/linux/entra_app_credential` registers an application named after the run marker in the lab tenant, adds a client
secret to it and deletes and purges the application. Not run: no lab run has been made, so this detection is Lab Only
until a kept lab run fires it. Public data: Splunk's attack_data holds an exported record of a client secret added to
an application, which fires the rule, and two federated identity credential records, which stay quiet (the known gap).

## Test locally
```bash
rasd test --filter T1098.001_entra
rasd parity --filter T1098.001_entra -v
rasd certify --filter T1098.001_entra
```

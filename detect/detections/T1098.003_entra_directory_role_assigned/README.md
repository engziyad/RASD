# Microsoft Entra ID Directory Role Assigned

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) Account Manipulation: Additional Cloud Roles (persistence, privilege-escalation) |
| **Severity** | `medium` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational pending - [run the lab](../../../docs/OPERATIONAL_VALIDATION.md) |
| **Tests** | 15 true positive · 15 true negative · 8 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 0 variants |
| **Behaviour proof** | 4 of 8 variants proven for every event · 1 known gap, each with an engine-confirmed event · 3 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1098003-microsoft-entra-id-directory-role-assigned)) |
| **Parity** | KQL and SPL identical to the rule on 126 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | fires on 4 of 4 public recordings of its behaviour · 24 alerts · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1098.003_entra_directory_role_assigned.kql) · [SPL](../../../queries/spl/T1098.003_entra_directory_role_assigned.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [entra_directory_role](../../../red/linux/entra_directory_role/) · DFIR: [cloud_account_manipulation](../../../dfir/playbooks/cloud_account_manipulation.md) · purple: [T1098.003_azure_role_assignment](../../../purple/scenarios/T1098.003_azure_role_assignment.md) · purple: [T1098.003_entra_directory_role](../../../purple/scenarios/T1098.003_entra_directory_role.md) |
<!-- rasd:facts:end -->

## Why this rule exists
Directory roles are a tenant's administrator rights. An intruder who holds a role that may assign roles gives one to an
account or a service principal of their own: the rights then outlive the account they came in through, and a service
principal holding Global Administrator signs in with a secret, not a password, and never meets multifactor prompts.
Groups that publish their tradecraft did exactly this: the global admin role added to accounts they created, company
administrator rights granted to a new service principal.

## Telemetry required
Microsoft Entra ID's audit log exported by a diagnostic setting of the tenant (Microsoft Sentinel's `AuditLogs`,
Splunk's `azure:monitor:aad`, the Elastic Azure integration's `logs-azure.auditlogs-*`). The records come from the
tenant, not from a host: a tenant whose audit log is not exported is not covered.

## How the detection works
Selects Core Directory's record of each directory role assignment that succeeded: `Add member to role` (active),
`Add eligible member to role` (eligible through Privileged Identity Management) and `Add scoped member to role` or
`Add member to role scoped over Restricted Management Administrative Unit` (limited to an administrative unit), in
any letter case. PIM writes its own records of the same assignment (requested, completed, outside of PIM); they are
left out, so each assignment is reported once.

## Evasion & coverage gaps
- A member added to a role-assignable group gets the group's roles through `Add member to group`, which does not say
  that the group holds a role: the tenant's list of role-assignable groups is the closer, kept in the SIEM.
- Azure roles on subscriptions and resources (Owner, User Access Administrator) are written to the subscription's
  activity log, and application permissions to `Add app role assignment to service principal`: neither is read.
- The role is inside `properties.targetResources` (`Role.DisplayName`), which the rule's flat fields cannot select, so
  every directory role is reported; triage reads which one it was.

## False positives & tuning
Administrators assigning roles, PIM activations of eligible roles (MS-PIM writes them as `Add member to role`, with the
PIM request under the same correlationId) and roles of low privilege. The rule is not tuned by assigner, member or
MS-PIM; an activation is told apart by its PIM request and a planned assignment by its change record.

## Offensive validation
`red/linux/entra_directory_role` registers an application named after the run marker in the lab tenant, gives its
service principal the Directory Readers role, removes the role and deletes and purges the application. Not run: no lab
run has been made, so this detection is Lab Only until a kept lab run fires it. Public data: Splunk's attack_data holds
Entra ID role assignments to users and service principals, an eligible assignment and a PIM activation, which fire the
rule, and the PIM service's own records of the same assignments, which stay quiet.

## Test locally
```bash
rasd test --filter T1098.003
rasd parity --filter T1098.003 -v
rasd certify --filter T1098.003
```

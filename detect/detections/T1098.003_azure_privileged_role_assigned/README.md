# Azure Privileged Role Assignment Requested

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) Account Manipulation: Additional Cloud Roles (persistence, privilege-escalation) |
| **Severity** | `medium` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational pending - [run the lab](../../../docs/OPERATIONAL_VALIDATION.md) |
| **Tests** | 10 true positive · 10 true negative · 8 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 0 variants |
| **Behaviour proof** | 2 of 5 variants proven for every event · 1 known gap, each with an engine-confirmed event · 2 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1098003-azure-privileged-role-assignment-requested)) |
| **Parity** | KQL and SPL identical to the rule on 144 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | no public dataset records it yet · [why](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1098.003_azure_privileged_role_assigned.kql) · [SPL](../../../queries/spl/T1098.003_azure_privileged_role_assigned.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [azure_role_assignment](../../../red/linux/azure_role_assignment/) · DFIR: [cloud_account_manipulation](../../../dfir/playbooks/cloud_account_manipulation.md) · purple: [T1098.003_azure_role_assignment](../../../purple/scenarios/T1098.003_azure_role_assignment.md) · purple: [T1098.003_entra_directory_role](../../../purple/scenarios/T1098.003_entra_directory_role.md) |
<!-- rasd:facts:end -->

## Why this rule exists
Owner and Contributor hold every right over the resources in their scope; User Access Administrator and Role Based
Access Control Administrator may give any role to anyone. An intruder who holds one of them on a subscription gives
another to an identity of their own, and the published tradecraft of cloud intrusions does exactly that: User Access
Administrator and Owner on the victims' subscriptions, user access admin roles to reach the tenant root group.

## Telemetry required
The subscription's activity log exported by a diagnostic setting (Microsoft Sentinel's `AzureActivity`, Splunk's
`azure:monitor:activity`, the Elastic Azure integration's `logs-azure.activitylogs-*`). A management group's activity
log is exported apart: a subscription's setting does not cover it.

## How the detection works
Selects `Microsoft.Authorization/roleAssignments/write` on the record that starts the operation (`resultType` Start, or
Started in the REST schema), whose request body names the role by its definition ID, and fires when that ID is one of
the four built-in roles. The records that end the operation carry no body: the rule reads the Start record, as
Microsoft's own query for privileged role assignments does, so a request refused afterwards is reported too and the
ending record of the same `correlationId` says which it was.

## Evasion & coverage gaps
- A custom role with the same rights is named by an ID of the tenant's own: the list of privileged custom roles is the
  closer, kept in the SIEM.
- Elevated access of a Global Administrator at the root scope, Entra ID directory roles and resource access policies
  give rights without this operation.

## False positives & tuning
Deployments and administrators giving privileged roles as planned changes, and requests refused after they started.
The rule is not tuned by caller, principal or scope; a planned assignment is told apart by its change record.

## Offensive validation
`red/linux/azure_role_assignment` creates a user-assigned managed identity named after the run marker in a lab
resource group, gives it Contributor on that resource group, removes the assignment and deletes the identity. Not run:
no lab run has been made, so this detection is Lab Only until a kept lab run fires it. No public dataset holds an
activity log role assignment.

## Test locally
```bash
rasd test --filter T1098.003_azure
rasd parity --filter T1098.003_azure -v
rasd certify --filter T1098.003_azure
```

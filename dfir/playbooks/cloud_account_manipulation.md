---
playbook: cloud_account_manipulation
techniques: [T1098.001, T1098.003]
detections: [T1098.001_aws_login_profile_created, T1098.001_entra_application_credential_added, T1098.003_entra_directory_role_assigned, T1098.003_azure_privileged_role_assigned]
red_tests: [aws_iam_login_profile, entra_app_credential, entra_directory_role, azure_role_assignment]
---

# DFIR Playbook: Cloud Account Manipulation

## Trigger
A cloud identity gained a credential it did not have: a console password was created for an AWS IAM user
(CreateLoginProfile), or a secret or a certificate was added to a Microsoft Entra ID application or service principal
(Update application - Certificates and secrets management, Add service principal credentials), or a Microsoft Entra ID
directory role was given to an identity (Add member to role, Add eligible member to role, Add scoped member to role),
or a privileged Azure role was requested on a subscription or below (roleAssignments/write for Owner, Contributor,
User Access Administrator or Role Based Access Control Administrator).

## Required Data
- The CloudTrail record of the call (the SIEM's copy, and the 90-day CloudTrail event history in us-east-1, where IAM is recorded)
- The user's state: its policies and groups, its access keys, whether the password still exists
- Every ConsoleLogin by the user since the call (signin.amazonaws.com), with addresses and MFA
- The caller's other CloudTrail records that day
- Entra ID: the audit record of the change (the SIEM's copy, and the tenant's audit log read through Microsoft Graph), the application's current credentials, owners, API permissions and directory roles, and the service principal's sign-ins since the change

## First 15 Minutes
1. Name the user from `requestParameters.userName` and the caller from `userIdentity.arn` and `userIdentity.type`, with `sourceIPAddress` and `userAgent`.
2. Check for a change record or an onboarding ticket for that user.
3. Look around the call for the rest of the pattern: the user created (CreateUser), rights given (AttachUserPolicy, AddUserToGroup), access keys created (CreateAccessKey), by the same caller.
4. Check whether the user has signed in to the console since, from where, and with or without MFA.
5. Scope the caller: which other identities did it change today?
6. Entra ID: name the application and the key from `properties.targetResources` (KeyDescription before and after tells an added key from a removed one), the actor from `properties.initiatedBy`, and check whether the actor owns the application; then read the service principal's sign-ins since the change, and the permissions it holds.
7. Entra ID role: read the role from `Role.DisplayName` in `properties.targetResources`, the member and the assigner from `properties.initiatedBy`; MS-PIM as the assigner of Add member to role is an activation, whose request is the PIM record of the same correlationId.
8. Azure role: read the role, the principal and the scope from `properties.requestbody` of the Start record, the caller from `identity`, and whether the role was given from the ending record of the same `correlationId`.

## Deep Investigation
- Every IAM call the caller made that day: users, keys, policies, trust policies (UpdateAssumeRolePolicy), IAM Roles Anywhere trust anchors (CreateTrustAnchor)
- What the user did after signing in: its CloudTrail records by userIdentity, across regions
- Whether the caller's own credentials were stolen: its first use from a new address or client, GetCallerIdentity probes before the change
- Persistence prepared elsewhere in the account (Lambda functions, roles, keys) by the same caller
- Entra ID: every change the actor made that day (other applications' credentials, federated identity credentials, owners added, consent and permission grants), and what the service principal read or changed with its permissions since the credential was added

## Evidence to Collect
| Evidence | Source | Purpose |
|---|---|---|
| The CreateLoginProfile record | CloudTrail (SIEM copy and event history) | Who gave which user a password, when, from where |
| The user's credentials and rights | IAM (get-login-profile, list-access-keys, list-attached-user-policies) | What the new way in can do |
| The user's sign-ins | CloudTrail, signin.amazonaws.com ConsoleLogin | Whether the password was used |
| The caller's records that day | CloudTrail | What else was changed |
| The credential change | Entra ID audit log (SIEM copy and Microsoft Graph directoryAudits) | Who added which key to which application, when, from where |
| The application's credentials and rights | Microsoft Graph (az ad app credential list, az ad sp show, its app role assignments) | What the new key can do and until when |
| The service principal's sign-ins | Entra ID service principal sign-in log | Whether the key was used, and from where |

## Escalate If
- No change record covers the call
- The account signs people in through single sign-on and IAM users do not normally have console passwords
- The user was created in the same session, or holds administrator rights
- The user signed in from an unfamiliar address, or without MFA
- Azure: Owner, User Access Administrator or Role Based Access Control Administrator given on a subscription or a management group, or any of the four given to a new identity, with no change record or deployment
- Entra ID: a privileged directory role was given with no change record or PIM request, to a service principal, a guest or an account created the same day
- Entra ID: a key was added by an actor who does not own the application, to an application that holds privileged permissions, or the service principal signs in from an unfamiliar address afterwards

## Closure Guidance
Close as benign only for a documented onboarding by a known administrator or pipeline, on a user the ticket names.
Every other console password is escalated: a password created by someone holding only API keys is the pattern of
persistence this playbook exists for. For an Entra ID application, close as benign only a rotation the schedule or
change record names, by an owner of the application, or a removal the KeyDescription values show; every other added
key is escalated.

<!-- rasd:operational:start -->

## Operational section

Generated by `rasd playbook --write` from each detection's contract, its offensive test, its kept lab run and its generated queries; do not edit by hand.

### T1098.001_aws_login_profile_created

DFIR readiness **70/100** (missing: timeline, siem timeline) · severity medium · contract [`T1098.001_aws_login_profile_created/contract.yml`](../../detect/detections/T1098.001_aws_login_profile_created/contract.yml), fields the rule needs: `eventSource`, `eventName`, `errorCode`

**Evidence checklist**

- [ ] AWS CloudTrail management events of iam.amazonaws.com, CreateLoginProfile · SIEM / host log · collect: the queries below
- [ ] CloudTrail event history of the account (us-east-1 for IAM) · AWS CloudTrail event history (90 days of management events), and the trail's copy in the SIEM · collect: `aws cloudtrail lookup-events --region us-east-1 --lookup-attributes AttributeKey=EventName,AttributeValue=CreateLoginProfile --start-time <alert time - 24h>`
- [ ] The user's credentials and sign-ins · AWS IAM and CloudTrail (signin.amazonaws.com) · collect: `aws iam get-login-profile --user-name <user> && aws iam list-access-keys --user-name <user> && aws cloudtrail lookup-events --region us-east-1 --lookup-attributes AttributeKey=Username,AttributeValue=<user>`

**Expected timeline** (the kept lab run)

- No lab run kept for this detection yet.

**Commands**

```bash
for name in CreateLoginProfile; do
  aws cloudtrail lookup-events --start-time "$(date -u -d '-24 hours' +%FT%TZ)" \
    --lookup-attributes AttributeKey=EventName,AttributeValue="$name" --output json
done > rasd-evidence-cloudtrail.json
sha256sum rasd-evidence-cloudtrail.json
```

```bash
jq -c '.' export.jsonl | head  # the alert's records in an export
rasd replay export.jsonl --filter T1098.001_aws_login_profile_created
```

```spl
index=aws sourcetype="aws:cloudtrail"
| where ((lower('eventSource')="iam.amazonaws.com" AND lower('eventName')="createloginprofile") AND (lower('errorCode')="success" OR NOT (isnotnull('errorCode'))))
```

```kql
// AWS IAM Console Password Created for a User | a7fe9b6b-1bbd-4cf5-9e6b-3fdac2dda566
AWSCloudTrail
| where ((EventSource =~ @"iam.amazonaws.com" and EventName =~ @"CreateLoginProfile") and (ErrorCode =~ @"success" or not(isnotempty(ErrorCode))))
```

**Escalation**

- **L1**: Name the user from `requestParameters.userName` and the caller from `userIdentity.arn` and `userIdentity.type`, with `sourceIPAddress` and `userAgent`; Check for a change record or an onboarding ticket for that user; Look around the call for the rest of the pattern: the user created (CreateUser), rights given (AttachUserPolicy, AddUserToGroup), access keys created (CreateAccessKey), by the same caller; Check whether the user has signed in to the console since, from where, and with or without MFA; Scope the caller: which other identities did it change today?; Entra ID: name the application and the key from `properties.targetResources` (KeyDescription before and after tells an added key from a removed one), the actor from `properties.initiatedBy`, and check whether the actor owns the application; then read the service principal's sign-ins since the change, and the permissions it holds; Entra ID role: read the role from `Role.DisplayName` in `properties.targetResources`, the member and the assigner from `properties.initiatedBy`; MS-PIM as the assigner of Add member to role is an activation, whose request is the PIM record of the same correlationId; Azure role: read the role, the principal and the scope from `properties.requestbody` of the Start record, the caller from `identity`, and whether the role was given from the ending record of the same `correlationId`. Close only as its Closure Guidance says.
- **L2** when: No change record covers the call; The account signs people in through single sign-on and IAM users do not normally have console passwords; The user was created in the same session, or holds administrator rights; The user signed in from an unfamiliar address, or without MFA; Azure: Owner, User Access Administrator or Role Based Access Control Administrator given on a subscription or a management group, or any of the four given to a new identity, with no change record or deployment; Entra ID: a privileged directory role was given with no change record or PIM request, to a service principal, a guest or an account created the same day; Entra ID: a key was added by an actor who does not own the application, to an application that holds privileged permissions, or the service principal signs in from an unfamiliar address afterwards.
- **L3** when: A second detection on the same host or account within 24 hours (`rasd replay --case-dir` builds the storyline).
- **A lab run?** A run marker (`rasd_` and 8 hex characters) in a command line, path, task, service, account or object name marks a sanctioned RASD run: close it only against the kept run that carries the same marker (`purple/lab_runs`); a marker that matches no kept run is escalated like any other alert, since anyone can type one.

### T1098.001_entra_application_credential_added

DFIR readiness **70/100** (missing: timeline, siem timeline) · severity medium · contract [`T1098.001_entra_application_credential_added/contract.yml`](../../detect/detections/T1098.001_entra_application_credential_added/contract.yml), fields the rule needs: `properties.activityDisplayName`, `properties.result`

**Evidence checklist**

- [ ] Microsoft Entra ID audit log (category AuditLogs), ApplicationManagement by Core Directory, Update application - Certificates and secrets management and Add service principal credentials · SIEM / host log · collect: the queries below
- [ ] Audit log of the tenant · Microsoft Entra ID audit log (kept by Entra ID for its retention period), and the exported copy in the SIEM · collect: `az rest --method get --url "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$filter=activityDisplayName eq 'Add service principal credentials'"`
- [ ] The application's current credentials · Microsoft Entra ID, the application registration and its service principal · collect: `az ad app credential list --id <appId>; az ad sp credential list --id <appId>`

**Expected timeline** (the kept lab run)

- No lab run kept for this detection yet.

**Commands**

```bash
url="https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?\$filter=activityDateTime%20ge%20$(date -u -d '-24 hours' +%FT%TZ)"
while [ -n "$url" ]; do page=$(az rest --method get --url "$url" -o json)
  echo "$page" | jq -c '.value[]'; url=$(echo "$page" | jq -r '."@odata.nextLink" // empty'); done \
  | jq -s '[.[] | select((.activityDisplayName // "" | ascii_downcase) as $a | any(["update application – certificates and secrets management", "update application - certificates and secrets management", "add service principal credentials"][]; . as $p | $a | startswith($p)))]' > rasd-evidence-entra-audit.json
sha256sum rasd-evidence-entra-audit.json
```

```bash
jq -c '.' export.jsonl | head  # the alert's records in an export
rasd replay export.jsonl --filter T1098.001_entra_application_credential_added
```

```spl
index=azure sourcetype="azure:monitor:aad" category="AuditLogs"
| where ((match('properties.activityDisplayName', "(?i)^Update\\ application\\ –\\ Certificates\\ and\\ secrets\\ management") OR match('properties.activityDisplayName', "(?i)^Update\\ application\\ \\-\\ Certificates\\ and\\ secrets\\ management") OR match('properties.activityDisplayName', "(?i)^Add\\ service\\ principal\\ credentials")) AND lower('properties.result')="success")
```

```kql
// Microsoft Entra ID Credential Added to an Application or Service Principal | 064dcd39-3c04-44c5-9c9b-75fe89a1b293
AuditLogs
| where ((ActivityDisplayName startswith @"Update application – Certificates and secrets management" or ActivityDisplayName startswith @"Update application - Certificates and secrets management" or ActivityDisplayName startswith @"Add service principal credentials") and Result =~ @"success")
```

**Escalation**

- **L1**: Name the user from `requestParameters.userName` and the caller from `userIdentity.arn` and `userIdentity.type`, with `sourceIPAddress` and `userAgent`; Check for a change record or an onboarding ticket for that user; Look around the call for the rest of the pattern: the user created (CreateUser), rights given (AttachUserPolicy, AddUserToGroup), access keys created (CreateAccessKey), by the same caller; Check whether the user has signed in to the console since, from where, and with or without MFA; Scope the caller: which other identities did it change today?; Entra ID: name the application and the key from `properties.targetResources` (KeyDescription before and after tells an added key from a removed one), the actor from `properties.initiatedBy`, and check whether the actor owns the application; then read the service principal's sign-ins since the change, and the permissions it holds; Entra ID role: read the role from `Role.DisplayName` in `properties.targetResources`, the member and the assigner from `properties.initiatedBy`; MS-PIM as the assigner of Add member to role is an activation, whose request is the PIM record of the same correlationId; Azure role: read the role, the principal and the scope from `properties.requestbody` of the Start record, the caller from `identity`, and whether the role was given from the ending record of the same `correlationId`. Close only as its Closure Guidance says.
- **L2** when: No change record covers the call; The account signs people in through single sign-on and IAM users do not normally have console passwords; The user was created in the same session, or holds administrator rights; The user signed in from an unfamiliar address, or without MFA; Azure: Owner, User Access Administrator or Role Based Access Control Administrator given on a subscription or a management group, or any of the four given to a new identity, with no change record or deployment; Entra ID: a privileged directory role was given with no change record or PIM request, to a service principal, a guest or an account created the same day; Entra ID: a key was added by an actor who does not own the application, to an application that holds privileged permissions, or the service principal signs in from an unfamiliar address afterwards.
- **L3** when: A second detection on the same host or account within 24 hours (`rasd replay --case-dir` builds the storyline).
- **A lab run?** A run marker (`rasd_` and 8 hex characters) in a command line, path, task, service, account or object name marks a sanctioned RASD run: close it only against the kept run that carries the same marker (`purple/lab_runs`); a marker that matches no kept run is escalated like any other alert, since anyone can type one.

### T1098.003_entra_directory_role_assigned

DFIR readiness **70/100** (missing: timeline, siem timeline) · severity medium · contract [`T1098.003_entra_directory_role_assigned/contract.yml`](../../detect/detections/T1098.003_entra_directory_role_assigned/contract.yml), fields the rule needs: `properties.activityDisplayName`, `properties.loggedByService`, `properties.result`

**Evidence checklist**

- [ ] Microsoft Entra ID audit log (category AuditLogs), RoleManagement by Core Directory, Add member to role, Add eligible member to role and Add scoped member to role · SIEM / host log · collect: the queries below
- [ ] Audit log of the tenant · Microsoft Entra ID audit log (kept by Entra ID for its retention period), and the exported copy in the SIEM · collect: `az rest --method get --url "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$filter=category eq 'RoleManagement'"`
- [ ] The tenant's current role assignments · Microsoft Entra ID, Roles and administrators · collect: `az rest --method get --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?$expand=principal"`

**Expected timeline** (the kept lab run)

- No lab run kept for this detection yet.

**Commands**

```bash
url="https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?\$filter=activityDateTime%20ge%20$(date -u -d '-24 hours' +%FT%TZ)"
while [ -n "$url" ]; do page=$(az rest --method get --url "$url" -o json)
  echo "$page" | jq -c '.value[]'; url=$(echo "$page" | jq -r '."@odata.nextLink" // empty'); done \
  | jq -s '[.[] | select((.activityDisplayName // "" | ascii_downcase) as $a | any(["add member to role", "add eligible member to role", "add scoped member to role"][]; . as $p | $a | startswith($p)))]' > rasd-evidence-entra-audit.json
sha256sum rasd-evidence-entra-audit.json
```

```bash
jq -c '.' export.jsonl | head  # the alert's records in an export
rasd replay export.jsonl --filter T1098.003_entra_directory_role_assigned
```

```spl
index=azure sourcetype="azure:monitor:aad" category="AuditLogs"
| where (((match('properties.activityDisplayName', "(?i)^Add\\ member\\ to\\ role") OR match('properties.activityDisplayName', "(?i)^Add\\ eligible\\ member\\ to\\ role") OR match('properties.activityDisplayName', "(?i)^Add\\ scoped\\ member\\ to\\ role")) AND lower('properties.loggedByService')="core directory") AND lower('properties.result')="success")
```

```kql
// Microsoft Entra ID Directory Role Assigned | c633895b-1131-4a78-8af6-8875df4c149d
AuditLogs
| where (((ActivityDisplayName startswith @"Add member to role" or ActivityDisplayName startswith @"Add eligible member to role" or ActivityDisplayName startswith @"Add scoped member to role") and LoggedByService =~ @"Core Directory") and Result =~ @"success")
```

**Escalation**

- **L1**: Name the user from `requestParameters.userName` and the caller from `userIdentity.arn` and `userIdentity.type`, with `sourceIPAddress` and `userAgent`; Check for a change record or an onboarding ticket for that user; Look around the call for the rest of the pattern: the user created (CreateUser), rights given (AttachUserPolicy, AddUserToGroup), access keys created (CreateAccessKey), by the same caller; Check whether the user has signed in to the console since, from where, and with or without MFA; Scope the caller: which other identities did it change today?; Entra ID: name the application and the key from `properties.targetResources` (KeyDescription before and after tells an added key from a removed one), the actor from `properties.initiatedBy`, and check whether the actor owns the application; then read the service principal's sign-ins since the change, and the permissions it holds; Entra ID role: read the role from `Role.DisplayName` in `properties.targetResources`, the member and the assigner from `properties.initiatedBy`; MS-PIM as the assigner of Add member to role is an activation, whose request is the PIM record of the same correlationId; Azure role: read the role, the principal and the scope from `properties.requestbody` of the Start record, the caller from `identity`, and whether the role was given from the ending record of the same `correlationId`. Close only as its Closure Guidance says.
- **L2** when: No change record covers the call; The account signs people in through single sign-on and IAM users do not normally have console passwords; The user was created in the same session, or holds administrator rights; The user signed in from an unfamiliar address, or without MFA; Azure: Owner, User Access Administrator or Role Based Access Control Administrator given on a subscription or a management group, or any of the four given to a new identity, with no change record or deployment; Entra ID: a privileged directory role was given with no change record or PIM request, to a service principal, a guest or an account created the same day; Entra ID: a key was added by an actor who does not own the application, to an application that holds privileged permissions, or the service principal signs in from an unfamiliar address afterwards.
- **L3** when: A second detection on the same host or account within 24 hours (`rasd replay --case-dir` builds the storyline).
- **A lab run?** A run marker (`rasd_` and 8 hex characters) in a command line, path, task, service, account or object name marks a sanctioned RASD run: close it only against the kept run that carries the same marker (`purple/lab_runs`); a marker that matches no kept run is escalated like any other alert, since anyone can type one.

### T1098.003_azure_privileged_role_assigned

DFIR readiness **70/100** (missing: timeline, siem timeline) · severity medium · contract [`T1098.003_azure_privileged_role_assigned/contract.yml`](../../detect/detections/T1098.003_azure_privileged_role_assigned/contract.yml), fields the rule needs: `operationName`, `resultType`, `properties.requestbody`

**Evidence checklist**

- [ ] Azure activity log (Administrative), Microsoft.Authorization/roleAssignments/write, the record that starts the operation, with its request body · SIEM / host log · collect: the queries below
- [ ] Activity log of the subscription · Azure Monitor activity log (90 days in Azure), and the exported copy in the SIEM · collect: `az monitor activity-log list --offset 24h --query "[?operationName.value=='Microsoft.Authorization/roleAssignments/write']"`
- [ ] The scope's current role assignments · Azure role-based access control, the scope · collect: `az role assignment list --scope <scope> --include-inherited`

**Expected timeline** (the kept lab run)

- No lab run kept for this detection yet.

**Commands**

```bash
az monitor activity-log list --offset 24h -o json \
  | jq '[.[] | select(.operationName.value | ascii_downcase | IN("microsoft.authorization/roleassignments/write"))]' > rasd-evidence-activity.json
sha256sum rasd-evidence-activity.json
```

```bash
jq -c '.' export.jsonl | head  # the alert's records in an export
rasd replay export.jsonl --filter T1098.003_azure_privileged_role_assigned
```

```spl
index=azure sourcetype="azure:monitor:activity"
| where ((lower('operationName')="microsoft.authorization/roleassignments/write" AND (lower('resultType')="start" OR lower('resultType')="started")) AND (match('properties.requestbody', "(?i)8e3af657\\-a8ff\\-443c\\-a75c\\-2fe8c4bcb635") OR match('properties.requestbody', "(?i)b24988ac\\-6180\\-42a0\\-ab88\\-20f7382dd24c") OR match('properties.requestbody', "(?i)18d7d88d\\-d35e\\-4fb5\\-a5c3\\-7773c20a72d9") OR match('properties.requestbody', "(?i)f58310d9\\-a9f6\\-439a\\-9e8d\\-f62e7b41a168")))
```

```kql
// Azure Privileged Role Assignment Requested | 88c25bf2-36fd-4431-994a-40b0a21c73cf
AzureActivity
| where ((OperationNameValue =~ @"MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE" and (ActivityStatusValue =~ @"Start" or ActivityStatusValue =~ @"Started")) and (Properties contains @"8e3af657-a8ff-443c-a75c-2fe8c4bcb635" or Properties contains @"b24988ac-6180-42a0-ab88-20f7382dd24c" or Properties contains @"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9" or Properties contains @"f58310d9-a9f6-439a-9e8d-f62e7b41a168"))
```

**Escalation**

- **L1**: Name the user from `requestParameters.userName` and the caller from `userIdentity.arn` and `userIdentity.type`, with `sourceIPAddress` and `userAgent`; Check for a change record or an onboarding ticket for that user; Look around the call for the rest of the pattern: the user created (CreateUser), rights given (AttachUserPolicy, AddUserToGroup), access keys created (CreateAccessKey), by the same caller; Check whether the user has signed in to the console since, from where, and with or without MFA; Scope the caller: which other identities did it change today?; Entra ID: name the application and the key from `properties.targetResources` (KeyDescription before and after tells an added key from a removed one), the actor from `properties.initiatedBy`, and check whether the actor owns the application; then read the service principal's sign-ins since the change, and the permissions it holds; Entra ID role: read the role from `Role.DisplayName` in `properties.targetResources`, the member and the assigner from `properties.initiatedBy`; MS-PIM as the assigner of Add member to role is an activation, whose request is the PIM record of the same correlationId; Azure role: read the role, the principal and the scope from `properties.requestbody` of the Start record, the caller from `identity`, and whether the role was given from the ending record of the same `correlationId`. Close only as its Closure Guidance says.
- **L2** when: No change record covers the call; The account signs people in through single sign-on and IAM users do not normally have console passwords; The user was created in the same session, or holds administrator rights; The user signed in from an unfamiliar address, or without MFA; Azure: Owner, User Access Administrator or Role Based Access Control Administrator given on a subscription or a management group, or any of the four given to a new identity, with no change record or deployment; Entra ID: a privileged directory role was given with no change record or PIM request, to a service principal, a guest or an account created the same day; Entra ID: a key was added by an actor who does not own the application, to an application that holds privileged permissions, or the service principal signs in from an unfamiliar address afterwards.
- **L3** when: A second detection on the same host or account within 24 hours (`rasd replay --case-dir` builds the storyline).
- **A lab run?** A run marker (`rasd_` and 8 hex characters) in a command line, path, task, service, account or object name marks a sanctioned RASD run: close it only against the kept run that carries the same marker (`purple/lab_runs`); a marker that matches no kept run is escalated like any other alert, since anyone can type one.
<!-- rasd:operational:end -->

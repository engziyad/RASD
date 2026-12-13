# AWS IAM Console Password Created for a User

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) Account Manipulation: Additional Cloud Credentials (persistence, privilege-escalation) |
| **Severity** | `medium` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational pending - [run the lab](../../../docs/OPERATIONAL_VALIDATION.md) |
| **Tests** | 5 true positive · 6 true negative · 5 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 0 variants |
| **Behaviour proof** | 3 of 4 variants proven for every event · no known gap · 1 exclusion proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1098001-aws-iam-console-password-created-for-a-user)) |
| **Parity** | KQL and SPL identical to the rule on 97 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | fires on 1 of 2 public recordings of its behaviour · 1 alert · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1098.001_aws_login_profile_created.kql) · [SPL](../../../queries/spl/T1098.001_aws_login_profile_created.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [aws_iam_login_profile](../../../red/linux/aws_iam_login_profile/) · DFIR: [cloud_account_manipulation](../../../dfir/playbooks/cloud_account_manipulation.md) · purple: [T1098.001_aws_login_profile](../../../purple/scenarios/T1098.001_aws_login_profile.md) · purple: [T1098.001_entra_application_credential](../../../purple/scenarios/T1098.001_entra_application_credential.md) |
<!-- rasd:facts:end -->

## Why this rule exists
An intruder who holds an AWS access key wants a second way in that survives the key being rotated. A console password
on an IAM user is one: CreateLoginProfile gives a user that had none, or a user the intruder just created, an
interactive sign-in to the console. In an account that signs people in through single sign-on, IAM users rarely get a
console password at all, so the call stands out.

## Telemetry required
The account's management events delivered by a trail to the SIEM (Splunk's `aws:cloudtrail`, Microsoft Sentinel's
`AWSCloudTrail`, the Elastic AWS integration's `logs-aws.cloudtrail-*`). IAM is a global service: its calls are
recorded in us-east-1, so the trail must include global service events.

## How the detection works
Selects the CloudTrail record of `CreateLoginProfile` from `iam.amazonaws.com` that carries no `errorCode` (or the
`success` the Splunk Add-on for AWS writes): a console password that was created, in any letter case, by any client. A
call IAM refused (`AccessDenied`, `EntityAlreadyExists`) created nothing and is left to triage as intent.

## Evasion & coverage gaps
- A password changed rather than created (`UpdateLoginProfile`) on a user that already had one is not read.
- Access keys created for another user (`CreateAccessKey`), a role's trust policy opened (`UpdateAssumeRolePolicy`) and
  IAM Roles Anywhere trust anchors (`CreateTrustAnchor`) are other credentials, not a console password.
- Console access granted in an identity provider (single sign-on, federation) never reaches IAM.

## False positives & tuning
Administrators giving console access to new IAM users where single sign-on is not used, and pipelines that manage IAM
users with console access. The rule is not tuned by caller or user; an onboarding is told apart by its change record.

## Offensive validation
`red/linux/aws_iam_login_profile` creates an IAM user named after the run marker in a lab account, gives it a console
password and removes both. Not run: the lab has no AWS account, so this detection is Lab Only until a kept lab run
fires it. Public data: the CloudTrail of a Stratus Red Team run (Invictus IR's aws_dataset) holds the technique's own
CreateLoginProfile, which fires the rule, and one Terraform made while setting up another technique.

## Test locally
```bash
rasd test --filter T1098.001
rasd parity --filter T1098.001 -v
rasd certify --filter T1098.001
```

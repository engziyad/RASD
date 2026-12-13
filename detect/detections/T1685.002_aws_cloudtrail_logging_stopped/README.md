# AWS CloudTrail Logging Stopped or Trail Deleted

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) Disable or Modify Tools: Disable or Modify Cloud Log (defense-impairment) |
| **Severity** | `high` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational pending - [run the lab](../../../docs/OPERATIONAL_VALIDATION.md) |
| **Tests** | 7 true positive · 6 true negative · 6 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 0 variants |
| **Behaviour proof** | 4 of 5 variants proven for every event · no known gap · 1 exclusion proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1685002-aws-cloudtrail-logging-stopped-or-trail-deleted)) |
| **Parity** | KQL and SPL identical to the rule on 111 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | no public dataset records it yet · [why](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1685.002_aws_cloudtrail_logging_stopped.kql) · [SPL](../../../queries/spl/T1685.002_aws_cloudtrail_logging_stopped.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [aws_cloudtrail_logging_stop](../../../red/linux/aws_cloudtrail_logging_stop/) · DFIR: [cloud_logging_tampering](../../../dfir/playbooks/cloud_logging_tampering.md) · purple: [T1685.002_aws_cloudtrail_logging](../../../purple/scenarios/T1685.002_aws_cloudtrail_logging.md) · purple: [T1685.002_azure_diagnostic_setting](../../../purple/scenarios/T1685.002_azure_diagnostic_setting.md) |
<!-- rasd:facts:end -->

## Why this rule exists
A CloudTrail trail is how an AWS account's API calls reach the S3 bucket the SIEM reads. StopLogging halts it and
DeleteTrail removes it, with no error anywhere: every detection on CloudTrail goes quiet for the reason RASD exists to
catch. CloudTrail records both calls, and an account's management events stay in CloudTrail event history for 90 days
whatever the trails say, so the cut leaves this record behind.

## Telemetry required
The account's management events delivered by a trail to the SIEM (Splunk's `aws:cloudtrail` from the Splunk Add-on for
AWS, Microsoft Sentinel's `AWSCloudTrail`, the Elastic AWS integration's `logs-aws.cloudtrail-*`), every region.

## How the detection works
Selects the CloudTrail record of `StopLogging` or `DeleteTrail` from `cloudtrail.amazonaws.com` that carries no
`errorCode`: a call that succeeded, in any letter case, by any client. A call AWS refused (`AccessDenied`,
`TrailNotFoundException`) changed nothing and is left to triage as intent.

## Evasion & coverage gaps
- Event selectors rewritten so the trail stops recording management events (`PutEventSelectors`) leave it logging.
- `UpdateTrail` to another bucket or to a single region, and the bucket's policy, lifecycle or key changed so delivery
  fails or files expire, are not read.
- A CloudTrail Lake event data store stopped or deleted is another call (`StopEventDataStoreIngestion`,
  `DeleteEventDataStore`).
- When the stopped trail was the only one delivering to the SIEM, its own record may arrive last or not at all: it
  stays in event history for 90 days, and `rasd health` sees the CloudTrail flow stop.

## False positives & tuning
A trail retired by its owner or replaced by an organization trail, and pipelines that delete and recreate a trail (the
`CreateTrail` or `StartLogging` that follows tells them apart in triage). The rule is not tuned by caller or trail.

## Offensive validation
`red/linux/aws_cloudtrail_logging_stop` creates a trail named after the run marker in a lab account, stops it and
deletes it. Not run: the lab has no AWS account, so this detection is Lab Only until a kept lab run fires it. Public
data: the CloudTrail of a Stratus Red Team run (Invictus IR's aws_dataset) holds two trail deletes Terraform made when
Stratus cleaned up, which fire the rule (counted as the harness), and four calls AWS refused, three StopLogging and one
DeleteTrail, which stopped nothing and leave it quiet.

## Test locally
```bash
rasd test --filter T1685.002
rasd parity --filter T1685.002 -v
rasd certify --filter T1685.002
```

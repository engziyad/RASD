# Azure Diagnostic Setting Deleted

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) Disable or Modify Tools: Disable or Modify Cloud Log (defense-impairment) |
| **Severity** | `medium` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational pending - [run the lab](../../../docs/OPERATIONAL_VALIDATION.md) |
| **Tests** | 6 true positive · 5 true negative · 4 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 0 variants |
| **Behaviour proof** | 2 of 3 variants proven for every event · no known gap · 1 exclusion proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1685002-azure-diagnostic-setting-deleted)) |
| **Parity** | KQL and SPL identical to the rule on 95 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | no public dataset records it yet · [why](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1685.002_azure_diagnostic_setting_deleted.kql) · [SPL](../../../queries/spl/T1685.002_azure_diagnostic_setting_deleted.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [azure_diagnostic_setting_removal](../../../red/linux/azure_diagnostic_setting_removal/) · DFIR: [cloud_logging_tampering](../../../dfir/playbooks/cloud_logging_tampering.md) · purple: [T1685.002_aws_cloudtrail_logging](../../../purple/scenarios/T1685.002_aws_cloudtrail_logging.md) · purple: [T1685.002_azure_diagnostic_setting](../../../purple/scenarios/T1685.002_azure_diagnostic_setting.md) |
<!-- rasd:facts:end -->

## Why this rule exists
A diagnostic setting is how an Azure resource's logs, and a subscription's activity log, reach a SIEM. Deleting one
stops the flow with no error anywhere: the SIEM's detections on that source go quiet for the reason RASD exists to
catch. The activity log records the delete itself, and the activity log of a subscription is kept by Azure for 90 days
whatever the settings say, so the cut leaves this record behind.

## Telemetry required
The subscription's activity log exported by a diagnostic setting to the SIEM (Microsoft Sentinel's `AzureActivity`,
Splunk's `azure:monitor:activity`), Administrative category.

## How the detection works
Selects the activity log record of the operation `MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE` whose status is
`Success` (the REST schema's `Succeeded`), in any letter case: the record that ends a delete that happened, not the
Start record nor a refused one.

## Evasion & coverage gaps
- A setting rewritten without the categories that matter, or pointed at another destination, is a write, not a delete.
- Deleting or cutting the destination (the workspace, the storage account, the event hub) leaves the setting in place.
- When the deleted setting was the activity log's own export, this record does not reach the SIEM either: it stays in
  the activity log in Azure for 90 days, and `rasd health` sees the activity log's flow stop.

## False positives & tuning
A resource decommissioned by its owner, and pipelines that replace a setting by deleting and writing it (the write
that follows tells them apart in triage). The rule is not tuned by caller or resource.

## Offensive validation
`red/linux/azure_diagnostic_setting_removal` creates a diagnostic setting named after the run marker on a lab
resource and deletes it. Not run in the lab yet: this detection is Lab Only until a kept lab run fires it.

## Test locally
```bash
rasd test --filter T1685.002
rasd parity --filter T1685.002 -v
rasd certify --filter T1685.002
```

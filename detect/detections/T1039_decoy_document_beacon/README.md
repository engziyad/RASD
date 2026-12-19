# Deception - Decoy Document Opened (Beacon Requested)

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1039](https://attack.mitre.org/techniques/T1039/) Data from Network Shared Drive (collection) · related: [T1005](https://attack.mitre.org/techniques/T1005/) Data from Local System (collection) |
| **Severity** | `high` |
| **Maturity** | **Reference** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 90/100 |
| **Tests** | 5 true positive · 4 true negative · 9 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 30 variants (15 of them read by a shadow rule, not by the rule) |
| **Behaviour proof** | 1 of 7 variants proven for every event · 5 known gaps, each with an engine-confirmed event · 1 exclusion proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1039-deception---decoy-document-opened-beacon-requested)) |
| **Parity** | KQL and SPL identical to the rule on 117 events (RASD's offline KQL / SPL model) · the Splunk alert was raised by a live Splunk's own scheduler in the lab ([evidence](evidence.md)) |
| **Public data** | no public dataset records it yet · [why](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1039_decoy_document_beacon.kql) · [SPL](../../../queries/spl/T1039_decoy_document_beacon.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [decoy_document_open](../../../red/windows/decoy_document_open/) · DFIR: [decoy_document_beacon](../../../dfir/playbooks/decoy_document_beacon.md) · DFIR: [honey_file_access](../../../dfir/playbooks/honey_file_access.md) · purple: [T1039_decoy_document](../../../purple/scenarios/T1039_decoy_document.md) |
<!-- rasd:facts:end -->

Part of [RASD-Deceive](../../../deceive/): the decoy documents this rule watches are defined once in [`deceive/decoys.yml`](../../../deceive/decoys.yml), planted by `deceive/Deploy-RasdDecoys.ps1 -Documents`, and `rasd deceive --check` fails the build when a document's token path is not covered by this rule's prefix.

## Telemetry required
The **access log of the beacon server** - the web server the documents' images point to - forwarded to the SIEM as the `webserver` log source: index `web`, sourcetype `access_combined` in Splunk (Apache combined format), the `W3CIISLog` table in Sentinel ([mappings](../../../tools/mappings.yml)). The rule reads the request path (`cs-uri-stem`, Splunk `uri_path`) and the client address (`c-ip`, Splunk `clientip`). In the lab the server is `tools/lab/beacon_web.py` on the lab web host, installed with `tools/lab/setup-beacon-web.sh`, which also adds the forwarder input.

## How the detection works
A decoy document is a file worth opening - here, the firewall team's admin access notes in the `Passwords` folder of the IT share - whose letterhead image is not in the file: it is fetched from the beacon server under a path that belongs to that document alone (`/assets/t/<token>.png`). Nothing links to the path, no page uses it and no person types it, so the only way it is ever requested is that the document was rendered. The rule fires on **any** request under the token prefix, whatever the method, status or user agent, from any client except the authorised scanner (a documented tuning proven necessary by a true negative). The token in the alert names the copy, so a document carried off the network and opened at home still calls home, and says which share it was taken from.

## Evasion & coverage gaps
- A **reader that does not fetch remote content** - Office in Protected View, a mail client or viewer with external images blocked, a text editor - opens the document and nothing is requested.
- An opener with **no route to the beacon server** fetches nothing until it has one.
- Behind a **proxy or NAT** the log carries the proxy's address; the token still names the document, the host comes from the proxy's log.
- **Copying** is not opening: a copy taken from the share alerts only when it is rendered somewhere with a route to the server. The share access itself (5140, 5145) is the decoy share class's event.

## False positives & tuning
A crawler or scanner that guesses the token path behaves like an opener. One scanner is filtered by address; a document preview service that renders new files is better kept away from the decoy's folder than filtered. The user agent is never a filter: the opener chooses it. Every tuning is recorded in [`tuning.yml`](tuning.yml), and `rasd tune --filter T1039` measures a proposal before it is applied.

## Offensive validation
[`red/windows/decoy_document_open`](../../../red/windows/decoy_document_open/) renders the decoy document once with Microsoft Edge (no window, a throwaway profile) on the Windows host that holds it; the request it makes is this rule's first true positive. Export the beacon server's access log for the run window and turn the run into evidence:

```bash
python red/web/export_access_log.py --input /var/log/rasd-web/access.log --since <start> --out web-export.jsonl
rasd evidence --results <results>/emulation-results.json --logs web-export.jsonl
```

## Test locally
```bash
rasd test --filter T1039
rasd prove --filter T1039
rasd certify --filter T1039 -v
rasd parity --filter T1039
rasd explain T1039_decoy_document_beacon --tp 1
rasd deceive --check
```

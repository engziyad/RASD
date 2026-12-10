# Deception - Decoy Web Path Requested

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Active Scanning: Wordlist Scanning (reconnaissance) · related: [T1594](https://attack.mitre.org/techniques/T1594/) Search Victim-Owned Websites (reconnaissance) |
| **Severity** | `high` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational pending - [run the lab](../../../docs/OPERATIONAL_VALIDATION.md) |
| **Tests** | 6 true positive · 6 true negative · 11 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 36 variants (34 of them read by a shadow rule, not by the rule) |
| **Behaviour proof** | 1 of 7 variants proven for every event · 5 known gaps, each with an engine-confirmed event · 1 exclusion proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1595003-deception---decoy-web-path-requested)) |
| **Parity** | KQL and SPL identical to the rule on 128 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | no public dataset records it yet · [why](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1595.003_decoy_web_path_request.kql) · [SPL](../../../queries/spl/T1595.003_decoy_web_path_request.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [decoy_web_path_probe](../../../red/web/decoy_web_path_probe/) · DFIR: [decoy_web_path_request](../../../dfir/playbooks/decoy_web_path_request.md) · DFIR: [web_application_attack](../../../dfir/playbooks/web_application_attack.md) · purple: [T1595.003_api_auth_probing](../../../purple/scenarios/T1595.003_api_auth_probing.md) · purple: [T1595.003_decoy_web_path](../../../purple/scenarios/T1595.003_decoy_web_path.md) |
<!-- rasd:facts:end -->

Part of [RASD-Deceive](../../../deceive/): the decoy paths this rule watches are defined once in [`deceive/decoys.yml`](../../../deceive/decoys.yml), and `rasd deceive --check` fails the build when a path is not the rule's, or when the shadow rule beside it does not hold that path's pattern.

## Telemetry required
The **access log of the web server that publishes the decoy path**, forwarded to the SIEM as the `webserver` log source: index `web`, sourcetype `access_combined` in Splunk (Apache combined format), the `W3CIISLog` table in Sentinel ([mappings](../../../tools/mappings.yml)). The rule reads the request path (`cs-uri-stem`, Splunk `uri_path`) and the client address (`c-ip`, Splunk `clientip`). In the lab the server is `tools/lab/beacon_web.py` on the lab web host, started with `--decoy /api/v1/backup`: it lists the path in `/robots.txt` and answers it with 401.

## How the detection works
A decoy path is a route that looks worth having and that nothing uses: here `/api/v1/backup` on the intranet portal. It is published in one place, the server's `robots.txt`, as a path crawlers are asked to stay out of. A user never sees that file and no page or script of the application names the path, so a request for it comes from a client that read the file as a list of places to look, or that is guessing names from a wordlist. The rule fires on **any** request for the path or for a name under it, whatever the method, status or user agent, from any client except the authorised scanner (a documented tuning proven necessary by a true negative).

Nothing is counted. The two correlations that watch a web API for probing ([`T1595.003_api_auth_probing`](../../correlations/T1595.003_api_auth_probing/), [`T1190_object_id_enumeration`](../../correlations/T1190_object_id_enumeration/)) need several requests inside a window, and `rasd blindpath` walks under both by pacing. One request for the decoy path is enough here, from any number of addresses, which is why this rule stands beside them as a tripwire.

## Evasion & coverage gaps
- A **path spelled another way** for the same route (`/api/v1/%62ackup`, `//api/v1/backup`, `/api/v1/./backup`, `/x7/../api/v1/backup`) slips past this rule: the server routes it as the decoy path and the log keeps the text that was sent. The shadow rule [`path_spelled_another_way`](shadows.yml) reads those spellings, and `rasd certify` proves it reads every one of the four kinds the [behaviour spec](behavior.yml) names.
- A **detour two segments deep** (`/api/v1/a/b/../../backup`) is read by neither rule: no pattern over the raw path holds every depth. A log field with the path the server routed (`%U` in Apache's `LogFormat`, `$uri` in nginx's `log_format`), mapped as `cs-uri-stem`, closes it in the rule itself.
- A prober that **never looks where the path is published** and never guesses its name requests nothing.
- Behind a **proxy or NAT** the log carries the proxy's address; the client comes from the proxy's log.

## False positives & tuning
A crawler or scanner that reads `robots.txt` as a list of targets behaves like a prober. One scanner is filtered by address. The user agent and the status are never filters: the client chooses the first, and a server that lost the decoy route still logs the request with a 404. Every tuning is recorded in [`tuning.yml`](tuning.yml), and `rasd tune --filter T1595.003_decoy` measures a proposal before it is applied.

## Offensive validation
[`red/web/decoy_web_path_probe`](../../../red/web/decoy_web_path_probe/) does what someone mapping a web server does first: it reads `robots.txt` and requests each path the file tells crawlers to stay out of. Export the server's access log for the run window and turn the run into evidence:

```bash
python red/web/export_access_log.py --input /var/log/rasd-web/access.log --since <start> --out web-export.jsonl
rasd evidence --results <results>/emulation-results.json --logs web-export.jsonl
```

## Test locally
```bash
rasd test --filter T1595.003_decoy
rasd prove --filter T1595.003_decoy
rasd certify --filter T1595.003_decoy -v
rasd shadow --filter T1595.003_decoy -v
rasd shadow path /api/v1/backup
rasd deceive --check
```

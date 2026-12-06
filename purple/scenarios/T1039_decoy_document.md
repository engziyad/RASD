---
scenario: T1039_decoy_document
technique: T1039
detections: [T1039_decoy_document_beacon]
red_test: decoy_document_open
dfir_playbook: decoy_document_beacon
---

# Purple Scenario: Decoy Document Opened (T1039 Data from Network Shared Drive)

## Objective
Validate that opening the decoy document planted in the IT share's Passwords folder - rendered once by a reader that fetches remote images - makes the request for its per-document token, that the beacon server logs it with the opener's address, and that the log reaching the SIEM fires the document beacon detection.

## Red
Run `decoy_document_open` on the Windows lab host that holds the document: it renders `IT\Passwords\firewall_admin_access.htm` once with Microsoft Edge (no window, a throwaway profile) and prints the beacon URL it carries.

Test folder: [`red/windows/decoy_document_open`](../../red/windows/decoy_document_open/) · expected telemetry: [expected_telemetry.md](../../red/windows/decoy_document_open/expected_telemetry.md)

The document is planted by `deceive/Deploy-RasdDecoys.ps1 -Documents -BeaconHost <beacon server>`, and the beacon server is `tools/lab/beacon_web.py` with its access log forwarded (`tools/lab/setup-beacon-web.sh`) ([inventory](../../deceive/decoys.yml)).

## Telemetry
- Beacon server access log - GET `/assets/t/d32544814766adc7.png`, client the host that opened the document

## Detect
- [`T1039_decoy_document_beacon`](../../detect/detections/T1039_decoy_document_beacon/) - rule, tests, mutation tests, behaviour proof, KQL and SPL

Run the full gate for this detection:

```bash
rasd test --filter T1039
rasd prove --filter T1039
rasd certify --filter T1039
rasd parity --filter T1039
rasd deceive --check
```

## DFIR
Playbook: [decoy_document_beacon.md](../../dfir/playbooks/decoy_document_beacon.md). Collect:
- The beacon requests for the token, with address and user agent
- The file server's share access events (5140, 5145) in the hour before
- The opener's process and logon telemetry around the request

## Intel
Collecting from network shares is documented for APT28 (G0007) and Fox Kitten (G0117) - [actor tradecraft map](../../intel/mappings/actor_tradecraft_map.md). A share browsed for sensitive documents is where the decoy waits.

## Success Criteria
- Required telemetry exists (the beacon request arrived in the SIEM with its path and client)
- Detection triggers (the SIEM raised the alert on that request)
- Triage steps are actionable (the triage card answered the analyst's first questions)
- Response guidance is available (the response card and the DFIR playbook were usable)
- Cleanup is complete (the runner recorded cleanup: verified)
- Evidence is documented (the lab run in docs/DECEPTION.md)

## Status
Live status for this scenario is in the [validation matrix](../validation_matrix.md).

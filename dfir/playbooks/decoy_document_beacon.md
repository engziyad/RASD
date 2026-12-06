---
playbook: decoy_document_beacon
techniques: [T1039, T1005]
detections: [T1039_decoy_document_beacon]
red_tests: [decoy_document_open]
---

# DFIR Playbook: Decoy Document Opened

## Trigger
The beacon server logged a request for a decoy document's token path from a client other than the authorised scanner. The path belongs to one document in [`deceive/decoys.yml`](../../deceive/decoys.yml) and nothing links to it, so the document was rendered: someone took it from the share it was planted on and opened it. The first questions are which host opened it, who was on it, and whether the copy is still inside the network.

## Required Data
- The beacon requests for the token: time, client address (`c-ip`), method, user agent
- The document's inventory entry: where it was planted (`unc`), when
- The file server's Security log: share access (5140, 5145) on the decoy's folder in the hour before
- The client's identity: DHCP lease or asset list, its logged-on user (4624, EDR)
- Process telemetry of the client around the request (Sysmon 1 / 3, EDR)

## First 15 Minutes
1. Match the token in the path to its document and confirm the deception log names no scan, migration or preview service for the time.
2. Resolve the client address. Inside the network: a host and a user. Outside: the copy has left the network - treat the share as exfiltrated.
3. Find the share session that brought the document to the client: 5145 on the file server for the decoy's path, the account and source address.
4. Check the other decoys: the document names the backup service account, so a reader of it is likely to try that account next (the honey account rule).

## Deep Investigation
- The client's process tree at the request: the reader (browser, Word, a preview pane) and what launched it
- Everything else the same account read from the share in the session (5145 with ReadData), which is the scope of what was taken
- How the document left the share: a copy to the client, an archive, a sync tool, an upload
- For an outside address: the proxy or firewall log of the egress, and the earlier sessions of the same account

## Evidence to Collect
| Evidence | Source | Purpose |
|---|---|---|
| Beacon requests for the token | Beacon server access log | Every opening, with client and user agent |
| Share access to the decoy | File server Security 5140, 5145 | The account and host that took the document |
| Client process telemetry | Sysmon 1 / EDR | The reader and what launched it |
| Egress records | Proxy / firewall | How a copy reached an outside address |
| Inventory entry | deceive/decoys.yml | Which copy carries the token |

## Escalate If
- No declared preview or scan service explains the client address
- The client address is outside the organisation
- The same account touched other decoys, or read many files of the share in the session

## Closure Guidance
Close as a declared service only when the deception log names the preview, indexing or scan service, its address and the window, and prefer keeping that service away from the decoy's folder over filtering it. Everything else is an incident: the document was taken and opened. Keep the document and its token in place, and give the next copy a new token so a second leak is told apart from the first.

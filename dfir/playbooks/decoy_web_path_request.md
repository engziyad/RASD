---
playbook: decoy_web_path_request
techniques: [T1595.003, T1594]
detections: [T1595.003_decoy_web_path_request]
red_tests: [decoy_web_path_probe]
---

# DFIR Playbook: Decoy Web Path Requested

## Trigger
A web server logged a request for a decoy path, or for a name under it, from a client other than the authorised scanner. The path is in [`deceive/decoys.yml`](../../deceive/decoys.yml), it is published only in the server's `robots.txt`, and nothing of the application uses it, so the client read that file as a list of places to look or is guessing names. When the alert is the shadow rule's, the path was also written so that a rule reading it as text would miss it.

## Required Data
- The request: time, client address (`c-ip`), method, status, user agent, and the path exactly as the log holds it
- Everything else the same client asked this server for in the hour around it
- The decoy's inventory entry: which server publishes the path, and where
- The client's identity: DHCP lease or asset list, its logged-on user (4624, EDR); behind a proxy, the proxy's log
- Process telemetry of the client around the request (Sysmon 1 / 3, EDR), when the client is inside the network

## First 15 Minutes
1. Match the path to its decoy and confirm the deception log names no scan or crawl for the time and the address.
2. Resolve the client address. Inside the network: a host and a user. Outside: an address to block at the edge.
3. Read the client's other requests on the server, oldest first. A read of `robots.txt` just before says how it found the path; a run of 404s says it is working from a wordlist; a 200 on a real route says what it reached.
4. Check the other decoys and the web correlations for the same client: rejected paths ([`T1595.003_api_auth_probing`](../../detect/correlations/T1595.003_api_auth_probing/)), object ids walked ([`T1190_object_id_enumeration`](../../detect/correlations/T1190_object_id_enumeration/)).

## Deep Investigation
- The spelling of the path: escapes, doubled slashes, self-references or a detour mean a tool told to evade, and its other requests are written the same way
- What the client did with a credential on the decoy route (a POST, an Authorization header in the proxy's log), and where that credential came from
- The client host's process tree at the request: the tool (a scanner, a script, a browser) and what launched it
- Every route of the application the client was answered on with a 200, which is the scope of what it saw

## Evidence to Collect
| Evidence | Source | Purpose |
|---|---|---|
| The decoy request and the client's other requests | Web server access log | What it asked for, in order, and what it was answered |
| Proxy or load balancer records | Proxy / WAF log | The real client address and the headers the access log does not keep |
| Client process telemetry | Sysmon 1 / EDR | The tool and what launched it |
| Inventory entry | deceive/decoys.yml | Where the path is published and since when |

## Escalate If
- No declared scanner or crawler explains the client address
- The client was answered with a 200 on a route that needs a credential, or tried a credential on the decoy
- The request was written to avoid being read, or the same client touched another decoy

## Closure Guidance
Close as a declared scan only when the deception log names the scanner, its address and the window, and prefer giving that scanner's address to the rule's filter over leaving the alert to be closed each time. A crawler of a search engine that ignores `robots.txt` is closed as such once its address range is confirmed as the engine's own. Everything else is someone mapping the server: keep the decoy path where it is, and record the touch.

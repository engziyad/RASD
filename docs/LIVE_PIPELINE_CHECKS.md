# Live pipeline checks: canaries (6.2) and per-detection liveness (6.3)

Measured on the Azure lab, Splunk 10.6.2.5, 2026-12-05.

## 6.2 Canaries: one synthetic event per source and host (`tools/canary.py`)

`emit` writes a token from each source on each host (Sysmon, Security 4625, System, Application,
and on Linux a process and syslog); `verify` asks Splunk for the token and requires the **channel
and event id under test**, not just the token anywhere.

| Host | sysmon | security | system | application | process | syslog |
|---|---|---|---|---|---|---|
| lab-dc01 | alive | alive | alive | alive | - | - |
| lab-fs01 | alive | alive | alive | alive | - | - |
| lab-kali | - | - | - | - | missing | missing |

Kali was missing at first, and the cause found later is not the one first written here: `rasd-relay` is only the lab's control service (`labd.py`, port 8000), not a log shipper. Kali now runs Sysmon for Linux and a Splunk Universal Forwarder (`tools/lab/setup-kali-telemetry.sh`), sending `sysmon:linux` and syslog to `index=linux`. The process and syslog canaries are demonstrated alive, and a Linux red run from Kali (marker rasd_c7eaae7d) raised the `T1059.004_linux_suspicious_shell_execution` alert in `rasd_alerts` on host kali. Two steps ran later. Cron was installed on Kali from the Kali archive (carried through lab storage like the other packages) and the cron persistence step ran (marker rasd_2403bd11, 01:05:47Z): `T1053.003_crontab_noninteractive_install` alerted at 01:15:06Z. The decoy probe had first been aimed at the wrong target (Juice Shop on 127.0.0.1); the lab already holds a real OpenCanary decoy on lab-web01 (192.168.56.131, node lab-canary-01). Probed from Kali (marker rasd_84514a70, 01:09:59Z) it recorded both the SSH connection (4000) and the portal POST (3001) with the marker, but lab-web01 had no forwarder, so the SIEM saw nothing: exactly the `decoy_log_not_forwarded` risk of the contract. `tools/lab/setup-decoy-forwarder.sh` installs one (index deception, sourcetype opencanary) and `T1046_decoy_service_interaction` then alerted at 01:15:05Z.

`pulse` is for the channels a canary run cannot keep honest between runs. The Application log, the PowerShell log
on a quiet server and a decoy's log are written only now and then, so they have no rhythm and `rasd silence` lists
every quiet hour of them as a break it cannot tell from a dead pipe. `rasd canary pulse --host NAME:windows
[--decoy URL] --every 20 --days 8` registers a task that writes one record to each every twenty minutes; the channel
then has a rhythm and a missing beat is a break. `verify --pulse` reads the last beat. The task and its folder are
named with a canary token, so whatever a detection says about them is counted as a canary's and not as an alert to
read, and `pulse --remove` takes both away.

The same holds wherever an export is read. An alert on a record that carries a canary token is counted apart by
`rasd adopt` and `rasd scan` (a canary that fired a rule is the proof that it fires), left out of the storylines and
the alert volume of `rasd replay`, not a break of the quiet for `rasd silence`, and implies no step for `rasd infer`.
Each of them says how many such alerts it set aside.

On the lab (9 December 2026, two Windows hosts, the decoy touched from the file server): twelve beats from each host in the first three hours and forty minutes, one every twenty minutes, in the Application log of both and in the decoy's log; `verify --pulse` reads all five as alive, each within a second of its event. The first reading called both PowerShell beats missing while their records were in Splunk: a script block record logs the whole beat, three tokens in one event, and the search kept only the first token of a record. It now reads every token.

What running it live taught (each one fixed in the repo):

1. The token also shows up in Sysmon, because the process that writes it is itself logged. The first
   verifier counted that as alive. It now requires the expected channel and event id
   (`wrong-channel` otherwise). This turned a false assurance into a real finding.
2. The Application channel is collected for event 7101 only, by design. The canary event 901 was
   filtered, so Application never arrived. `rasd_forwarder` now whitelists `7101,901`.
3. lab-dc01 ran a forwarder config older than the repo's (no Application stanza): drift between what
   is deployed and what is in the repo. The repo config was deployed and the canary then arrived.
4. One event source may belong to one log only. The emitter used one name for System and Application
   and hid the error; it now uses one source per log and prints errors.

Negative lag (the event was indexed "before" it was written) is clock skew between the host and the
SIEM, about a second. `max_lag` is a ceiling, not a precise latency.

## 6.3 Per-detection liveness (`tools/liveness.py`)

For each saved search RASD deployed: it exists, is enabled and scheduled; its text equals the repo's
(`drift`); the scheduler ran it in the last 30 minutes without skipping or failing it; and the
**deployed text itself**, fed the detection's witness event through `| makeresults` instead of an
index, fires on the malicious witness and stays quiet on the benign one. Nothing is written to any
index, so there is nothing to isolate or clean up.

Lab result: 19 of 19 detections alive. Control (`liveness.py control`): one search disabled and
another rewritten were both caught (`disabled`; `ALTERED` and `DEAD: does not fire on witness`), then
both were restored and the check returned 2 of 2 alive.

Limits: replay covers the search logic, not index-time extraction (that is what 6.2 covers). Correlation
and health searches are not replayed. Schedule `check` hourly and alert on anything but `alive`.

## 6.10 The blind-window ledger, fed by real checks

`liveness.py check --record FILE` appends one verdict per detection (`healthy`, `degraded`, `blind`) to
the health history, and `rasd health audit ledger --days 90` turns it into the share of time each detection
could not see (set `RASD_HEALTH_HISTORY=FILE` to point the ledger at a history outside the repo).

Lab run (history sha256 prefix `498f54743150b9bd`): a baseline of all 19 detections, then the control broke
two (one disabled, one rewritten), checked, restored, checked again. The ledger shows each of those two
with one blind window and every other detection with none, and prints that 100% of the 90-day window is
unobserved, because the history is minutes old. That last number is the honest one: **the 90-day figure
does not exist yet.** It starts to exist when `check --record` runs hourly (`tools/lab/rasd-liveness-hourly.sh`, installed on the lab SIEM host as `/etc/cron.d/rasd-liveness`, which only runs while that VM is up);
nothing in RASD can produce 90 days of observation in one session.

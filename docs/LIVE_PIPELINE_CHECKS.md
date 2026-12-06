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

Kali was missing at first, and the cause found later is not the one first written here: `rasd-relay` is only the lab's control service (`labd.py`, port 8000), not a log shipper. Kali now runs Sysmon for Linux and a Splunk Universal Forwarder (`tools/lab/setup-kali-telemetry.sh`), sending `sysmon:linux` and syslog to `index=linux`. The process and syslog canaries are demonstrated alive, and a Linux red run from Kali (marker rasd_c7eaae7d) raised the `T1059.004_linux_suspicious_shell_execution` alert in `rasd_alerts` on host kali. Not demonstrated on Linux: the cron persistence step (cron is not installed on Kali) and the decoy probe (no decoy host in the lab).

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
the health history, and `healthplus.py ledger --days 90` turns it into the share of time each detection
could not see (set `RASD_HEALTH_HISTORY=FILE` to point the ledger at a history outside the repo).

Lab run (history sha256 prefix `498f54743150b9bd`): a baseline of all 19 detections, then the control broke
two (one disabled, one rewritten), checked, restored, checked again. The ledger shows each of those two
with one blind window and every other detection with none, and prints that 100% of the 90-day window is
unobserved, because the history is minutes old. That last number is the honest one: **the 90-day figure
does not exist yet.** It starts to exist when `check --record` runs hourly (`tools/lab/rasd-liveness-hourly.sh`, installed on the lab SIEM host as `/etc/cron.d/rasd-liveness`, which only runs while that VM is up);
nothing in RASD can produce 90 days of observation in one session.

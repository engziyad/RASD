# Witnesses on the live SIEM (3.1) and assets from AD and Splunk (3.4)

Lab of 2026-12-05: Splunk 10.6.2.5, domain controller LAB-DC01, file server FS01.

## 3.1 Blind-path witnesses replayed through the deployed searches

`rasd blindpath ... --witnesses` writes the events each blind route rests on (28 events, 6 witnesses:
W4 encoded PowerShell, W8 and W9 scheduled tasks, W14 LSASS read, W15 Kerberoast, W17 password spray).
`tools/liveness.py witnesses` replays them through the saved searches that are deployed on the lab Splunk
and that read them (6 to 8 searches each). Result: 6 of 6 witnesses confirmed unseen, no deployed search fired
on any of them. The replay path is the one proved alive in 6.3 (19 of 19 detections fire on their own
positive event), so a silent replay here means the route is blind in the deployed rules, not that the
replay is broken. Report: `/var/lib/rasd-lab/witnesses-live-2026-12-05.json` (sha256 prefix 9c735d1dc4cb774a).

## 3.4 The asset list from the two systems that know

`tools/assets.py ad` reads the computer accounts from Active Directory through the domain controller,
`tools/assets.py splunk` reads what Splunk holds per host and sensor, `merge` lays them side by side and
writes the `ip,host,role` file Blindpath reads.

Live result: 3 AD computer accounts, 2 hosts sending. Findings, both real:
- AD holds two accounts, `FS01` and `lab-fs01`, on the same address 192.168.56.132: one machine, one
  stale object left by a rename or rejoin. The first run called `lab-fs01` a dark host; the tool now
  recognises a non-reporting account that shares an address with a reporting one as a stale duplicate,
  keeps it out of the asset file and lists it.
- `lab-ndr` sends to Splunk and AD does not know it (a Linux sensor, not a domain member): reported as
  unmanaged, which is correct and is the kind of host a hand-written list forgets.

Roles came out right: LAB-DC01 domain_controller (primary group 516), FS01 file_server. Reports under
`/var/lib/rasd-lab`: `ad-2026-12-05.json`, `splunk-hosts-2026-12-05.json`, `coverage-2026-12-05.json`,
`assets-2026-12-05.csv`.

Limits: the lab has three accounts, so sensor gaps against role peers cannot be shown beyond the two file
servers; the Splunk side counts only what the window holds (one day).

## 3.10 How far the model can be trusted (tools/modelscore.py)

Three kinds of claims, each checked against the live Splunk: blind routes (6 of 6 witnesses unseen), detections
that fire on their malicious event and stay quiet on the benign twin (38 of 38 predictions), and the engine's
verdict against Splunk's on 17410 events (0 divergent). Agreement is 100% on all three, and the 95% lower
bound is 61.0%, 90.8% and 100.0%. The model score is the lowest bound, 61.0%, held back by the blind-route
claim: six witnesses show it holds, but six cases cannot show more. Adding witnesses raises the score
without changing a rule. Report: `/var/lib/rasd-lab/modelscore-2026-12-05.json` (prefix 3a09e0818b9e2f5f).

## 5.9 The analyst feedback loop (tools/infer_audit.py calibrate)

`rasd infer audit confidence --feedback` already took the analyst's verdict on an alert (true or benign) as a
precision per rule. The missing half was the step: the analyst confirms or denies each inferred step, and the
model's accuracy is computed and its weights calibrated.

    rasd infer audit calibrate --steps steps.jsonl --out confidence.calibrated.yml

Each line of `steps.jsonl`: `alert`, `host`, `time`, `leg`, `verdict` (`confirmed` or `denied`). The command
prints, per kind of proof, how often the step was real, the accuracy of the weights at 0.5 and the Brier score
before and after, and writes a confidence file whose weights move toward the verdicts by
(confirmed + weight x 10) / (steps + 10): the old weight counts as ten verdicts, so a few answers cannot
overturn it. Steps with no verdict are ignored. CI holds it with a test that all-denied verdicts lower the
weight of their proof and that unanswered steps are not scored.

Limit, stated plainly: no analyst has judged real steps yet, so the shipped weights are still the documented
defaults, not calibrated ones. The loop is built, tested and ready; the data is the analyst's to give.

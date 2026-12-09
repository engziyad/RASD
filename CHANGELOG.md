# Changelog

What changed in RASD, newest first. Earlier history is in the commit log.

## Unreleased

### Added
- `rasd model`: the one model behind every command. One question (when a detection is quiet, is that evidence that nothing happened?), three laws, five links between a behaviour and an alert (Seen, Delivered, Matched, Carried, Raised) and the route between detections. Every command has one place in `tools/model.yml`; every detection gets a grade on every link, a weakest link and a statement of what its quiet is worth (`docs/MODEL.md`, `status/chain.json`). `rasd model --check` runs in `rasd ci` and fails when a command has no place, a link has no control, or a status stage maps to no link.
- `rasd adopt`: an export of your own telemetry against the library, with one decision per detection (deploy, deploy silent, fix first, hold) and an adoption report with a thirty-day plan.
- `rasd verify`, `rasd sigmahq` and `rasd canary`: three tools that could only be run by path are now commands.
- `SECURITY.md`, this changelog and a code owners file.

- `rasd terms` and `docs/GLOSSARY.md`: every verdict, grade, maturity level and adoption decision defined once. `rasd terms --check` runs in `rasd ci`.

- `rasd reproduce`, a `Dockerfile`, a dev container, a `Reproduce the public results` workflow on clean Ubuntu and Windows runners, and an issue form for reproduction reports. `datasets/expected.json` publishes the fingerprint a reproduction must give.
- Elasticsearch as a third live backend: `rasd convert --backend esql`, `rasd elasticlive`, and `--backend esql-ecs` / `--schema ecs` for Elastic Common Schema field names. A `\b` at a decidable position is rewritten exactly into a character class; `red/lab/start_elasticsearch.sh` starts the lab node.
- A document beacon decoy and its detection, `T1039_decoy_document_beacon`.
- `docs/POSITIONING.md`: what exists in this field, what RASD shares with it, adds to it, and does not do.

- Each technique answers its question by itself. `rasd` opens on eight questions and the command for each; `rasd techniques` says what each takes, what it gives, whether it stands alone and what its answer leads to (`docs/TECHNIQUES.md`). `doctor`, `adopt`, `silence`, `blindpath`, `infer` and `health` end with the step their own result points to.
- `rasd scan EXPORT`: the techniques you choose (`--only`, `--skip`) or all of them, once, on one export, in the order each feeds the next: certify, shadow, health, evidence, silence, blindpath, deceive, infer. A technique chosen with the one it takes from is handed that answer (blindpath walks the sensors silence judged, infer explains a silent step with silence's breaks, blindpath's ways and shadow's rules). The report ends with one decision for every detection: the most cautious a chosen technique gives, naming the technique that gave it. Nothing is installed or left running.
- `rasd certify RULE.yml` on a rule from outside the library now also builds a realistic firing event, rewrites it every way the fuzzer knows and lists each spelling the rule no longer catches, with what in the file RASD does not read.
- `rasd certify` reads a folder of Sigma rules as well as single files, and `rasd scan EXPORT --rules FOLDER` certifies your own rules beside the export. The scan says that its other parts read the export through the library's rules, not yours.
- `rasd fuzz --wider`: three rewritings that hold for most Windows command-line programs and not for every one, a quoted part inside an argument, `/` for `-` before a switch and a tab between arguments. They are reported as plausible, offered to a rule from outside by `rasd certify RULE.yml`, and kept out of the regression gate and the scores until each has been run against the program a rule names.
- `detect/evasion/programs.yml`: what four Windows programs did with a quoted part inside an argument when each was run on a lab host (`red/lab/Test-RasdQuotedArguments.ps1`). schtasks and wevtutil accepted it, so `rasd fuzz` now tries those spellings in the gate against every rule that reads the two, and counts one as caught when the rule or one of its shadows fires; wmic and rundll32 refused it, so it is no longer offered against them. `rasd fuzz --wider` is left with what nobody has run yet.
- A shadow for the schtasks rule, `quote_inside_switch_or_action`: the task is created with quotes inside the switch or inside a name the rule reads (`/cr"eate"`, `cm"d.exe /c ..."`). Run on the lab with a board of its own: three such spellings slipped past the rule and fired the shadow, and a quoted switch with a harmless action fired neither.
- `rasd canary pulse`: a scheduled beat on the Windows channels that are written only now and then (Application, PowerShell, a decoy's log), so `rasd silence` can tell a quiet hour of them from a dead pipe. The task is named with a canary token, ends by itself, and `--remove` takes it away.

### Changed
- An attestation keeps the environment it was first drawn in. A later build no longer re-stamps an old run with today's Splunk app or sensor configuration; `rasd attest` reports that the environment has since changed.
- `rasd doctor` has a fourth verdict, QUIET: the log arrives and the sample holds no record of the kind the rule reads. `rasd adopt` answers it with a fifth decision, prove first. Found by the lab pilot, where five detections were being called BLIND on a healthy pipe.
- `rasd canary --rare` makes each record that exists only when something happens, once and harmlessly; `rasd adopt --proved` lifts prove first for seven days, and counts an alert on a canary record apart from alerts to read.
- `rasd health` no longer takes one burst in a short baseline for that hour's rhythm. An hour the baseline holds fewer than three times is read at no more than the flow's usual hour. Found on the lab pilot, where a server's restarts in the baseline day made a minute without a logon read as a silent host the next day.
- `rasd silence` no longer credits a sensor up to a shutdown when it had already fallen quiet on a host that was awake. Found on the lab pilot, where it attested half an hour of a dead Sysmon.
- The LSASS rule excepts Defender for Endpoint's sensor and `netstat -b` as Local System, each by path, account, mask and whole call stack, measured on the lab pilot (135 alerts on an ordinary day, 2 after); it now also reads `0x1450` stored in decimal.
- `rasd doctor` and `rasd health` judge a decoy host's log by the kinds of record its rule reads. OpenCanary also writes a record when it starts and when a listener comes up, and those carry no source address; counted with the touches they made the decoy's rule read as short of a field and its feed as degraded. Found on a day of the lab pilot, where nine start records beside six touches turned the decoy-service detection to fix first.
- `rasd silence --proved FILE`, and the scan with it: where an export holds no record of the kind a rule reads, a canary seen written on that host shows the sensor writes it, for the stretches recorded under the same settings. Found by running the scan on an hour of the lab pilot: a registry canary had lifted prove first in evidence, and silence still asked for the proof.
- `rasd blindpath` keeps the library's certificate between runs, under a digest of every rule, spec and tool it is made from (`RASD_CACHE=off` keeps nothing). The certificate reads no export and was most of the time of a walk: on the sample day the walk goes from 28 s to 5 s, and on the lab pilot it had been 51 s of a 66 s scan. The answer is the same kept or made anew.
- The schtasks rule reads `/s` and `/ru` wrapped whole in quotes (`"/s" HOST "/ru" "SYSTEM"`), which it missed. Found by the quoted spellings once schtasks was seen to accept them; the lab's Splunk fired the rule on it.
- A shadow written after a board ran gets a board of its own, and the earlier board is kept as it ran. When a rule on a kept board changes, its new searches are run on the lab's Splunk over the board's own events: done for the schtasks rule and its first shadow on the board of 5 December, where every step came out as before. `red/lab/Invoke-RasdEvasionBoard.ps1` names what it creates with a canary token.
- `rasd canary --decoy URL` touches a decoy's web portal once; `rasd infer` leaves alerts on canary records out.
- `rasd silence` lists two quiet stretches of a host as one break only when they cover much the same time, and reads the tail of a shutdown written at the next start as what it is, not as a clock set back.
- `rasd silencelive` counts Sysmon as restored after its driver cut only when a fresh event 1 arrives, tries the filter load and a driver service restart, and otherwise restarts the host. An in-place reinstall was tried live and removed: it breaks a Sysmon 15 install.
- The maturity level that was called Validated is now Verified, and it rests on the same fact as the Verified verdict: lab evidence and an alert from a live SIEM. Lab runs, attestations and evidence files keep their bytes.
- The front page opens with the model and its diagram, and gives counts where it used to list every detection id; the lists stay on the status page.
- `docs/ENTERPRISE_ADOPTION.md` starts from the two links only an organisation can witness, and adds a pilot with exit criteria and the answers a security review asks for.
- The command reference lists the live checks under the lab, where they run.
- The CI drift check also covers `status/`.

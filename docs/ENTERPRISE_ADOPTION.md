# Enterprise Adoption

How an organisation brings RASD's detections into its own SIEM without importing risk: check the telemetry first, measure noise on its own logs, deploy in stages, and prove each rule in a lab before relying on it.

## What an organisation has to witness itself

RASD asks one question of every detection: when it is quiet, is that evidence that nothing happened? Only while five links hold ([the model](MODEL.md)). Three of them are properties of the rule, its query and the SIEM product, and a lab witness of them travels with this repository: **Matched**, **Carried**, **Raised**. Two are properties of the place a detection runs, and no lab can witness them for you:

| Link | The claim | What reads it on your estate |
|---|---|---|
| **Seen** | The behaviour leaves a record on your hosts | `rasd doctor`, `rasd assets` |
| **Delivered** | The record reaches your SIEM whole and in time | `rasd health`, `rasd canary`, `rasd silence` |

Adoption is the work of closing those two links, detection by detection. `rasd adopt` does the first reading in one command:

```bash
rasd adopt export.jsonl --profile auto --assets assets.csv --out adoption.md
```

| Decision | Meaning | Next |
|---|---|---|
| **deploy** | every field the rule reads is in the export, the library's chain is witnessed, and the rule stayed quiet | turn alerting on, highest severity first |
| **deploy silent** | it alerted in the export, or a link of its chain is not witnessed in the library yet | schedule it to record results only and read them |
| **prove first** | its log arrives, and nothing of the kind the rule reads happened in the export (a cleared log, a new service, a decoy opened) | make it happen once on a test host and find the record in the SIEM |
| **fix first** | the source is there but a field is missing or cut short, or health reads it as blind or degraded | repair what the row names, run `rasd adopt` again |
| **hold** | the source the rule reads is not in the export | bring the source in |

The report it writes carries the same table per detection and a thirty-day plan computed from the counts. The sections below are the same work, step by step.

## Before you start

| Need | Why |
|---|---|
| The log sources the rules read: Sysmon (Windows and Linux), Windows Security and System logs, web access logs | `rasd doctor` reports READY, DEGRADED, QUIET or BLIND per rule on an export of your own logs |
| Splunk or Microsoft Sentinel | Queries are generated for both and proven equal to the tested rules by RASD's SPL / KQL interpreters (a run in your own SIEM is part of the lab evidence) |
| A lab you own | Offensive tests run only on disposable lab machines, never on production hosts or accounts |
| An owner per detection | Each contract names an owner, and each `tuning.yml` sets a review cadence |

## 1 · Check the telemetry

Export a day of logs from the SIEM in JSON lines, then:

```bash
rasd doctor export.jsonl --profile auto
```

`--profile auto` reads Elastic ECS, Splunk CIM, Sentinel ASIM or Defender field names, and Security 4688 where Sysmon is not deployed ([profiles](../profiles/README.md)). Deploy the rules that come back READY. A DEGRADED rule names the missing or truncated field; a BLIND rule names the missing source.

When no public profile fits (a product's own schema, an in-house pipeline), add a profile for it in your own copy of the repository, not in the public one. Name it by its role, never by a product or an organisation: `edr-generic`, `email-gateway-generic`, `ndr-generic`, `dlp-generic`, `pam-generic`, `iam-generic`, `waf-generic`, `database-activity-generic`. A profile only fills fields the events lack (see the [profile format](../profiles/README.md)), so `rasd doctor --profile <name>` shows at once which rules it makes READY. Vendor-specific mappings and anything that names an organisation's internal tools belong in a private fork or an internal branch.

## 2 · Measure noise on your own logs

```bash
rasd replay export.jsonl --profile auto --assets assets.csv --users users.csv --html replay.html
rasd nearmiss
rasd tune
```

The replay gives the alert volume per rule on your traffic, with the contract's risk score per alert; `--case-dir reports/cases` adds a case folder per attack storyline for the analysts ([DFIR](../dfir/README.md#from-replayed-logs-to-a-case)). Near misses show the activity one field away from an alert. `rasd tune` measures every proposed filter: the attack variants it would hide against the alerts it removes.

## 3 · Map the queries to your SIEM

Table and field names live in one file, [`tools/mappings.yml`](../tools/mappings.yml). Change them there and run `rasd build`; `rasd parity` and `rasd correlate` then prove the regenerated queries still return what the rules return. Specifics per SIEM: [SIEM deployment notes](SIEM_DEPLOYMENT_NOTES.md).

## 4 · Deploy in stages

1. Schedule the queries as searches that only record results, for one or two weeks.
2. Compare the volume with the replay forecast. Tune through `tuning.yml` and its tests, not inside the SIEM alone, so the change is measured and kept.
3. Turn alerting on rule by rule, starting with the high-severity, low-noise detections.
4. Name every SIEM rule after its detection id. Alerts then match back to the rule, its triage card and its evidence.

## 5 · Prove each rule

Run the detection's offensive step in the lab and give the run's zip and exports to `rasd evidence --run` ([evidence plan](EVIDENCE_PLAN.md)). A detection reaches the verdict Verified only when its lab run fired the rule and a live SIEM raised the alert; the evidence file names the run, the host, the matching event and the hash of every input. `rasd model --detection <id>` then shows the chain link by link, and `rasd status --health health.json` lifts Delivered from `witnessed` in the lab to `standing` on your estate.

## A pilot, and when it is over

| Week | Work | Done when |
|---|---|---|
| 1 | `rasd adopt` on a normal week's export; bring in held sources, repair the fields marked fix first; save a health baseline | no detection the pilot cares about is `hold` or `fix first` |
| 2 | schedule the silent detections to record results only; close every result as an intrusion or as a true-negative test added to the rule | every result of the week has a closure, and each false positive has a test |
| 3 | turn alerting on for the detections marked deploy; name each SIEM search after its detection id | an analyst can go from an alert to its triage card by its name |
| 4 | run the attack steps in a lab of your own, keep the runs, read `rasd status --health` daily | `rasd model --chains` shows Delivered `standing` for the deployed detections |

The pilot has succeeded when three numbers can be read from the record and not from memory: detections whose chain is witnessed end to end in your own lab, detections whose Delivered link is standing, and the hours each detection was blind during the month (`rasd health audit`).

## What a security review will ask

| Question | Answer |
|---|---|
| Does it send data anywhere? | No. Every command reads files on the machine it runs on. The commands that open a connection are the ones asked to: `rasd datasets fetch` downloads public attack recordings pinned by commit and SHA-256; `rasd livediff`, `rasd kqllive`, `rasd liveness` and `rasd canary verify` query the SIEM whose address you give them; `rasd advise` and `rasd grow` call a language model only when one is configured, and run without one |
| What does it need installed? | Python 3.10 or later and PyYAML. `cryptography` only to sign the evidence ledger, `python-evtx` only to read EVTX files among the public datasets |
| Does it run anything on production hosts? | No. The offensive steps refuse any host its owner has not marked as a lab ([lab guard](../red/lab/README.md#lab-guard)). On production RASD reads exports |
| Does it change the SIEM? | Not by itself. It generates queries and a Splunk app; deploying them is your change, under your change control. `rasd liveness` breaks a search on purpose only in a lab, and restores it |
| What is in the repository? | Synthetic samples, raw files of runs made on lab machines that existed for the run, and reduced public datasets under their own licences. No production logs belong in it |
| How is a change to a rule controlled? | The full pipeline runs on every change; `rasd diff` lists the events whose verdict changes; a rule made quieter needs a signed waiver (`rasd certify audit`) |
| How are flaws reported? | [SECURITY](../SECURITY.md) |

## Roles

| Role | Works from |
|---|---|
| SOC L1 | [Triage cards](views/SOC_L1.md): what fired, first checks, when to escalate |
| SOC L2 | Response cards, closure and escalation notes per detection (`closure.md`), [DFIR playbooks](../dfir/playbooks/) |
| Incident response | [Evidence and containment](views/Incident_Response.md), [DFIR templates](../dfir/templates/) |
| Detection engineering | Rules, tests, mutation proof, parity, exact automata and behaviour proofs (certify), near misses, tuning impact |
| GRC and audit | [Control evidence register](views/GRC_Audit.md), stated limitations, hashed evidence files |
| Purple team | Offensive tests, [blind spots per detection](views/Purple_Team.md), [validation matrix](../purple/validation_matrix.md) |

## Change control

- Every rule change runs the full pipeline: tests, rule mutation proof, query parity, exact-automata proofs, correlation proofs, near-miss gate and the drift check on generated files.
- `rasd diff --base <tag>` lists the events whose verdict changes between two versions; a lost true positive fails the command.
- A false positive closed by an analyst goes back to detection engineering as a true-negative test case, so the fix stays fixed.

## Data handling

- Never commit production logs. The samples in this repository are synthetic, and `datasets/extracts` holds reduced events from public attack datasets under their own licenses.
- Keep raw lab exports outside the repository. Commit only `evidence.md`, which carries their SHA-256.
- The lab Sysmon configuration in `red/lab` is verbose on purpose. Do not deploy it to production.

## What to measure

| Measure | Source |
|---|---|
| Rules READY on your telemetry | `rasd doctor` on a fresh export, each quarter |
| Alerts per day per rule, against the forecast | The SIEM, `rasd replay` |
| Detections with lab evidence | [Evidence matrix](../purple/evidence_matrix.md) |
| Time from attack step to SIEM alert | [Detection latency](../purple/detection_latency.md) |
| False positives closed per rule, and the test cases added for them | Closure notes, `tests/true_negative.jsonl` |

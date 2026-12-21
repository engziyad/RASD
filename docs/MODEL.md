# The RASD Model

<!-- written by `rasd model --write` from tools/model.yml and status/status.json; edit those, not this page -->

**When a detection is quiet, is that evidence that nothing happened?**

Most of the time a detection says nothing. Whether that quiet means *nothing happened* or *nothing was looking* is the one question a detection library has to answer, and it is the question RASD is built on. Every folder, every command and every verdict in this repository has one place in the answer.

<img src="assets/chain.svg" alt="The five links between a behaviour and an alert, and the route between detections" width="760">

## Three laws

**1. Quiet is a claim.** An alert is evidence of an attack. The absence of an alert is evidence of nothing until every link between the behaviour and the alert is known to hold. RASD exists to say, for each detection, how far its quiet can be trusted and which link stops it.

**2. A model can refute, only a witness can verify.** A check that runs against RASD's own model of a rule, a query language or a pipeline can show a link is broken. It cannot show the link holds. A link holds only when a live system was watched doing it: a real host, a real SIEM, a real attack step.

**3. No instrument counts until it has been seen to fail.** A check that has never failed proves nothing about the thing it checks. Every link carries a control: the link is broken on purpose and the instrument that guards it must notice.

## Five links

Quiet is evidence only while all five hold. Each link has a claim, a way it breaks, the files that state it, the commands that try to break it, and a control: the link broken on purpose, to show its guard can fail.

| | Link | The claim | It breaks when | Stated in | Broken by | Control |
|:-:|---|---|---|---|---|---|
| 1 | **Seen** | The behaviour leaves a record on the host. | the sensor is not installed, not configured for this event, or an intruder removes the record | [detect/detections](../detect/detections) · [red](../red) · [deceive](../deceive) · [profiles](../profiles) | `doctor` · `assets` · `trace` · `decoylab` | `silencelive` |
| 2 | **Delivered** | The record reaches the SIEM whole and in time. | a forwarder stops, a field is cut short, a channel arrives late or a log is cleared on the way | [queries/splunk_app](../queries/splunk_app) · [purple/health](../purple/health) | `canary` · `health` · `silence` · `pilot` | `health audit` · `pipeline` |
| 3 | **Matched** | The rule matches the record, however the intruder writes the command. | one spelling, one renamed program or one field edit steps outside the rule | [detect/detections](../detect/detections) · [detect/correlations](../detect/correlations) · [detect/shadows](../detect/shadows) | `test` · `mutate` · `fuzz` · `fuzz resistance` · `certify` · `shadow` · `shadow ops` · `shadow encoded` · `shadow path` · `board` · `correlate` · `nearmiss` · `tune` · `diff` · `overlap` · `explain` · `datasets` · `datasets score` · `datasets sigmahq` · `sigmahq` | `prove` · `certify audit` · `verify` · `reproduce` |
| 4 | **Carried** | The query the SIEM runs is the rule that was tested. | the translation, the regex dialect or the field mapping changes the verdict | [queries](../queries) · [tools/mappings.yml](../tools/mappings.yml) | `parity` · `kqllive` · `elasticlive` | `livediff` |
| 5 | **Raised** | The live SIEM raises the alert on the real attack step. | the search is disabled, rewritten, scheduled past its window or never ran against the attack | [purple/lab_runs](../purple/lab_runs) · [purple/attestations](../purple/attestations) | `campaign` · `evidence` · `attest` · `draftlive` | `liveness` |

## The route

An intruder does not meet one detection. He walks between them, and every step is either alerted or its quiet is explained. A chain is one detection; the route is what lies between them.

| Stated in | Walked by | Control |
|---|---|---|
| [purple/blindpath](../purple/blindpath) · [purple/inference](../purple/inference) · [intel](../intel) | `replay` · `blindpath` · `pathplan` · `infer` · `infer audit` | `modelscore` |

## Three verbs

Foundation → Assurance → Decision is what RASD does to every link.

| Layer | What it does to a link |
|---|---|
| **Foundation** | states the claim |
| **Assurance** | tries to break it |
| **Decision** | acts on what survived |

## Six grades

A link carries one grade, and a chain is as strong as its weakest link.

| Grade | Meaning |
|---|---|
| `broken` | a check that guards this link failed |
| `open` | nothing has tested this link yet |
| `claimed` | stated in a file, tested by nothing |
| `modelled` | survived every attempt to break it in code, against RASD's own model |
| `witnessed` | watched holding on a live system in a lab |
| `standing` | watched holding where the detection runs, and still within its window |

## What travels with the library, and what only your estate can witness

**Matched, Carried, Raised** are properties of the rule, its query and the SIEM product. A lab witness of them travels with the repository: the raw run is kept and recomputed on every build.

**Seen and Delivered** are properties of the place a detection runs: its sensors, its forwarders, its audit policy. A lab can show they held once on lab hosts. Whether they hold on your hosts today is something only your own telemetry can say, which is what [`rasd adopt`](ENTERPRISE_ADOPTION.md), `rasd doctor` and `rasd health` read.

## Where the library stands

23 of 40 chains witnessed end to end in a lab; 0 of 40 watched where they run. Of 200 links: 34 open, 7 claimed, 24 modelled, 135 witnessed.

| Detection | Verdict | Seen | Delivered | Matched | Carried | Raised | Weakest link |
|---|---|---|---|---|---|---|---|
| `T1003.001_lsass_memory_access` | Blocked | claimed | open | modelled | modelled | open | Raised |
| `T1021.006_wsmprovhost_suspicious_child` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1039_decoy_document_beacon` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1046_decoy_service_interaction` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1047_process_created_through_wmi` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1053.003_crontab_noninteractive_install` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1053.005_powershell_scheduled_task_creation` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1053.005_schtasks_suspicious_creation` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1059.001_powershell_encoded_command` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1059.004_linux_suspicious_shell_execution` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1078.002_honey_account_authentication` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1098.001_aws_login_profile_created` | Unverified | claimed | open | modelled | modelled | open | Raised |
| `T1098.001_entra_application_credential_added` | Unverified | claimed | open | modelled | modelled | open | Raised |
| `T1098.003_azure_privileged_role_assigned` | Unverified | claimed | open | modelled | modelled | open | Raised |
| `T1098.003_entra_directory_role_assigned` | Unverified | claimed | open | modelled | modelled | open | Raised |
| `T1098.006_kubernetes_cluster_admin_binding` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1110.002_crackable_decoy_correct_password` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1218.011_rundll32_suspicious_execution` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1490_shadow_copy_deletion` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1490_shadow_copy_removed_from_powershell` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1547.001_registry_run_key_persistence` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1552.001_honey_file_access` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1552.007_kubernetes_secret_read` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1558.003_honey_spn_ticket_request` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1558.003_kerberoasting_rc4_tgs` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1560.001_archive_staged_for_collection` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1569.002_suspicious_service_installation` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1595.003_decoy_web_path_request` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1609_kubernetes_pod_exec` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1685.002_aws_cloudtrail_logging_stopped` | Unverified | claimed | open | modelled | modelled | open | Raised |
| `T1685.002_azure_diagnostic_setting_deleted` | Unverified | claimed | open | modelled | modelled | open | Raised |
| `T1685.005_event_log_clearing` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1685.005_security_log_cleared` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1685.005_system_log_cleared` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1110.003_password_spray_burst` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1190_object_id_enumeration` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1486_file_encryption_burst` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1486_ransom_note_burst` | Partially Verified | witnessed | open | witnessed | modelled | open | Raised |
| `T1558.003_kerberoasting_volume` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |
| `T1595.003_api_auth_probing` | Verified | witnessed | witnessed | witnessed | witnessed | witnessed | none in the lab |

`rasd model --detection <id>` prints one chain with the reason and the file behind every grade; the same record is [status/chain.json](../status/chain.json).

## Every command's place

One place each. A command that states a link belongs to the Foundation, one that tries to break it to the Assurance layer, one that acts on what survived to the Decision layer. `rasd model --check` fails the build when a command has no place.

### Seen

| Command | Layer | What it is for |
|---|---|---|
| `rasd red` | Foundation | the attack step that produces the behaviour, from its test.yml |
| `rasd deceive` | Foundation | decoys: a record where honest use leaves none |
| `rasd deceive lifecycle` | Foundation | each decoy planted, watched and removed; per-run decoys under one run marker, removed by it alone |
| `rasd profiles` | Foundation | the field names each telemetry schema uses for the same record |
| `rasd doctor` | Assurance | your export: is the source there, and every field the rule reads |
| `rasd assets` | Assurance | hosts that send nothing, hosts nobody manages, stale duplicates |
| `rasd trace` | Assurance | can the record be taken away, at what cost, and does a rule see the attempt |
| `rasd decoylab` | Assurance | the decoy measured as an intruder would measure it |
| `rasd silencelive` | Assurance · control | a sensor cut on purpose on a lab host, and whether the cut was seen |

### Delivered

| Command | Layer | What it is for |
|---|---|---|
| `rasd canary` | Assurance | one synthetic event per source and host, followed into the SIEM |
| `rasd health` | Assurance | is every detection still being fed, against a baseline |
| `rasd health audit` | Assurance · control | a healthy day broken on purpose: the watch must notice |
| `rasd pipeline` | Assurance · control | event-to-alert delay measured, and the same step with the forwarder stopped |
| `rasd silence` | Assurance | every break in a host's record, and whether its quiet is attested |
| `rasd pilot` | Assurance | a lab kept running under ordinary activity, read by health every hour: still a lab, never production |

### Matched

| Command | Layer | What it is for |
|---|---|---|
| `rasd new` | Foundation | a detection scaffold that fails until it is complete |
| `rasd lint` | Foundation | rule, contract, guides and evidence are present and well formed |
| `rasd sigma` | Foundation | the Sigma subset the engine reads; the rest refused |
| `rasd test` | Assurance | true-positive and true-negative samples |
| `rasd mutate` | Assurance | written and generic evasions of each sample |
| `rasd fuzz` | Assurance | generated evasions against a regression baseline |
| `rasd fuzz resistance` | Assurance | the Evasion Resistance Score: fuzz variants, encodings and LOLBin substitutions, and the change that closes each miss |
| `rasd prove` | Assurance · control | the rule itself is mutated: a test must fail for every value, field and branch |
| `rasd certify` | Assurance | the rule as exact automata over every character |
| `rasd certify audit` | Assurance · control | the proofs checked by a second evaluator that shares no code with the first |
| `rasd verify` | Assurance · control | a rule's certificate checked by a small verifier that trusts nothing else in RASD |
| `rasd shadow` | Assurance | a second rule that fires only where the first is blind |
| `rasd shadow ops` | Assurance | what each shadow costs in noise and how long each gap stayed open |
| `rasd shadow encoded` | Assurance | the patterns that read a name inside a PowerShell encoded command |
| `rasd shadow path` | Assurance | the pattern that reads a URL path under the spellings a web server routes to it |
| `rasd board` | Assurance | each way round a rule run on a lab host, beside a harmless twin |
| `rasd correlate` | Assurance | correlations: scenarios, parameter mutants, the burst guarantee |
| `rasd nearmiss` | Assurance | traffic one field edit away from an alert |
| `rasd tune` | Assurance | what each tuning hides against the noise it removes |
| `rasd diff` | Assurance | events whose verdict changes against a git ref |
| `rasd overlap` | Assurance | detections that fire on the same events |
| `rasd explain` | Assurance | why a rule matched an event, field by field |
| `rasd datasets` | Assurance | attacks RASD did not write: public recordings, with a held-out set |
| `rasd datasets score` | Assurance | the Public Evidence Score, and the computed cause of each quiet public recording |
| `rasd datasets sigmahq` | Assurance | SigmaHQ's regression samples for each technique a detection carries: what fired on data RASD did not write |
| `rasd sigmahq` | Assurance | a public Sigma library through the same proofs |
| `rasd reproduce` | Assurance · control | the public results rebuilt from their sources on someone else's machine, against the published fingerprint |

### Carried

| Command | Layer | What it is for |
|---|---|---|
| `rasd convert` | Foundation | the rule written as SPL and KQL (and Defender, ES|QL and EQL on demand) |
| `rasd splunk` | Foundation | the detections as a Splunk app: searches, indexes, inputs |
| `rasd parity` | Assurance | the generated query against the rule, in RASD's model of each language (SPL, KQL, Defender, EQL), kept as a record |
| `rasd parity siems` | Decision | what each SIEM reads differently in each detection, the backends with no form, and the verdicts a live SIEM confirmed |
| `rasd livediff` | Assurance · control | every witness event judged by the engine and by a live Splunk, with always-true and always-false controls |
| `rasd kqllive` | Assurance | the same differential on a live Log Analytics workspace |
| `rasd elasticlive` | Assurance | the same differential on a live Elasticsearch, through ES|QL or EQL |

### Raised

| Command | Layer | What it is for |
|---|---|---|
| `rasd playbook` | Foundation | what a responder does with each alert: evidence, timeline, commands, escalation and a readiness score |
| `rasd campaign` | Assurance | multi-step attack chains run in the lab with one run marker, the detection chain each must raise, and what each kept lab run raised stage by stage |
| `rasd evidence` | Assurance | a lab run read back as fired or missed, for each detection |
| `rasd attest` | Assurance | what each proof rests on, signed and hash-chained, with its age |
| `rasd liveness` | Assurance · control | every deployed search alive, and a search broken on purpose that must be caught |
| `rasd draftlive` | Assurance | a planned decoy rule over a touch window and a quiet window |

### The route

| Command | Layer | What it is for |
|---|---|---|
| `rasd coverage` | Foundation | the ATT&CK map of what the library claims |
| `rasd coverage matrix` | Decision | every technique as Verified, Partial, Blocked or Gap, with a priority and the next step |
| `rasd replay` | Assurance | your logs through every rule: alerts, noise forecast, storylines |
| `rasd blindpath` | Assurance | can every leg from an origin to a target be walked with no alert |
| `rasd pathplan` | Assurance | the blind routes priced, for a skilled, a privileged and a patient intruder |
| `rasd infer` | Assurance | the steps an alert implies, and what is proven about each quiet one |
| `rasd infer audit` | Assurance | each implied step with a proof tree and a confidence |
| `rasd modelscore` | Assurance · control | the route model's predictions held against what the live SIEM did |

### The whole chain

| Command | Layer | What it is for |
|---|---|---|
| `rasd readiness` | Decision | four scores, the telemetry needed and a deployment recommendation per detection |
| `rasd gap-analysis` | Decision | every open gap in one list, worst first, with its next step |
| `rasd report` | Decision | readiness, coverage, campaigns and gaps in one document |
| `rasd export` | Decision | readiness, gaps or the report as clean Markdown or JSON |
| `rasd status` | Decision | one verdict per detection, what proves it, the gap and the next action |
| `rasd model` | Decision | each detection's chain, its weakest link, and what its quiet is worth |
| `rasd adopt` | Decision | your export against the library: deploy, deploy silent, prove first, fix first or hold, per detection |
| `rasd advise` | Decision | the next move, computed from what the record proves |
| `rasd score` | Decision | engineering and operational scores |
| `rasd views` | Decision | the same record for the analyst, the responder and the auditor |
| `rasd chain` | Decision | the completeness map, maturity and metrics |
| `rasd grow` | Foundation | a lane where new detections are drafted and kept only if every gate accepts them |
| `rasd review` | Decision | a person's verdict on each candidate, recorded against the exact rule text |
| `rasd benchmark` | Assurance | events per second, memory, the slowest rule |
| `rasd terms` | Foundation | one word for one thing: every state defined once, retired words kept out |
| `rasd techniques` | Foundation | the eight techniques by the question each answers, and the step each answer leads to |
| `rasd scan` | Decision | the techniques you choose, once, on one export, and one decision per detection |
| `rasd links` | Assurance | every relative link in every page resolves |
| `rasd build` | Foundation | every generated file |
| `rasd ci` | Assurance | the full pipeline, in order |

## What the model does not claim

- A witnessed chain is evidence about the attack step that was run, on the hosts it was run on. It says nothing about a technique no step exercises.
- `modelled` is a statement about RASD's own model of a rule or a query language. Where a live system was compared with the model, the page of that comparison says which product and version.
- Quiet that is evidence in a lab is not evidence on an estate until Seen and Delivered are read there.
- The grades are computed from the status record. A link nobody tested is `open`, never assumed to hold.

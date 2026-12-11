# The `rasd` Command

One command, one sub-command per question, grouped by the layer it belongs to: the **Decision** layer says where every detection stands and what to do next, the **Assurance** layer tests it in code, in a lab and in your own logs, and the **Foundation** is what a detection is made of. `rasd <command> --help` prints what each takes; `rasd ci` runs everything the CI workflow proves, in order.

| Layer | Command | What it does |
|---|---|---|
| **Decision** | `status` | Where every detection stands: one verdict of eight (Verified, Partially Verified, Unverified, Failed, Blocked, Degraded, Stale, Unknown), what proves it stage by stage with the file each stage rests on, the reason for every gap, the next action, and every contradiction between components. `--gaps`, `--critical`, `--next` and `--detection ID` narrow it; `--health FILE` reads production health from the JSON of `rasd health --json`; `--as-of today` judges the evidence's freshness at today's date; `--json` prints the record. The page ([status](../status/README.md)), the front page and this command read the same record, `status/status.json`, and `--check` fails CI when it is out of date or when two components contradict each other |
|  | `model` | The one model behind every command: five links between a behaviour and an alert (Seen, Delivered, Matched, Carried, Raised), the commands that state, break and control each, every detection's grade on every link and its weakest; `--chains`, `--detection ID`, `--where COMMAND`; `--check` fails when a command has no place or a link has no control ([MODEL](MODEL.md)) |
|  | `terms` | The glossary: every verdict, grade, maturity level and adoption decision defined once; `--check` fails when a retired word comes back or the code uses a state with no definition ([GLOSSARY](GLOSSARY.md)) |
|  | `adopt` | Your own export against the library, one decision per detection: deploy, deploy silent, prove first, fix first or hold; `--health` reads Delivered from production, `--out` writes the adoption report ([ENTERPRISE_ADOPTION](ENTERPRISE_ADOPTION.md)); `--rules PATH` gives each Sigma rule of your own a decision too ([your own rules](OWN_RULES.md)) |
|  | `scan` | The techniques you choose, run once on one export in the order each feeds the next: `certify`, `shadow`, `health`, `evidence` (`doctor` and `adopt`), `silence`, `blindpath`, `deceive`, `infer`. A technique chosen with the one it takes from is handed that answer; the report ends with one decision per detection, the most cautious a chosen technique gives, and names the technique that gave it. `--only` and `--skip` choose; `--baseline` gives `health` an earlier export; `--rules` gives `certify` your own Sigma files or folders; `--out` writes one report. Nothing is installed or left running; with `--rules PATH` every technique that reads the export reads it through your own rules as well, and with `--mine KIND:IDENTITY` `deceive` answers for decoys of your own and their rules are read as rules of yours; `--from` and `--to` state the watch when the first or last record of the export is not where it starts or ends |
|  | `techniques` | The eight techniques by the question each answers: what it takes, what it gives, whether it stands alone and the technique its answer leads to ([TECHNIQUES](TECHNIQUES.md)); `rasd techniques NAME` for one |
|  | `advise` | RASD-Agent: what to do next, ranked and evidenced, per role (`--for`); `--logs` your own telemetry; `--explain` an alert; `--propose` and `--apply` verified changes; `--decide` what you decided; `--ask` a question; a model is optional and gated |
| **Assurance, in code** | `test` · `mutate` | True-positive / true-negative samples; technique and case mutations |
|  | `fuzz` | Automatic evasion variants against a regression baseline |
|  | `prove` | Rule mutation testing: is every value, field and branch proven by a test? |
|  | `parity` | The generated KQL and SPL return exactly what the tested rule returns |
|  | `certify` | Every rule as exact automata over every Unicode character: the shortest event that fires it and the nearest one that does not, built from the automata and replayed through the engine; every behaviour spec proven, or its gaps shown with replayed events. `--equiv REF` proves an edit kept each rule's meaning or shows the event that changed |
|  | `certify audit` | The proofs checked by a second evaluator and the SIEM, each regular expression against PCRE, RE2 and Lucene, every silence cut against the sample fleet, the shortest evading event, and an alarm for a rule that got weaker without a waiver ([ASSURANCE_PLUS](ASSURANCE_PLUS.md)) |
|  | `reproduce` | The public results rebuilt from their sources on your own machine: fetch, verify every SHA-256, replay, and compare one fingerprint with `datasets/expected.json`; prints REPRODUCED or DIFFERENT and writes `reproduction.json` ([REPRODUCE](REPRODUCE.md)) |
|  | `verify` | A rule's certificate checked by a small verifier that shares no code with the engine ([ASSURANCE_PLUS](ASSURANCE_PLUS.md)) |
|  | `sigmahq` | A public Sigma library through the same proofs: what RASD reads, and the spellings each rule no longer fires on ([SIGMAHQ](SIGMAHQ.md)) |
|  | `shadow` | A second rule for each known gap of a behaviour spec that a rule can close, composed as the widened condition minus the rule's own: proven to leave no event of the gap uncaught, never to fire with its rule, and to stay quiet on the rule's exclusions; every gap closed or listed open with the reason ([SHADOWS](SHADOWS.md)); `rasd shadow RULE.yml` does it for a rule of your own: the spellings that slip past it, a shadow for each tolerance that closes one, written with `--out` and replayed on your logs with `--export` |
|  | `shadow ops` | Shadow rules in a lab and in the clock: the events to run, what each closer costs against the true negatives, second-order spellings, and a ledger of how long each gap stayed open ([ASSURANCE_PLUS](ASSURANCE_PLUS.md)) |
|  | `infer` | For every alert of an export, the steps the route puts before it; each one that raised no alert answered with what is proven about it there: a break in the host's record, a dark sensor, a documented way past the rules and whether its shadow fires on the export, or no way known ([INFERENCE](INFERENCE.md)); `--rules PATH` reads the alerts of your own rules with the library's |
|  | `infer audit` | Inference you can doubt: a proof tree and a confidence for each implied step, what happens when its supporting alerts are removed, and the result as ATT&CK Navigator and STIX ([ASSURANCE_PLUS](ASSURANCE_PLUS.md)) |
|  | `attest` | A signed, hash-chained bundle of what one detection's evidence rests on: verify it, keep the ledger, see how old each proof is, and where two runs disagree ([ASSURANCE_PLUS](ASSURANCE_PLUS.md)) |
|  | `decoylab` | The crackable decoy measured: password strength against a cracking rate, name realism, the attacker's view of the decoy, and drafts of the next decoy classes ([ASSURANCE_PLUS](ASSURANCE_PLUS.md)) |
|  | `pathplan` | The blind-path ladder replayed and priced: each plan proved by walking it again, the patches that move it, and what a skilled, a privileged and a patient intruder still get past ([ASSURANCE_PLUS](ASSURANCE_PLUS.md)) |
|  | `correlate` | Sigma correlations: scenarios, parameter mutants, aggregation parity, burst guarantee; `--logs` finds correlation alerts in an export |
|  | `nearmiss` | Events one field edit away from an alert, the condition holding them back and the true negative pinning it; correlation threshold headroom |
|  | `sigma` | The Sigma subset RASD supports, each construct checked to give the same verdict in the engine and the generated SPL and KQL; everything else, including values Sigma reads differently, refused with an error |
|  | `tune` | Security cost and noise benefit of every tuning |
|  | `diff` · `overlap` | Events that change verdict against a git ref; detections that co-fire |
|  | `explain` | Why a rule matched (or did not) an event, field by field |
|  | `score` | Engineering Score and Operational Score |
| **Assurance, in a lab** | `datasets` | Public attack datasets: `fetch` them pinned and hashed, `run` every rule and correlation over them and compare with the catalog (the recorded attack, explained alerts, documented limits), `--write` keeps the result; `check` replays the committed extracts in CI |
|  | `evidence` | Turn a real lab run into verifiable evidence (FIRED / MISSED), for rules and correlations; `--run` reads the lab run's zip or folder directly, `--strict` also requires the `.sha256` and a complete manifest, `--keep` stores a run that may be public in the repository, `--check` recomputes its evidence on every build, `--refresh` rewrites it after a rule's title or fields changed, and `--prune` drops a kept run a later one replaced; `--steps RUN.yml --logs EXPORT` reads a run of your own (your steps, your rules with `--rules`): each step's records, the rules that fired, what you expected and what the SIEM raised, written as a report of yours |
|  | `livediff` | The differential test on a live Splunk: the engine's verdict on every witness event against Splunk's own, and the regex dialect (PCRE) differential ([LIVEDIFF](LIVEDIFF.md)) |
|  | `kqllive` | The same differential on a live Kusto engine: the corpus travels to a Log Analytics workspace inside each query, and the generated KQL's verdict is compared with the engine's; Elastic is not covered ([LIVEDIFF](LIVEDIFF.md)) |
|  | `elasticlive` | The same differential on a live Elasticsearch: each detection's corpus is indexed into a throwaway index and the generated ES\|QL filter's verdict is compared with the engine's; a rule Lucene's regular expressions cannot express is reported, not compared ([LIVEDIFF](LIVEDIFF.md)) |
|  | `liveness` | Every deployed detection alive on the live SIEM, a control that breaks a search and must be caught, and the record that feeds the blind-window ledger ([LIVE_PIPELINE_CHECKS](LIVE_PIPELINE_CHECKS.md)) |
|  | `silencelive` | Silence against a log cut made on purpose in the lab (driver unloaded, log cleared, audit off) and judged against what the model said ([SILENCELIVE](SILENCELIVE.md)) |
|  | `assets` | The asset inventory from the directory and the SIEM: dark, unmanaged and stale duplicate hosts ([ASSETS_AND_WITNESSES](ASSETS_AND_WITNESSES.md)) |
|  | `modelscore` | How far to trust the blind-path model: its predictions against what the live SIEM did, with a lower bound ([ASSETS_AND_WITNESSES](ASSETS_AND_WITNESSES.md)) |
|  | `draftlive` | A planned decoy class's rule run on the live SIEM over a touch window and a quiet control window ([DECEPTION](DECEPTION.md)) |
|  | `pilot` | A lab kept running under ordinary activity and read every hour: `export` the last hour from the lab Splunk, `read` it with health against the first day's baseline, `report` each detection's hours healthy and whether it has reached standing in the pilot. A pilot is a lab, never production ([PILOT](PILOT.md)) |
|  | `canary` | One synthetic event per source and host, written by the source itself and followed into the SIEM; no token is a break in that host's pipe ([LIVE_PIPELINE_CHECKS](LIVE_PIPELINE_CHECKS.md)) |
|  | `health` | Is every detection still being fed: an export against a baseline, a verdict per detection (healthy, degraded, blind, unknown) with what broke and what to fix; `--save-baseline` keeps a baseline as counts; `--scheduler` reads the SIEM's record of scheduled runs; `--rules PATH` judges Sigma rules of your own beside the library's ([OWN_RULES](OWN_RULES.md)); `--write` generates the SPL and KQL watchdogs |
|  | `health audit` | The watch tested: a healthy day broken on purpose, field shapes that drift, hosts far below their peers, heartbeats and liveness chains to run in a lab, the blind-window ledger and each detection's availability ([ASSURANCE_PLUS](ASSURANCE_PLUS.md)) |
|  | `chain` · `links` | The completeness map, maturity, matrices and metrics; every Markdown link resolves |
| **Assurance, in your logs** | `doctor` | Is a log export ready for the rules: READY / DEGRADED / QUIET / BLIND per rule; `--profile` reads ECS, CIM, ASIM or Defender exports; `--rules PATH` judges your own Sigma rules beside the library's, each by the fields it reads |
|  | `replay` | Run every rule and correlation over logs: risk-ranked alerts, noise forecast, attack storylines; `--case-dir` writes a case folder per storyline (summary, `timeline.json`, observables, closure notes to fill in, the evidence request); `--rules PATH` replays your own rules with them |
|  | `trace` | Evidence survivability: per detection and question (ran, when, who, how, origin), whether a sequence of anti-forensic actions can remove the answer, how many actions it needs and whether a rule sees it; the rules that would close the exposure, in order; `<detection> --lost STORES` lists what can still be proven once those stores are gone |
|  | `silence` | Evidence of absence: per detection and host of an export, fired, attested or unattested, with the share of the watched time, the grade (record sequence or rhythm) and every break in the record; `--certificate` writes the certificate and `--html` the same as one page with the map of every sensor over the window; with no export, on Windows, this host's own event logs; `--rules PATH` judges the quiet of your own rules the same way |
|  | `blindpath` | The unseen route: from each origin to each target of an export, every leg open or held, each unseen behaviour proven by a witness the engine replays or by a sensor the export does not hold; the routes unseen end to end, the first leg that sees each other route, and the fewest changes after which every route is seen by each leg; what each change buys alone; `--certificate`, `--html` (the map of every host and stage), `--json`, `--strict`, `--baseline` (what changed since an earlier answer, exit 1 when it got worse), `--witnesses` (the witness events as JSONL, to replay through your own SIEM); with no export, on Windows, this host's own event logs; `--shadows` also walks with the shadow rules deployed and says what changes; `--rules PATH` replays your own rules on every way and says what they change |
|  | `benchmark` | Events per second through rules and correlations, peak memory, slowest rule and regex - on an export or on N synthetic events; `--stream` keeps memory flat at any size |
| **Foundation** | `new` | Scaffold a detection that fails CI until every file is complete |
|  | `lint` | Rules, contracts, tuning guides, evidence files, deep static checks (RE2-safe regex, field names, unused selections) |
|  | `red` | Validate and render every offensive test from its test.yml |
|  | `deceive` | The decoy inventory against the rules, tests, red tests and the decoy host's configuration; `--rename` adopts your own decoy identities with the proofs intact; `--gaps` ranks the decoy classes not built; `--mine KIND:IDENTITY` writes the rule for decoys you planted yourself, proves it, and with `--export` says whether your logs hold its record and every touch in them |
|  | `build` · `convert` | KQL + SPL for rules and correlations, Defender XDR advanced hunting for process and registry rules, cards, views, coverage, scores, banner, chain outputs |
|  | `profiles` | Which telemetry profile fits an export, and which log sources each profile carries |
|  | `splunk` | The detections as a Splunk app: one scheduled alert per rule and per correlation (once per window), indexes, forwarder inputs, the alert export for evidence |
|  | `grow` | RASD-Agent's lane: where every ATT&CK technique stands (core, candidate, queued, declined, out of reach); `--run` drafts the next ones with the configured model and keeps what every gate accepts, with the proof computed; `--sync` reads a new ATT&CK release; `--check` proves every candidate again; `--guard` holds an unattended run to the lane's own files |
|  | `review` | The person's side of the lane: the board, a candidate's dossier with what it will never alert on, a verdict bound to the rule text (`--approve`, `--revise`, `--reject`), `--promote` for an approved text, `--withdraw` and `--rollback`, `--audit` for the chained trail |
| **All** | `ci` | The full pipeline, in order (the CI workflow adds ruff, mypy, script parse checks and the drift check) |

## A longer first session

Requires Python 3.10+ and PyYAML.

```bash
git clone https://github.com/engziyad/RASD.git && cd RASD
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
rasd status
rasd status --next
rasd ci
rasd chain
rasd correlate -v
rasd certify -v
rasd certify --equiv HEAD~1
rasd shadow
rasd nearmiss
rasd trace
rasd silence samples/silence/fleet.jsonl --assets samples/silence/assets.csv
rasd blindpath samples/silence/fleet.jsonl --assets samples/silence/assets.csv
rasd advise
rasd grow
rasd datasets fetch && rasd datasets run
rasd replay samples/replay/lab-day.jsonl --assets samples/replay/assets.csv --users samples/replay/users.csv --html report.html
```

On Windows, create the environment with `py -m venv .venv` and activate it with `.venv\Scripts\activate`. In order, the commands above:

| Command | What it shows |
|---|---|
| `pip install -e .` | installs the `rasd` command for this clone |
| `rasd status` · `--next` | where every detection stands and what to do next, from the record every build writes |
| `rasd ci` | the full pipeline CI runs, in order (CI adds code and script checks) |
| `rasd chain` | the 20-point attack-to-defense map per technique |
| `rasd correlate -v` | the correlation proofs, scenario by scenario and mutant by mutant |
| `rasd certify -v` | every rule as exact automata: the shortest event that fires it, the nearest that does not |
| `rasd certify --equiv HEAD~1` | proves an edit preserved what each rule catches, or shows the event that changed |
| `rasd shadow -v` | the shadow rules: the gap each closes, its proofs and the event it fires on |
| `rasd infer my-export.jsonl --assets assets.csv` | what each alert implies happened before it, and how each unseen step could pass |
| `rasd nearmiss` | traffic one field edit away from an alert; correlation headroom |
| `rasd trace` | can the evidence be erased, at what cost, and does a rule see the attempt |
| `rasd silence <fleet> --assets <assets>` | is each rule's quiet evidence: fired, attested or unattested, and every break in the record; with no export, on Windows, the same for this host from its own event logs (read only) |
| `rasd blindpath <fleet> --assets <assets>` | can an intruder cross from an origin to a target with no alert: every unseen step with its proof, and the fewest changes that end it; with no export, on Windows, the same walk on this host alone |
| `rasd advise` | the counsel: what to do next and why, per role; `--logs` reads your own export, `--explain` an alert |
| `rasd grow` | RASD-Agent's lane: where every ATT&CK technique stands and what is drafted next; `--run` drafts with the configured model and keeps what every gate accepts |
| `rasd datasets fetch && rasd datasets run` | about 730 MB of pinned public attack data (in-sample and held out) through every rule; EVTX files need `pip install -e .[datasets]` |
| `rasd replay ... --html report.html` | the replay report described below |

Three techniques take something of yours where the library's own would be, and none of them changes the library. Small examples of what each reads are in [`samples/own`](../samples/own); the export there is written by hand to go with them, and is not a recording:

| Yours | Command |
|---|---|
| A Sigma rule | `rasd shadow samples/own/schtasks_cmd.yml --export samples/own/run-export.jsonl --out my-shadows/` |
| Decoys you planted | `rasd deceive --mine samples/own/decoys.yml --export samples/own/run-export.jsonl --out my-decoys/` |
| A run you made | `rasd evidence --steps samples/own/run.yml --logs samples/own/run-export.jsonl --rules samples/own/schtasks_cmd.yml` |

What `--out` writes are Sigma rules with their queries, so one answer feeds the next: `--rules samples/own/schtasks_cmd.yml my-shadows/ my-decoys/` on the last line reads your rule, its shadows and your decoys' rules against the same run.

Without installing, every command also runs as `python rasd.py <command>` after `pip install -r requirements.txt`. Offline, or behind a package mirror without build isolation: `python -m pip install -e . --no-build-isolation` (it uses the setuptools already installed, which must be 77 or newer for the SPDX license field). For changes to the tools themselves, `pip install -r requirements-dev.txt` adds ruff (lint and security rules) and mypy, which CI and the pre-commit hooks run. Security linting is currently covered through Ruff S-rules. Bandit may be added later as an optional CI gate. On Debian, Ubuntu or Kali, `sudo apt install python3-venv` provides `venv`, and `sudo apt install python3-yaml` is enough for `python3 rasd.py ...`.

The last command writes the replay report: every rule and correlation run over a synthetic lab day, and the intrusion rebuilt as one storyline. Each step of the storyline leads to its alert; an alert opens to the event fields its rule read, and the filter narrows the list by host, account, technique or any field value.

<img src="assets/replay-report.png" alt="RASD replay report: the storyline on WS07 and its alerts, one opened to the fields its rule read" width="760">

Real evidence, on an isolated Windows lab VM that forwards to Splunk ([lab kit](../red/lab/README.md)):

First the readiness check (Sysmon live probe, audit policy, forwarder, connection), then the safe default run, which skips credential access (the LSASS dump) and the Security-log clear. The third command is the full validation attempt for every Windows detection, on a disposable VM, from a snapshot.

```powershell
.\red\lab\Test-LabReadiness.ps1 -Fix
.\red\lab\Invoke-RasdLabRun.ps1 -LabConfirmed
.\red\lab\Invoke-RasdLabRun.ps1 -LabConfirmed -IncludeCredentialAccess -IncludeSecurityLogClear -Spn <lab SPN> -SpnList <lab SPNs> -UserList <lab accounts>
```

A run produces one workstation zip; Kerberoasting and the password spray also need the DC's export (`dc-export.jsonl`) and the SIEM part needs the Splunk alert export (`siem-alerts.csv`), with `siem.json` beside it when `red/lab/splunk_lab.py` recorded which Splunk raised the alerts. `rasd evidence --run` reads the zip as it is: it refuses a zip that differs from the `.sha256` beside it, a file that differs from the run's manifest or is not in it, and an artifact that differs from the hash the runner recorded, then finds the results, the telemetry and the alert export by name and content:

```bash
rasd evidence --run lab-20261012-101500.zip dc-export.jsonl siem-alerts.csv
```

Linux and web runs use `python3 red/run_red.py` on the lab host, then `red/linux/export_sysmon_linux.py` or `red/web/export_access_log.py` turns the logs into the same JSONL ([operational validation](OPERATIONAL_VALIDATION.md)).

Logs from Elastic, Sentinel ASIM, Defender advanced hunting or Splunk CIM run through the same rules with a [telemetry profile](../profiles/README.md): `--profile auto`.

<sub>RASD · Continuous Detection Assurance Framework</sub>

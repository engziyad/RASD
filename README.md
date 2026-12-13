<div align="center">

# RASD: Continuous Detection Assurance Framework

<img src="docs/assets/banner.svg" alt="RASD - Continuous Detection Assurance Framework" width="760">

**RASD // Offensive Validation • Detection Logic • Operational Evidence**

*Attack simulated. Signals captured. Logic tested. Response ready.*

[![Detection CI](https://github.com/engziyad/RASD/actions/workflows/detection-ci.yml/badge.svg)](https://github.com/engziyad/RASD/actions/workflows/detection-ci.yml)
![Backends](https://img.shields.io/badge/backends-KQL%20%7C%20SPL-87af87)
![ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-d7af87)
![License](https://img.shields.io/badge/license-MIT-bcbcbc)

<!-- rasd:status:start -->
![detections: 30](https://img.shields.io/badge/detections-30-87afaf)
![verified: 22/30](https://img.shields.io/badge/verified-22%2F30-bcbcbc)
![partially verified: 1](https://img.shields.io/badge/partially%20verified-1-d7af87)
![unverified: 6](https://img.shields.io/badge/unverified-6-d7af87)
![blocked: 1](https://img.shields.io/badge/blocked-1-d7af87)
![failed: 0](https://img.shields.io/badge/failed-0-87af87)
![conflicts: 0](https://img.shields.io/badge/conflicts-0-87af87)

**Status:** 22 of 30 detections Verified: each fired on a real attack step in a lab and a live SIEM raised its alert; 1 Partially Verified, 6 Unverified, 1 Blocked, each with the reason and the next step ([status](status/README.md)).
<!-- rasd:status:end -->

</div>

## What RASD is

**When a detection is quiet, is that evidence that nothing happened?**

Most of the time a detection says nothing. Whether that quiet means *nothing happened* or *nothing was looking* is what a detection library has to answer, and most cannot. Quiet is evidence only while five links hold between the behaviour and the alert. RASD states each link, tries to break it, and records what survived.

<img src="docs/assets/chain.svg" alt="Five links between a behaviour and an alert: Seen, Delivered, Matched, Carried, Raised, and the route between detections" width="760">

Three laws run through every command ([the model](docs/MODEL.md)):

1. **Quiet is a claim.** The absence of an alert proves nothing until every link is known to hold.
2. **A model can refute, only a witness can verify.** Code checks can fail a detection. Only a real attack step on a live SIEM can verify one.
3. **No instrument counts until it has been seen to fail.** Every link is broken on purpose, and its guard must notice.

**RASD (Resilient Adversary Signal Detection)** keeps one record of every detection's state: its rule and the telemetry it needs, what the build proves about it, the attack step that fired it in a lab, the alert a live SIEM raised for it, and whatever is in the way of the rest. Each detection gets one verdict, the reason for it and the next action, and every stage names the file it rests on.

Code checks can fail a detection, never verify one. A thousand passing tests do not make up for a telemetry source that is missing or a SIEM that raised no alert: a detection is **Verified** only when its attack step fired in a lab and a live SIEM raised the alert.

## The five questions

<!-- rasd:questions:start -->
| | Question | Answer | Proof |
|:-:|---|---|---|
| 1 | **What can we detect?** | 30 detections (26 single-event rules, 4 correlations) across 22 ATT&CK techniques, each with its telemetry contract, triage and response | [open](detect/README.md) |
| 2 | **What proves it?** | 22 Verified: each fired on a real attack step in a lab and Splunk Enterprise 10.4.5 and Splunk Enterprise 10.6.2.5 raised its alert; 21 of them are recomputed from the raw run kept in the repository on every build, 1 are taken as written from a run whose raw files stayed with its lab. The code checks (30 of 30 pass) can fail a detection, never verify one | [open](purple/lab_runs/README.md) |
| 3 | **Is it still working?** | In production: unknown until RASD reads its SIEM's numbers (`rasd health --json`, then `rasd status --health`). In the lab: the health watchdogs ran quiet beside the hosts of 20 Verified detections | [open](docs/HEALTH.md) |
| 4 | **Where are the gaps, and why?** | 1 Blocked: 1 needs an opt-in step on a lab VM of your own; 6 Unverified; 1 Partially Verified; 16 alerted in the lab with no step asking for it; 1 with a documented miss on held-out public data | [open](status/README.md#gaps-and-why) |
| 5 | **What should be fixed now?** | Run the lab: the `lab-run.yml` workflow (hosted runners, a live Splunk when its terms are accepted), or `red/lab/Invoke-RasdLabRun.ps1 -LabConfirmed` on a lab of your own, then `rasd evidence --run`. It moves 6 detections on, 3 of them critical | [open](status/README.md#next) |

<sub>Answered by `rasd status` from the record every build writes: [status/status.json](status/status.json)</sub>
<!-- rasd:questions:end -->

## Three layers

<img src="docs/assets/architecture.svg" alt="RASD's three layers: the Foundation, the Assurance layer and the Decision layer" width="760">

| | Layer | What it holds | Where |
|:-:|---|---|---|
| 1 | **Foundation** states the claim | What a detection is made of: the Sigma rule, its telemetry contract, the offensive step that reaches it, its triage, response and DFIR playbook, and the decoys it reads | [detect/](detect/) · [red/](red/) · [dfir/](dfir/) · [deceive/](deceive/) · [intel/](intel/) |
| 2 | **Assurance** tries to break it | Everything that tests it. In code: tests, mutations, the evasion fuzzer, query parity, exact automata. In a lab: public attack data, lab runs kept with their raw files, a live SIEM's alerts, the health watchdogs, the evidence | [proofs](docs/PROOFS.md) · [public data](docs/PUBLIC_DATA_VALIDATION.md) · [lab runs](purple/lab_runs/README.md) · [health](docs/HEALTH.md) |
| 3 | **Decision** acts on what survived | One record per detection: its verdict, what proves it, the reason for every gap, the next action, and any contradiction between components | [status](status/README.md) · `rasd status` |

## Quick start

Requires Python 3.10+ and PyYAML. On Windows, create the environment with `py -m venv .venv` and activate it with `.venv\Scripts\activate`. On Debian and Ubuntu, `python3 -m venv` needs the `python3-venv` package first (`sudo apt install python3-venv`).

```bash
git clone https://github.com/engziyad/RASD.git && cd RASD
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
rasd status
rasd model
```

`rasd` on its own prints eight questions and the command that answers each; `rasd help all` lists every command by layer ([reference](docs/COMMANDS.md)).

RASD is used in three ways, and they give the same verdicts:

| You want | Run | What you get |
|---|---|---|
| One answer | one technique, with the one file it takes ([the eight](docs/TECHNIQUES.md)) | That technique's result, and the step it points to |
| Several answers at once, or all of them | `rasd scan EXPORT`, with `--only` or `--skip` to choose | The chosen techniques once, each taking what the one before it found, and one decision per detection; nothing left running |
| A standing watch | `rasd health` every hour, `rasd canary`, `rasd liveness` ([pilot](docs/PILOT.md)) | Each detection fed, alive and proven, hour by hour |

The library's own state is read with these:

| Command | What it answers |
|---|---|
| `rasd ci` | Fail it in code: samples, evasions, exact automata, the SPL and KQL held to the tested rule |
| `rasd evidence` | Verify it: a lab run on a live SIEM, read back as fired or missed for each detection ([lab runs](purple/lab_runs/README.md)) |
| `rasd datasets fetch && rasd datasets run` | Attacks RASD did not write: public recordings pinned by commit and SHA-256, with a held-out set labelled before its first replay ([result](docs/PUBLIC_DATA_VALIDATION.md), [run on a second machine](datasets/README.md#run-on-a-second-machine)) |
| `rasd status` | Decide: one record per detection, its verdict, what proves it, the gap and the next action (`--gaps`, `--next`, `--detection <id>`) |
| `rasd advise` | The next move, computed from what the repository proves |
| `rasd model` | The five links, the commands on each, and every detection's weakest link (`--detection <id>`, `--where <command>`) |
| `rasd reproduce` | Do not take the public results on trust: rebuild them on your own machine and compare one fingerprint ([how](docs/REPRODUCE.md)) |

## Bringing it into an organisation

A lab witness travels with this repository: the rule matched its attack step, the query carried the rule, a live SIEM raised the alert. Two links do not travel. Whether a behaviour is **Seen** on your hosts and whether its record is **Delivered** to your SIEM can only be read from your own telemetry. One command reads an export of it and gives every detection a decision:

```bash
rasd adopt my-export.jsonl --profile auto --out adoption.md
```

| Decision | Meaning |
|---|---|
| **deploy** | the record is there, the chain is witnessed, and the export raised no alert |
| **deploy silent** | record results only: it alerted in the export, or a link of its chain is not witnessed yet |
| **prove first** | its log arrives, but nothing of the kind the rule reads happened in the export: its silence proves nothing yet |
| **fix first** | the source is there, but a field the rule reads is missing or cut short |
| **hold** | the source the rule reads is not in the export |

What already exists in this field, and what RASD does and does not add to it, is set out in [Where RASD stands](docs/POSITIONING.md). The export is read in place and nothing leaves the machine. The staged plan, the roles and the answers a security review asks for are in [Enterprise adoption](docs/ENTERPRISE_ADOPTION.md); how to report a flaw is in [SECURITY](SECURITY.md).

## Four doors

| | Door | Behind it |
|:-:|---|---|
| 1 | **[The model](docs/MODEL.md)** | The question, the three laws, the five links, every command's place and every detection's chain |
| 2 | **[Status](status/README.md)** | Every detection's verdict, its gaps and why, the next actions, and the conflicts checked |
| 3 | **[Evidence](purple/lab_runs/README.md)** | The lab runs kept with their raw files, and the [plan](docs/EVIDENCE_PLAN.md) for every detection still waiting |
| 4 | **[Documentation](docs/README.md)** | The [overview](docs/RASD_OVERVIEW.md), then every page, module and command, by layer |

## Scope and safety

Offensive tests run only with an explicit lab confirmation, on disposable machines you own or on a hosted runner that exists for one run ([lab workflow](.github/workflows/lab-run.yml)), and a [lab guard](red/lab/README.md#lab-guard) checks the machine itself: a test refuses to run on any host its owner has not marked as a lab, so a script started by mistake on a work machine stops before it does anything. Credential access and Security-log clearing are opt-in and never run on a machine that is not yours, every artifact carries a run marker so cleanup can only touch what the test created, web tests refuse public targets, connect only to the address they checked and never follow a redirect, and the password-spray simulation cannot succeed by design and skips any account one more failure could lock. The lab Sysmon configuration is intentionally verbose for validation: do not deploy `red/lab/sysmon-rasd.xml` to production. Samples and replay data are synthetic; `purple/lab_runs` holds the raw files of lab runs made on machines that existed for the run; `datasets/extracts` holds reduced events from public attack datasets under their own licenses ([notice](datasets/NOTICE.md)); no production logs belong in this repository.

## License

[MIT](LICENSE)

<p align="center"><sub>By: @ZiyadSOC</sub></p>

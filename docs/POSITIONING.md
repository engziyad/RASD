# Where RASD stands

No part of RASD is the first of its kind. Attack simulation, dataset replay, coverage maps, rule testing in CI and SIEM health checks all exist, some of them in mature commercial products. This page says what exists, what RASD shares with it, what RASD adds, and what the others do that RASD does not. It was written from the tools' own public pages and papers, read in December 2026; where a product has moved on, the product's page is right and this one is out of date.

## What exists

| Kind | Examples | What they do, by their own account |
|---|---|---|
| Breach and attack simulation | [Picus](https://www.picussecurity.com/platform/detection-rule-validation), [AttackIQ](https://www.attackiq.com/), [SafeBreach](https://www.safebreach.com/detection-validation-with-safebreach/), [Cymulate](https://cymulate.com/blog/ai-powered-siem-optimization/) | Run simulated attacks against an organisation's live controls from agents, report what was prevented and detected, and map the result to ATT&CK. Picus's Detection Rule Validation scores each SIEM rule on its log source, its alerting and its performance and flags broken or unavailable log sources. Cymulate maps existing SIEM rules to attack scenarios |
| Attack step libraries | [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), [MITRE Caldera](https://caldera.mitre.org/) | Atomic Red Team is a library of small tests, each mapped to an ATT&CK technique. Caldera automates chains of adversary behaviour through agents |
| Exercise tracking | [VECTR](https://docs.vectr.io) | Records red and blue test activity and measures detection and prevention outcomes over time |
| Coverage administration | [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) | Scores data source quality, visibility and detection coverage in YAML files and draws them as ATT&CK Navigator layers |
| Detection testing in CI | Splunk's [Attack Range, attack_data and contentctl](https://www.splunk.com/en_us/blog/security/ci-cd-detection-engineering-dockerizing-for-scale-part-4.html) | Build a lab, simulate attacks, capture the data once and replay it against every detection in CI |
| SIEM readiness and health | Elastic's [SIEM Readiness](https://www.elastic.co/blog/siem-readiness), silent-source monitoring and canary detections as described by [SOC Prime](https://socprime.com/blog/detection-validation-and-decay/) and others | Check enabled rules against the data they depend on; watch for sources that stop sending and rules that stop firing |
| Research on rule evasion | Uetz et al., [You Cannot Escape Me](https://arxiv.org/abs/2311.10197) (USENIX Security 2024); [formal verification of detection rules with CADP](https://arxiv.org/abs/2509.13035) | The first analysed 292 Sigma process-creation rules for evasions and found a large share evadable, then proposed a learned detector for evasions. The second checks rules in its own detection language against formal threat models |

## What RASD shares with them

- It runs attack steps in a lab and records what fired, as the simulation tools and Attack Range do. Its step library is small: it covers its own two dozen detections, not ATT&CK.
- It replays public attack recordings through its rules, as contentctl does with attack_data. RASD uses some of the same public data.
- It watches whether each detection's telemetry still arrives, as rule validation and readiness features do.
- It maps coverage to ATT&CK, as nearly everything does.

## What RASD adds

Each of these was looked for in the tools above and not found there. That is a statement about what was read, not a proof that nobody does it.

1. **One question, graded per link.** RASD asks of every detection whether its quiet is evidence, and answers with a grade on each of five links (Seen, Delivered, Matched, Carried, Raised) and the weakest one ([the model](MODEL.md)). The tools above report outcomes of tests. They do not, in what was read, separate what a lab witness proves for everyone from what only the place a detection runs can witness.
2. **A model can refute, only a witness can verify.** A code check never lifts a detection to Verified here. The distinction is enforced in the status record and in the model's grades, not left to the reader.
3. **Rule logic as exact automata.** `rasd certify` compiles each rule to automata over every character, produces the shortest event that slips past, and writes a certificate a small independent verifier checks. The closest prior work found is the research above: the USENIX study found evasions by analysis and learning, and the CADP work verifies a different rule language against threat models. Neither is a tool that certifies a Sigma library on every build.
4. **The translation is tested against the live SIEM.** The same corpus is judged by RASD's engine and by a live Splunk, a live Log Analytics workspace and a live Elasticsearch, verdict by verdict, with controls that must diverge ([LIVEDIFF](LIVEDIFF.md)). Converters are common. A published differential between the rule that was tested and the query that runs was not found.
5. **Every instrument is shown failing.** Each link carries a control: the link is broken on purpose and its guard must notice. `rasd model --check` fails the build when a link has none.
6. **Evidence that can be recomputed.** Lab runs are kept raw, recomputed on every build, bound to the rule and the environment they ran in, hash-chained and signed ([attestations](../purple/attestations)). Anyone can rebuild the public results and compare a fingerprint ([REPRODUCE](REPRODUCE.md)).
7. **It is a repository.** No agent, no service, no account. Every command reads files on the machine it runs on.

## What they do that RASD does not

- **Breadth.** Commercial simulation platforms ship thousands of scenarios and add new threats within days. RASD has two dozen detections and the steps that reach them.
- **Prevention.** They test firewalls, EDR, email and web gateways. RASD is about detection only.
- **Scale and safety in production.** They run from managed agents across an estate, on a schedule, with guardrails. RASD's attack steps refuse to run outside a lab, and on production it reads exports.
- **Fixes for your product.** Picus ships vendor-specific rules and signatures for each gap. RASD's rules are Sigma, converted to SPL, KQL and ES|QL.
- **Integrations and support.** They integrate with many SIEM and EDR products and come with people to call. RASD has been run against Splunk Enterprise, a Log Analytics workspace and Elasticsearch, in one author's lab.
- **Team workflow.** VECTR tracks campaigns, owners and trends across exercises. RASD keeps a record per detection, not per exercise.

An organisation that needs to know whether its controls stop this month's ransomware across five thousand hosts needs a simulation platform. RASD's question is narrower and sits underneath: for the detections you rely on, how far can their quiet be trusted, and what proves it.

## How they fit together

RASD does not replace the tools above and can take their output. An Atomic Red Team or Caldera run in a lab is an attack step: its telemetry export and the SIEM's alert export go to `rasd evidence --run` like any other run. A DeTT&CT data source file and `rasd doctor` answer the same question from two sides, one declared and one measured. A simulation platform's "not detected" is the start of a RASD record: which of the five links broke.

## What has not been shown

- RASD has not run in a production environment. Its Delivered link has been watched in a lab only.
- One person built it and ran it. A second party reproducing the public results is asked for in [REPRODUCE](REPRODUCE.md); a second party running the lab is still to come.
- "Not found in what was read" is the strength of every claim in the section above. If a tool does one of those things, an issue saying so is welcome and this page will change.

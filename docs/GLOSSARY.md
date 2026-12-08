# Glossary

<!-- written by `rasd terms --write` from tools/terms.yml; edit that file, not this page -->

One word for one thing. Every state RASD gives a detection is defined here once, and `rasd terms --check` fails the build when the code uses a state this page does not define.

## Verdicts

One per detection, given by `rasd status`. A verdict is computed, never declared.

| Term | Meaning |
|---|---|
| **Verified** | Its attack step fired the rule in a lab and a live SIEM raised the alert, and that evidence is still inside its window. |
| **Partially Verified** | It fired on its attack step in a lab, but the SIEM alert or the verified cleanup is missing. |
| **Unverified** | Its code checks pass and nothing is in the way, but no lab run has fired it yet. |
| **Blocked** | The lab could not run its attack step, for a reason the run recorded, or no step reaches it. |
| **Failed** | A check that guards it failed. Code checks can fail a detection, never verify one. |
| **Stale** | It was Verified, and its evidence is now older than the window. |
| **Degraded** | It was proven in a lab, and health now says its events are not arriving as they should where it runs. |
| **Unknown** | Its Foundation is incomplete (no tests, or no telemetry contract), so there is nothing to judge. |

## Grades

One per link of a detection's chain, given by `rasd model`. A chain is as strong as its weakest link.

| Term | Meaning |
|---|---|
| **broken** | A check that guards the link failed. |
| **open** | Nothing has tested the link yet. |
| **claimed** | Stated in a file, tested by nothing. |
| **modelled** | Survived every attempt to break it in code, against RASD's own model. |
| **witnessed** | Watched holding on a live system in a lab. |
| **standing** | Watched holding where the detection runs, and still within its window. |

## Links

The five things that must hold between a behaviour and an alert for quiet to be evidence.

| Term | Meaning |
|---|---|
| **Seen** | The behaviour leaves a record on the host. |
| **Delivered** | The record reaches the SIEM whole and in time. |
| **Matched** | The rule matches the record, however the intruder writes the command. |
| **Carried** | The query the SIEM runs is the rule that was tested. |
| **Raised** | The live SIEM raises the alert on the real attack step. |

## Maturity levels

How complete a detection's package is, given by `rasd chain`. Each level includes the ones before it.

| Term | Meaning |
|---|---|
| **draft** | A rule exists. |
| **tested** | At least four true-positive and four true-negative samples, all passing. |
| **hardened** | Mutations, rule proofs and the evasion fuzzer pass, and a tuning guide exists. |
| **siem-ready** | Triage, response, SPL and KQL exist, and the queries match the rule. |
| **verified** | Lab evidence exists and a live SIEM raised the alert. The same fact the Verified verdict rests on. |
| **reference** | Verified, with its offensive test, playbook, threat mapping and scenario, and full engineering and operational scores. |

## Telemetry readiness

One per detection, given by `rasd doctor` from a sample of your own logs.

| Term | Meaning |
|---|---|
| **READY** | The source is in the sample and every field the rule reads arrives filled. |
| **DEGRADED** | The source is there, and a field the rule reads is missing in part, renamed or cut short. |
| **QUIET** | The log arrives, and the sample holds no record of the kind the rule reads. Nothing of the kind happened, or the sensor does not record it. Listening cannot tell which. |
| **BLIND** | The source is not in the sample, a field the rule cannot work without is missing, or a record every live host writes is absent. |

## Adoption decisions

One per detection, given by `rasd adopt` from an export of your own telemetry.

| Term | Meaning |
|---|---|
| **deploy** | The record is there, the chain is witnessed, and the export raised no alert. |
| **deploy silent** | Record results only. It alerted in the export, or a link of its chain is not witnessed yet. |
| **prove first** | Its log arrives and nothing of the kind the rule reads happened in the export. Make it happen once and see the record. |
| **fix first** | The source is there, but a field the rule reads is missing or cut short, or health reads it as blind or degraded. |
| **hold** | The source the rule reads is not in the export. |

## Words used in one sense only

Ordinary words that RASD keeps to one meaning.

| Term | Meaning |
|---|---|
| **witness** | A live system watched doing the thing. Never a code check. |
| **control** | A link broken on purpose to show that its guard can fail. |
| **lab** | Machines that exist for testing and that their owner marked as a lab. Never production. |
| **pilot** | A lab kept running under ordinary activity so health can be read over days. Still a lab, not production. |
| **quiet** | A detection raising no alert. Evidence of nothing until every link is known to hold. |
| **validation** | The general activity of testing detections. Never the name of a state. A detection is Verified or it is not. |

## Retired words

These are not used for a detection's state anywhere in the repository, except in files kept exactly as they were written because their bytes are evidence.

| Retired | Write | Why |
|---|---|---|
| Validated | Verified | one state, one word. A detection whose attack step fired in a lab and whose alert a live SIEM raised is Verified. |

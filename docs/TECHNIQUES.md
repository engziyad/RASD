# The eight techniques

<!-- written by `rasd techniques --write` from tools/techniques.yml; edit that file, not this page -->

Each technique answers one question and can be run by itself. Bring the one file it takes and read the one answer it gives; its last line names the step that answer leads to. The library's own pipeline (`rasd ci`) runs the same code.

| Question | Command | Takes |
|---|---|---|
| Can this rule be walked around? | `rasd certify RULE.yml` | One Sigma rule file, yours or the library's |
| What closes a gap a rule is proven to have? | `rasd shadow --filter ID -v` | A detection of the library whose behaviour spec lists a gap, or a Sigma rule of your own |
| Where can an intruder walk with no alert? | `rasd blindpath EXPORT --assets assets.csv` | An export of your logs, and the hosts' roles if you have them |
| What catches whoever walks where the rules are blind? | `rasd deceive` | Nothing to read the catalogue; the names of your own decoys to get their rules |
| Did the alert fire when the attack really ran? | `rasd evidence --run RUN.zip` | The files of a lab run, the step results, the host's export and the alerts the SIEM raised |
| Is every detection still fed today? | `rasd health TODAY --baseline EARLIER` | Today's export and an earlier one to compare it with |
| Is this quiet evidence, or a sensor that was not recording? | `rasd silence EXPORT` | An export of your logs; on Windows, nothing, and it reads the host's own logs |
| An alert fired. What came before it, and what passed unseen? | `rasd infer EXPORT` | An export of your logs that holds the alert's hours |

## RASD-Certify

**Can this rule be walked around?**

`rasd certify RULE.yml`

- **Takes:** one Sigma rule file, yours or the library's.
- **Gives:** The shortest event that fires the rule, the nearest event that leaves it quiet, every spelling of a realistic firing event that Windows treats as the same action and the rule no longer catches, and what in the file RASD cannot read.
- **Try it:** `rasd certify detect/detections/T1059.001_powershell_encoded_command/rule.yml`, from the clone, on the files it ships with.
- **Alone:** reads one file and needs nothing else of the library.
- **Then:** `rasd shadow --filter ID -v`: What closes a gap a rule is proven to have?

## RASD-Shadow

**What closes a gap a rule is proven to have?**

`rasd shadow --filter ID -v`

- **Takes:** a detection of the library whose behaviour spec lists a gap, or a Sigma rule of your own.
- **Gives:** A second rule that fires only where the first is blind, with the proofs that it closes the gap, never repeats the first rule's alert and stays quiet on its exclusions.
- **Try it:** `rasd shadow --filter T1059.001 -v`, from the clone, on the files it ships with.
- **Alone:** a Sigma rule of your own gets its shadows with `rasd shadow RULE.yml`: the spellings that slip past it, a second rule for each tolerance that closes one, proven apart from yours, and replayed on your logs with --export.
- **Then:** `rasd blindpath EXPORT --assets assets.csv`: Where can an intruder walk with no alert?

## RASD-Blindpath

**Where can an intruder walk with no alert?**

`rasd blindpath EXPORT --assets assets.csv`

- **Takes:** an export of your logs, and the hosts' roles if you have them.
- **Gives:** Every route from an origin to a target that can be walked unseen, each unseen step proven by a replayed event or by a sensor the export does not hold, and the fewest changes that end it.
- **Try it:** `rasd blindpath samples/replay/lab-day.jsonl --assets samples/replay/assets.csv`, from the clone, on the files it ships with.
- **Alone:** reads the export and the library's rules; the roles file only sharpens the origins and targets, and `--rules PATH` walks with your own rules beside the library's.
- **Then:** `rasd deceive`: What catches whoever walks where the rules are blind?

## RASD-Deceive

**What catches whoever walks where the rules are blind?**

`rasd deceive`

- **Takes:** nothing to read the catalogue; the names of your own decoys to get their rules.
- **Gives:** The decoys the library plants, each with the rule that reads it, the test that proves the rule and the script that creates it, and the decoy classes not built yet.
- **Try it:** `rasd deceive`, from the clone, on the files it ships with.
- **Alone:** decoys you planted under your own names get their rules with `rasd deceive --mine KIND:IDENTITY`: the library's rule for each kind with your identities, proven on its tests, and with --export what your logs say of each.
- **Then:** `rasd evidence --run RUN.zip`: Did the alert fire when the attack really ran?

## RASD-Evidence

**Did the alert fire when the attack really ran?**

`rasd evidence --run RUN.zip`

- **Takes:** the files of a lab run, the step results, the host's export and the alerts the SIEM raised.
- **Gives:** For every step that ran, the detection that fired or missed, bound to that run by host, time window and marker, and the evidence file written only when the rule really fired.
- **Try it:** `rasd evidence --check`, from the clone, on the files it ships with.
- **Alone:** a run of your own, with your own steps and rules, is read with `rasd evidence --steps RUN.yml --logs EXPORT`; the library's own kept runs are checked with `rasd evidence --check`.
- **Then:** `rasd health TODAY --baseline EARLIER`: Is every detection still fed today?

## RASD-Health

**Is every detection still fed today?**

`rasd health TODAY --baseline EARLIER`

- **Takes:** today's export and an earlier one to compare it with.
- **Gives:** A verdict for each detection, healthy, degraded, blind or nothing to compare, and each break named once with the detections it takes with it.
- **Try it:** `rasd health --sample`, from the clone, on the files it ships with.
- **Alone:** two exports are enough; kept running, the same watch is scheduled inside the SIEM with `rasd health --write`.
- **Then:** `rasd silence EXPORT`: Is this quiet evidence, or a sensor that was not recording?

## RASD-Silence

**Is this quiet evidence, or a sensor that was not recording?**

`rasd silence EXPORT`

- **Takes:** an export of your logs; on Windows, nothing, and it reads the host's own logs.
- **Gives:** For every detection on every host, fired, attested or unattested, the share of the watched time the quiet is evidence for, and every break in the record with its time.
- **Try it:** `rasd silence samples/silence/fleet.jsonl --assets samples/silence/assets.csv`, from the clone, on the files it ships with.
- **Alone:** reads the export and nothing else; `--rules PATH` judges the quiet of your own rules beside the library's.
- **Then:** `rasd infer EXPORT`: An alert fired. What came before it, and what passed unseen?

## RASD-Infer

**An alert fired. What came before it, and what passed unseen?**

`rasd infer EXPORT`

- **Takes:** an export of your logs that holds the alert's hours.
- **Gives:** For each alert, the steps the route puts before it, and for each step that raised nothing, what is proven there, a break in the record, a dark sensor, a way past the rules, or no way known.
- **Try it:** `rasd infer samples/replay/lab-day.jsonl --assets samples/replay/assets.csv`, from the clone, on the files it ships with.
- **Alone:** reads the export and the library's route; `--rules PATH` reads the alerts of your own rules with the library's.
- **Then:** `rasd certify RULE.yml`: Can this rule be walked around?

## All of them once

`rasd scan EXPORT`

The techniques you choose with `--only` or `--skip`, or all of them, run once on one export in the order each feeds the next: certify, shadow, health, evidence, silence, blindpath, deceive, infer. A technique chosen with the one it takes from is handed that answer and does not work it out again. The report ends with one decision for every detection, deploy, deploy silent, prove first, fix first or hold: the most cautious one a chosen technique gives, with the technique that gave it and the ones it does not rest on. `--rules` gives certify your own Sigma rules and `--baseline` gives health an earlier export. Nothing is left running.

## Kept running

Kept running, the watch is `rasd health` every hour against a baseline, `rasd canary` for each source and `rasd liveness` for each deployed search (docs/PILOT.md).

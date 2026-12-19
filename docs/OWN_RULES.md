# Your own rules

Most of what RASD says is about its own library. A team that arrives with Sigma rules of its own can put them through the same questions. This page says what RASD reads of a rule from outside the library, and what each technique answers for it. Small examples are in [`samples/own`](../samples/own).

## What is read

A rule is read when three things hold:

- it matches one record at a time (a rule that counts or correlates records is not read from outside the library);
- the engine takes every modifier it uses ([Sigma support](SIGMA_SUPPORT.md));
- the engine can route a record to its log source: Windows process creation, process access and registry value set, the Security and System logs, Linux process creation, a web server's log, a decoy host's log.

Any other rule is listed as not read, with the reason. No verdict is made up for it.

A rule is called by the name of its file. If that name is a detection of the library, the folder is added in front.

## The contract a rule states by how it is written

A detection of the library has a contract beside it that names the fields it cannot work without. A rule from outside has none, so the contract is read out of the rule, field by field:

| Kind | What it means | Without the field |
|---|---|---|
| needed | every way of firing the rule reads it | the rule is blind |
| branch | only some ways of firing read it | those ways are blind, the others still work |
| exclusion | only an exclusion reads it | the exclusion never applies, and the rule alerts on what it was written to leave out |

For `all of selection_* and not 1 of filter_*`, where one selection reads `Image` or `OriginalFileName`, another reads `CommandLine` and a filter reads `ParentImage`: `CommandLine` is needed, `Image` and `OriginalFileName` are branches, `ParentImage` is an exclusion.

## What each technique answers

| Command | For a rule of yours |
|---|---|
| `rasd certify RULE.yml` | the spellings of a realistic firing event that slip past it ([CERTIFY](CERTIFY.md)) |
| `rasd shadow RULE.yml` | a second rule for each spelling that slips, proven never to fire with the first ([SHADOWS](SHADOWS.md)) |
| `rasd doctor EXPORT --rules PATH` | READY, DEGRADED, QUIET or BLIND on your export, from the fields the rule reads. A needed field that is missing makes it BLIND; a branch or an exclusion field that no record carries makes it DEGRADED, with what is lost and the mapping to add when the field is there under another name |
| `rasd replay EXPORT --rules PATH` | its alerts, its volume and its place in the storylines, beside the library's |
| `rasd adopt EXPORT --rules PATH` | one of the five decisions. No lab of the library has run the rule, so `deploy` is given only when it was seen to fire on a record made for it: a canary's record in the export, or a step of a run of your own given with `--witnessed RUN.json` (the JSON of `rasd evidence --steps`). The run's own records are not counted as alerts to read |
| `rasd health TODAY --baseline EARLIER --rules PATH` | healthy, degraded, blind or nothing to compare, from the log source, the event ids and the fields the rule reads, beside the library's ([HEALTH](HEALTH.md)). An earlier export given as the baseline is measured for your rule too; a saved baseline counted only the fields of the rules it was saved with, and says so for a field of yours it did not count. The SIEM's record of scheduled runs is not read for it |
| `rasd silence EXPORT --rules PATH` | fired, attested or unattested on each host. The rule is judged by the record it reads, the way the library's rule on that record is; a record the library reads nowhere is judged on its own records alone |
| `rasd blindpath EXPORT --rules PATH` | the rule is replayed on every way around the library. It watches a behaviour of the route when it fires on the act itself, a true positive of the library's rule for it; a technique tag alone places no rule. A way it catches no longer proves a step unseen where its sensor records. The answer says what changes against the library alone |
| `rasd infer EXPORT --rules PATH` | its alerts are read with the library's: one on a behaviour of the route implies the steps before it |
| `rasd scan EXPORT --rules PATH` | all of the above in one run, the shadows of each rule replayed on the export, and one decision for each rule: the most cautious a chosen technique gives. `--witnessed FILE` hands a run of your own to `evidence`, as `rasd adopt --witnessed` takes it |
| `rasd evidence --steps RUN.yml --logs EXPORT --rules PATH` | whether it fired on the steps of a run of your own ([samples](../samples/own)) |

`PATH` is a rule file or a folder of them, and several can be given.

## Read once in the lab

[`purple/own_runs/azure-20261210-own-run`](../purple/own_runs/azure-20261210-own-run/) keeps two steps run by hand on a lab host while the pilot ran, the records as the lab's SIEM held them, three rules given as one's own and a web path given as a decoy of one's own.

- Two of the rules did not fire on their step. `rasd evidence --steps` said why for each: Sysmon had written each percent sign of the command line twice, and the export held the parent command line with XML entities. `rasd adopt` left both at `fix first` with that reason.
- The third fired on its step. Without the run, `rasd adopt` gave it `deploy silent`, one alert to read; given the run with `--witnessed`, it gave `deploy`, and counted that alert as the run's own.
- `rasd scan --mine` read the web path as a decoy. With a canary's request alone its rule left with `deploy`; after one request without a canary marker the scan named the touch, its time and the address it came from, and the rule left with `deploy silent`.

The scan did not take a run of one's own when these were read; `--witnessed` on the scan came after, and reads the kept records in the tests.

## What this does not say

- `rasd health --write` generates the watchdogs for the library's rules alone: nothing schedules the watch of a rule of yours inside the SIEM.
- The scan replays the shadows of your rules without keeping them. `rasd shadow RULE.yml --out DIR` writes them as rules and queries.
- Decoys of your own have their own entry, `rasd deceive --mine`, and the scan takes them with `--mine`: the rule of each kind is then read as a rule of yours ([DECEPTION](DECEPTION.md)).
- A rule of yours has no behaviour spec. An attested quiet covers what the rule matches as it is written, and nothing here proves it over every spelling.
- A rule that fires on no act and no way of the route is listed as not on the route. Blindpath does not add a behaviour to the route for it.
- Everything is the engine's answer on the export you gave. Whether your SIEM runs the rule the same way is the question of [live pipeline checks](LIVE_PIPELINE_CHECKS.md).

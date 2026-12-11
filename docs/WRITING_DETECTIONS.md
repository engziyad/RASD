# Writing Detections

## Quality bar

A detection is merged only when **all** of the following are true:

- [ ] It targets a **behaviour**, not a single tool name, hash or IP.
- [ ] It has at least one `true_positive` sample modelled on its red test's emulation (synthetic until a lab run records the real event).
- [ ] It has `true_negative` samples representing the **closest benign activity** you can find, not unrelated events.
- [ ] Every filter is justified by a true-negative test case (CI enforces this).
- [ ] It has a complete `contract.yml`: required events and fields, telemetry risks, 2+ blind spots, coverage depth with a reason, triage and response.
- [ ] Techniques with known evasion tricks ship `tests/mutations.yml`.
- [ ] It has a `tuning.yml`: every filter in the rule recorded as an applied tuning, proposals measured with `rasd tune`.
- [ ] `rasd prove` kills every rule mutant (or the survivor is accepted as equivalent with a written reason).
- [ ] `rasd parity` shows zero divergences for KQL and SPL.
- [ ] A red test in `red/` produces its telemetry, and that test's sample event is one of the rule's true positives.
- [ ] Its README documents logic, **evasion gaps** and tuning.
- [ ] `rasd ci` passes and generated files are committed.

## Correlation detections

When the attack is only visible in aggregate - many accounts, many service tickets, many hosts - write a Sigma correlation in `detect/correlations/<Technique>_<name>/` instead ([format, semantics and proofs](CORRELATIONS.md)):

- [ ] The **base rule** (`base.yml`, with a `name:`) keeps exactly the events worth counting, with filters and tests like any rule; `correlation.generate` is `false`.
- [ ] **Scenarios** cover the threshold exactly, one below it, many sources each below it, one value repeated (for `value_count`), a slow burst inside one window, and every normalisation the group-by relies on.
- [ ] `rasd correlate` kills every **parameter mutant** with a verdict flip, shows zero **aggregation parity** divergences, and the README states the **burst guarantee**.
- [ ] Known limits of tumbling windows are pinned as `known_limit` scenarios, not hidden.

## Deception detections

A rule that reads a decoy - an account, a file, a service principal name or a host nobody legitimate touches - is an ordinary detection with one more source of truth, the inventory [`deceive/decoys.yml`](../deceive/decoys.yml) ([design](DECEPTION.md)):

- [ ] The decoy is **in the inventory first**: identity, what it looks like, its lure, the telemetry it produces, the detection, the red test, and what the lure leads to (`credentials_for`).
- [ ] The rule names the identity **exactly as the inventory writes it** (an account as `name` and `name@*`, a file by its path under `endswith`, a host by its `node_id`), with no outcome or source filter that an intruder could sit behind; the only filters are documented tunings proven by true negatives (the authorised scanner, the backup machine account).
- [ ] One **true positive carries each identity**, and one of them is the red test's `red: ... emulation` case; the behaviour spec proves the rule fires on every way of touching the decoy and stays quiet on everything else.
- [ ] The **red test touches the decoy** as an attacker would and refuses to run against anything the inventory does not describe (it checks the lure before trying a password).
- [ ] The lure holds **nothing real**: wrong passwords, random real ones kept nowhere, no group memberships.
- [ ] `rasd deceive --check` passes, and `rasd deceive --rename` still works on the new identity (no wildcard characters, unique in the repository).

## Conventions

| Item | Convention |
|---|---|
| Folder | `<TechniqueID>_<snake_case_name>`, e.g. `T1003.001_lsass_memory_access` |
| Rule ID | Random UUIDv4, never reused |
| Tags | Tactic tags plus at least one `attack.tXXXX` tag matching the folder |
| Status | `experimental` → `test` (passes CI) → `stable` (in production 30+ days with acceptable FP rate) |
| Selections | `selection_*` for what to match, `filter_*` for exclusions, `susp_*` for alternative indicators combined with `1 of susp_*` |
| Paths | Match with `endswith '\binary.exe'`, never `contains 'binary'` |

## Writing good tests

Each line in a `.jsonl` file is one event. Use field names as they appear in Sysmon / Windows logs, and add a `_case` field describing what the sample represents. It appears in the test report.

```json
{"_case": "renamed binary caught via OriginalFileName", "EventID": 1, "Image": "C:\\Users\\Public\\svc.exe", "OriginalFileName": "PowerShell.EXE", "CommandLine": "svc.exe -EncodedCommand VwBy..."}
```

The most valuable true-negative cases are the ones that **almost** match:

- the same binary doing something legitimate,
- the same command-line flag in a different program,
- the known management agent that uses the same technique.

## Writing the contract

The contract is what other teams read, so write it for them:

- **required_fields**: every field the rule matches on. CI fails if the rule uses one you did not declare.
- **telemetry_risk**: what breaks the rule if missing or truncated, rated low to critical.
- **blind_spots**: concrete procedures the rule cannot see. These become the purple-team backlog.
- **coverage_depth**: `minimal` for one narrow procedure, `partial` when only some procedures are covered, `medium` for the common procedures with documented gaps, `high` when the outcome is caught in the telemetry the rule reads whichever procedure produced it. Always give the reason.
- **triage / response**: short, imperative, ordered. Evidence before containment.

- **risk_model**: a base score and the conditions that raise or lower it, taken from [`detect/risk_conditions.yml`](../detect/risk_conditions.yml). `auto` conditions are resolved by `rasd replay`; `analyst` conditions become questions on the triage card.
- **response**: `l1_action`, `l2_action` and `ir_action` say who does what; then evidence before containment.
- **maturity**: never higher than what `rasd chain` computes (CI enforces it).

After editing a contract, run `rasd build` and commit the regenerated cards.

## Writing mutations

```yaml
mutations:
  - name: ru_before_s            # snake_case, describes the variant
    base: 3                      # 1-based line in true_positive.jsonl to copy
    set: {CommandLine: "schtasks /create /ru SYSTEM ... /s FS01"}
    should_match: true           # false for benign look-alikes
```

Good mutations come from how the program parses input (abbreviations, prefixes, ordering, quoting), not random noise.

## Proving the rule

```bash
rasd test --filter T1218          # true positives match, true negatives do not
rasd prove --filter T1218 --suggest   # every value, field and branch is needed by a test
rasd fuzz --filter T1218 -v       # automatic evasion variants
rasd parity --filter T1218        # the KQL and SPL behave like the rule
rasd explain T1218 --tp 3         # why an event matched, field by field
rasd diff --base origin/main      # which events change verdict in this pull request
```

`rasd prove --suggest` prints a candidate event for each surviving mutant - edit it for realism, then add it as a true positive or true negative.

## Common mistakes

1. **Filtering a whole directory** (`C:\Windows\System32\`) and accidentally excluding the LOLBin you are trying to catch. See the LSASS rule for the right pattern.
2. **Matching literal flags** (`-enc`) when the program accepts abbreviations and alternative prefixes.
3. **Matching the image name only**: attackers rename binaries. Add `OriginalFileName`.
4. **No negative tests**: a rule that matches everything passes every positive test.
5. **Dead filters**: a filter for something the selection never matches. Harmless today, misleading tomorrow. The filter coverage gate catches it.
6. **Untested list values**: a value in a list that no test depends on can be deleted without CI noticing. `rasd prove` finds every one.
7. **Regex that only Python accepts**: lookarounds and backreferences pass the offline tests and then fail in Sentinel (RE2). The linter rejects them.
8. **Assuming `|re` ignores case**: by the Sigma specification it does not. Command lines, paths and registry keys on Windows are case-insensitive, so start every such pattern with `(?i)` (or use `|re|i`). The engine, pySigma and both SIEM backends then agree, and the linter warns about a case-sensitive pattern.
9. **Quoting and dash variants**: Windows strips quotes during argument parsing (`"-enc"` is `-enc`), PowerShell 7 accepts `--`, and both accept en dash, em dash and horizontal bar as `-`. The fuzzer generates all of them.
10. **Quotes inside a word**: `/cr"eate"` and `/cr""eate` reach a program built on the C runtime as `/create`, and the logged command line keeps the quotes. Not every program is built that way, so each one is run once on a lab host and what it did is written in `detect/evasion/programs.yml` (`red/lab/Test-RasdQuotedArguments.ps1` is the run). `rasd fuzz` tries these spellings in the gate against a program seen to accept them (schtasks, wevtutil) and never against one seen to refuse them (wmic, rundll32). Nothing writes a switch this way by accident, so a second rule reads it: put the widened patterns in `shadows.yml`, and the fuzzer counts the spelling as caught when the rule or one of its shadows fires.
11. **A backtick inside a word of PowerShell code**: `Clear-`EventLog` runs `Clear-EventLog` and `C:\Users\Pub`lic` is `C:\Users\Public`, because a backtick before a character that begins no escape sequence stands for that character alone, and the logged command line keeps it. Windows PowerShell takes one inside a command name, a path or a word written bare or in double quotes, and a braced variable name; it takes none inside a parameter, a type or a member name, in single quotes, in `$env:TEMP` without braces or in its own switches, and before a lower-case `a b f n r t v` the pair is an escape sequence, which the same letter as a capital is not (`red/lab/Test-RasdBackticks.ps1` is the run, `detect/evasion/programs.yml` the record). `rasd fuzz` writes these spellings in the gate where they were accepted, and a shadow reads them. In a behaviour spec `{tick:Clear-EventLog}` is the name with every backtick PowerShell accepts inside it. In a rule or a shadow write the backtick as `\x60`: SPL calls a macro with a pair of backticks, and the escape reads the same on every backend (on the lab's Splunk a literal one inside a quoted pattern matched as well).
12. **Code moved into an encoded command**: `powershell -EncodedCommand <Base64>` runs the text the value decodes to, Base64 of UTF-16LE text, so every name a command-line rule reads leaves the command line. Windows PowerShell takes the value with quotes inside it (the C runtime drops them), with a blank, a tab, a line feed or a carriage return inside it (`Convert.FromBase64String` skips them), with any value in the bits that padding discards, and with its last byte written as three characters and `==`; it refuses a vertical tab, a form feed, missing padding and text after the padding (`red/lab/Test-RasdEncoded.ps1` is the run, `detect/evasion/programs.yml` the record). `rasd fuzz` moves the code a command line gives PowerShell into such a value in the gate, and a shadow reads it. In a behaviour spec write `CommandLine: {encoded: '(?:{token}\x00)+{decoded}{i:Clear-EventLog}{decoded}(?:\x00{token})*'}`: an argument that decodes whole to text holding the name. For the shadow, `rasd shadow encoded Clear-EventLog` prints three patterns for `CommandLine|re`, one for each place the name's first byte can take in a group of three bytes; they need no `(?i)`, since each position already lists the characters both letter cases give. The encoded-command rule fires on the same process whatever the text holds; the shadow says what the text does.
13. **A percent sign as Sysmon writes it**: Sysmon holds each percent sign of a command line twice in the `CommandLine` of its process creation event, so `%TEMP%\upd.exe` reaches the SIEM from Sysmon as `%%TEMP%%\upd.exe` and from Security 4688 as it was typed. A pattern that looks for `%TEMP%` anywhere reads both; one that needs what follows the sign (`%TEMP%\`, an escaped character of a URL) misses its own behaviour on Sysmon. Let such a pattern take the sign once or twice (`%%?` in a regular expression). `rasd fuzz` writes every true positive as Sysmon would and the rule has to fire; what each sensor of the lab host wrote is in `detect/evasion/programs.yml` (`red/lab/Test-RasdSensorPercent.ps1`).

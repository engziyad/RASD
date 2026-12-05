# SigmaHQ through RASD

The public SigmaHQ library, release `r2026-07-01`, read rule by rule by RASD's engine and certify. For every Windows process creation rule the engine can read, certify builds the shortest realistic event that fires it, the fuzzer rewrites that event in the ways Windows reads as the same command, and the rule is run again on each rewrite.

| | |
|---|---|
| Archive | `sigma_all_rules.zip` from the release page |
| SHA-256 | `5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085` |
| Tool | `tools/sigmahq.py`, SHA-256 `0e505a1b1202c4569d49882d9698c07e6546d1a901dbc9b61d5f378f871d543d` |
| Command | `python3 tools/sigmahq.py sigma_all_rules.zip --sha256 5725c91b…385085 --json sq.json --markdown sq.md` |
| Run time | 9 min 25 s on one core |
| Record | [purple/sigmahq/r2026-07-01.json](../purple/sigmahq/r2026-07-01.json): the summary and all 130 rules with their firing event and the rewrites they miss |

The tool refuses an archive whose hash differs from the one given, and reads nothing from the network.

## The count

| | Rules |
|---|---:|
| Rules with a detection block | 3302 |
| Refused by the engine (a construct RASD does not read) | 216 |
| Read, but not Windows process creation, so not judged | 1919 |
| Windows process creation, judged | 1167 |
| · certify could not model it | 25 |
| · no realistic event fires it | 20 |
| · **held against every rewrite** | **992** |
| · **missed at least one rewrite** | **130** |

130 of the 1122 rules that have a realistic firing event, about 12 %, miss a spelling of their own event that the program reads the same way. 97 of them are in `rules/`, 33 in `rules-emerging-threats/`.

## Which rewrites they miss

| Rewrite | Rules | Why it is the same command |
|---|---:|---|
| Each blank outside quotes doubled | 109 | The C runtime splits argv on runs of blanks; cmd and PowerShell skip extra blanks in their own text |
| PowerShell switch led by an en dash, em dash or horizontal bar | 15 each | powershell.exe and pwsh read all three as a dash |
| PowerShell switch led by `/` | 14 | Both hosts accept `/` before their own parameters |
| Program name in quotes | 10 | Quotes around argv[0] are removed before the program runs |
| Program with its full path | 10 | The same file, started by path |
| A switch in quotes (`"/change"`) | 7 | The quotes are removed when argv is built |
| Program without `.exe` | 3 | CreateProcess and cmd add the extension |
| Other PowerShell forms (`-ec`, `--`, quoted switch or blob) | 1 each | Same parameter after PowerShell's parsing |

98 of the 130 miss only the doubled blank: the rule looks for a phrase such as `-i SM-tgytutrc -s` or `cmd.exe /c taskkill /im cmd.exe` with exactly one blank between words.

## Examples

Each line was checked by hand against the rule's YAML in the archive.

| Rule | Fires on | Misses |
|---|---|---|
| Suspicious Encoded PowerShell Command Line | `pwsh.exe a cwb -e` | `pwsh.exe a cwb /e`, and the en dash, em dash and horizontal bar forms of `-e` |
| Suspicious PowerShell Parameter Substring | `pwsh.exe a -ec ` | `pwsh.exe a –ec ` (en dash) |
| Suspicious Modification Of Scheduled Tasks | `schtasks.exe hh /change /tn \desktop\` | `schtasks.exe hh "/change" /tn \desktop\` |
| Potential SSH Tunnel Persistence Install Using A Scheduled Task | `schtasks.exe ssh.exe /create -i` | `schtasks.exe ssh.exe "/create" -i` |
| Dllhost.EXE Execution Anomaly | `dllhost` | `"dllhost"` and `C:\Windows\System32\dllhost.exe` |
| LockerGoga Ransomware Activity | `a.exe -i sm-tgytutrc -s` | `a.exe  -i  sm-tgytutrc  -s` |
| Lace Tempest Cobalt Strike Download | `… -nop -w hidden -c iex ((new-object net.webclient).downloadstring(/a')` | the same with every blank doubled |

## What is not counted as a miss

Some rewrites change the command for some programs, so a rule that misses only these is counted as held, and the rewrite is listed under `plausible` in the record:

| Rewrite | Rules | Why it is not proven |
|---|---:|---|
| `/` written as `\` or the reverse in a path | 18 | Most Windows APIs accept both; not every program does |
| A `/` switch written with `-` | 13 | Many programs accept both; schtasks and some others do not |
| Letter case changed | 8 upper, 7 mixed | curl's `-k` and `-K` are different switches |
| Program renamed | 4 | For two of the four the name is the attack itself (cmd copied as `wermgr.exe`, a binary planted as `TrolleyExpress.exe`, a name security products exclude); for the other two, csi and TpmVscMgr, the rule requires both the name and the PE header name, so a rename does slip past |

34 rules miss only rewrites in this table.

## Why the engine refused 216

| Reason | Rules |
|---|---:|
| A modifier RASD does not implement: `windash` 64, `cidr` 20, `base64offset` 8, `fieldref` 2, `wide` and `base64` 1 each (a rule may use more than one) | 94 |
| A Sigma escape (`\*`, `\?`, `\\`) in a value | 70 |
| A wildcard inside `contains` | 36 |
| A keyword with a wildcard or escape | 10 |
| A wildcard inside `endswith` | 5 |
| A wildcard inside `startswith` | 1 |

A refused rule is counted and named in the record, not judged. What RASD reads is listed in [SIGMA_SUPPORT](SIGMA_SUPPORT.md). `windash` is the modifier SigmaHQ uses for the dash forms in the table above, so the 64 rules that use it already cover those forms; they are refused here rather than credited, and none of them is among the 130.

## Limits

- Only Windows process creation rules are judged, and only on the fields `Image` and `CommandLine` that certify fills with a realistic value. A rule can hold here and still miss a rewrite on another field.
- The firing event is the shortest one certify finds, not a recorded attack. A miss means the rule's text excludes a spelling Windows accepts; whether an attacker uses that spelling is a separate question.
- RASD's own library run through the same tool gives one miss, the `schtasks` cmd spacing gap, which is documented in that rule's `behavior.yml` and closed by a shadow.

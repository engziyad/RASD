# Shadows: a second rule for the spellings a rule is proven to miss

Every RASD rule ships with the list of ways round it. `rasd certify` proves, for each documented way of performing a technique, either that the rule fires on every event of it or that some event slips past, and the events that slip are published in [CERTIFICATES](CERTIFICATES.md) as known gaps. That is honest, and it is also a manual: whoever reads the rule can read how to avoid it.

A shadow rule turns that page round. It reads exactly the spellings its rule misses and nothing its rule already reads. An attacker who writes `-e"n"c` instead of `-enc` gets past the encoded-command rule and fires its shadow. The shadow's alert carries more than the rule's own would have: the command ran, and it was shaped to avoid a detection, which ordinary software has no reason to do.

```bash
rasd shadow                       # the proofs, shadow by shadow, and the gaps left open with the reason
rasd shadow --filter T1059.001 -v # also the event each shadow fires on
rasd shadow --check               # CI: a broken proof, an unaccounted gap or a stale file fails the build
rasd shadow --write               # detect/shadows/, queries/shadows/ and the table below
```

## How a shadow is made

A shadow is written beside its rule, in `detect/detections/<id>/shadows.yml`, as the **widened selections only**: the rule's pattern loosened in the one place the gap names (quotes allowed between the letters of a switch, a braced form of a variable, a second way of calling the same interface). It may use the rule's own selections by name. `rasd shadow` composes the rule that is deployed:

```
shadow  =  (the widened condition)  and not  (the rule's own condition)
```

The subtraction is what makes it a shadow and not a second copy of the rule. Whatever the rule already fires on, the shadow stays quiet on, so each event raises one alert and the two alerts mean different things.

Each shadow names the gap it `closes` (or several, when one reading covers them and the spellings cannot be told apart on a command line) and has a `kind`:

| Kind | Meaning | Title starts with |
|---|---|---|
| `evasion` | The command was shaped to avoid the rule: quotes inside a name, a name joined from two strings, a binary placed where an exclusion reaches. Tagged with the ATT&CK technique for the shaping itself (T1027.010 Command Obfuscation, T1036.005 Match Legitimate Resource Name or Location) beside the rule's own | `Evasion - ` |
| `variant` | Another documented way of doing the same thing that the rule does not read. Nothing about it suggests intent | `Variant - ` |

## What is proven, for every event

The proofs use the automata of [`rasd certify`](CERTIFY.md): each statement holds for every string a field can hold, or is refuted by one concrete event, and every event shown is replayed through the engine.

| Claim | Proof |
|---|---|
| **Closes.** No event of the gap is left | The gap's variant, as its behaviour spec writes it, is contained in the rule and its shadows taken together. For the quoting gaps this runs through certify's model of how Windows splits a command line into arguments, so it covers every placement of quotes, not the ones someone thought of |
| **Needed.** The shadow is not a copy of another | Without it, the rule and its other shadows leave an event of the gap, and this shadow fires on that event |
| **Apart.** No event fires the rule and its shadow | True by how a shadow is composed, since the rule's own condition is subtracted, and checked again on the compiled rule: the conjunction of the rule and the composed shadow is empty, so a selection name that clashes or a pattern of the rule that reaches into the shadow cannot break it unnoticed |
| **Quiet.** The rule's exclusions stay excluded | Every variant the rule's spec proves quiet (the management agent as the parent, the security product's own engine) is disjoint from the shadow |
| **Replay.** The files agree with the proofs | The gap's own examples fire the rule or a shadow and at least one fires this shadow; the rule's true negatives and true positives leave the shadow quiet; the generated KQL and SPL return the engine's verdict on all of them |
| **Accounted for.** No known gap is forgotten | Every `expect: bypass` variant in the behaviour spec of every single-event detection is closed by exactly one shadow or listed under `open` with the reason no second rule closes it |

Together these say that a rule and its shadows divide the gap's events among them with none left over, and that no shadow repeats its rule. Two shadows of one rule may fire on the same event when it carries both readings (a braced variable and a COM object on one command line); the table lists those pairs, and where two readings would otherwise describe one spelling in two ways, the later shadow leaves out what the earlier one reads.

## What a shadow is not

- **Not a detection of the library.** A shadow has no red test, no contract and no triage card, and its lab runs are kept on the [evasion board](../purple/evasion_board/README.md), not in the evidence a detection is scored on. It is counted nowhere a detection is counted, and the [status page](../status/README.md) does not mention it.
- **Verified where the board says so, and no further.** On the [evasion board](../purple/evasion_board/README.md), each way round a rule was run on a lab host beside the spelling the rule names and a harmless twin, and the rule's and the shadows' own searches ran on the lab's Splunk over the same window: 12 of the 13 shadows fired on their evasion and on nothing else, and no twin fired anything. The thirteenth needs a program planted in the endpoint protection's own folder, which the lab runs leave out. One host, one Splunk, one day: the board says the searches read what they claim, not how often an environment produces it.
- **Not a measure of noise.** The proofs say where a shadow fires. How often that happens in a given environment is a question for `rasd tune` ([writing detections](WRITING_DETECTIONS.md)) and a lab run. The `variant` shadows read ordinary administration that the rule left out for a reason; expect to tune them.
- **As good as its gap.** A shadow closes the gap its spec wrote down, from the sources the spec cites. A way round the rule that nobody documented has no shadow, and a name joined from three strings instead of two is outside the pattern that reads two.
- **Single events only.** The four correlation rules have known gaps of their own, in what a base rule counts (NTLM validations beside Kerberos failures, HEAD beside GET). A shadow subtracts one condition from another on one event; it cannot subtract a count. Those gaps stay with [RASD-Blindpath](BLINDPATH.md) and the roadmap.
- **Not counted by Blindpath.** `rasd blindpath` walks its routes through the rules of the library. A route it proves unseen through a gap is still listed when a shadow closes that gap; [`rasd infer`](INFERENCE.md) is where the two meet, at the time of an alert.
- **Not a reason to keep a rule narrow.** Several of these gaps have a planned fix in the rule itself ([roadmap](RELEASE_ROADMAP.md)). Merging a shadow into its rule is a small edit, and `rasd certify --equiv` shows exactly which events change verdict with it; what is lost is the separate alert for the shaped command.

## Deploying

The composed rules are in [`detect/shadows/`](../detect/shadows/) as ordinary Sigma, and the generated queries in [`queries/shadows/`](../queries/shadows/). They are not part of the Splunk app; add the ones you want as saved searches beside it, with the rule's own schedule. A shadow reads the same events and fields as its rule, so its telemetry requirements are the rule's [contract](../detect/README.md).

## Writing one

1. Find the gap: an `expect: bypass` variant in the rule's `behavior.yml`, with its `reason` and `fix`.
2. Write the widened selection in `shadows.yml`. Give it a name the rule's own condition cannot reach (`rasd shadow` refuses a name that `1 of selection_*` or `them` would pick up).
3. Run `rasd shadow --filter <id> -v`. An event left over is printed with the gap it belongs to; widen until none is left. A shadow that fires on an exclusion is too wide; add the rule's filter to its condition.
4. If no second rule can close the gap on the same events, say so under `open:` with the reason. `--check` accepts either, and nothing else.

## Related work

Detecting obfuscated command lines is an old problem with good answers of its own: Revoke-Obfuscation (Bohannon and Holmes, 2017) scores PowerShell scripts by their syntax, and AMIDES (Uetz et al., *You Cannot Escape Me: Detecting Evasions of SIEM Rules in Enterprise Networks*, USENIX Security 2024) trains a classifier per rule set to recognise events that resemble the rule's matches without matching. A shadow is narrower than either and makes a different promise. It is derived from one rule's proven gaps, it is itself a rule that any SIEM runs, and the statement that it closes the gap is a proof, not a detection rate.

## The shadows

<!-- rasd:shadows:start -->

14 of 18 known gaps are closed by 13 shadows; 4 stay open with the reason.

| Rule | Known gap | Kind | Shadow | Closes | Apart | Quiet on exclusions | Replay |
|---|---|---|---|---|---|---|---|
| [`T1003.001_lsass_memory_access`](../detect/detections/T1003.001_lsass_memory_access/) | MsMpEng.exe directly in the Platform folder | evasion | [Evasion - LSASS Memory Read by an MsMpEng.exe Placed Directly in the Defender Platform Folder](../detect/shadows/T1003.001_lsass_memory_access/engine_in_platform_root.yml) · `critical` · [KQL](../queries/shadows/kql/T1003.001_lsass_memory_access.engine_in_platform_root.kql) · [SPL](../queries/shadows/spl/T1003.001_lsass_memory_access.engine_in_platform_root.spl) | proven for every event · needed | proven | proven on 7 | 1 of 1 examples fire it · quiet on 68 tests · KQL and SPL agree on 69 events |
| [`T1053.005_powershell_scheduled_task_creation`](../detect/detections/T1053.005_powershell_scheduled_task_creation/) | Environment variable in braces | variant | [Variant - Scheduled Task Registered With a Payload Under a Braced Environment Variable](../detect/shadows/T1053.005_powershell_scheduled_task_creation/env_variable_in_braces.yml) · `high` · [KQL](../queries/shadows/kql/T1053.005_powershell_scheduled_task_creation.env_variable_in_braces.kql) · [SPL](../queries/shadows/spl/T1053.005_powershell_scheduled_task_creation.env_variable_in_braces.spl) | proven for every event · needed | proven | proven on 0 | 1 of 1 examples fire it · quiet on 20 tests · KQL and SPL agree on 21 events |
| [`T1053.005_powershell_scheduled_task_creation`](../detect/detections/T1053.005_powershell_scheduled_task_creation/) | Task Scheduler COM object | variant | [Variant - Scheduled Task Registered Through the Task Scheduler COM Object in PowerShell](../detect/shadows/T1053.005_powershell_scheduled_task_creation/scheduler_com_object.yml) · `medium` · [KQL](../queries/shadows/kql/T1053.005_powershell_scheduled_task_creation.scheduler_com_object.kql) · [SPL](../queries/shadows/spl/T1053.005_powershell_scheduled_task_creation.scheduler_com_object.spl) | proven for every event · needed | proven | proven on 0 | 1 of 1 examples fire it · quiet on 20 tests · KQL and SPL agree on 21 events |
| [`T1053.005_powershell_scheduled_task_creation`](../detect/detections/T1053.005_powershell_scheduled_task_creation/) | Quoted part inside the cmdlet name | evasion | [Evasion - Scheduled Task Cmdlet Name Broken by Quotes on a PowerShell Command Line](../detect/shadows/T1053.005_powershell_scheduled_task_creation/quote_inside_cmdlet_name.yml) · `high` · [KQL](../queries/shadows/kql/T1053.005_powershell_scheduled_task_creation.quote_inside_cmdlet_name.kql) · [SPL](../queries/shadows/spl/T1053.005_powershell_scheduled_task_creation.quote_inside_cmdlet_name.spl) | proven for every event · needed | proven | proven on 0 | 1 of 1 examples fire it · quiet on 20 tests · KQL and SPL agree on 21 events |
| [`T1053.005_powershell_scheduled_task_creation`](../detect/detections/T1053.005_powershell_scheduled_task_creation/) | Register-ScheduledJob | variant | [Variant - PowerShell Scheduled Job Registered With a Suspicious Payload](../detect/shadows/T1053.005_powershell_scheduled_task_creation/scheduled_job_with_payload.yml) · `medium` · [KQL](../queries/shadows/kql/T1053.005_powershell_scheduled_task_creation.scheduled_job_with_payload.kql) · [SPL](../queries/shadows/spl/T1053.005_powershell_scheduled_task_creation.scheduled_job_with_payload.spl) | proven for every event · needed | proven | proven on 0 | 1 of 1 examples fire it · quiet on 20 tests · KQL and SPL agree on 21 events |
| [`T1053.005_schtasks_suspicious_creation`](../detect/detections/T1053.005_schtasks_suspicious_creation/) | cmd with another spacing or switch | evasion | [Evasion - Scheduled Task Action Starting cmd With Another Spacing or Switch](../detect/shadows/T1053.005_schtasks_suspicious_creation/cmd_any_spacing_or_switch.yml) · `high` · [KQL](../queries/shadows/kql/T1053.005_schtasks_suspicious_creation.cmd_any_spacing_or_switch.kql) · [SPL](../queries/shadows/spl/T1053.005_schtasks_suspicious_creation.cmd_any_spacing_or_switch.spl) | proven for every event · needed | proven | proven on 0 | 2 of 3 examples fire it · quiet on 30 tests · KQL and SPL agree on 33 events |
| [`T1059.001_powershell_encoded_command`](../detect/detections/T1059.001_powershell_encoded_command/) | Quoted parts inside an argument | evasion | [Evasion - PowerShell Encoded Command With Quotes Inside the Switch or the Base64 Text](../detect/shadows/T1059.001_powershell_encoded_command/quote_inside_switch_or_payload.yml) · `high` · [KQL](../queries/shadows/kql/T1059.001_powershell_encoded_command.quote_inside_switch_or_payload.kql) · [SPL](../queries/shadows/spl/T1059.001_powershell_encoded_command.quote_inside_switch_or_payload.spl) | proven for every event · needed | proven | proven on 1 | 1 of 1 examples fire it · quiet on 19 tests · KQL and SPL agree on 20 events |
| [`T1059.001_powershell_encoded_command`](../detect/detections/T1059.001_powershell_encoded_command/) | White space inside the Base64 text<br>Blanks around the switch inside its quotes (pwsh) | evasion | [Evasion - PowerShell Encoded Command With White Space Quoted Into the Switch or the Base64 Text](../detect/shadows/T1059.001_powershell_encoded_command/white_space_inside_quotes.yml) · `high` · [KQL](../queries/shadows/kql/T1059.001_powershell_encoded_command.white_space_inside_quotes.kql) · [SPL](../queries/shadows/spl/T1059.001_powershell_encoded_command.white_space_inside_quotes.spl) | proven for every event · needed | proven | proven on 1 | 2 of 2 examples fire it · quiet on 19 tests · KQL and SPL agree on 21 events |
| [`T1059.001_powershell_encoded_command`](../detect/detections/T1059.001_powershell_encoded_command/) | Base64 text shorter than 16 characters | evasion | [Evasion - PowerShell Encoded Command Shorter Than the Rule Reads](../detect/shadows/T1059.001_powershell_encoded_command/short_encoded_command.yml) · `medium` · [KQL](../queries/shadows/kql/T1059.001_powershell_encoded_command.short_encoded_command.kql) · [SPL](../queries/shadows/spl/T1059.001_powershell_encoded_command.short_encoded_command.spl) | proven for every event · needed | proven | proven on 1 | 1 of 1 examples fire it · quiet on 19 tests · KQL and SPL agree on 20 events |
| [`T1685.005_event_log_clearing`](../detect/detections/T1685.005_event_log_clearing/) | wevtutil cl, quoted part inside the command word | evasion | [Evasion - wevtutil Clear-Log Verb Broken by Quotes](../detect/shadows/T1685.005_event_log_clearing/quote_inside_wevtutil_verb.yml) · `high` · [KQL](../queries/shadows/kql/T1685.005_event_log_clearing.quote_inside_wevtutil_verb.kql) · [SPL](../queries/shadows/spl/T1685.005_event_log_clearing.quote_inside_wevtutil_verb.spl) | proven for every event · needed | proven | proven on 0 | 1 of 1 examples fire it · quiet on 23 tests · KQL and SPL agree on 24 events |
| [`T1685.005_event_log_clearing`](../detect/detections/T1685.005_event_log_clearing/) | Quoted part inside the cmdlet name | evasion | [Evasion - Event Log Cmdlet Name Broken by Quotes on a PowerShell Command Line](../detect/shadows/T1685.005_event_log_clearing/quote_inside_cmdlet_name.yml) · `high` · [KQL](../queries/shadows/kql/T1685.005_event_log_clearing.quote_inside_cmdlet_name.kql) · [SPL](../queries/shadows/spl/T1685.005_event_log_clearing.quote_inside_cmdlet_name.spl) | proven for every event · needed | proven | proven on 0 | 1 of 1 examples fire it · quiet on 23 tests · KQL and SPL agree on 24 events |
| [`T1685.005_event_log_clearing`](../detect/detections/T1685.005_event_log_clearing/) | EventLog.Clear on the objects of Get-EventLog -List | variant | [Variant - Event Logs Cleared Through the Clear Method of Get-EventLog -List](../detect/shadows/T1685.005_event_log_clearing/eventlog_objects_cleared.yml) · `high` · [KQL](../queries/shadows/kql/T1685.005_event_log_clearing.eventlog_objects_cleared.kql) · [SPL](../queries/shadows/spl/T1685.005_event_log_clearing.eventlog_objects_cleared.spl) | proven for every event · needed | proven | proven on 0 | 1 of 1 examples fire it · quiet on 23 tests · KQL and SPL agree on 24 events |
| [`T1685.005_event_log_clearing`](../detect/detections/T1685.005_event_log_clearing/) | Cmdlet name built at run time | evasion | [Evasion - Event Log Cmdlet Name Joined From Two Strings at Run Time](../detect/shadows/T1685.005_event_log_clearing/cmdlet_name_concatenated.yml) · `high` · [KQL](../queries/shadows/kql/T1685.005_event_log_clearing.cmdlet_name_concatenated.kql) · [SPL](../queries/shadows/spl/T1685.005_event_log_clearing.cmdlet_name_concatenated.spl) | proven for every event · needed | proven | proven on 0 | 1 of 1 examples fire it · quiet on 23 tests · KQL and SPL agree on 24 events |

Two shadows of one rule can fire on the same event when it carries both readings: `env_variable_in_braces` and `scheduler_com_object`; `env_variable_in_braces` and `quote_inside_cmdlet_name`; `scheduler_com_object` and `quote_inside_cmdlet_name`; `scheduler_com_object` and `scheduled_job_with_payload`; `quote_inside_cmdlet_name` and `scheduled_job_with_payload`; `quote_inside_wevtutil_verb` and `quote_inside_cmdlet_name`; `quote_inside_wevtutil_verb` and `eventlog_objects_cleared`; `quote_inside_wevtutil_verb` and `cmdlet_name_concatenated`; `quote_inside_cmdlet_name` and `eventlog_objects_cleared`; `quote_inside_cmdlet_name` and `cmdlet_name_concatenated`; `eventlog_objects_cleared` and `cmdlet_name_concatenated`.

| Rule | Known gap left open | Why no shadow closes it |
|---|---|---|
| [`T1003.001_lsass_memory_access`](../detect/detections/T1003.001_lsass_memory_access/) | Memory read access written in decimal | Testing one bit of a decimal number is beyond a pattern a SIEM can run, and the form is chosen by the pipeline, not by the attacker. The fix is to keep GrantedAccess in hexadecimal, as Sysmon writes it. |
| [`T1053.005_powershell_scheduled_task_creation`](../detect/detections/T1053.005_powershell_scheduled_task_creation/) | Register-ScheduledJob with no payload the rule names | Alerting on every Register-ScheduledJob command line would page on administration, so no shadow closes it; queries/hunts/powershell_scheduled_job_rarity ranks such command lines by rarity instead. |
| [`T1110.002_crackable_decoy_correct_password`](../detect/detections/T1110.002_crackable_decoy_correct_password/) | Right password presented over Kerberos while the lock is in place | The event carries nothing to read: the domain controller writes the same 4768 with result 0x12 for a right and a wrong password. The honey account rule already alerts on the request. |
| [`T1110.002_crackable_decoy_correct_password`](../detect/detections/T1110.002_crackable_decoy_correct_password/) | Ticket-granting ticket issued after the lock is lost | The event exists only on a decoy whose logon hours were reopened, which no lab run has recorded. Until one has, the honey account rule alerts on the request and the rule reads the logon that follows. |

<sub>Generated by tools/shadow.py · RASD-Shadow</sub>
<!-- rasd:shadows:end -->

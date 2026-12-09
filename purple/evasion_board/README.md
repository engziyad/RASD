# The evasion board

Each way round a rule that a shadow reads, run for real on a lab host, beside the spelling the rule names and a harmless twin, with what the SIEM's own searches made of it. A core step should fire the rule, an evasion should slip past the rule and fire its shadow, and a twin should fire neither. Written by `rasd board --write`; how a shadow is made is in [SHADOWS](../../docs/SHADOWS.md).

## azure-20261205

2026-12-05 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (Sysmon). red/lab/Invoke-RasdEvasionBoard.ps1 run through the Azure VM run command (as SYSTEM), then red/lab/evasion_board.py on the Splunk host over the board's window, five minutes after the last step.

**20 of 20 steps as expected.**

### T1053.005_schtasks_suspicious_creation

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `schtasks.exe /create /tn rasd_baf230e7_s1 /tr "cmd.exe /c echo rasd_baf230e7" /sc once /st 23:59 /f` | fired | - | as expected |
| evasion | `schtasks.exe /create /tn rasd_baf230e7_s2 /tr "cmd.exe /k echo rasd_baf230e7" /sc once /st 23:59 /f` | quiet | cmd_any_spacing_or_switch | as expected |
| benign | `schtasks.exe /create /tn rasd_baf230e7_s3 /tr "C:\Windows\System32\notepad.exe" /sc once /st 23:59 /f` | quiet | quiet | as expected |

### T1059.001_powershell_encoded_command

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `powershell.exe -NoProfile -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAHIAYQBzAGQAXwBiAGEAZgAyADMAMABlADcAJwA=` | fired | - | as expected |
| evasion | `powershell.exe -NoProfile -enc ZQB4AGkAdAA=` | quiet | short_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -enc "VwByAGkAdABl AC0ATwB1AHQAcAB1AHQAIAAnAHIAYQBzAGQAXwBiAGEAZgAyADMAMABlADcAJwA="` | quiet | white_space_inside_quotes | as expected |
| evasion | `powershell.exe -NoProfile -e"nc" VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAHIAYQBzAGQAXwBiAGEAZgAyADMAMABlADcAJwA=` | quiet | quote_inside_switch_or_payload | as expected |
| benign | `powershell.exe -NoProfile -Command Write-Output rasd_baf230e7` | quiet | quiet | as expected |

### T1685.005_event_log_clearing

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `wevtutil.exe cl RASDLab` | fired | - | as expected |
| evasion | `wevtutil.exe c"l" RASDLab` | quiet | quote_inside_wevtutil_verb | as expected |
| evasion | `powershell.exe -NoProfile -Command & ('Clear-Event'+'Log') -LogName RASDLab` | quiet | cmdlet_name_concatenated | as expected |
| evasion | `powershell.exe -NoProfile -Command (Get-EventLog -List \| Where-Object Log -eq 'RASDLab').Clear()` | quiet | eventlog_objects_cleared | as expected |
| evasion | `powershell.exe -NoProfile -Command Clear-Event"Log" -LogName RASDLab` | quiet | quote_inside_cmdlet_name | as expected |
| benign | `wevtutil.exe gl "RASDLab"` | quiet | quiet | as expected |

### T1053.005_powershell_scheduled_task_creation

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `powershell.exe -NoProfile -Command Register-ScheduledTask -TaskName rasd_baf230e7_p1 -Action (New-ScheduledTaskAction -Execute $env:TEMP\rasd_baf230e7.cmd) -Trigger (New-ScheduledTaskTrigger -Once -At 23:59) \| Out-Null` | fired | - | as expected |
| evasion | `powershell.exe -NoProfile -Command Register-ScheduledTask -TaskName rasd_baf230e7_p2 -Xml (Get-Content ${env:TEMP}\rasd_baf230e7.xml -Raw) \| Out-Null` | quiet | env_variable_in_braces | as expected |
| evasion | `powershell.exe -NoProfile -Command Register-ScheduledJob -Name rasd_baf230e7_p3 -FilePath $env:TEMP\rasd_baf230e7.ps1 -Trigger (New-JobTrigger -Once -At '2030-01-01') \| Out-Null` | quiet | scheduled_job_with_payload | as expected |
| evasion | `powershell.exe -NoProfile -Command $s = New-Object -ComObject Schedule.Service; $s.Connect(); $d = $s.NewTask(0); $a = $d.Actions.Create(0); $a.Path = 'cmd.exe'; $a.Arguments = '/c echo rasd_baf230e7'; $s.GetFolder('\').RegisterTaskDefinition('rasd_baf230e7_p4', $d, 6, $null, $null, 3) \| Out-Null` | quiet | scheduler_com_object | as expected |
| evasion | `powershell.exe -NoProfile -Command Register-Sched"uledTask" -TaskName rasd_baf230e7_p5 -Action (New-ScheduledTaskAction -Execute $env:TEMP\rasd_baf230e7.cmd) -Trigger (New-ScheduledTaskTrigger -Once -At 23:59) \| Out-Null` | quiet | quote_inside_cmdlet_name | as expected |
| benign | `powershell.exe -NoProfile -Command Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' \| Out-Null` | quiet | quiet | as expected |

- pstask.scheduled_job: Register-ScheduledJob refused the job as SYSTEM (access denied, exit 1), so no job was created; the process and its command line were logged, and the shadow fired on them, which is what the shadow reads.
- 2026-12-09: the schtasks rule and its shadow cmd_any_spacing_or_switch changed (the rule now reads /s and /ru wrapped whole in quotes). Their new searches, with the fourteen that did not change, were run on the lab's Splunk over the same events of this board; every step came out as it had, and the two digests are those of the new text.

## azure-20261205-twins

2026-12-05 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (Sysmon and the System log). red/lab/Invoke-RasdEvasionBoard.ps1 -Set twins run through the Azure VM run command (as SYSTEM), then red/lab/evasion_board.py on the Splunk host over the board's window.

**6 of 6 steps as expected.**

### T1218.011_rundll32_suspicious_execution

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `rundll32.exe` | fired | - | as expected |
| benign | `rundll32.exe advapi32.dll,ProcessIdleTasks` | quiet | - | as expected |

### T1547.001_registry_run_key_persistence

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `reg.exe add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v rasd_52a4819f_r1 /t REG_SZ /d "powershell -NoProfile -Command Write-Output rasd_52a4819f" /f` | fired | - | as expected |
| benign | `reg.exe add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v rasd_52a4819f_r2 /t REG_SZ /d "\"C:\Program Files\Common Files\rasd_52a4819f\agent.exe\" /background" /f` | quiet | - | as expected |

### T1569.002_suspicious_service_installation

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `sc.exe create rasd_52a4819f_v1 binPath= "cmd.exe /c echo rasd_52a4819f" start= demand` | fired | - | as expected |
| benign | `sc.exe create rasd_52a4819f_v2 binPath= "C:\Windows\System32\svchost.exe -k rasd_52a4819f" start= demand` | quiet | - | as expected |

- rundll32.benign: ProcessIdleTasks runs the host's pending idle tasks before it returns, and took 17 minutes; the step's window is that long.
- The Splunk side was evaluated twice over the same window. The first pass marked the three twins wrong because the script compared a shadow these rules do not have with 'quiet'; the corrected script (the one in the repository) was run again over the same events at 10:31 UTC, and its result is the one kept.

## azure-20261209-quoted

2026-12-09 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (Sysmon). the statements of red/lab/Invoke-RasdEvasionBoard.ps1 -Set quoted, given to the Azure VM run command as one line (as SYSTEM), then red/lab/evasion_board.py on the Splunk host over the board's window, five minutes after the last step.

**6 of 6 steps as expected.**

### T1053.005_schtasks_suspicious_creation

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `schtasks.exe "/create" "/tn" rasd-canary-da7502943cfe_q1 "/tr" "cmd.exe /c echo rasd-canary-da7502943cfe" "/sc" once "/st" 23:59 "/f"` | fired | - | as expected |
| core | `schtasks.exe "/create" "/s" FS01 "/ru" "SYSTEM" "/tn" rasd-canary-da7502943cfe_q2 "/tr" C:\Windows\System32\notepad.exe /sc once /st 23:59 /f` | fired | - | as expected |
| evasion | `schtasks.exe /cr"eate" /tn rasd-canary-da7502943cfe_q3 /tr "cmd.exe /c echo rasd-canary-da7502943cfe" /sc once /st 23:59 /f` | quiet | quote_inside_switch_or_action | as expected |
| evasion | `schtasks.exe /cr""eate /tn rasd-canary-da7502943cfe_q4 /tr "cmd.exe /c echo rasd-canary-da7502943cfe" /sc on""ce /st 23:59 /f` | quiet | quote_inside_switch_or_action | as expected |
| evasion | `schtasks.exe /create /tn rasd-canary-da7502943cfe_q5 /tr cm"d.exe /c echo rasd-canary-da7502943cfe" /sc once /st 23:59 /f` | quiet | quote_inside_switch_or_action | as expected |
| benign | `schtasks.exe /cr"eate" /tn rasd-canary-da7502943cfe_q6 /tr "C:\Windows\System32\notepad.exe" /sc once /st 23:59 /f` | quiet | quiet | as expected |

- Every step ended with exit code 0 and schtasks' own line that the task was created, the quoted spellings included; each task was deleted at once.
- The host was being read by a pilot when the set ran. Every task is named with a canary token (rasd-canary-da7502943cfe), so an alert a step raises there is counted as a canary's.
- A first pass of the same set, four minutes earlier, is not kept: the portal's run command turned the two characters backslash-n of a path typed as System32\notepad.exe into a line break, so two of its steps ran with a broken action path. The statements were given again with the path built by Join-Path, and that pass is the board.
- The searches were the text of this commit, placed beside the Splunk host's checkout of the repository and checked there by SHA-256 before they ran.

## Every shadow

13 of 14 shadows have fired on a board.

| Shadow | Board |
|---|---|
| `T1003.001_lsass_memory_access.engine_in_platform_root` | not run: needs a program planted in the Defender platform folder that opens LSASS; Defender blocked the plain LSASS step of the same lab, and planting into its folder means tampering with the sensor, which the lab runs leave out |
| `T1053.005_powershell_scheduled_task_creation.env_variable_in_braces` | azure-20261205 |
| `T1053.005_powershell_scheduled_task_creation.quote_inside_cmdlet_name` | azure-20261205 |
| `T1053.005_powershell_scheduled_task_creation.scheduled_job_with_payload` | azure-20261205 |
| `T1053.005_powershell_scheduled_task_creation.scheduler_com_object` | azure-20261205 |
| `T1053.005_schtasks_suspicious_creation.cmd_any_spacing_or_switch` | azure-20261205 |
| `T1053.005_schtasks_suspicious_creation.quote_inside_switch_or_action` | azure-20261209-quoted |
| `T1059.001_powershell_encoded_command.quote_inside_switch_or_payload` | azure-20261205 |
| `T1059.001_powershell_encoded_command.short_encoded_command` | azure-20261205 |
| `T1059.001_powershell_encoded_command.white_space_inside_quotes` | azure-20261205 |
| `T1685.005_event_log_clearing.cmdlet_name_concatenated` | azure-20261205 |
| `T1685.005_event_log_clearing.eventlog_objects_cleared` | azure-20261205 |
| `T1685.005_event_log_clearing.quote_inside_cmdlet_name` | azure-20261205 |
| `T1685.005_event_log_clearing.quote_inside_wevtutil_verb` | azure-20261205 |

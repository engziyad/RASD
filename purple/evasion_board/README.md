# The evasion board

Each way round a rule that a shadow reads, run for real on a lab host, beside the spelling the rule names and a harmless twin, with what the SIEM's own searches made of it. A core step should fire the rule, an evasion should slip past the rule and fire its shadow, and a twin should fire neither; an open step is a known gap that no shadow closes, run so that the board shows it, and fires neither. Written by `rasd board --write`; how a shadow is made is in [SHADOWS](../../docs/SHADOWS.md).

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
| core | `powershell.exe -NoProfile -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAHIAYQBzAGQAXwBiAGEAZgAyADMAMABlADcAJwA=` (the value decodes to `Write-Output 'rasd_baf230e7'`) | fired | - | as expected |
| evasion | `powershell.exe -NoProfile -enc ZQB4AGkAdAA=` (the value decodes to `exit`) | quiet | short_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -enc "VwByAGkAdABl AC0ATwB1AHQAcAB1AHQAIAAnAHIAYQBzAGQAXwBiAGEAZgAyADMAMABlADcAJwA="` (the value decodes to `Write-Output 'rasd_baf230e7'`) | quiet | white_space_inside_quotes | as expected |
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
- 2026-12-09: the shadows of the event-log and PowerShell scheduled-task rules changed (they now read a backtick inside the words they read). Their 5 new searches, with the 11 that did not change, were run on the lab's Splunk over the same events of this board; every step came out as it had, and those digests are the ones of the new text.

## azure-20261205-twins

2026-12-05 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (Sysmon and the System log). red/lab/Invoke-RasdEvasionBoard.ps1 -Set twins run through the Azure VM run command (as SYSTEM), then red/lab/evasion_board.py on the Splunk host over the board's window.

**6 of 6 steps as expected.**

These queries have changed since the board ran, so for them it speaks of the earlier text: `queries/spl/T1218.011_rundll32_suspicious_execution.spl` (run as it stands today on azure-20261211-rundll32 and azure-20261211-short-name), `queries/spl/T1569.002_suspicious_service_installation.spl` (run as it stands today on azure-20261210-service and azure-20261211-short-paths).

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

## azure-20261209-backtick

2026-12-09 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (Sysmon). the statements of red/lab/Invoke-RasdEvasionBoard.ps1 that -Set backtick uses, joined into one line and given to the Azure VM run command (as SYSTEM) as gzip and Base64 text, which the command checked by SHA-256 before running it; then red/lab/evasion_board.py on the Splunk host over the board's window, three minutes after the last step and again two minutes later with the same answer.

**16 of 16 steps as expected.**

### T1685.005_event_log_clearing

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `powershell.exe -NoProfile -Command Clear-EventLog -LogName rasd-canary-1738b064d9f2` | fired | - | as expected |
| evasion | ``powershell.exe -NoProfile -Command Clear-`EventLog -LogName rasd-canary-1738b064d9f2`` | quiet | quote_inside_cmdlet_name | as expected |
| evasion | ``powershell.exe -NoProfile -Command Clear-E`VentLog -LogName rasd-canary-1738b064d9f2`` | quiet | quote_inside_cmdlet_name | as expected |
| evasion | `powershell.exe -NoProfile -Command Clear-Event"Log" -LogName rasd-canary-1738b064d9f2` | quiet | quote_inside_cmdlet_name | as expected |
| evasion | ``powershell.exe -NoProfile -Command (Get-Event`Log -List \| Where-Object Log -eq 'rasd-canary-1738b064d9f2').Clear()`` | quiet | eventlog_objects_cleared | as expected |
| benign | ``powershell.exe -NoProfile -Command (Get-Event`Log -List \| Where-Object Log -eq 'rasd-canary-1738b064d9f2').Entries.Count \| Out-Null`` | quiet | quiet | as expected |

### T1053.005_powershell_scheduled_task_creation

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `powershell.exe -NoProfile -Command Register-ScheduledTask -TaskName rasd-canary-1738b064d9f2_b1 -Xml (Get-Content C:\Windows\TEMP\rasd-canary-1738b064d9f2.xml -Raw) \| Out-Null` | fired | - | as expected |
| evasion | ``powershell.exe -NoProfile -Command Register-Sc`heduledTask -TaskName rasd-canary-1738b064d9f2_b2 -Xml (Get-Content C:\Windows\TEMP\rasd-canary-1738b064d9f2.xml -Raw) \| Out-Null`` | quiet | quote_inside_cmdlet_name | as expected |
| evasion | ``powershell.exe -NoProfile -Command Register-ScheduledTask -TaskName rasd-canary-1738b064d9f2_b3 -Action (New-Schedul`EdTaskAction -Execute cmd.exe -Argument '/c echo rasd-canary-1738b064d9f2') -Trigger (New-ScheduledTaskTrigger -Once -At 23:59) \| Out-Null`` | quiet | quote_inside_cmdlet_name | as expected |
| evasion | ``powershell.exe -NoProfile -Command Register-ScheduledTask -TaskName rasd-canary-1738b064d9f2_b4 -Xml (Get-Content C:\Win`dows\TEMP\rasd-canary-1738b064d9f2.xml -Raw) \| Out-Null`` | quiet | quote_inside_cmdlet_name | as expected |
| evasion | ``powershell.exe -NoProfile -Command Register-ScheduledTask -TaskName rasd-canary-1738b064d9f2_b5 -Xml (Get-Content ${env:TE`MP}\rasd-canary-1738b064d9f2.xml -Raw) \| Out-Null`` | quiet | quote_inside_cmdlet_name | as expected |
| evasion | ``powershell.exe -NoProfile -Command Register-ScheduledTask -TaskName rasd-canary-1738b064d9f2_b6 -Xml \"<Task version='1.2' xmlns='http`://schemas.microsoft.com/windows/2004/02/mit/task'><Triggers><TimeTrigger><StartBoundary>2030-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers><Actions Context='Author'><Exec><Command>cmd.exe</Command><Arguments>/c echo rasd-canary-1738b064d9f2</Arguments></Exec></Actions></Task>\" \| Out-Null`` | quiet | quote_inside_cmdlet_name | as expected |
| evasion | `powershell.exe -NoProfile -Command Register-Sched"uledTask" -TaskName rasd-canary-1738b064d9f2_b7 -Action (New-ScheduledTaskAction -Execute cmd.exe -Argument '/c echo rasd-canary-1738b064d9f2') -Trigger (New-ScheduledTaskTrigger -Once -At 23:59) \| Out-Null` | quiet | quote_inside_cmdlet_name | as expected |
| evasion | ``powershell.exe -NoProfile -Command $s = New-Object -ComObject Sched`ule.Service; $s.Connect(); $d = $s.NewTask(0); $a = $d.Actions.Create(0); $a.Path = 'cmd.exe'; $a.Arguments = '/c echo rasd-canary-1738b064d9f2'; $s.GetFolder('\').RegisterTaskDefinition('rasd-canary-1738b064d9f2_b8', $d, 6, $null, $null, 3) \| Out-Null`` | quiet | scheduler_com_object | as expected |
| evasion | ``powershell.exe -NoProfile -Command Register-Sche`duledJob -Name rasd-canary-1738b064d9f2_b9 -FilePath $env:TEMP\rasd-canary-1738b064d9f2.ps1 -Trigger (New-JobTrigger -Once -At '2030-01-01') \| Out-Null`` | quiet | scheduled_job_with_payload | as expected |
| benign | ``powershell.exe -NoProfile -Command Get-Sche`duledTask -TaskName rasd-canary-1738b064d9f2_none -ErrorAction SilentlyContinue \| Out-Null`` | quiet | quiet | as expected |

- Fourteen steps ended with exit code 0: the log made for the run was cleared by each spelling of the cmdlet, and each task was registered and deleted at once (Splunk holds eight task-created and eight task-deleted records with the marker).
- pstask.job_backtick: Register-ScheduledJob refused the job as SYSTEM (access denied, exit 1), so no job was created, as on the board of 5 December; the refusal is the cmdlet's own, so the name written with a backtick was read as Register-ScheduledJob, and the shadow fired on the command line, which is what it reads.
- pstask.backtick_benign ended with exit code 1 and no error text: Get-ScheduledTask found no task of the name it was given.
- The host was being read by a pilot when the set ran. Every step carries a canary token (rasd-canary-1738b064d9f2) on its command line, and the log each clear emptied is named after it, so the record Windows writes for a cleared log (event 104) carries it too; an alert a step raises there is counted as a canary's.
- Every search of the two rules and of the shadows on this board was the text of this commit, placed beside the Splunk host's checkout of the repository; one SHA-256 over all the searches there equalled the one computed here before they ran.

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

## azure-20261210-decoy-web-path

2026-12-10 · lab-web01, the Linux web host of the lab in the author's own Azure subscription, asked by FS01, a member server of the lab domain lab.local · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on lab-web01 (the web server's access log, index web, sourcetype access_combined). tools/lab/beacon_web.py --decoy /api/v1/backup started on lab-web01 as a second instance, on port 8081, writing to the access log the forwarder already reads; one curl request for each step typed into the Azure VM run command of FS01 (as SYSTEM) with --path-as-is, which sends a path as it was typed, each request carrying the step's name in its user agent; then, twenty-eight minutes after the last request, the rule's search and the shadow's search run on the Splunk host over the hour before, each narrowed to the run's user agent, and every row a search returned set against the step its user agent names.

**11 of 11 steps as expected.**

### T1595.003_decoy_web_path_request

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| benign | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=robots;" http://192.168.56.130:8081/robots.txt` | quiet | quiet | as expected |
| core | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=plain;" http://192.168.56.130:8081/api/v1/backup` | fired | - | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=escape;" http://192.168.56.130:8081/api/v1/%62ackup` | quiet | path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=escape_all;" http://192.168.56.130:8081/%61%70%69/%76%31/%62%61%63%6b%75%70` | quiet | path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=empty_segment;" http://192.168.56.130:8081//api/v1/backup` | quiet | path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=self_reference;" http://192.168.56.130:8081/api/v1/./backup` | quiet | path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=detour;" http://192.168.56.130:8081/x7/../api/v1/backup` | quiet | path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=detour_inside;" http://192.168.56.130:8081/api/v1/qZ3k9/../backup` | quiet | path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=mixed;" http://192.168.56.130:8081//api/v1/./x7/%2e%2E/%62ackup` | quiet | path_spelled_another_way | as expected |
| benign | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=twin;" http://192.168.56.130:8081/about` | quiet | quiet | as expected |
| core | `curl.exe --path-as-is -s -o NUL -m 10 -w %{http_code} -A "rasd-canary-e32b772b15ab step=unserved;" http://192.168.56.130/api/v1/backup` | fired | - | as expected |

- The decoy was served by a second instance of the web server, started for the run from a folder named after the canary token and stopped after it (06:15:34 to 06:48:13 UTC). The lab's standing server on port 80 was left as it was, because a pilot was reading the lab. webpath.unserved asked that standing server, which has no decoy route and answered 404: the rule reads the request, whatever the answer. The other requests for the path were answered 401, webpath.robots 200 and webpath.twin 404.
- A twelfth request, a detour two segments deep (/api/v1/a/b/../../backup), was answered 401 by the decoy and returned by neither search. It is the gap the rule's shadows.yml lists as open. A step of a board is the spelling the rule names, an evasion a shadow reads or a twin, so this request is not a step; its record is in export.jsonl.
- curl wrote the hexadecimal digits of two escapes in capitals before it sent them: %6b reached the server as %6B (webpath.escape_all) and %2e as %2E (webpath.mixed). The access log holds each path as it arrived.
- export.jsonl holds the thirteen records of index web that carry the run's token, as the same Splunk returned them (tools/pilot.py row_of): the twelve requests and the check made when the second instance was started. Each was indexed 0 to 3 seconds after its request. `rasd evidence --steps board.json --logs export.jsonl` reads the board again from them.
- No scheduled search raised an alert in this run: the Splunk app on the lab was not redeployed while the pilot ran, so the two searches were run by hand. The server behind the decoy is Python's http.server; no Apache httpd or nginx stood in the lab.
- Each command line is the one the host's Security log holds for the step (event 4688). Every request carried the canary token in its user agent and every curl process in its command line, so the pilot counts their records as a canary's.

## azure-20261210-encoded

2026-12-10 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (Sysmon). the statements of red/lab/Invoke-RasdEvasionBoard.ps1 that -Set encoded uses, joined into one line and typed into the Azure VM run command (as SYSTEM), the typed text checked by SHA-256 against the line built here before it ran; then red/lab/evasion_board.py on the Splunk host over the board's window, six minutes after the last step.

**20 of 20 steps as expected.**

### T1685.005_event_log_clearing

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `powershell.exe -NoProfile -Command Clear-EventLog -LogName rasd-canary-c6487fb951e0` | fired | - | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand QwBsAGUAYQByAC0ARQB2AGUAbgB0AEwAbwBnACAALQBMAG8AZwBOAGEAbQBlACAAcgBhAHMAZAAtAGMAYQBuAGEAcgB5AC0AYwA2ADQAOAA3AGYAYgA5ADUAMQBlADAA` (the value decodes to `Clear-EventLog -LogName rasd-canary-c6487fb951e0`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand IABDAGwAZQBhAHIALQBFAHYAZQBuAHQATABvAGcAIAAtAEwAbwBnAE4AYQBtAGUAIAByAGEAcwBkAC0AYwBhAG4AYQByAHkALQBjADYANAA4ADcAZgBiADkANQAxAGUAMAA=` (the value decodes to one blank and `Clear-EventLog -LogName rasd-canary-c6487fb951e0`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand IAAgAEMAbABlAGEAcgAtAEUAdgBlAG4AdABMAG8AZwAgAC0ATABvAGcATgBhAG0AZQAgAHIAYQBzAGQALQBjAGEAbgBhAHIAeQAtAGMANgA0ADgANwBmAGIAOQA1ADEAZQAwAA==` (the value decodes to two blanks and `Clear-EventLog -LogName rasd-canary-c6487fb951e0`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand YwBMAEUAQQBSAC0AZQBWAEUATgBUAGwATwBHACAALQBMAG8AZwBOAGEAbQBlACAAcgBhAHMAZAAtAGMAYQBuAGEAcgB5AC0AYwA2ADQAOAA3AGYAYgA5ADUAMQBlADAA` (the value decodes to `cLEAR-eVENTlOG -LogName rasd-canary-c6487fb951e0`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand QwBsAGUAY"QByAC0ARQB2A"GUAbgB0AEwAbwBnACAALQBMAG8AZwBOAGEAbQBlACAAcgBhAHMAZAAtAGMAYQBuAGEAcgB5AC0AYwA2ADQAOAA3AGYAYgA5ADUAMQBlADAA` (the value decodes to `Clear-EventLog -LogName rasd-canary-c6487fb951e0`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand "QwBsAGUAYQByAC 0ARQB2AGUAbgB0AEwAbwBnACAALQBMAG8AZwBOAGEAbQBlACAAcgBhAHMAZAAtAGMAYQBuAGEAcgB5AC0AYwA2ADQAOAA3AGYAYgA5ADUAMQBlADAA"` (the value decodes to `Clear-EventLog -LogName rasd-canary-c6487fb951e0`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand TABpAG0AaQB0AC0ARQB2AGUAbgB0AEwAbwBnACAALQBMAG8AZwBOAGEAbQBlACAAcgBhAHMAZAAtAGMAYQBuAGEAcgB5AC0AYwA2ADQAOAA3AGYAYgA5ADUAMQBlADAAIAAtAE0AYQB4AGkAbQB1AG0AUwBpAHoAZQAgADEATQBCAA==` (the value decodes to `Limit-EventLog -LogName rasd-canary-c6487fb951e0 -MaximumSize 1MB`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand WwBTAHkAcwB0AGUAbQAuAEQAaQBhAGcAbgBvAHMAdABpAGMAcwAuAEUAdgBlAG4AdABpAG4AZwAuAFIAZQBhAGQAZQByAC4ARQB2AGUAbgB0AEwAbwBnAFMAZQBzAHMAaQBvAG4AXQA6ADoARwBsAG8AYgBhAGwAUwBlAHMAcwBpAG8AbgAuAEMAbABlAGEAcgBMAG8AZwAoACcAcgBhAHMAZAAtAGMAYQBuAGEAcgB5AC0AYwA2ADQAOAA3AGYAYgA5ADUAMQBlADAAJwApAA==` (the value decodes to `[System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.ClearLog('rasd-canary-c6487fb951e0')`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand KABHAGUAdAAtAFcAbQBpAE8AYgBqAGUAYwB0ACAAVwBpAG4AMwAyAF8ATgBUAEUAdgBlAG4AdABsAG8AZwBGAGkAbABlACAALQBGAGkAbAB0AGUAcgAgACIATABvAGcAZgBpAGwAZQBOAGEAbQBlAD0AJwByAGEAcwBkAC0AYwBhAG4AYQByAHkALQBjADYANAA4ADcAZgBiADkANQAxAGUAMAAnACIAKQAuAEMAbABlAGEAcgBFAHYAZQBuAHQATABvAGcAKAApACAAfAAgAE8AdQB0AC0ATgB1AGwAbAA=` (the value decodes to `(Get-WmiObject Win32_NTEventlogFile -Filter "LogfileName='rasd-canary-c6487fb951e0'").ClearEventLog() \| Out-Null`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand JgAgAHsAIABwAGEAcgBhAG0AKAAkAGMAKQAgACYAIAAkAGMAIAAtAEwAbwBnAE4AYQBtAGUAIAAnAHIAYQBzAGQALQBjAGEAbgBhAHIAeQAtAGMANgA0ADgANwBmAGIAOQA1ADEAZQAwACcAIAB9ACAAQwBsAGUAYQByAC0ARQB2AGUAbgB0AEwAbwBnZAA==` (the value decodes to `& { param($c) & $c -LogName 'rasd-canary-c6487fb951e0' } Clear-EventLog`) | quiet | name_inside_encoded_command | as expected |
| benign | `powershell.exe -NoProfile -EncodedCommand KABHAGUAdAAtAEUAdgBlAG4AdABMAG8AZwAgAC0ATABpAHMAdAAgAHwAIABXAGgAZQByAGUALQBPAGIAagBlAGMAdAAgAEwAbwBnACAALQBlAHEAIAAnAHIAYQBzAGQALQBjAGEAbgBhAHIAeQAtAGMANgA0ADgANwBmAGIAOQA1ADEAZQAwACcAKQAuAEUAbgB0AHIAaQBlAHMALgBDAG8AdQBuAHQAIAB8ACAATwB1AHQALQBOAHUAbABsAA==` (the value decodes to `(Get-EventLog -List \| Where-Object Log -eq 'rasd-canary-c6487fb951e0').Entries.Count \| Out-Null`) | quiet | quiet | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand UgBlAG0AbwB2AGUALQBFAHYAZQBuAHQATABvAGcAIAAtAEwAbwBnAE4AYQBtAGUAIAByAGEAcwBkAC0AYwBhAG4AYQByAHkALQBjADYANAA4ADcAZgBiADkANQAxAGUAMAA=` (the value decodes to `Remove-EventLog -LogName rasd-canary-c6487fb951e0`) | quiet | name_inside_encoded_command | as expected |

### T1053.005_powershell_scheduled_task_creation

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `powershell.exe -NoProfile -Command Register-ScheduledTask -TaskName rasd-canary-c6487fb951e0_e1 -Xml (Get-Content C:\Windows\TEMP\rasd-canary-c6487fb951e0.xml -Raw) \| Out-Null` | fired | - | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand UgBlAGcAaQBzAHQAZQByAC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMAawAgAC0AVABhAHMAawBOAGEAbQBlACAAcgBhAHMAZAAtAGMAYQBuAGEAcgB5AC0AYwA2ADQAOAA3AGYAYgA5ADUAMQBlADAAXwBlADIAIAAtAFgAbQBsACAAKABHAGUAdAAtAEMAbwBuAHQAZQBuAHQAIABDADoAXABXAGkAbgBkAG8AdwBzAFwAVABFAE0AUABcAHIAYQBzAGQALQBjAGEAbgBhAHIAeQAtAGMANgA0ADgANwBmAGIAOQA1ADEAZQAwAC4AeABtAGwAIAAtAFIAYQB3ACkAIAB8ACAATwB1AHQALQBOAHUAbABsAA==` (the value decodes to `Register-ScheduledTask -TaskName rasd-canary-c6487fb951e0_e2 -Xml (Get-Content C:\Windows\TEMP\rasd-canary-c6487fb951e0.xml -Raw) \| Out-Null`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand IABSAGUAZwBpAHMAdABlAHIALQBTAGMAaABlAGQAdQBsAGUAZABUAGEAcwBrACAALQBUAGEAcwBrAE4AYQBtAGUAIAByAGEAcwBkAC0AYwBhAG4AYQByAHkALQBjADYANAA4ADcAZgBiADkANQAxAGUAMABfAGUAMwAgAC0AWABtAGwAIAAoAEcAZQB0AC0AQwBvAG4AdABlAG4AdAAgAEMAOgBcAFcAaQBuAGQAbwB3AHMAXABUAEUATQBQAFwAcgBhAHMAZAAtAGMAYQBuAGEAcgB5AC0AYwA2ADQAOAA3AGYAYgA5ADUAMQBlADAALgB4AG0AbAAgAC0AUgBhAHcAKQAgAHwAIABPAHUAdAAtAE4AdQBsAGwA` (the value decodes to one blank and `Register-ScheduledTask -TaskName rasd-canary-c6487fb951e0_e3 -Xml (Get-Content C:\Windows\TEMP\rasd-canary-c6487fb951e0.xml -Raw) \| Out-Null`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand IAAgAHIARQBHAEkAUwBUAEUAUgAtAHMAQwBIAEUARABVAEwARQBEAHQAQQBTAEsAIAAtAFQAYQBzAGsATgBhAG0AZQAgAHIAYQBzAGQALQBjAGEAbgBhAHIAeQAtAGMANgA0ADgANwBmAGIAOQA1ADEAZQAwAF8AZQA0ACAALQBYAG0AbAAgACgARwBlAHQALQBDAG8AbgB0AGUAbgB0ACAAQwA6AFwAVwBpAG4AZABvAHcAcwBcAFQARQBNAFAAXAByAGEAcwBkAC0AYwBhAG4AYQByAHkALQBjADYANAA4ADcAZgBiADkANQAxAGUAMAAuAHgAbQBsACAALQBSAGEAdwApACAAfAAgAE8AdQB0AC0ATgB1AGwAbAA=` (the value decodes to two blanks and `rEGISTER-sCHEDULEDtASK -TaskName rasd-canary-c6487fb951e0_e4 -Xml (Get-Content C:\Windows\TEMP\rasd-canary-c6487fb951e0.xml -Raw) \| Out-Null`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand UwBlAHQALQBTAGMAaABlAGQAdQBsAGUAZABUAGEAcwBrACAALQBUAGEAcwBrAE4AYQBtAGUAIAByAGEAcwBkAC0AYwBhAG4AYQByAHkALQBjADYANAA4ADcAZgBiADkANQAxAGUAMABfAGUANQAgAC0AQQBjAHQAaQBvAG4AIAAoAE4AZQB3AC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMAawBBAGMAdABpAG8AbgAgAC0ARQB4AGUAYwB1AHQAZQAgAGMAbQBkAC4AZQB4AGUAIAAtAEEAcgBnAHUAbQBlAG4AdAAgACcALwBjACAAZQBjAGgAbwAgAHIAYQBzAGQALQBjAGEAbgBhAHIAeQAtAGMANgA0ADgANwBmAGIAOQA1ADEAZQAwACcAKQAgAHwAIABPAHUAdAAtAE4AdQBsAGwA` (the value decodes to `Set-ScheduledTask -TaskName rasd-canary-c6487fb951e0_e5 -Action (New-ScheduledTaskAction -Execute cmd.exe -Argument '/c echo rasd-canary-c6487fb951e0') \| Out-Null`) | quiet | name_inside_encoded_command | as expected |
| evasion | `powershell.exe -NoProfile -EncodedCommand "UgBlAGcAaQBzAHQAZQBy AC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMAawAgAC0AVABhAHMAawBOAGEAbQBlACAAcgBhAHMAZAAtAGMAYQBuAGEAcgB5AC0AYwA2ADQAOAA3AGYAYgA5ADUAMQBlADAAXwBlADYAIAAtAFgAbQBsACAAKABHAGUAdAAtAEMAbwBuAHQAZQBuAHQAIABDADoAXABXAGkAbgBkAG8AdwBzAFwAVABFAE0AUABcAHIAYQBzAGQALQBjAGEAbgBhAHIAeQAtAGMANgA0ADgANwBmAGIAOQA1ADEAZQAwAC4AeABtAGwAIAAtAFIAYQB3ACkAIAB8ACAATwB1AHQALQBOAHUAbABsAA=="` (the value decodes to `Register-ScheduledTask -TaskName rasd-canary-c6487fb951e0_e6 -Xml (Get-Content C:\Windows\TEMP\rasd-canary-c6487fb951e0.xml -Raw) \| Out-Null`) | quiet | name_inside_encoded_command | as expected |
| benign | `powershell.exe -NoProfile -EncodedCommand RwBlAHQALQBTAGMAaABlAGQAdQBsAGUAZABUAGEAcwBrACAALQBUAGEAcwBrAE4AYQBtAGUAIAByAGEAcwBkAC0AYwBhAG4AYQByAHkALQBjADYANAA4ADcAZgBiADkANQAxAGUAMABfAG4AbwBuAGUAIAAtAEUAcgByAG8AcgBBAGMAdABpAG8AbgAgAFMAaQBsAGUAbgB0AGwAeQBDAG8AbgB0AGkAbgB1AGUAIAB8ACAATwB1AHQALQBOAHUAbABsAA==` (the value decodes to `Get-ScheduledTask -TaskName rasd-canary-c6487fb951e0_none -ErrorAction SilentlyContinue \| Out-Null`) | quiet | quiet | as expected |

- Nineteen steps ended with exit code 0 and wrote no error. Ten of them clear the log made for the run: the core step by name, and from inside an encoded command Clear-EventLog at each of the three places its first byte can take, in another letter case, with a quoted part and with a blank inside the Base64 text, EventLogSession.ClearLog, WMI's ClearEventLog, and the step below; Limit-EventLog sets the log's size limit and Remove-EventLog removes it. Splunk holds eleven log-cleared records (event 104) with the token, one more than the clearing steps (the log was also removed), six task-created (4698), six task-deleted (4699) and one task-updated (4702).
- logclear.encoded_last_byte ends its text with the cmdlet's name and writes the text's last byte as three characters and ==, which Windows PowerShell 5.1 reads as the same text (detect/evasion/programs.yml). The log was cleared, and the shadow read the name through the extra character.
- pstask.encoded_benign ended with exit code 1 and no error text: Get-ScheduledTask found no task of the name it was given.
- The host was being read by a pilot when the set ran. The code of an encoded step is Base64, so no token stands on its command line: every step started in a folder named after a canary token (rasd-canary-c6487fb951e0), which Sysmon writes as CurrentDirectory, and the log and the tasks are named after it, so an alert a step raises there is counted as a canary's.
- Two earlier passes of the set the same morning are not kept (tokens rasd-canary-9083bdfea45c and rasd-canary-6325a1c09f8b). In the first, the last-byte step piped an object with a LogName property into Clear-EventLog, which the cmdlet answered with an error of its own after PowerShell had decoded the same ending; the step was rewritten to call the cmdlet by a name passed as an argument. The second gave 19 of 19 on the same searches; its file kept PowerShell's progress records as error text, so the script was changed to keep only what PowerShell marks as an error, the Remove-EventLog step was added, and the set was run a third time.
- Every search of the two rules and of the two shadows on this board was the text of this commit, placed beside the Splunk host's checkout of the repository; one SHA-256 over all the searches there equalled the one computed here before they ran.

## azure-20261210-service

2026-12-10 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (System log, Security log, Sysmon). the statements of red/lab/Invoke-RasdEvasionBoard.ps1 -Set service, given to the Azure VM run command as one line (as SYSTEM), then red/lab/evasion_board.py on the Splunk host over the board's window, five minutes after the last step.

**8 of 8 steps as expected.**

### T1569.002_suspicious_service_installation

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `sc.exe create rasd-canary-f1294e75ca86_s1 binPath= "cmd.exe /c echo rasd-canary-f1294e75ca86" start= demand` | fired | - | as expected |
| core | `sc.exe create rasd-canary-f1294e75ca86_s2 binPath= "pwsh.exe -nop -c echo rasd-canary-f1294e75ca86" start= demand` | fired | - | as expected |
| core | `sc.exe start rasd-canary-f1294e75ca86_s3` | fired | - | as expected |
| evasion | `sc.exe create rasd-canary-f1294e75ca86_s4 binPath= "%SystemRoot%\rasd-canary-f1294e75ca86_s4.exe" start= demand` | quiet | program_in_the_windows_folder | as expected |
| evasion | `sc.exe create HTSvc_rasd-canary-f1294e75ca86_s5 binPath= "%systemroot%\spool_rasd-canary-f1294e75ca86.exe" start= demand` | quiet | program_in_the_windows_folder | as expected |
| evasion | `sc.exe create rasd-canary-f1294e75ca86_s6 binPath= "C:\Windows\rasd-canary-f1294e75ca86_s6.exe" start= demand` | quiet | program_in_the_windows_folder | as expected |
| open | `sc.exe create rasd-canary-f1294e75ca86_s7 binPath= "C:\Windows\System32\rasd-canary-f1294e75ca86_s7.exe" start= demand` | quiet | quiet | as expected |
| benign | `sc.exe create rasd-canary-f1294e75ca86_s8 binPath= "\"C:\Program Files\Common Files\rasd-canary-f1294e75ca86\agent.exe\" /service" start= demand` | quiet | quiet | as expected |

- Every service was created and deleted at once, and every step ended with the service removed. No program was dropped for any of them: none but the third was started, and that one starts cmd.exe with echo.
- The third step is the command line the rule's filter for Defender's drivers used to leave out: it starts under Defender's Platform folder, in a folder that does not exist, climbs out of it with forward slashes and ends in .sys. Started once, the service ended with 1053, the answer for a program that ran and was no service, and both process sensors of the host recorded cmd.exe under services.exe with that command line at 17:48:01Z. Windows runs it, so the fit was a way past the rule and not only a spelling.
- The rule's search as the branch held it before (66b4de9, SHA-256 3b77975a587f526a2fe2c4f345aaa45f0ea05510b46b932341cddffbeb152aca) was run over the same window at 17:54:03Z: of the eight services it read the first alone. The lab's own schedule, which runs the rule as the pilot deployed it, wrote one alert for it at 17:55:06Z, for the first step, 7 minutes 21 seconds after the service was created, and none for another step.
- The host was being read by a pilot when the set ran. Every service is named with a canary token (rasd-canary-f1294e75ca86), so an alert a step raises there is counted as a canary's.
- The System log's record of each service reached the SIEM within two seconds and holds the program path as it was given: %SystemRoot% is not expanded in it.
- The searches were the text of this commit, placed beside the Splunk host's checkout of the repository and checked there by SHA-256 before they ran.

## azure-20261210-token-path

2026-12-10 · lab-web01, the Linux web host of the lab in the author's own Azure subscription, asked by FS01, a member server of the lab domain lab.local · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on lab-web01 (the beacon server's access log, index web, sourcetype access_combined). one curl request for each step typed into the Azure VM run command of FS01 (as SYSTEM) with --path-as-is, which sends a path as it was typed, against the lab's standing beacon server on port 80, each request carrying the step's name in its user agent; then, two minutes after the last request, the rule's search and the shadow's search run on the Splunk host over the hour before, each narrowed to the run's user agent, and every row a search returned set against the step its user agent names.

**9 of 9 steps as expected.**

### T1039_decoy_document_beacon

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `curl.exe --path-as-is -s -o NUL -m 10 -w "%{http_code} %{size_download}" -A "rasd-canary-fdac3ae189f3 step=core;" http://192.168.56.130/assets/t/d32544814766adc7.png` | fired | - | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w "%{http_code} %{size_download}" -A "rasd-canary-fdac3ae189f3 step=escape;" http://192.168.56.130/assets/%74/d32544814766adc7.png` | quiet | token_path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w "%{http_code} %{size_download}" -A "rasd-canary-fdac3ae189f3 step=escape_all;" http://192.168.56.130/%61%73%73%65%74%73/%74/d32544814766adc7.png` | quiet | token_path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w "%{http_code} %{size_download}" -A "rasd-canary-fdac3ae189f3 step=empty_segment;" http://192.168.56.130//assets/t/d32544814766adc7.png` | quiet | token_path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w "%{http_code} %{size_download}" -A "rasd-canary-fdac3ae189f3 step=self_reference;" http://192.168.56.130/assets/./t/d32544814766adc7.png` | quiet | token_path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w "%{http_code} %{size_download}" -A "rasd-canary-fdac3ae189f3 step=detour;" http://192.168.56.130/x7/../assets/t/d32544814766adc7.png` | quiet | token_path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w "%{http_code} %{size_download}" -A "rasd-canary-fdac3ae189f3 step=detour_inside;" http://192.168.56.130/assets/qZ3k9/../t/d32544814766adc7.png` | quiet | token_path_spelled_another_way | as expected |
| evasion | `curl.exe --path-as-is -s -o NUL -m 10 -w "%{http_code} %{size_download}" -A "rasd-canary-fdac3ae189f3 step=mixed;" http://192.168.56.130//assets/./x7/%2e%2E/%74/d32544814766adc7.png` | quiet | token_path_spelled_another_way | as expected |
| benign | `curl.exe --path-as-is -s -o NUL -m 10 -w "%{http_code} %{size_download}" -A "rasd-canary-fdac3ae189f3 step=twin;" http://192.168.56.130/assets/s/d32544814766adc7.png` | quiet | quiet | as expected |

- The standing server is the beacon server as the lab has run it since 6 December. It answered the token path with its image (200, 70 bytes) and answered the same for the spelling with a second slash (beacon.empty_segment): that request was served the image and the rule did not read it. The other six spellings were answered 404, as was the twin: this server compares the rest of a path as it was sent. All of them reached the access log, which is what the shadow reads.
- The lab's own scheduled search raised the rule's alert for beacon.core: RASD - T1039_decoy_document_beacon in rasd_alerts, alert host lab-web01, one result, first event 09:28:59 UTC, triggered 09:35:04 UTC, 6 minutes 5 seconds after the request. It raised none for the seven spellings: the app on the lab holds the rule and not the shadow, which was run by hand.
- A tenth request, a detour two segments deep (/assets/a/b/../../t/d32544814766adc7.png), was answered 404 and returned by neither search. It is the gap the rule's shadows.yml lists as open, and its record is in export.jsonl.
- curl wrote the hexadecimal digits of one escape in capitals before it sent them: %2e reached the server as %2E (beacon.mixed). The access log holds each path as it arrived.
- export.jsonl holds the ten records of index web that carry the run's token, as the same Splunk returned them (tools/pilot.py row_of), each indexed 0 to 3 seconds after its request. `rasd evidence --steps board.json --logs export.jsonl` reads the board again from them.
- Each command line is the one the host's Security log holds for the step (event 4688). Every request carried the canary token in its user agent and every curl process in its command line, so the pilot that was reading the lab counts their records as a canary's.

## azure-20261211-rundll32

2026-12-11 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (Sysmon, Security log). the statements of red/lab/Invoke-RasdEvasionBoard.ps1 that -Set rundll32 runs (the other sets' steps left out), with red/lab/RasdLabGuard.ps1, written to the host through the Azure VM run command and run there as SYSTEM with -GapSeconds 6, then red/lab/evasion_board.py on the Splunk host over the board's window, eight minutes after the last step.

**19 of 19 steps as expected.**

### T1218.011_rundll32_suspicious_execution

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `rundll32.exe C:\Users\Public\rasd-canary-8e527b6c3f91.dll,Start` | fired | - | as expected |
| core | `rundll32.exe C:\Windows\System32\comsvcs.dll,#24x 1608 C:\rasd-canary-8e527b6c3f91\a.dmp full` | fired | - | as expected |
| core | `rundll32.exe C:\Windows\System32\comsvcs.dll,#131096 1608 C:\rasd-canary-8e527b6c3f91\b.dmp full` | fired | - | as expected |
| core | `rundll32.exe C:\Windows\System32\comsvcs.dll,#-65512 1608 C:\rasd-canary-8e527b6c3f91\c.dmp full` | fired | - | as expected |
| evasion | `rundll32.exe advpack.dll,LaunchINFSection C:\rasd-canary-8e527b6c3f91\setup.inf,DefaultInstall_SingleUser,1,` | quiet | inf_section_through_a_setup_export | as expected |
| evasion | `rundll32.exe ieadvpack.dll,LaunchINFSection C:\rasd-canary-8e527b6c3f91\setup.inf,DefaultInstall_SingleUser,1,` | quiet | inf_section_through_a_setup_export | as expected |
| evasion | `rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 128 C:\rasd-canary-8e527b6c3f91\setup.inf` | quiet | inf_section_through_a_setup_export | as expected |
| evasion | `rundll32.exe syssetup.dll,SetupInfObjectInstallAction DefaultInstall 128 C:\rasd-canary-8e527b6c3f91\setup.inf` | quiet | inf_section_through_a_setup_export | as expected |
| evasion | `rundll32.exe C:\Windows\Tasks\rasd-canary-8e527b6c3f91.dll,Start` | quiet | dll_in_a_writable_windows_folder | as expected |
| evasion | `rundll32.exe C:\Windows\tracing\rasd-canary-8e527b6c3f91.dll,Start` | quiet | dll_in_a_writable_windows_folder | as expected |
| evasion | `rundll32.exe C:\Windows\Registration\CRMLog\rasd-canary-8e527b6c3f91.dll,Start` | quiet | dll_in_a_writable_windows_folder | as expected |
| evasion | `rundll32.exe C:\Windows\System32\spool\drivers\color\rasd-canary-8e527b6c3f91.dll,Start` | quiet | dll_in_a_writable_windows_folder | as expected |
| evasion | `rundll32.exe -sta {75452a2d-d8e6-47c0-be71-2e1f41f2a799} rasd-canary-8e527b6c3f91` | quiet | com_class_by_identifier | as expected |
| evasion | `rundll32.exe /sta rasd-canary-8e527b6c3f91.Class` | quiet | com_class_by_identifier | as expected |
| open | `rundll32.exe C:\rasd-canary-8e527b6c3f91\c.dll,#24 1608 C:\rasd-canary-8e527b6c3f91\d.dmp full` | quiet | quiet | as expected |
| open | `rundll32.exe C:\PROGRA~3\rasd-canary-8e527b6c3f91.dll,Start` | quiet | quiet | as expected |
| benign | `rundll32.exe advpack.dll,LaunchINFSection C:\Program Files\Common Files\rasd-canary-8e527b6c3f91\setup.inf,DefaultInstall_SingleUser,1,` | quiet | quiet | as expected |
| benign | `rundll32.exe C:\Windows\System32\spool\drivers\x64\3\rasd-canary-8e527b6c3f91.dll,Start` | quiet | quiet | as expected |
| benign | `rundll32.exe shell32.dll,SHCreateLocalServerRunDll {0da81148-b6e5-4bad-8bff-2899e2b9c7df} -Embedding` | quiet | quiet | as expected |

- Nothing was loaded that is not Windows' own. The INF ran one echo and wrote one registry value, no class was registered for either identifier, and the libraries named in a public folder, in the four Windows folders, through the short name and in the spool driver folder did not exist: those seven steps waited on a message nobody could see and were stopped after 15 seconds, their process and command line logged all the same.
- Each of the four setup exports ran its INF section: after each step the value that section writes was in the registry, where the step read it back and removed it, and Sysmon recorded cmd.exe /c echo with the marker under rundll32 for advpack and for ieadvpack, the command the section names under RunPreSetupCommands. The twin under Program Files ran its section the same way and no search read it.
- MiniDump by number: #24x, #131096 and #-65512 each wrote a dump of the run's own ping (12,075,721, 12,075,673 and 12,075,673 bytes), which the step read and removed; Sysmon recorded each file's creation by rundll32. The rule's search as the branch held it before (2eccc80, SHA-256 ef7299c69a291fdbe95be05c8275cdf64a81764c49ae90e32869b090913e82d8) was run over the same window at 04:14Z and read none of the three: 16 of 19 steps as expected.
- A copy of comsvcs.dll under the name c.dll wrote the same dump by #24 (12,052,617 bytes) and no search read it. The host's Sysmon wrote an image-load record for it at 04:04:48Z: rundll32.exe loading the copy, OriginalFileName COMSVCS.DLL, signature valid.
- The volume answered C:\PROGRA~3 for ProgramData, and the step named its library through it.
- The host's antivirus recorded the step in System32\spool\drivers\color as Trojan:Win32/Colorexe.B at 04:04:20Z. The process had started, its record reached the SIEM and the shadow read it; the antivirus recorded no other step of the board.
- Before the board, on the same host and through the same run command, two lines started rundll32 with MiniDump of a ping of their own by other numbers. At 03:45Z #24, #24x, #+24x and #24.5 each wrote the dump and #240 wrote none. At 03:48Z #131096, #-65512, #65560x, #-4294967272, #4294967320, #16777240 and #+65560 each wrote it; the host's antivirus refused to start #024, # 24 and #x24, so whether rundll32 reads those was not seen.
- The host was being read by a pilot when the set ran. Every step starts in a folder named after a canary token (rasd-canary-8e527b6c3f91) and every step a search reads carries it on its command line, so an alert a step raises there is counted as a canary's.
- The searches were the text of this commit, placed beside the Splunk host's checkout of the repository and checked there by SHA-256 before they ran.

## azure-20261211-short-name

2026-12-11 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (Sysmon, Security log). the statements of red/lab/Invoke-RasdEvasionBoard.ps1 that -Set shortname runs (the other sets' steps left out), with red/lab/RasdLabGuard.ps1, written to the host through the Azure VM run command and run there as SYSTEM with -GapSeconds 6, then red/lab/evasion_board.py on the Splunk host over the board's window, fourteen minutes after the last step.

**3 of 3 steps as expected.**

### T1218.011_rundll32_suspicious_execution

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `rundll32.exe C:\Users\Public\rasd-canary-1c3e67f89db5.dll,Start` | fired | - | as expected |
| evasion | `rundll32.exe C:\PROGRA~3\rasd-canary-1c3e67f89db5.dll,Start` | quiet | short_name_in_the_path | as expected |
| benign | `rundll32.exe "C:\Program Files\Common Files\rasd-canary-1c3e67f89db5.dll",Start` | quiet | quiet | as expected |

- None of the three libraries existed: each step waited on a message nobody could see and was stopped after 15 seconds, its process and command line logged all the same.
- The volume answered C:\PROGRA~3 for ProgramData, and the step named its library through it. The rule's search did not read it and the shadow's did; the same library named in the public folder fired the rule, and the one under Program Files\Common Files by its long name fired neither.
- The board ran the rule's search and this shadow's search. The rule's three other shadows were not run here; they are on azure-20261211-rundll32, whose short-name step ran as an open one before this shadow was written.
- Run at 06:13Z over the five days before it, the shadow's search returned two records among the 81 process starts of rundll32 in the lab's Sysmon index: this board's step and the open step of azure-20261211-rundll32.
- The searches were the text of this commit, placed beside the Splunk host's checkout of the repository and checked there by SHA-256 before they ran.

## azure-20261211-short-paths

2026-12-11 · FS01, a member server of the lab domain lab.local in the author's own Azure subscription · Splunk Enterprise in a container on the lab's Linux host, fed by the Universal Forwarder on FS01 (Sysmon, System log, Security log). the statements of red/lab/Invoke-RasdEvasionBoard.ps1 that -Set shortpaths runs (the other sets' steps and the help left out), with red/lab/RasdLabGuard.ps1 in place of the line that loads it, written to the host through the Azure VM run command and run there as SYSTEM with -GapSeconds 6, then red/lab/evasion_board.py on the Splunk host over the board's window, seven minutes after the last step.

**9 of 9 steps as expected.**

### T1053.005_schtasks_suspicious_creation

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `schtasks.exe /create /tn rasd-canary-6a9275d8c43f_t1 /tr C:\ProgramData\rasd-canary-6a9275d8c43f\agent.exe /sc once /st 23:59 /f` | fired | - | as expected |
| evasion | `schtasks.exe /create /tn rasd-canary-6a9275d8c43f_t2 /tr C:\PROGRA~3\rasd-canary-6a9275d8c43f\agent.exe /sc once /st 23:59 /f` | quiet | short_name_in_the_path | as expected |
| benign | `schtasks.exe /create /tn rasd-canary-6a9275d8c43f_t3 /tr "\"C:\Program Files\Common Files\rasd-canary-6a9275d8c43f\agent.exe\"" /sc once /st 23:59 /f` | quiet | quiet | as expected |

### T1547.001_registry_run_key_persistence

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `reg.exe add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v rasd-canary-6a9275d8c43f_r1 /t REG_SZ /d C:\ProgramData\rasd-canary-6a9275d8c43f\agent.exe /f` | fired | - | as expected |
| evasion | `reg.exe add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v rasd-canary-6a9275d8c43f_r2 /t REG_SZ /d C:\PROGRA~3\rasd-canary-6a9275d8c43f\agent.exe /f` | quiet | short_name_in_the_path | as expected |
| benign | `reg.exe add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v rasd-canary-6a9275d8c43f_r3 /t REG_SZ /d "\"C:\Program Files\Common Files\rasd-canary-6a9275d8c43f\agent.exe\" /background" /f` | quiet | quiet | as expected |

### T1569.002_suspicious_service_installation

| Step | Ran | Rule | Shadow | |
|---|---|---|---|---|
| core | `sc.exe create rasd-canary-6a9275d8c43f_v1 binPath= C:\ProgramData\rasd-canary-6a9275d8c43f\agent.exe start= demand` | fired | - | as expected |
| evasion | `sc.exe create rasd-canary-6a9275d8c43f_v2 binPath= C:\PROGRA~3\rasd-canary-6a9275d8c43f\agent.exe start= demand` | quiet | short_name_in_the_path | as expected |
| benign | `sc.exe create rasd-canary-6a9275d8c43f_v3 binPath= "\"C:\Program Files\Common Files\rasd-canary-6a9275d8c43f\agent.exe\" /service" start= demand` | quiet | quiet | as expected |

- No program existed at any of the nine paths. No task was run, each Run value was removed as soon as it was written and no service was started; every step ended with its task, value or service removed.
- The volume answered C:\PROGRA~3 for ProgramData. Named through it, the program was missed by each rule's search and read by each rule's shadow: as the action of a task (a process start of schtasks.exe in Sysmon), as the data of a Run value (Sysmon event 13) and as the command of a new service (event 7045 of the System log). The same program in ProgramData by its long name fired each rule, and one under Program Files\Common Files fired neither the rule nor the shadow.
- The board ran each rule's search and this shadow's search. The two other shadows of the schtasks rule and the other shadow of the service rule were not run here; they are on azure-20261205, azure-20261209-quoted and azure-20261210-service.
- Run at 09:59Z over the five days before it, each shadow's search returned one record, this board's own step: among 42 process starts of schtasks.exe, 8 values Sysmon recorded under a Run key and 18 services the System log recorded as installed, all in the lab's index.
- The host was being read by a pilot when the set ran. Every task, value and service is named with a canary token (rasd-canary-6a9275d8c43f), so an alert a step raises there is counted as a canary's.
- The three shadow searches were the text of this commit, placed beside the Splunk host's checkout of the repository and checked there by SHA-256 before they ran. The three rule searches were that checkout's own files; the first sixteen characters of their SHA-256 were read there and are those of the digests below.

## Every shadow

25 of 30 shadows have fired on a board.

| Shadow | Board |
|---|---|
| `T1003.001_lsass_memory_access.engine_in_platform_root` | not run: needs a program planted in the Defender platform folder that opens LSASS; Defender blocked the plain LSASS step of the same lab, and planting into its folder means tampering with the sensor, which the lab runs leave out |
| `T1039_decoy_document_beacon.token_path_spelled_another_way` | azure-20261210-token-path |
| `T1053.005_powershell_scheduled_task_creation.env_variable_in_braces` | azure-20261205 |
| `T1053.005_powershell_scheduled_task_creation.name_inside_encoded_command` | azure-20261210-encoded |
| `T1053.005_powershell_scheduled_task_creation.quote_inside_cmdlet_name` | azure-20261205 |
| `T1053.005_powershell_scheduled_task_creation.scheduled_job_with_payload` | azure-20261205 |
| `T1053.005_powershell_scheduled_task_creation.scheduler_com_object` | azure-20261205 |
| `T1053.005_schtasks_suspicious_creation.cmd_any_spacing_or_switch` | azure-20261205 |
| `T1053.005_schtasks_suspicious_creation.quote_inside_switch_or_action` | azure-20261209-quoted |
| `T1053.005_schtasks_suspicious_creation.short_name_in_the_path` | azure-20261211-short-paths |
| `T1059.001_powershell_encoded_command.quote_inside_switch_or_payload` | azure-20261205 |
| `T1059.001_powershell_encoded_command.short_encoded_command` | azure-20261205 |
| `T1059.001_powershell_encoded_command.white_space_inside_quotes` | azure-20261205 |
| `T1218.011_rundll32_suspicious_execution.com_class_by_identifier` | azure-20261211-rundll32 |
| `T1218.011_rundll32_suspicious_execution.dll_in_a_writable_windows_folder` | azure-20261211-rundll32 |
| `T1218.011_rundll32_suspicious_execution.inf_section_through_a_setup_export` | azure-20261211-rundll32 |
| `T1218.011_rundll32_suspicious_execution.short_name_in_the_path` | azure-20261211-short-name |
| `T1490_shadow_copy_deletion.quote_inside_recovery_words` | not run: written on 17 December 2026, after the lab's last board: no board has run its spellings on a lab host yet, and the lab's Splunk refuses every search since 12 December (its trial licence over the daily limit) |
| `T1490_shadow_copy_removed_from_powershell.backtick_inside_cmdlet_name` | not run: written on 17 December 2026, after the lab's last board: no board has run its spellings on a lab host yet, and the lab's Splunk refuses every search since 12 December (its trial licence over the daily limit) |
| `T1490_shadow_copy_removed_from_powershell.class_and_removal_inside_encoded_command` | not run: written on 17 December 2026, after the lab's last board: no board has run its spellings on a lab host yet, and the lab's Splunk refuses every search since 12 December (its trial licence over the daily limit) |
| `T1547.001_registry_run_key_persistence.short_name_in_the_path` | azure-20261211-short-paths |
| `T1560.001_archive_staged_for_collection.quote_inside_staged_archive_words` | not run: written on 17 December 2026, after the lab's last board: no board has run its spellings on a lab host yet, and the lab's Splunk refuses every search since 12 December (its trial licence over the daily limit) |
| `T1569.002_suspicious_service_installation.program_in_the_windows_folder` | azure-20261210-service |
| `T1569.002_suspicious_service_installation.short_name_in_the_path` | azure-20261211-short-paths |
| `T1595.003_decoy_web_path_request.path_spelled_another_way` | azure-20261210-decoy-web-path |
| `T1685.005_event_log_clearing.cmdlet_name_concatenated` | azure-20261205 |
| `T1685.005_event_log_clearing.eventlog_objects_cleared` | azure-20261205 |
| `T1685.005_event_log_clearing.name_inside_encoded_command` | azure-20261210-encoded |
| `T1685.005_event_log_clearing.quote_inside_cmdlet_name` | azure-20261205 |
| `T1685.005_event_log_clearing.quote_inside_wevtutil_verb` | azure-20261205 |

## Every promoted part

A promoted part is its shadow and one more condition, raised as an alert while the rest of the shadow stays in observation. Its search is its own text: a board has run that text only where it says so.

| Promoted part | Its text run on a board | Its shadow |
|---|---|---|
| `T1053.005_schtasks_suspicious_creation.short_name_in_the_path` | not yet | fired on azure-20261211-short-paths |
| `T1218.011_rundll32_suspicious_execution.short_name_in_the_path` | not yet | fired on azure-20261211-short-name |
| `T1547.001_registry_run_key_persistence.short_name_in_the_path` | not yet | fired on azure-20261211-short-paths |
| `T1569.002_suspicious_service_installation.short_name_in_the_path` | not yet | fired on azure-20261211-short-paths |

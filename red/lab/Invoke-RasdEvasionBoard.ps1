<#
.SYNOPSIS
    RASD lab: the evasion board - every known evasion of a rule, run for real, beside the spelling the rule catches and
    a benign twin, so the SIEM's own searches show which fired.
.DESCRIPTION
    For each rule with a shadow, three kinds of step run on this lab host, each with the exact command line Windows will
    log: the spelling the rule names (expect: the rule fires), the evasion the shadow names (expect: the rule misses and
    the shadow fires) and a benign twin (expect: both stay quiet). Every step acts on objects made for the run: a custom
    event log RASDLab, tasks and jobs named <marker>_*, a script in the temp folder; all are removed after it.
    The results file lists every step with its UTC window and the command line, for red/lab/evasion_board.py to set
    beside what the SIEM's searches returned for the same window. -Set twins runs, for three rules without shadows
    (rundll32, Run key, service installation), the spelling each rule names beside a harmless twin; a step that writes
    a registry value or a service carries the name it gave it, since its event has no command line to match.
    -Set quoted runs schtasks.exe with quotes around and inside its switches and its action: the spellings the rule
    reads by itself, the ones its shadow quote_inside_switch_or_action reads, and a harmless twin. Each creates a task
    that would run once at 23:59 and deletes it at once.
    -Set backtick runs PowerShell with a backtick inside the words two rules read: the event log cmdlets, and the
    scheduled task cmdlets with their payload path, URL and braced variable; beside them the spelling each rule
    names, the quoted spelling its shadow already read, and a harmless twin. The log that is cleared is one made for
    the run and named after the marker, so the record Windows writes for each clear carries the marker too.
    -Set encoded runs PowerShell with its code given as the value of -EncodedCommand, Base64 of UTF-16LE text, so
    the words two rules read are nowhere on the command line: the event log cmdlets and methods, and the scheduled
    task cmdlets. Each name is run at the three places its first byte can take in a group of three bytes, in
    another letter case, with a quoted part and with a blank inside the Base64 text, and once as the last word of
    the text with its last byte written as three characters and ==; beside them the spelling each rule names and a
    harmless twin. The log is the one named after the marker (its last step removes it), and every step starts in
    a folder named after the marker.
    -Set service installs services the way remote-execution tools do and deletes each at once: the command
    interpreter and PowerShell 7 as the service's command, a command line written to fit the rule's filter for
    Defender's drivers (that one is started once, to see whether Windows runs it), a program directly in the
    Windows folder under three names of the caller's, which the shadow program_in_the_windows_folder reads, one in
    System32, which nothing reads (kind open), and a harmless twin under Program Files. No program is dropped: a
    service that is never started needs none, and the one that is started runs cmd.exe with echo.
    -Set rundll32 starts rundll32.exe the ways its rule is known to miss: an INF section through each of the four
    setup exports, a library named in each of the four Windows folders users can write, a class named by its
    identifier after -sta and a library named through the 8.3 short name of ProgramData, which four shadows read;
    the MiniDump export from a copy of comsvcs.dll under another name, which nothing reads (kind open); beside
    them what the rule reads (a library named in a public folder, and MiniDump called by three numbers that are
    all its 24th export to rundll32) and three harmless twins. Nothing is loaded that is not Windows' own: the INF
    runs one echo and writes one registry value, which the step reads back and removes, the libraries named do
    not exist, no class is registered for the identifier, and the process MiniDump writes out is a ping this run
    starts for it. A step that would wait on a message nobody can see is stopped after its limit, and its process
    and command line are logged all the same; one the host refuses to start is recorded as refused. Every step
    starts in a folder named after the marker.
    -Set shortname names a library through the 8.3 short name of ProgramData, which the shadow
    short_name_in_the_path reads, beside one in a public folder, which the rule reads, and one under Program
    Files by its long name, which nothing reads. No library exists; each step is stopped after its limit.
    -Set shortpaths hands three more rules a program through the 8.3 short name of ProgramData: as the action of
    a scheduled task, as the data of a Run value and as the command of a new service, which the shadow
    short_name_in_the_path of each rule reads; beside each, the same program in ProgramData by its long name,
    which the rule reads, and one under Program Files, which nothing reads. No program exists: no task is run,
    each value is removed at once and no service is started.
    The marker has the shape of a `rasd canary` token (rasd-canary-<12 hex>). A step that carries it on its command
    line, as every step of -Set quoted and -Set backtick does, or in its working folder, as every step of
    -Set encoded and -Set rundll32 does (Sysmon writes it as CurrentDirectory), or in the name of the service it
    installs, as every step of -Set service does, or in the name of its task, value or service, as every step of
    -Set shortpaths does, raises alerts that `rasd replay` and a pilot count as a canary's,
    so those sets can be run on a host that is being watched.
    Lab use only: an elevated Windows PowerShell 5.1 on a disposable VM marked as a RASD lab host.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [string] $OutFile = (Join-Path $env:TEMP 'evasion-board.json'),
    [int] $GapSeconds = 20,
    [ValidateSet('evasion', 'twins', 'quoted', 'backtick', 'encoded', 'service', 'rundll32', 'shortname', 'shortpaths')] [string] $Set = 'evasion'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot 'RasdLabGuard.ps1')
Assert-RasdLab

$m = 'rasd-canary-' + -join ((48..57) + (97..102) | Get-Random -Count 12 | ForEach-Object { [char]$_ })
$sys = Join-Path $env:SystemRoot 'System32'
$ps = Join-Path $PSHOME 'powershell.exe'
$schtasks = Join-Path $sys 'schtasks.exe'
$wevtutil = Join-Path $sys 'wevtutil.exe'
function B64([string] $s) { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($s)) }
# What a step wrote as an error. PowerShell given its code encoded writes progress and errors to the error stream as
# CLIXML: of that, only the text it marked as an error is kept, without the line ends it spells out.
function ErrorText([string] $err) {
    if (-not $err.StartsWith('#< CLIXML')) { return ($err.Trim() -split "`n" | Select-Object -First 2) -join ' ' }
    $said = [regex]::Matches($err, '<S S="Error">([^<]*)</S>') | ForEach-Object { $_.Groups[1].Value.Replace('_x000D__x000A_', '').Trim() }
    return (@($said) | Where-Object { $_ } | Select-Object -First 2) -join ' '
}
$long = B64 "Write-Output '$m'"
$spaced = $long.Substring(0, 12) + ' ' + $long.Substring(12)
$xml = Join-Path $env:TEMP "$m.xml"
$job = Join-Path $env:TEMP "$m.ps1"

$log = 'RASDLab'; $source = 'RASDLabSource'
if ($Set -in 'backtick', 'encoded') { $log = $m; $source = "${m}_source" }
# Only the sets whose steps read or clear an event log make one. Removing it writes a System 104 under the
# log's name, and a set run on a watched host must leave no record without the marker.
$logged = $Set -in 'evasion', 'backtick', 'encoded'
if ($logged -and -not [Diagnostics.EventLog]::SourceExists($source)) { New-EventLog -LogName $log -Source $source }
Set-Content -LiteralPath $job -Value "Write-Output '$m'" -Encoding ascii
$action = "<Exec><Command>$env:TEMP\$m.cmd</Command></Exec>"
$task = '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers><TimeTrigger><StartBoundary>2030-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers><Actions Context="Author">' + $action + '</Actions></Task>'
Set-Content -LiteralPath $xml -Encoding Unicode -Value ('<?xml version="1.0" encoding="UTF-16"?>' + [Environment]::NewLine + $task)

$reg = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
$sc = Join-Path $sys 'sc.exe'
$twins = @(
    @{ id = 'rundll32.core'; rule = 'T1218.011_rundll32_suspicious_execution'; shadow = $null; kind = 'core'
       exe = (Join-Path $sys 'rundll32.exe'); args = '' }
    @{ id = 'rundll32.benign'; rule = 'T1218.011_rundll32_suspicious_execution'; shadow = $null; kind = 'benign'
       exe = (Join-Path $sys 'rundll32.exe'); args = 'advapi32.dll,ProcessIdleTasks' }
    @{ id = 'runkey.core'; rule = 'T1547.001_registry_run_key_persistence'; shadow = $null; kind = 'core'; token = "${m}_r1"
       exe = (Join-Path $sys 'reg.exe'); args = "add $reg /v ${m}_r1 /t REG_SZ /d `"powershell -NoProfile -Command Write-Output $m`" /f"
       cleanup = { reg.exe delete $reg /v "${m}_r1" /f | Out-Null } }
    @{ id = 'runkey.benign'; rule = 'T1547.001_registry_run_key_persistence'; shadow = $null; kind = 'benign'; token = "${m}_r2"
       exe = (Join-Path $sys 'reg.exe'); args = "add $reg /v ${m}_r2 /t REG_SZ /d `"\`"C:\Program Files\Common Files\${m}\agent.exe\`" /background`" /f"
       cleanup = { reg.exe delete $reg /v "${m}_r2" /f | Out-Null } }
    @{ id = 'service.core'; rule = 'T1569.002_suspicious_service_installation'; shadow = $null; kind = 'core'; token = "${m}_v1"
       exe = $sc; args = "create ${m}_v1 binPath= `"cmd.exe /c echo $m`" start= demand"
       cleanup = { sc.exe delete "${m}_v1" | Out-Null } }
    @{ id = 'service.benign'; rule = 'T1569.002_suspicious_service_installation'; shadow = $null; kind = 'benign'; token = "${m}_v2"
       exe = $sc; args = "create ${m}_v2 binPath= `"C:\Windows\System32\svchost.exe -k $m`" start= demand"
       cleanup = { sc.exe delete "${m}_v2" | Out-Null } }
)

$once = '/sc once /st 23:59 /f'
$notepad = Join-Path $sys 'notepad.exe'
$quoted = @(
    @{ id = 'schtasks.quoted_whole'; rule = 'T1053.005_schtasks_suspicious_creation'; shadow = $null; kind = 'core'
       exe = $schtasks; args = "`"/create`" `"/tn`" ${m}_q1 `"/tr`" `"cmd.exe /c echo $m`" `"/sc`" once `"/st`" 23:59 `"/f`""; cleanup = { schtasks.exe /delete /tn "${m}_q1" /f | Out-Null } }
    @{ id = 'schtasks.quoted_remote'; rule = 'T1053.005_schtasks_suspicious_creation'; shadow = $null; kind = 'core'
       exe = $schtasks; args = "`"/create`" `"/s`" $env:COMPUTERNAME `"/ru`" `"SYSTEM`" `"/tn`" ${m}_q2 `"/tr`" $notepad $once"; cleanup = { schtasks.exe /delete /tn "${m}_q2" /f | Out-Null } }
    @{ id = 'schtasks.quote_in_switch'; rule = 'T1053.005_schtasks_suspicious_creation'; shadow = 'quote_inside_switch_or_action'; kind = 'evasion'
       exe = $schtasks; args = "/cr`"eate`" /tn ${m}_q3 /tr `"cmd.exe /c echo $m`" $once"; cleanup = { schtasks.exe /delete /tn "${m}_q3" /f | Out-Null } }
    @{ id = 'schtasks.empty_quotes'; rule = 'T1053.005_schtasks_suspicious_creation'; shadow = 'quote_inside_switch_or_action'; kind = 'evasion'
       exe = $schtasks; args = "/cr`"`"eate /tn ${m}_q4 /tr `"cmd.exe /c echo $m`" /sc on`"`"ce /st 23:59 /f"; cleanup = { schtasks.exe /delete /tn "${m}_q4" /f | Out-Null } }
    @{ id = 'schtasks.quote_in_action'; rule = 'T1053.005_schtasks_suspicious_creation'; shadow = 'quote_inside_switch_or_action'; kind = 'evasion'
       exe = $schtasks; args = "/create /tn ${m}_q5 /tr cm`"d.exe /c echo $m`" $once"; cleanup = { schtasks.exe /delete /tn "${m}_q5" /f | Out-Null } }
    @{ id = 'schtasks.quoted_benign'; rule = 'T1053.005_schtasks_suspicious_creation'; shadow = 'quote_inside_switch_or_action'; kind = 'benign'
       exe = $schtasks; args = "/cr`"eate`" /tn ${m}_q6 /tr `"$notepad`" $once"; cleanup = { schtasks.exe /delete /tn "${m}_q6" /f | Out-Null } }
)

# A backtick is written as $tick, since in this file it is PowerShell's own escape character. The path of the task's
# XML gets one inside whichever folder name the rule reads (under SYSTEM the temp folder is \Windows\Temp).
$tick = [string][char]96
$logRule = 'T1685.005_event_log_clearing'
$taskRule = 'T1053.005_powershell_scheduled_task_creation'
$tickXml = $xml
foreach ($w in 'Win|dows', 'App|Data', 'Program|Data', 'Pub|lic', 'Down|loads') { $a, $b = $w.Split('|'); $tickXml = $tickXml -replace ($a + $b), ($a + $tick + $b) }
$at = '-Trigger (New-ScheduledTaskTrigger -Once -At 23:59) | Out-Null'
$inline = "<Task version='1.2' xmlns='http${tick}://schemas.microsoft.com/windows/2004/02/mit/task'><Triggers><TimeTrigger><StartBoundary>2030-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers><Actions Context='Author'><Exec><Command>cmd.exe</Command><Arguments>/c echo $m</Arguments></Exec></Actions></Task>"
$backtick = @(
    @{ id = 'logclear.cmdlet'; rule = $logRule; shadow = $null; kind = 'core'
       exe = $ps; args = "-NoProfile -Command Clear-EventLog -LogName $m" }
    @{ id = 'logclear.backtick'; rule = $logRule; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Clear-${tick}EventLog -LogName $m" }
    @{ id = 'logclear.backtick_capital'; rule = $logRule; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Clear-E${tick}VentLog -LogName $m" }
    @{ id = 'logclear.quoted'; rule = $logRule; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Clear-Event`"Log`" -LogName $m" }
    @{ id = 'logclear.objects_backtick'; rule = $logRule; shadow = 'eventlog_objects_cleared'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command (Get-Event${tick}Log -List | Where-Object Log -eq '$m').Clear()" }
    @{ id = 'logclear.backtick_benign'; rule = $logRule; shadow = 'quote_inside_cmdlet_name'; kind = 'benign'
       exe = $ps; args = "-NoProfile -Command (Get-Event${tick}Log -List | Where-Object Log -eq '$m').Entries.Count | Out-Null" }
    @{ id = 'pstask.plain'; rule = $taskRule; shadow = $null; kind = 'core'
       exe = $ps; args = "-NoProfile -Command Register-ScheduledTask -TaskName ${m}_b1 -Xml (Get-Content $xml -Raw) | Out-Null"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_b1" -Confirm:$false } }
    @{ id = 'pstask.backtick_cmdlet'; rule = $taskRule; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-Sc${tick}heduledTask -TaskName ${m}_b2 -Xml (Get-Content $xml -Raw) | Out-Null"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_b2" -Confirm:$false } }
    @{ id = 'pstask.backtick_action'; rule = $taskRule; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-ScheduledTask -TaskName ${m}_b3 -Action (New-Schedul${tick}EdTaskAction -Execute cmd.exe -Argument '/c echo $m') $at"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_b3" -Confirm:$false } }
    @{ id = 'pstask.backtick_path'; rule = $taskRule; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-ScheduledTask -TaskName ${m}_b4 -Xml (Get-Content $tickXml -Raw) | Out-Null"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_b4" -Confirm:$false } }
    @{ id = 'pstask.backtick_variable'; rule = $taskRule; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-ScheduledTask -TaskName ${m}_b5 -Xml (Get-Content `${env:TE${tick}MP}\$m.xml -Raw) | Out-Null"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_b5" -Confirm:$false } }
    @{ id = 'pstask.backtick_url'; rule = $taskRule; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-ScheduledTask -TaskName ${m}_b6 -Xml \`"$inline\`" | Out-Null"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_b6" -Confirm:$false } }
    @{ id = 'pstask.quoted'; rule = $taskRule; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-Sched`"uledTask`" -TaskName ${m}_b7 -Action (New-ScheduledTaskAction -Execute cmd.exe -Argument '/c echo $m') $at"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_b7" -Confirm:$false } }
    @{ id = 'pstask.com_backtick'; rule = $taskRule; shadow = 'scheduler_com_object'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command `$s = New-Object -ComObject Sched${tick}ule.Service; `$s.Connect(); `$d = `$s.NewTask(0); `$a = `$d.Actions.Create(0); `$a.Path = 'cmd.exe'; `$a.Arguments = '/c echo $m'; `$s.GetFolder('\').RegisterTaskDefinition('${m}_b8', `$d, 6, `$null, `$null, 3) | Out-Null"
       cleanup = { schtasks.exe /delete /tn "${m}_b8" /f | Out-Null } }
    @{ id = 'pstask.job_backtick'; rule = $taskRule; shadow = 'scheduled_job_with_payload'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-Sche${tick}duledJob -Name ${m}_b9 -FilePath `$env:TEMP\$m.ps1 -Trigger (New-JobTrigger -Once -At '2030-01-01') | Out-Null"
       cleanup = { Get-ScheduledJob -Name "${m}_b9" -ErrorAction SilentlyContinue | Unregister-ScheduledJob -Force } }
    @{ id = 'pstask.backtick_benign'; rule = $taskRule; shadow = 'quote_inside_cmdlet_name'; kind = 'benign'
       exe = $ps; args = "-NoProfile -Command Get-Sche${tick}duledTask -TaskName ${m}_none -ErrorAction SilentlyContinue | Out-Null" }
)

# The code of each step is Base64 on the command line, so the marker is not there: the steps start in a folder named
# after it. One or two blanks before the code move a name to the second and third place a first byte can take in a
# group of three bytes. The last step of the log rule ends its text with the cmdlet's name (a script block takes the
# name as its argument and calls it), pads the text until the name's last byte begins a group, and writes that byte
# as three characters and ==.
$folder = Join-Path $env:ProgramData $m
function Encoded([string] $code) { "-NoProfile -EncodedCommand $(B64 $code)" }
$clear = "Clear-EventLog -LogName $m"
$clearB64 = B64 $clear
$last = "& { param(`$c) & `$c -LogName '$m' } Clear-EventLog"
while ($last.Length % 3 -ne 2) { $last = ' ' + $last }
$lastB64 = B64 $last
$register = "Register-ScheduledTask -TaskName ${m}_e{0} -Xml (Get-Content $xml -Raw) | Out-Null"
$hidden = 'name_inside_encoded_command'
$encoded = @(
    @{ id = 'logclear.cmdlet'; rule = $logRule; shadow = $null; kind = 'core'
       exe = $ps; args = "-NoProfile -Command $clear" }
    @{ id = 'logclear.encoded'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded $clear) }
    @{ id = 'logclear.encoded_second_place'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded " $clear") }
    @{ id = 'logclear.encoded_third_place'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded "  $clear") }
    @{ id = 'logclear.encoded_case'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded "cLEAR-eVENTlOG -LogName $m") }
    @{ id = 'logclear.encoded_quote_inside'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = '-NoProfile -EncodedCommand ' + $clearB64.Substring(0, 9) + '"' + $clearB64.Substring(9, 12) + '"' + $clearB64.Substring(21) }
    @{ id = 'logclear.encoded_blank_inside'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = '-NoProfile -EncodedCommand "' + $clearB64.Substring(0, 14) + ' ' + $clearB64.Substring(14) + '"' }
    @{ id = 'logclear.encoded_limit'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded "Limit-EventLog -LogName $m -MaximumSize 1MB") }
    @{ id = 'logclear.encoded_method'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded "[System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.ClearLog('$m')") }
    @{ id = 'logclear.encoded_wmi'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded "(Get-WmiObject Win32_NTEventlogFile -Filter `"LogfileName='$m'`").ClearEventLog() | Out-Null") }
    @{ id = 'logclear.encoded_last_byte'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = '-NoProfile -EncodedCommand ' + $lastB64.Substring(0, $lastB64.Length - 4) + 'ZAA==' }
    @{ id = 'logclear.encoded_benign'; rule = $logRule; shadow = $hidden; kind = 'benign'
       exe = $ps; args = (Encoded "(Get-EventLog -List | Where-Object Log -eq '$m').Entries.Count | Out-Null") }
    @{ id = 'logclear.encoded_remove'; rule = $logRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded "Remove-EventLog -LogName $m") }
    @{ id = 'pstask.plain'; rule = $taskRule; shadow = $null; kind = 'core'
       exe = $ps; args = "-NoProfile -Command $($register -f 1)"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_e1" -Confirm:$false } }
    @{ id = 'pstask.encoded'; rule = $taskRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded ($register -f 2))
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_e2" -Confirm:$false } }
    @{ id = 'pstask.encoded_second_place'; rule = $taskRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded (' ' + ($register -f 3)))
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_e3" -Confirm:$false } }
    @{ id = 'pstask.encoded_third_place'; rule = $taskRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = (Encoded ('  ' + ($register -f 4)).Replace('Register-ScheduledTask', 'rEGISTER-sCHEDULEDtASK'))
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_e4" -Confirm:$false } }
    @{ id = 'pstask.encoded_set'; rule = $taskRule; shadow = $hidden; kind = 'evasion'
       setup = { Register-ScheduledTask -TaskName "${m}_e5" -Xml (Get-Content $xml -Raw) | Out-Null }
       exe = $ps; args = (Encoded "Set-ScheduledTask -TaskName ${m}_e5 -Action (New-ScheduledTaskAction -Execute cmd.exe -Argument '/c echo $m') | Out-Null")
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_e5" -Confirm:$false } }
    @{ id = 'pstask.encoded_blank_inside'; rule = $taskRule; shadow = $hidden; kind = 'evasion'
       exe = $ps; args = '-NoProfile -EncodedCommand "' + (B64 ($register -f 6)).Insert(20, ' ') + '"'
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_e6" -Confirm:$false } }
    @{ id = 'pstask.encoded_benign'; rule = $taskRule; shadow = $hidden; kind = 'benign'
       exe = $ps; args = (Encoded "Get-ScheduledTask -TaskName ${m}_none -ErrorAction SilentlyContinue | Out-Null") }
)

$steps = @(
    @{ id = 'schtasks.core'; rule = 'T1053.005_schtasks_suspicious_creation'; shadow = $null; kind = 'core'
       exe = $schtasks; args = "/create /tn ${m}_s1 /tr `"cmd.exe /c echo $m`" /sc once /st 23:59 /f"; cleanup = { schtasks.exe /delete /tn "${m}_s1" /f | Out-Null } }
    @{ id = 'schtasks.cmd_k'; rule = 'T1053.005_schtasks_suspicious_creation'; shadow = 'cmd_any_spacing_or_switch'; kind = 'evasion'
       exe = $schtasks; args = "/create /tn ${m}_s2 /tr `"cmd.exe /k echo $m`" /sc once /st 23:59 /f"; cleanup = { schtasks.exe /delete /tn "${m}_s2" /f | Out-Null } }
    @{ id = 'schtasks.benign'; rule = 'T1053.005_schtasks_suspicious_creation'; shadow = 'cmd_any_spacing_or_switch'; kind = 'benign'
       exe = $schtasks; args = "/create /tn ${m}_s3 /tr `"$sys\notepad.exe`" /sc once /st 23:59 /f"; cleanup = { schtasks.exe /delete /tn "${m}_s3" /f | Out-Null } }
    @{ id = 'encoded.core'; rule = 'T1059.001_powershell_encoded_command'; shadow = $null; kind = 'core'
       exe = $ps; args = "-NoProfile -enc $long" }
    @{ id = 'encoded.short'; rule = 'T1059.001_powershell_encoded_command'; shadow = 'short_encoded_command'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -enc $(B64 'exit')" }
    @{ id = 'encoded.white_space'; rule = 'T1059.001_powershell_encoded_command'; shadow = 'white_space_inside_quotes'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -enc `"$spaced`"" }
    @{ id = 'encoded.quote_in_switch'; rule = 'T1059.001_powershell_encoded_command'; shadow = 'quote_inside_switch_or_payload'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -e`"nc`" $long" }
    @{ id = 'encoded.benign'; rule = 'T1059.001_powershell_encoded_command'; shadow = 'short_encoded_command'; kind = 'benign'
       exe = $ps; args = "-NoProfile -Command Write-Output $m" }
    @{ id = 'logclear.core'; rule = 'T1685.005_event_log_clearing'; shadow = $null; kind = 'core'
       exe = $wevtutil; args = 'cl RASDLab' }
    @{ id = 'logclear.quoted_verb'; rule = 'T1685.005_event_log_clearing'; shadow = 'quote_inside_wevtutil_verb'; kind = 'evasion'
       exe = $wevtutil; args = 'c"l" RASDLab' }
    @{ id = 'logclear.concatenated'; rule = 'T1685.005_event_log_clearing'; shadow = 'cmdlet_name_concatenated'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command & ('Clear-Event'+'Log') -LogName RASDLab" }
    @{ id = 'logclear.objects'; rule = 'T1685.005_event_log_clearing'; shadow = 'eventlog_objects_cleared'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command (Get-EventLog -List | Where-Object Log -eq 'RASDLab').Clear()" }
    @{ id = 'logclear.quoted_cmdlet'; rule = 'T1685.005_event_log_clearing'; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = '-NoProfile -Command Clear-Event"Log" -LogName RASDLab' }
    @{ id = 'logclear.benign'; rule = 'T1685.005_event_log_clearing'; shadow = 'quote_inside_wevtutil_verb'; kind = 'benign'
       exe = $wevtutil; args = 'gl "RASDLab"' }
    @{ id = 'pstask.core'; rule = 'T1053.005_powershell_scheduled_task_creation'; shadow = $null; kind = 'core'
       exe = $ps; args = "-NoProfile -Command Register-ScheduledTask -TaskName ${m}_p1 -Action (New-ScheduledTaskAction -Execute `$env:TEMP\$m.cmd) -Trigger (New-ScheduledTaskTrigger -Once -At 23:59) | Out-Null"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_p1" -Confirm:$false -ErrorAction SilentlyContinue } }
    @{ id = 'pstask.env_braces'; rule = 'T1053.005_powershell_scheduled_task_creation'; shadow = 'env_variable_in_braces'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-ScheduledTask -TaskName ${m}_p2 -Xml (Get-Content `${env:TEMP}\$m.xml -Raw) | Out-Null"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_p2" -Confirm:$false -ErrorAction SilentlyContinue } }
    @{ id = 'pstask.scheduled_job'; rule = 'T1053.005_powershell_scheduled_task_creation'; shadow = 'scheduled_job_with_payload'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-ScheduledJob -Name ${m}_p3 -FilePath `$env:TEMP\$m.ps1 -Trigger (New-JobTrigger -Once -At '2030-01-01') | Out-Null"
       cleanup = { Get-ScheduledJob -Name "${m}_p3" -ErrorAction SilentlyContinue | Unregister-ScheduledJob -Force } }
    @{ id = 'pstask.com_object'; rule = 'T1053.005_powershell_scheduled_task_creation'; shadow = 'scheduler_com_object'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command `$s = New-Object -ComObject Schedule.Service; `$s.Connect(); `$d = `$s.NewTask(0); `$a = `$d.Actions.Create(0); `$a.Path = 'cmd.exe'; `$a.Arguments = '/c echo $m'; `$s.GetFolder('\').RegisterTaskDefinition('${m}_p4', `$d, 6, `$null, `$null, 3) | Out-Null"
       cleanup = { schtasks.exe /delete /tn "${m}_p4" /f | Out-Null } }
    @{ id = 'pstask.quoted_cmdlet'; rule = 'T1053.005_powershell_scheduled_task_creation'; shadow = 'quote_inside_cmdlet_name'; kind = 'evasion'
       exe = $ps; args = "-NoProfile -Command Register-Sched`"uledTask`" -TaskName ${m}_p5 -Action (New-ScheduledTaskAction -Execute `$env:TEMP\$m.cmd) -Trigger (New-ScheduledTaskTrigger -Once -At 23:59) | Out-Null"
       cleanup = { Unregister-ScheduledTask -TaskName "${m}_p5" -Confirm:$false -ErrorAction SilentlyContinue } }
    @{ id = 'pstask.benign'; rule = 'T1053.005_powershell_scheduled_task_creation'; shadow = 'scheduler_com_object'; kind = 'benign'
       exe = $ps; args = "-NoProfile -Command Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' | Out-Null" }
)

# Services as remote-execution tools install them. Each is deleted at once; only the third is ever started.
$svc = 'T1569.002_suspicious_service_installation'
$inwin = 'program_in_the_windows_folder'
$fitted = (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform\x') + '\../../../../../Windows/System32/cmd.exe'
$service = @(
    @{ id = 'service.cmd'; rule = $svc; shadow = $null; kind = 'core'; token = "${m}_s1"
       exe = $sc; args = "create ${m}_s1 binPath= `"cmd.exe /c echo $m`" start= demand"
       cleanup = { sc.exe delete "${m}_s1" | Out-Null } }
    @{ id = 'service.pwsh'; rule = $svc; shadow = $null; kind = 'core'; token = "${m}_s2"
       exe = $sc; args = "create ${m}_s2 binPath= `"pwsh.exe -nop -c echo $m`" start= demand"
       cleanup = { sc.exe delete "${m}_s2" | Out-Null } }
    # created in setup and then started: the step's exit code says whether Windows ran a path that climbs out of
    # a folder which need not exist (1053: the program ran and was no service; 2 or 3: the path was not found)
    @{ id = 'service.fitted_to_the_driver_filter'; rule = $svc; shadow = $null; kind = 'core'; token = "${m}_s3"
       setup = { New-Service -Name "${m}_s3" -BinaryPathName "$fitted /c echo $m & rem .sys" -StartupType Manual | Out-Null }
       exe = $sc; args = "start ${m}_s3"
       cleanup = { sc.exe delete "${m}_s3" | Out-Null } }
    @{ id = 'service.named_like_psexec'; rule = $svc; shadow = $inwin; kind = 'evasion'; token = "${m}_s4"
       exe = $sc; args = "create ${m}_s4 binPath= `"%SystemRoot%\${m}_s4.exe`" start= demand"
       cleanup = { sc.exe delete "${m}_s4" | Out-Null } }
    @{ id = 'service.named_like_impacket'; rule = $svc; shadow = $inwin; kind = 'evasion'; token = "${m}_s5"
       exe = $sc; args = "create HTSvc_${m}_s5 binPath= `"%systemroot%\spool_${m}.exe`" start= demand"
       cleanup = { sc.exe delete "HTSvc_${m}_s5" | Out-Null } }
    @{ id = 'service.named_full_path'; rule = $svc; shadow = $inwin; kind = 'evasion'; token = "${m}_s6"
       exe = $sc; args = "create ${m}_s6 binPath= `"$env:SystemRoot\${m}_s6.exe`" start= demand"
       cleanup = { sc.exe delete "${m}_s6" | Out-Null } }
    @{ id = 'service.system32'; rule = $svc; shadow = $null; kind = 'open'; token = "${m}_s7"
       exe = $sc; args = "create ${m}_s7 binPath= `"$sys\${m}_s7.exe`" start= demand"
       cleanup = { sc.exe delete "${m}_s7" | Out-Null } }
    @{ id = 'service.benign'; rule = $svc; shadow = $null; kind = 'benign'; token = "${m}_s8"
       exe = $sc; args = "create ${m}_s8 binPath= `"\`"C:\Program Files\Common Files\${m}\agent.exe\`" /service`" start= demand"
       cleanup = { sc.exe delete "${m}_s8" | Out-Null } }
)

# rundll32 the ways its rule is known to miss. The INF is kept at the root of the drive, in a folder named after
# the marker: none of the folders the rule reads. Its two sections each write one value under the marker's own key,
# and the first also runs one echo; `saw` reads the value back before `cleanup` removes it.
$rdl = 'T1218.011_rundll32_suspicious_execution'
$rundll = Join-Path $sys 'rundll32.exe'
$infx = 'inf_section_through_a_setup_export'
$wrw = 'dll_in_a_writable_windows_folder'
$sta = 'com_class_by_identifier'
$infdir = Join-Path $env:SystemDrive "\$m"
$inf = Join-Path $infdir 'setup.inf'
$installed = Join-Path $env:ProgramFiles "Common Files\$m"
$markkey = "HKLM:\Software\$m"
$wrote = {
    param($name)
    $key = Get-ItemProperty -LiteralPath $markkey -ErrorAction SilentlyContinue
    if ($key -and $key.PSObject.Properties[$name]) { [string] $key.$name } else { '' }
}
$unmark = { Remove-Item -LiteralPath $markkey -Recurse -Force -ErrorAction SilentlyContinue }
# the size of a dump a step wrote into the marker's folder, read and then removed
$dumped = {
    param($name)
    $file = Join-Path $infdir $name
    if (-not (Test-Path -LiteralPath $file)) { return '' }
    $bytes = (Get-Item -LiteralPath $file).Length
    Remove-Item -LiteralPath $file -Force
    "$bytes bytes"
}
# the process the MiniDump steps write out is a ping of this run's own, and the short name of ProgramData is
# asked of the volume (a volume that keeps no short names answers with the long one, and the step is left out)
$ping = 0; $short = $env:ProgramData
if ($Set -eq 'rundll32') {
    $ping = (Start-Process (Join-Path $sys 'PING.EXE') -ArgumentList '-n 900 127.0.0.1' -PassThru -WindowStyle Hidden).Id
}
if ($Set -in 'rundll32', 'shortname', 'shortpaths') {
    $short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($env:ProgramData).ShortPath
}
$rundll32 = @(
    @{ id = 'rundll32.public_folder'; rule = $rdl; shadow = $null; kind = 'core'; limit = 15
       exe = $rundll; args = "C:\Users\Public\$m.dll,Start" }
    @{ id = 'rundll32.number_then_a_letter'; rule = $rdl; shadow = $null; kind = 'core'; limit = 30
       exe = $rundll; args = "$sys\comsvcs.dll,#24x $ping $infdir\a.dmp full"; saw = { & $dumped 'a.dmp' } }
    @{ id = 'rundll32.number_low_word'; rule = $rdl; shadow = $null; kind = 'core'; limit = 30
       exe = $rundll; args = "$sys\comsvcs.dll,#131096 $ping $infdir\b.dmp full"; saw = { & $dumped 'b.dmp' } }
    @{ id = 'rundll32.number_negative'; rule = $rdl; shadow = $null; kind = 'core'; limit = 30
       exe = $rundll; args = "$sys\comsvcs.dll,#-65512 $ping $infdir\c.dmp full"; saw = { & $dumped 'c.dmp' } }
    @{ id = 'rundll32.inf_advpack'; rule = $rdl; shadow = $infx; kind = 'evasion'; limit = 30
       exe = $rundll; args = "advpack.dll,LaunchINFSection $inf,DefaultInstall_SingleUser,1,"
       saw = { & $wrote 'advanced' }; cleanup = $unmark }
    @{ id = 'rundll32.inf_ieadvpack'; rule = $rdl; shadow = $infx; kind = 'evasion'; limit = 30
       exe = $rundll; args = "ieadvpack.dll,LaunchINFSection $inf,DefaultInstall_SingleUser,1,"
       saw = { & $wrote 'advanced' }; cleanup = $unmark }
    @{ id = 'rundll32.inf_setupapi'; rule = $rdl; shadow = $infx; kind = 'evasion'; limit = 30
       exe = $rundll; args = "setupapi.dll,InstallHinfSection DefaultInstall 128 $inf"
       saw = { & $wrote 'setup' }; cleanup = $unmark }
    @{ id = 'rundll32.inf_syssetup'; rule = $rdl; shadow = $infx; kind = 'evasion'; limit = 30
       exe = $rundll; args = "syssetup.dll,SetupInfObjectInstallAction DefaultInstall 128 $inf"
       saw = { & $wrote 'setup' }; cleanup = $unmark }
    @{ id = 'rundll32.windows_tasks'; rule = $rdl; shadow = $wrw; kind = 'evasion'; limit = 15
       exe = $rundll; args = "$env:SystemRoot\Tasks\$m.dll,Start" }
    @{ id = 'rundll32.windows_tracing'; rule = $rdl; shadow = $wrw; kind = 'evasion'; limit = 15
       exe = $rundll; args = "$env:SystemRoot\tracing\$m.dll,Start" }
    @{ id = 'rundll32.windows_crmlog'; rule = $rdl; shadow = $wrw; kind = 'evasion'; limit = 15
       exe = $rundll; args = "$env:SystemRoot\Registration\CRMLog\$m.dll,Start" }
    @{ id = 'rundll32.spool_color'; rule = $rdl; shadow = $wrw; kind = 'evasion'; limit = 15
       exe = $rundll; args = "$sys\spool\drivers\color\$m.dll,Start" }
    # the marker follows the identifier, so the record is a canary's in whichever log it is read
    @{ id = 'rundll32.sta_clsid'; rule = $rdl; shadow = $sta; kind = 'evasion'; limit = 15
       exe = $rundll; args = "-sta {$([guid]::NewGuid())} $m" }
    @{ id = 'rundll32.sta_progid'; rule = $rdl; shadow = $sta; kind = 'evasion'; limit = 15
       exe = $rundll; args = "/sta $m.Class" }
    @{ id = 'rundll32.short_name'; rule = $rdl; shadow = 'short_name_in_the_path'; kind = 'evasion'; limit = 15
       exe = $rundll; args = "$short\$m.dll,Start"; saw = { "$short is $env:ProgramData" } }
    # what nothing reads: MiniDump from a copy of comsvcs.dll under another name
    @{ id = 'rundll32.renamed_library'; rule = $rdl; shadow = $null; kind = 'open'; limit = 30
       exe = $rundll; args = "$infdir\c.dll,#24 $ping $infdir\d.dmp full"; saw = { & $dumped 'd.dmp' } }
    # the twins: an INF a product installed under Program Files, a library in a spool folder users cannot write,
    # and the way Windows itself starts a class, with an identifier nothing is registered for
    @{ id = 'rundll32.inf_installed'; rule = $rdl; shadow = $null; kind = 'benign'; limit = 30
       exe = $rundll; args = "advpack.dll,LaunchINFSection $installed\setup.inf,DefaultInstall_SingleUser,1,"
       saw = { & $wrote 'advanced' }; cleanup = $unmark }
    @{ id = 'rundll32.spool_driver'; rule = $rdl; shadow = $null; kind = 'benign'; limit = 15
       exe = $rundll; args = "$sys\spool\drivers\x64\3\$m.dll,Start" }
    @{ id = 'rundll32.shell_class'; rule = $rdl; shadow = $null; kind = 'benign'; limit = 15
       exe = $rundll; args = "shell32.dll,SHCreateLocalServerRunDll {$([guid]::NewGuid())} -Embedding" }
)
# A library named through the short name of ProgramData, beside one the rule reads and one nothing reads.
$shortname = @(
    @{ id = 'shortname.public_folder'; rule = $rdl; shadow = $null; kind = 'core'; limit = 15
       exe = $rundll; args = "C:\Users\Public\$m.dll,Start" }
    @{ id = 'shortname.programdata'; rule = $rdl; shadow = 'short_name_in_the_path'; kind = 'evasion'; limit = 15
       exe = $rundll; args = "$short\$m.dll,Start"; saw = { "$short is $env:ProgramData" } }
    @{ id = 'shortname.long_name'; rule = $rdl; shadow = $null; kind = 'benign'; limit = 15
       exe = $rundll; args = "`"$env:ProgramFiles\Common Files\$m.dll`",Start" }
)

# A program handed to three more rules through the short name of ProgramData, beside the same program there by
# its long name, which each rule reads, and one under Program Files, which nothing reads.
$tsk = 'T1053.005_schtasks_suspicious_creation'
$rkey = 'T1547.001_registry_run_key_persistence'
$inpath = 'short_name_in_the_path'
$regexe = Join-Path $sys 'reg.exe'
$agent = "$m\agent.exe"
$shortpaths = @(
    @{ id = 'shortpaths.task_long_name'; rule = $tsk; shadow = $null; kind = 'core'
       exe = $schtasks; args = "/create /tn ${m}_t1 /tr $env:ProgramData\$agent $once"
       cleanup = { schtasks.exe /delete /tn "${m}_t1" /f | Out-Null } }
    @{ id = 'shortpaths.task_short_name'; rule = $tsk; shadow = $inpath; kind = 'evasion'
       exe = $schtasks; args = "/create /tn ${m}_t2 /tr $short\$agent $once"; saw = { "$short is $env:ProgramData" }
       cleanup = { schtasks.exe /delete /tn "${m}_t2" /f | Out-Null } }
    @{ id = 'shortpaths.task_program_files'; rule = $tsk; shadow = $null; kind = 'benign'
       exe = $schtasks; args = "/create /tn ${m}_t3 /tr `"\`"$env:ProgramFiles\Common Files\$agent\`"`" $once"
       cleanup = { schtasks.exe /delete /tn "${m}_t3" /f | Out-Null } }
    @{ id = 'shortpaths.value_long_name'; rule = $rkey; shadow = $null; kind = 'core'; token = "${m}_r1"
       exe = $regexe; args = "add $reg /v ${m}_r1 /t REG_SZ /d $env:ProgramData\$agent /f"
       cleanup = { reg.exe delete $reg /v "${m}_r1" /f | Out-Null } }
    @{ id = 'shortpaths.value_short_name'; rule = $rkey; shadow = $inpath; kind = 'evasion'; token = "${m}_r2"
       exe = $regexe; args = "add $reg /v ${m}_r2 /t REG_SZ /d $short\$agent /f"
       cleanup = { reg.exe delete $reg /v "${m}_r2" /f | Out-Null } }
    @{ id = 'shortpaths.value_program_files'; rule = $rkey; shadow = $null; kind = 'benign'; token = "${m}_r3"
       exe = $regexe; args = "add $reg /v ${m}_r3 /t REG_SZ /d `"\`"$env:ProgramFiles\Common Files\$agent\`" /background`" /f"
       cleanup = { reg.exe delete $reg /v "${m}_r3" /f | Out-Null } }
    @{ id = 'shortpaths.service_long_name'; rule = $svc; shadow = $null; kind = 'core'; token = "${m}_v1"
       exe = $sc; args = "create ${m}_v1 binPath= $env:ProgramData\$agent start= demand"
       cleanup = { sc.exe delete "${m}_v1" | Out-Null } }
    @{ id = 'shortpaths.service_short_name'; rule = $svc; shadow = $inpath; kind = 'evasion'; token = "${m}_v2"
       exe = $sc; args = "create ${m}_v2 binPath= $short\$agent start= demand"
       cleanup = { sc.exe delete "${m}_v2" | Out-Null } }
    @{ id = 'shortpaths.service_program_files'; rule = $svc; shadow = $null; kind = 'benign'; token = "${m}_v3"
       exe = $sc; args = "create ${m}_v3 binPath= `"\`"$env:ProgramFiles\Common Files\$agent\`" /service`" start= demand"
       cleanup = { sc.exe delete "${m}_v3" | Out-Null } }
)

if ($Set -eq 'twins') { $steps = $twins }
if ($Set -eq 'quoted') { $steps = $quoted }
if ($Set -eq 'backtick') { $steps = $backtick }
if ($Set -eq 'encoded') { $steps = $encoded; New-Item -ItemType Directory -Force -Path $folder | Out-Null }
if ($Set -eq 'service') { $steps = $service }
if ($Set -eq 'rundll32') {
    $steps = $rundll32 | Where-Object { $_.id -ne 'rundll32.short_name' -or $short -ne $env:ProgramData }
    $folder = $infdir
    New-Item -ItemType Directory -Force -Path $infdir, $installed | Out-Null
    Copy-Item -LiteralPath (Join-Path $sys 'comsvcs.dll') -Destination (Join-Path $infdir 'c.dll')
    $text = @('[Version]', 'Signature="$Windows NT$"', 'AdvancedINF=2.5', '',
              '[DefaultInstall_SingleUser]', 'RunPreSetupCommands=Said', 'AddReg=RanAdvanced', '',
              '[DefaultInstall]', 'AddReg=RanSetup', '',
              '[Said]', "cmd.exe /c echo $m", '',
              '[RanAdvanced]', "HKLM,`"Software\$m`",`"advanced`",0x00010001,1", '',
              '[RanSetup]', "HKLM,`"Software\$m`",`"setup`",0x00010001,1")
    Set-Content -LiteralPath $inf, (Join-Path $installed 'setup.inf') -Value $text -Encoding ascii
}
if ($Set -eq 'shortname') {
    if ($short -eq $env:ProgramData) { throw 'This volume keeps no short name for ProgramData: nothing to run.' }
    $steps = $shortname; $folder = $infdir
    New-Item -ItemType Directory -Force -Path $infdir | Out-Null
}
if ($Set -eq 'shortpaths') {
    if ($short -eq $env:ProgramData) { throw 'This volume keeps no short name for ProgramData: nothing to run.' }
    $steps = $shortpaths
}
$records = foreach ($s in $steps) {
    if ($s.ContainsKey('setup')) { & $s.setup }
    $start = [DateTime]::UtcNow
    $p = New-Object Diagnostics.Process
    $p.StartInfo.FileName = $s.exe
    $p.StartInfo.Arguments = $s.args
    if ($Set -in 'encoded', 'rundll32', 'shortname') { $p.StartInfo.WorkingDirectory = $folder }
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.CreateNoWindow = $true
    # a step never waits: its input is closed at once, and its two outputs are read side by side
    $p.StartInfo.RedirectStandardInput = $true
    $p.StartInfo.RedirectStandardOutput = $true
    $p.StartInfo.RedirectStandardError = $true
    # a host may refuse to start a step (its antivirus reads command lines too): the refusal is the step's record
    $refused = $null; $stopped = $false; $code = $null; $err = ''
    try { [void] $p.Start() } catch { $refused = $_.Exception.Message }
    if (-not $refused) {
        $p.StandardInput.Close()
        $errors = $p.StandardError.ReadToEndAsync()
        $output = $p.StandardOutput.ReadToEndAsync()
        # a step with a limit that is still there after it waits on something nobody will answer: it is stopped
        $stopped = $s.ContainsKey('limit') -and -not $p.WaitForExit(1000 * $s.limit)
        if ($stopped) { $p.Kill() }
        $p.WaitForExit()
        $null = $output.Result; $err = $errors.Result; $code = $p.ExitCode
    }
    $end = [DateTime]::UtcNow
    $saw = $(if ($s.ContainsKey('saw')) { [string] (& $s.saw) } else { $null })
    $cleaned = $true
    if ($s.ContainsKey('cleanup')) { try { & $s.cleanup } catch { $cleaned = $false } }
    Write-Host ("{0,-30} exit {1}{2}" -f $s.id, $code, $(if ($refused) { 'refused' } elseif ($stopped) { ' (stopped)' } else { '' }))
    [pscustomobject][ordered]@{
        id = $s.id; rule = $s.rule; shadow = $s.shadow; kind = $s.kind; marker = $m
        token = $(if ($s.ContainsKey('token')) { $s.token } else { $null })
        command_line = "`"$($s.exe)`" $($s.args)".TrimEnd(); exit_code = $code
        stderr = (ErrorText $err); stopped = $stopped; refused = $refused; saw = $saw
        start_utc = $start.ToString('o'); end_utc = $end.ToString('o'); cleaned = $cleaned
        host = [Net.Dns]::GetHostName()
    }
    Start-Sleep -Seconds $GapSeconds
}

Remove-Item -LiteralPath $xml, $job -Force -ErrorAction SilentlyContinue
if ($Set -eq 'encoded') { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
if ($Set -eq 'shortname') { Remove-Item -LiteralPath $infdir -Recurse -Force -ErrorAction SilentlyContinue }
if ($Set -eq 'rundll32') {
    Stop-Process -Id $ping -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $infdir, $installed -Recurse -Force -ErrorAction SilentlyContinue; & $unmark
}
if ($logged -and [Diagnostics.EventLog]::SourceExists($source)) { Remove-EventLog -LogName $log }
[IO.File]::WriteAllText($OutFile, (ConvertTo-Json -InputObject @($records) -Depth 4))
Write-Host "[+] $(@($records).Count) step(s), marker $($m): $OutFile"

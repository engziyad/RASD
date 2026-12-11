<#
.SYNOPSIS
  The pilot's ordinary activity: a few lab users who log on, open files and browse, all day.

.DESCRIPTION
  A lab that only ever sees attack steps says nothing about a detection among ordinary noise. This script
  makes that noise on a lab member server, with accounts that exist for the pilot and hold no rights.

    -Mode users          on the domain controller: creates the pilot users (pilot_u1 ...) with the password given
    -Mode install        on a member server: writes the activity script and a few ordinary documents, and
                         gives the pilot users the right to log on as a batch job on this server only, and
                         registers one scheduled task per pilot user, which logs that user on every few minutes
                         to read files, run everyday programs and fetch pages from the lab web server
    -Mode remove         unregisters the tasks and deletes what install wrote
    -Mode remove-users   on the domain controller: deletes the pilot users

  The mode is a word and not a switch because Azure run-command passes every parameter as name and value.

  It refuses any host its owner has not marked as a RASD lab. The activity touches nothing but its own folder.

.EXAMPLE
  .\Install-RasdPilotActivity.ps1 -Mode users -Password $secret
  .\Install-RasdPilotActivity.ps1 -Mode install -Password $secret -WebHost 192.168.56.130
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('users', 'install', 'remove', 'remove-users')][string]$Mode,
    [string]$Password,
    [int]$Users = 3,
    [string]$WebHost = '',
    [int]$EveryMinutes = 7
)
$ErrorActionPreference = 'Stop'
if ([Environment]::GetEnvironmentVariable('RASD_LAB_HOST', 'Machine') -ne $env:COMPUTERNAME) {
    throw 'This host is not marked as a RASD lab: the machine variable RASD_LAB_HOST must equal its name (red/lab/RasdLabGuard.ps1).'
}
$home_ = 'C:\ProgramData\RasdPilot'
$names = 1..$Users | ForEach-Object { "pilot_u$_" }

function Set-PilotBatchLogon([string[]]$Accounts, [switch]$Revoke) {
    # A scheduled task logs its user on as a batch job, a right a plain domain user does not hold on a member
    # server: without it every run ends in a 4625 with status 0xC000015B and the task never starts.
    $sids = @(); foreach ($a in $Accounts) {
        try { $sids += '*' + (New-Object Security.Principal.NTAccount($a)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
    }
    if (-not $sids) { return }
    $inf = Join-Path $env:TEMP 'rasd-pilot-rights.inf'; $db = Join-Path $env:TEMP 'rasd-pilot-rights.sdb'
    & secedit.exe /export /cfg $inf /areas USER_RIGHTS | Out-Null
    $lines = @(Get-Content $inf)
    $at = -1; for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^SeBatchLogonRight\s*=') { $at = $i } }
    $have = @(); if ($at -ge 0) { $have = @(($lines[$at] -split '=', 2)[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    if ($Revoke) { $want = @($have | Where-Object { $_ -notin $sids }) } else { $want = @($have + $sids | Select-Object -Unique) }
    $new = 'SeBatchLogonRight = ' + ($want -join ',')
    if ($at -ge 0) { $lines[$at] = $new }
    else { $lines = $lines | ForEach-Object { $_; if ($_ -eq '[Privilege Rights]') { $new } } }
    Set-Content -Path $inf -Value $lines -Encoding Unicode
    & secedit.exe /configure /db $db /cfg $inf /areas USER_RIGHTS | Out-Null
    Remove-Item $inf, $db -Force -ErrorAction SilentlyContinue
    Write-Host ("batch logon right " + $(if ($Revoke) { 'withdrawn from' } else { 'given to' }) + " $($Accounts -join ', ')")
}

$CreateUsers = $Mode -in 'users', 'remove-users'
$Remove = $Mode -in 'remove', 'remove-users'
$Install = $Mode -eq 'install'
if ($CreateUsers) {
    Import-Module ActiveDirectory
    foreach ($n in $names) {
        $found = Get-ADUser -Filter "SamAccountName -eq '$n'" -ErrorAction SilentlyContinue
        if ($Remove) { if ($found) { Remove-ADUser $found -Confirm:$false; Write-Host "removed $n" }; continue }
        $secure = ConvertTo-SecureString $Password -AsPlainText -Force
        if ($found) { Set-ADAccountPassword $found -Reset -NewPassword $secure; Enable-ADAccount $found; Write-Host "reset $n" }
        else {
            New-ADUser -Name $n -SamAccountName $n -AccountPassword $secure -Enabled $true -PasswordNeverExpires $true `
                -Description 'RASD lab pilot: ordinary activity, no rights'
            Write-Host "created $n"
        }
    }
    return
}

if ($Remove) {
    foreach ($n in $names) { Unregister-ScheduledTask -TaskName "RASD Pilot $n" -Confirm:$false -ErrorAction SilentlyContinue }
    $domain = (Get-CimInstance Win32_ComputerSystem).Domain.Split('.')[0].ToUpper()
    Set-PilotBatchLogon -Accounts ($names | ForEach-Object { "$domain\$_" }) -Revoke
    Remove-Item $home_ -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host 'pilot activity removed'
    return
}

if ($Install) {
    New-Item -ItemType Directory -Force -Path "$home_\docs" | Out-Null
    $topics = 'leave schedule', 'printer queue', 'meeting notes', 'parking list', 'canteen menu', 'stock count', 'shift rota', 'travel form'
    foreach ($t in $topics) { Set-Content -Path ("$home_\docs\" + ($t -replace ' ', '_') + '.txt') -Value ("$t`r`n" + ('ordinary line ' * 40)) -Encoding UTF8 }
    $activity = @'
$ErrorActionPreference = 'SilentlyContinue'
Start-Sleep -Seconds (Get-Random -Minimum 5 -Maximum 150)
$docs = Get-ChildItem 'C:\ProgramData\RasdPilot\docs' -File
foreach ($d in ($docs | Get-Random -Count (Get-Random -Minimum 1 -Maximum 4))) { Get-Content $d.FullName | Out-Null }
$note = Join-Path $env:TEMP ("note-" + (Get-Date -Format 'HHmm') + '.txt')
"seen $(Get-Date -Format o)" | Set-Content $note
& whoami.exe | Out-Null
& ipconfig.exe /all | Out-Null
& tasklist.exe | Out-Null
& findstr.exe /c:"ordinary" (Join-Path 'C:\ProgramData\RasdPilot\docs' 'meeting_notes.txt') | Out-Null
Get-ChildItem "$env:LOGONSERVER\NETLOGON" | Out-Null
$web = '__WEBHOST__'
if ($web) {
    foreach ($p in ('/', '/index.html', '/about', '/news', '/contact', '/products') | Get-Random -Count (Get-Random -Minimum 1 -Maximum 4)) {
        & curl.exe -s -m 8 -o NUL -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) pilot' "http://$web$p"
        Start-Sleep -Seconds (Get-Random -Minimum 1 -Maximum 6)
    }
}
Remove-Item $note -Force
'@
    Set-Content -Path "$home_\activity.ps1" -Value $activity.Replace('__WEBHOST__', $WebHost) -Encoding UTF8
    $domain = (Get-CimInstance Win32_ComputerSystem).Domain.Split('.')[0].ToUpper()
    Set-PilotBatchLogon -Accounts ($names | ForEach-Object { "$domain\$_" })
    $offset = 0
    foreach ($n in $names) {
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoLogo -NonInteractive -File `"$home_\activity.ps1`""
        $start = (Get-Date).AddMinutes(2 + $offset)
        $trigger = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Minutes ($EveryMinutes + $offset)) -RepetitionDuration (New-TimeSpan -Days 30)
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -StartWhenAvailable
        Register-ScheduledTask -TaskName "RASD Pilot $n" -Action $action -Trigger $trigger -Settings $settings `
            -User "$domain\$n" -Password $Password -RunLevel Limited -Force | Out-Null
        Write-Host "registered RASD Pilot $n (every $($EveryMinutes + $offset) min as $domain\$n)"
        $offset += 2
    }
}

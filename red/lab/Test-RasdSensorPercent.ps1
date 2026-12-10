<#
.SYNOPSIS
    RASD lab: how does each process sensor of this host write a command line that holds a percent sign? One harmless command.
.DESCRIPTION
    A rule is written for the command line a process received, and it reads the record a sensor wrote. Sysmon has
    been seen to write each percent sign of a command line twice in the CommandLine of its process creation event,
    while Security 4688 and the ParentCommandLine of a child's Sysmon event keep it once. A rule that needs what
    follows the sign then misses its own behaviour on one sensor. `rasd fuzz` holds every rule to the form a sensor
    was seen to write, so the host is asked here once, and what it wrote is in detect/evasion/programs.yml (sensors).

    One command runs: cmd.exe echoes the tag and "50%done" to NUL and starts hostname.exe, so the same command line
    is recorded as a process's own and as its child's parent. Nothing is created or changed. The three records are
    read from each event's own data, not from its rendered message, which Windows cannot always render for a record
    with a percent sign in it. The tag is on the command line, so an alert on a record is counted as a canary's.

    Each case prints once, twice, neither or no record, and the text that was read. Exit code 0 when all three
    records were read.

    Every statement is one line and none is a here-string, so the file can also be given to a run command that
    joins its lines. Lab use only: an elevated Windows PowerShell 5.1 on a VM marked as a RASD lab host.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [string] $Tag = 'rasd-canary-5c1d0e7a9b42'
)
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
if ([Environment]::GetEnvironmentVariable('RASD_LAB_HOST','Machine') -ne $env:COMPUTERNAME) { throw 'not marked as a RASD lab host' }
Write-Host ((Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version + ' ' + [DateTime]::UtcNow.ToString('o'))
$service = Get-CimInstance Win32_Service | Where-Object { $_.Name -like 'Sysmon*' } | Select-Object -First 1
if ($service) { Write-Host ('Sysmon ' + (Get-Item $service.PathName.Trim('"')).VersionInfo.FileVersion) } else { Write-Host 'Sysmon is not installed' }
$typed = 'echo {0} 50%done >NUL & hostname.exe' -f $Tag
$from = (Get-Date).AddSeconds(-2)
& (Join-Path $env:SystemRoot 'System32\cmd.exe') /c $typed | Out-Null
Start-Sleep -Seconds 5
function Records($log, $id) { @(Get-WinEvent -FilterHashtable @{LogName=$log; Id=$id; StartTime=$from} -ErrorAction SilentlyContinue | Where-Object { $_.ToXml() -like ('*' + $Tag + '*') }) }
$sysmon = Records 'Microsoft-Windows-Sysmon/Operational' 1
$own = $sysmon | Where-Object { $_.Properties[4].Value -like '*cmd.exe' } | Select-Object -First 1
$child = $sysmon | Where-Object { $_.Properties[4].Value -like '*hostname.exe' } | Select-Object -First 1
$security = Records 'Security' 4688 | Select-Object -First 1
$read = [ordered]@{}
$read['sysmon_command_line'] = if ($own) { [string]$own.Properties[10].Value } else { '' }
$read['sysmon_parent_command_line'] = if ($child) { [string]$child.Properties[21].Value } else { '' }
$read['security_command_line'] = if ($security) { [string]($security.Properties | ForEach-Object { $_.Value } | Where-Object { $_ -like ('*' + $Tag + '*') } | Select-Object -First 1) } else { '' }
foreach ($name in $read.Keys) { $text = $read[$name]; $state = if (-not $text) { 'no record' } elseif ($text.Contains('50%%done')) { 'twice' } elseif ($text.Contains('50%done')) { 'once' } else { 'neither' }; Write-Host ('{0}: {1}: {2}' -f $name, $state, $text) }
if (@($read.Values | Where-Object { $_ }).Count -eq 3) { exit 0 } else { exit 2 }

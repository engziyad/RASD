<#
.SYNOPSIS
    RASD-Red · T1685.005 · wevtutil cl the Task Scheduler and WinRM operational logs with a backup first (writes System 104)
.DESCRIPTION
    Clears Microsoft-Windows-TaskScheduler/Operational and Microsoft-Windows-WinRM/Operational, the two
    operational logs intruders empty after scheduled-task and remote-shell use. A log that is disabled on
    this host is skipped and named.
    Lab use only: an elevated session on a disposable VM whose logs are already forwarded.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker,
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [Parameter(Mandatory)] [switch] $IncludeSensorTampering
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
if (-not $IncludeSensorTampering) { throw 'Refusing to run without -IncludeSensorTampering: this step blinds a sensor of this host.' }
. (Join-Path $PSScriptRoot '..\..\lab\RasdLabGuard.ps1')
Assert-RasdLab

function Clear-WithBackup([string] $Log, [string] $Tag) {
    $backup = Join-Path $env:TEMP "$Tag-before-clear-$Marker.evtx"
    if (Test-Path -LiteralPath $backup) { throw "backup target already exists: $backup" }
    & wevtutil.exe cl $Log "/bu:$backup"
    if ($LASTEXITCODE -ne 0) { throw "wevtutil.exe cl $Log exited with $LASTEXITCODE" }
    Write-Host "$Log backed up to $backup and cleared"
}

foreach ($pair in @(@('Microsoft-Windows-TaskScheduler/Operational', 'taskscheduler'), @('Microsoft-Windows-WinRM/Operational', 'winrm'))) {
    $info = Get-WinEvent -ListLog $pair[0] -ErrorAction SilentlyContinue
    if (-not $info -or -not $info.IsEnabled) { Write-Warning "$($pair[0]) is not enabled here: skipped"; continue }
    Clear-WithBackup $pair[0] $pair[1]
}

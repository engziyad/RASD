<#
.SYNOPSIS
    RASD-Red · T1685.005 · Stop the Sysmon service (writes Sysmon 4 and Service Control Manager 7036)
.DESCRIPTION
    Stops the Sysmon service for 60 seconds of blindness. cleanup.ps1 starts it again. RASD-Silence must
    read the Sysmon state record as the cut sysmon_state_stopped and the restart as sysmon_state_started.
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

$svc = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $svc) { throw 'no Sysmon service on this host' }
if ($svc.Status -ne 'Running') { throw "$($svc.Name) is not running" }
$stamp = Join-Path $env:TEMP "sysmon-stopped-$Marker.txt"
[System.IO.File]::WriteAllText($stamp, $svc.Name)
Stop-Service -Name $svc.Name -Force
Write-Host "$($svc.Name) stopped; blind for 60 seconds"
Start-Sleep -Seconds 60

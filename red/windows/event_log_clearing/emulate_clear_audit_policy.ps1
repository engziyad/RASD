<#
.SYNOPSIS
    RASD-Red · T1685.005 · auditpol /clear with a backup first (writes Security 4719)
.DESCRIPTION
    Backs the audit policy up with auditpol /backup, then clears it: from that moment the Security log
    records nothing the policy covered. cleanup.ps1 restores the backup. RASD-Silence must read the 4719
    records as the cut audit_policy_changed.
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

$backup = Join-Path $env:TEMP "auditpol-before-clear-$Marker.csv"
if (Test-Path -LiteralPath $backup) { throw "backup target already exists: $backup" }
& auditpol.exe /backup "/file:$backup"
if ($LASTEXITCODE -ne 0) { throw "auditpol /backup exited with $LASTEXITCODE" }
& auditpol.exe /clear /y
if ($LASTEXITCODE -ne 0) { throw "auditpol /clear exited with $LASTEXITCODE" }
Write-Host "audit policy backed up to $backup and cleared (cleanup restores it)"

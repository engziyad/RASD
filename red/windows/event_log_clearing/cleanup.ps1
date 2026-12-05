<#
.SYNOPSIS
    RASD-Red cleanup · event_log_clearing. Exit code 0 only when verified clean.
.DESCRIPTION
    Removes the test log created by step 1, restores the audit policy the sensor-tampering step
    cleared and starts Sysmon again if that step stopped it. The log backups written by the opt-in
    steps are kept on purpose: they are the evidence of those steps.
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'   # the runner's 'Stop' is inherited; native stderr must not throw (Windows PowerShell 5.1)

$LogName = 'R' + $Marker.Substring($Marker.Length - 8)
if ([System.Diagnostics.EventLog]::Exists($LogName)) {
    Remove-EventLog -LogName $LogName -ErrorAction SilentlyContinue
}
$clean = $true
if ([System.Diagnostics.EventLog]::Exists($LogName)) { Write-Warning "[cleanup] test log $LogName still exists"; $clean = $false }
else { Write-Host "[cleanup] verified: test log $LogName removed" }

$policy = Join-Path $env:TEMP "auditpol-before-clear-$Marker.csv"
if (Test-Path -LiteralPath $policy) {
    & auditpol.exe /restore "/file:$policy" | Out-Null
    $now = Join-Path $env:TEMP "auditpol-after-restore-$Marker.csv"
    & auditpol.exe /backup "/file:$now" | Out-Null
    $settings = { param($path) Get-Content -LiteralPath $path | Select-Object -Skip 1 | Where-Object { ($_ -split ',', 7 | Select-Object -Skip 4) -join '' } | Sort-Object }
    $want = @(& $settings $policy)
    $got = @(& $settings $now)
    Remove-Item -LiteralPath $now -ErrorAction SilentlyContinue
    if (Compare-Object $want $got) { Write-Warning '[cleanup] the audit policy differs from its backup'; $clean = $false }
    else { Write-Host '[cleanup] verified: audit policy restored from its backup' }
}

$stopped = Join-Path $env:TEMP "sysmon-stopped-$Marker.txt"
if (Test-Path -LiteralPath $stopped) {
    $name = (Get-Content -LiteralPath $stopped -Raw).Trim()
    Start-Service -Name $name -ErrorAction SilentlyContinue
    if ((Get-Service -Name $name).Status -eq 'Running') {
        Remove-Item -LiteralPath $stopped
        Write-Host "[cleanup] verified: $name running again"
    } else { Write-Warning "[cleanup] $name is not running"; $clean = $false }
}
if ($clean) { exit 0 }
exit 1

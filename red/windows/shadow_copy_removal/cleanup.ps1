<#
.SYNOPSIS
    RASD-Red cleanup · shadow_copy_removal. Exit code 0 only when verified clean.
.DESCRIPTION
    Reads the shadow copy IDs this run recorded (one per step); a copy that still exists is deleted by
    its ID (never any other). Then the stage folder is removed, and the marker folder when it is empty.
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$root = Join-Path $env:ProgramData $Marker
$dir = Join-Path $root 'shadow_copy_removal'
foreach ($name in 'shadow.txt', 'shadow-ps.txt') {
    $record = Join-Path $dir $name
    if (-not (Test-Path -LiteralPath $record)) { continue }
    $id = (Get-Content -LiteralPath $record -Raw).Trim()
    $left = @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction SilentlyContinue | Where-Object { $_.ID -eq $id })
    foreach ($s in $left) { Remove-CimInstance -InputObject $s -ErrorAction SilentlyContinue }
    if (@(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction SilentlyContinue | Where-Object { $_.ID -eq $id }).Count) {
        Write-Warning "[cleanup] shadow copy $id still exists"; exit 1
    }
}
Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
if ((Test-Path -LiteralPath $root) -and -not @(Get-ChildItem -LiteralPath $root -Force).Count) { Remove-Item -LiteralPath $root -Force }
if (Test-Path -LiteralPath $dir) { Write-Warning "[cleanup] $dir still exists"; exit 1 }
Write-Host "[cleanup] verified: no shadow copy or folder of $Marker is left"
exit 0

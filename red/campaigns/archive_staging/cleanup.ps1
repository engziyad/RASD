<#
.SYNOPSIS
    RASD-Red campaign cleanup · archive_staging. Exit code 0 only when verified clean.
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$root = Join-Path $env:ProgramData $Marker
$dir = Join-Path $root 'archive_staging'
Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
if ((Test-Path -LiteralPath $root) -and -not @(Get-ChildItem -LiteralPath $root -Force).Count) { Remove-Item -LiteralPath $root -Force }
if (Test-Path -LiteralPath $dir) { Write-Warning "[cleanup] $dir still exists"; exit 1 }
Write-Host "[cleanup] verified: staged archive of $Marker removed"
exit 0

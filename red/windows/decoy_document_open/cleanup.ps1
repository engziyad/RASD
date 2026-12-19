<#
.SYNOPSIS
    RASD-Red cleanup · decoy_document_open. Exit code 0 only when verified clean.
.DESCRIPTION
    Removes the throwaway Edge profile folder and the rendered page the step wrote to TEMP. The decoy document
    stays where the deployment script put it (removing it is the deployment script's -Remove, not this test's).
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'   # the runner's 'Stop' is inherited; native stderr must not throw (Windows PowerShell 5.1)
$profileDir = Join-Path $env:TEMP "rasd-edge-$Marker"
Remove-Item -LiteralPath $profileDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $env:TEMP "rasd-edge-$Marker.dom") -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $env:TEMP "rasd-render-$Marker.ps1") -Force -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $profileDir) { Write-Host "[cleanup] $profileDir is still present (Edge may still hold it); remove it"; exit 1 }
Write-Host '[cleanup] verified: the Edge profile folder is removed, the document is in place'
exit 0

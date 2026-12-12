<#
.SYNOPSIS
    RASD-Red campaign stage · T1560.001 · stage files and pack them with the built-in tar.exe.
.DESCRIPTION
    Writes five documents under C:\ProgramData\<marker>\archive_staging\data and packs them with
    tar.exe into stage-<marker>.zip in the same folder: the collection step before exfiltration.
    Nothing leaves the host. Needs tar.exe (Windows 10 1803 and Windows Server 2019 or later).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker,
    [Parameter(Mandatory)] [switch] $LabConfirmed
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot '..\..\lab\RasdLabGuard.ps1')
Assert-RasdLab

$dir = Join-Path $env:ProgramData "$Marker\archive_staging"
$data = Join-Path $dir 'data'
New-Item -ItemType Directory -Path $data -Force | Out-Null
foreach ($i in 1..5) { [System.IO.File]::WriteAllText((Join-Path $data ('report{0}.txt' -f $i)), "RASD staged file $i of $Marker") }
& tar.exe -a -c -f (Join-Path $dir "stage-$Marker.zip") -C $data .
if ($LASTEXITCODE -ne 0) { throw "tar.exe exited with $LASTEXITCODE" }
Write-Host "[T1560.001] staged archive $dir\stage-$Marker.zip"

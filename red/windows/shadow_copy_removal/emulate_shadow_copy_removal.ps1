<#
.SYNOPSIS
    RASD-Red · T1490 · create one shadow copy, then delete that copy with vssadmin.
.DESCRIPTION
    Creates a shadow copy of the system volume through Win32_ShadowCopy, writes its ID to
    C:\ProgramData\<marker>\shadow_copy_removal\shadow.txt, and deletes exactly that copy with
    "vssadmin delete shadows /shadow={id} /quiet", the command ransomware runs on every copy. No
    other shadow copy is touched. Requires an elevated session on a Windows Server lab VM.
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
Assert-RasdIsolatedLab      # deletes or encrypts: the isolated lab only, never a hosted runner

$dir = Join-Path $env:ProgramData "$Marker\shadow_copy_removal"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$volume = $env:SystemDrive + '\'
$made = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $volume; Context = 'ClientAccessible' }
if ($made.ReturnValue -ne 0 -or -not $made.ShadowID) { throw "Win32_ShadowCopy.Create returned $($made.ReturnValue)" }
$id = [string]$made.ShadowID
[System.IO.File]::WriteAllText((Join-Path $dir 'shadow.txt'), $id)
Write-Host "[T1490] shadow copy $id created for this run"
& vssadmin.exe delete shadows "/shadow=$id" /quiet
if ($LASTEXITCODE -ne 0) { throw "vssadmin exited with $LASTEXITCODE" }
Write-Host "[T1490] vssadmin deleted shadow copy $id"

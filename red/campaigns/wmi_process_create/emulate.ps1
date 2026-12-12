<#
.SYNOPSIS
    RASD-Red campaign stage · T1047 · start a process through WMI (Win32_Process.Create).
.DESCRIPTION
    Asks WMI to start "cmd.exe /c echo <marker> > C:\ProgramData\<marker>\wmi_process_create\out.txt".
    WmiPrvSE.exe becomes the parent of cmd.exe, the shape remote WMI execution leaves on a host.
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

$dir = Join-Path $env:ProgramData "$Marker\wmi_process_create"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$out = Join-Path $dir 'out.txt'
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "cmd.exe /c echo $Marker > `"$out`"" }
if ($r.ReturnValue -ne 0) { throw "Win32_Process.Create returned $($r.ReturnValue)" }
foreach ($i in 1..20) { if (Test-Path -LiteralPath $out) { break }; Start-Sleep -Milliseconds 250 }
Write-Host "[T1047] WMI started process $($r.ProcessId) for $Marker"

<#
.SYNOPSIS
    RASD-Red · T1490 · create one shadow copy, then delete that copy from a PowerShell command line through WMI.
.DESCRIPTION
    Creates a shadow copy of the system volume through Win32_ShadowCopy, writes its ID to
    C:\ProgramData\<marker>\shadow_copy_removal\shadow-ps.txt, and deletes exactly that copy with a second
    PowerShell whose command line reads the class and removes the instance with Remove-CimInstance, the
    one-liner ransomware runs on every copy. No other shadow copy is touched. Requires an elevated session
    on a Windows Server lab VM.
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
if ($id -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { throw "unexpected shadow copy ID $id" }
[System.IO.File]::WriteAllText((Join-Path $dir 'shadow-ps.txt'), $id)
Write-Host "[T1490] shadow copy $id created for this run"
# no double quote inside the code: Windows PowerShell 5.1 passes an argument to a program without escaping the double
# quotes in it, so -Filter "ID='{...}'" reached the child as ID='{...}', a bare word it read as ID={...}, an invalid WQL
# query (the first lab run, 17 Dec 2026); the WQL value is quoted with single quotes, doubled inside a single-quoted string
$code = "Get-CimInstance Win32_ShadowCopy -Filter 'ID=''$id''' | Remove-CimInstance"
& powershell.exe -NoProfile -NonInteractive -Command $code
if ($LASTEXITCODE -ne 0) { throw "powershell exited with $LASTEXITCODE" }
Write-Host "[T1490] PowerShell removed shadow copy $id through Win32_ShadowCopy"

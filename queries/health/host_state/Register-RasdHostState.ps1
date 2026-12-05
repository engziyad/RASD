<#
.SYNOPSIS
    Run Write-RasdHostState.ps1 every fifteen minutes as SYSTEM, from a copy under ProgramData.

.DESCRIPTION
    Copies the writer to C:\ProgramData\RASD\Write-RasdHostState.ps1 and registers the scheduled task
    "RASD Host State". -Remove takes both away again. Needs an elevated session.
#>
[CmdletBinding()]
param([switch] $Remove)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TaskName = 'RASD Host State'
$Folder = Join-Path $env:ProgramData 'RASD'
$Target = Join-Path $Folder 'Write-RasdHostState.ps1'

if ($Remove) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Target -Force -ErrorAction SilentlyContinue
    Write-Host "removed $TaskName"
    return
}

New-Item -ItemType Directory -Path $Folder -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Write-RasdHostState.ps1') -Destination $Target -Force
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Target`""
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
& $Target
Write-Host "registered $TaskName; the first record is in the Application log now"

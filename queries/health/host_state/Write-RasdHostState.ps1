<#
.SYNOPSIS
    RASD-Health host state: one Application event that records what this host's sensors are set to.

.DESCRIPTION
    Writes event 7101 from the source RASD-HostState to the Application log. Its message is one JSON
    object: the SHA-256 of the running Sysmon configuration as Sysmon itself prints it (banner lines
    dropped), the SHA-256 of the audit policy settings (auditpol /backup, only the lines that carry a
    setting, sorted), and the state of the Sysmon and Splunk forwarder services.

    It reads and records; it changes nothing on the host. Register-RasdHostState.ps1 runs it every
    fifteen minutes, the RASD forwarder app sends event 7101 to the wineventlog index, and
    `rasd health audit cause` reads the records back to say what changed before a feed went silent.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Source = 'RASD-HostState'
if (-not [System.Diagnostics.EventLog]::SourceExists($Source)) {
    New-EventLog -LogName Application -Source $Source
}

function Get-TextSha256([string] $Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
        return -join ($bytes | ForEach-Object { $_.ToString('x2') })
    } finally { $sha.Dispose() }
}

$banner = '^\s*(System Monitor v|By Mark Russinovich|Copyright \(C\)|Sysinternals - |Using libxml2|Current configuration:)'
$sysmon = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
$configHash = $null
if ($sysmon) {
    $exe = Join-Path $env:windir ($sysmon.Name + '.exe')
    if (Test-Path -LiteralPath $exe) {
        $lines = (& $exe -c 2>&1 | Out-String) -split "`r?`n" | Where-Object { $_.Trim() -and $_ -notmatch $banner }
        $configHash = Get-TextSha256 ($lines -join "`n")
    }
}

$backup = Join-Path $env:TEMP ('rasd-hoststate-' + [guid]::NewGuid().ToString('N') + '.csv')
$auditHash = $null
& auditpol.exe /backup "/file:$backup" | Out-Null
if (Test-Path -LiteralPath $backup) {
    $rows = Get-Content -LiteralPath $backup | Select-Object -Skip 1 |
        Where-Object { (($_ -split ',', 7) | Select-Object -Skip 4) -join '' } | Sort-Object
    $auditHash = Get-TextSha256 ($rows -join "`n")
    Remove-Item -LiteralPath $backup -Force
}

$forwarder = Get-Service -Name SplunkForwarder -ErrorAction SilentlyContinue
$state = [ordered]@{
    rasd_host_state      = 1
    sysmon_service       = if ($sysmon) { [string] $sysmon.Status } else { 'absent' }
    sysmon_config_sha256 = $configHash
    audit_policy_sha256  = $auditHash
    forwarder_service    = if ($forwarder) { [string] $forwarder.Status } else { 'absent' }
}
Write-EventLog -LogName Application -Source $Source -EventId 7101 -EntryType Information -Message ($state | ConvertTo-Json -Compress)

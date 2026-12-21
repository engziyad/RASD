<#
.SYNOPSIS
    RASD-Red campaign runner: one multi-step attack chain, one run marker, cleanup by that marker only.

.DESCRIPTION
    Runs a campaign from purple/campaigns/campaigns.json (written by `rasd campaign --write`):

      1. refuses without -LabConfirmed, then the lab guard checks the machine itself;
      2. gives the whole chain ONE random run marker (rasd_xxxxxxxx) and runs the stages in order,
         each step script with -Marker and -LabConfirmed, honouring its opt-in, admin need and parameters;
         a stage marked as_user lab_user runs as a temporary local user named after the marker
         (red/lab/RasdLabUser.ps1), removed by that marker as soon as the step has ended;
      3. collects each offensive test's DFIR artifacts, then runs every cleanup once, LAST STAGE FIRST,
         each given only the marker, and records it as verified / manual / failed;
      4. writes emulation-results.json in the format `rasd evidence` reads, each record carrying the
         campaign and stage it belongs to.

    `rasd campaign show <id>` prints the telemetry each stage must leave and the detections it must raise.

.EXAMPLE
    .\Invoke-RasdCampaign.ps1 -List
    .\Invoke-RasdCampaign.ps1 -Campaign lotl -LabConfirmed -DryRun
    .\Invoke-RasdCampaign.ps1 -Campaign apt -LabConfirmed -IncludeCredentialAccess -Spn MSSQLSvc/sql01.lab.local:1433 -Target lab-fs01
#>
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run', Mandatory)] [string] $Campaign,
    [Parameter(ParameterSetName = 'Run', Mandatory)] [switch] $LabConfirmed,
    [Parameter(ParameterSetName = 'Run')] [switch] $IncludeCredentialAccess,
    [Parameter(ParameterSetName = 'Run')] [switch] $IncludeSecurityLogClear,
    [Parameter(ParameterSetName = 'Run')] [switch] $IncludeSensorTampering,
    [Parameter(ParameterSetName = 'Run')] [string] $Spn,
    [Parameter(ParameterSetName = 'Run')] [string] $SpnList,
    [Parameter(ParameterSetName = 'Run')] [string] $Target,
    [Parameter(ParameterSetName = 'Run')] [string] $UserList,
    [Parameter(ParameterSetName = 'Run')] [pscredential] $DecoyCredential,
    [Parameter(ParameterSetName = 'Run')] [string] $OutDir,
    [Parameter(ParameterSetName = 'Run')] [switch] $DryRun,
    [Parameter(ParameterSetName = 'List', Mandatory)] [switch] $List
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ExitManual = 3
$Root = Split-Path -Parent $PSScriptRoot
# Windows PowerShell 5.1 writes a JSON array to the pipeline as ONE object, so @(... | ConvertFrom-Json) is a list of one
# list and every lookup below returned the whole catalog: the first live run (16 Dec 2026) ran all 23 stages of the
# four campaigns under one marker. Taken as a value first, @() keeps the array's own elements on 5.1 and on 7.
$catalog = Get-Content -LiteralPath (Join-Path $Root 'purple\campaigns\campaigns.json') -Raw | ConvertFrom-Json
$catalog = @($catalog)

if ($List) {
    foreach ($c in $catalog) { '{0,-12} {1,2} stages  {2}' -f $c.id, @($c.stages).Count, $c.name }
    return
}

if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot 'lab\RasdLabGuard.ps1')
Assert-RasdLab -DryRun:$DryRun
. (Join-Path $PSScriptRoot 'lab\RasdLabUser.ps1')
$camp = $catalog | Where-Object { $_.id -eq $Campaign } | Select-Object -First 1
if (-not $camp) { throw "No campaign '$Campaign' (see -List)." }

$onWindows = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
if (-not $onWindows -and -not $DryRun) { throw 'Campaigns run on Windows. Use -DryRun to preview the plan on another OS.' }
$IsAdmin = $false
if ($onWindows) {
    $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
$Marker = 'rasd_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$HostName = [System.Net.Dns]::GetHostName()
# the host's addresses: a domain controller logs a Kerberos ticket and a web server a request by the client's address,
# and `rasd evidence` binds those records to a step through them (the first live run, 16 Dec 2026, recorded none)
$HostIps = @(foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
    if ($nic.OperationalStatus -ne 'Up') { continue }
    foreach ($a in $nic.GetIPProperties().UnicastAddresses) {
        if (-not [System.Net.IPAddress]::IsLoopback($a.Address)) { ($a.Address.IPAddressToString -split '%')[0] }
    }
})
$Available = @{ Spn = $Spn; SpnList = $SpnList; Target = $Target; UserList = $UserList; DecoyCredential = $DecoyCredential }
$OptIn = @{ IncludeCredentialAccess = [bool]$IncludeCredentialAccess; IncludeSecurityLogClear = [bool]$IncludeSecurityLogClear; IncludeSensorTampering = [bool]$IncludeSensorTampering }
$RunStart = Get-Date

function Get-List($obj, [string] $name) {
    if ($obj.PSObject.Properties[$name] -and $obj.$name) { @($obj.$name) } else { @() }
}
function Get-AsUser($s) {
    if ($s.PSObject.Properties['as_user'] -and $s.as_user) { [string]$s.as_user } else { $null }
}
function Test-IsolatedLabOnly($s) {
    # a stage of the impact tactic (it deletes or encrypts); an older campaigns.json has no such key
    [bool]($s.PSObject.Properties['isolated_lab_only'] -and $s.isolated_lab_only)
}
function Get-SkipReason($s) {
    if ((Test-IsolatedLabOnly $s) -and ($hosted = Get-RasdHostedRunner)) { return "isolated lab only: this machine is $hosted" }
    if ($s.opt_in -and -not $OptIn[$s.opt_in]) { return "opt-in: add -$($s.opt_in)" }
    if (($s.needs_admin -or (Get-AsUser $s)) -and -not $IsAdmin -and $onWindows) { return 'requires an elevated session' }
    $missing = @(Get-List $s 'parameters' | Where-Object { -not $Available[$_] })
    if ($missing.Count) { return 'missing parameter: -' + ($missing -join ', -') }
    return $null
}

if (-not $DryRun) {
    if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot ('results\campaign-' + $camp.id + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
    $OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

$Results = [System.Collections.Generic.List[object]]::new()
Write-Host "campaign $($camp.id), run marker: $Marker" -ForegroundColor DarkGray
foreach ($s in $camp.stages) {
    $reason = Get-SkipReason $s
    if ($DryRun) {
        $state = if ($reason) { "skip ($reason)" } elseif (Get-AsUser $s) { 'run as a temporary lab user' } else { 'run' }
        '{0,2} {1,-22} {2,-11} {3}' -f $s.n, $s.id, $s.technique, $state
        continue
    }
    $rec = [pscustomobject][ordered]@{
        campaign = $camp.id; stage = $s.id; technique = $s.technique; test = $s.test; step = $s.step; name = $s.name
        detections = @(Get-List $s 'expected'); correlations = @(Get-List $s 'correlations')
        status = 'skipped'; reason = $reason; host = $HostName; host_netbios = $env:COMPUTERNAME; host_ips = $HostIps; user = "$env:USERDOMAIN\$env:USERNAME"
        marker = $Marker; bind = $s.bind; utc_start = $null; utc_end = $null; error = $null; cleanup = 'not-run'; artifacts = @()
        as_user = (Get-AsUser $s); lab_user_cleanup = $null
        targets = @(if ((Get-List $s 'parameters') -contains 'Target' -and $Target) { $Target })
    }
    if ($reason) {
        Write-Warning "[$($s.technique)] $($s.name) - skipped ($reason)"
        $Results.Add($rec)
        continue
    }
    $splat = @{ Marker = $Marker; LabConfirmed = $true }
    if ($s.opt_in) { $splat[$s.opt_in] = $true }
    foreach ($p in (Get-List $s 'parameters')) { $splat[$p] = $Available[$p] }
    Write-Host "[$($s.n)] [$($s.technique)] $($s.name)" -ForegroundColor Cyan
    $rec.utc_start = (Get-Date).ToUniversalTime().ToString('o')
    try {
        $stepScript = Join-Path $Root (Join-Path $s.folder $s.script)
        if ($rec.as_user -eq 'lab_user') {
            # the record must name a user, not the machine account the run command runs as
            $rec.user = "$env:COMPUTERNAME\$Marker"
            $asUser = Invoke-RasdAsLabUser -Marker $Marker -Script $stepScript -Parameters $splat
            $asUser.output | Out-Host
            $rec.lab_user_cleanup = Remove-RasdLabUser -Marker $Marker
            if ($asUser.exit -ne 0) { throw "the step as $($asUser.user) ended with $($asUser.exit)" }
        } elseif ($rec.as_user) {
            throw "unknown as_user '$($rec.as_user)'"
        } else {
            & $stepScript @splat | Out-Host
        }
        $rec.status = 'executed'
    } catch {
        $rec.status = 'error'
        $rec.error = $_.Exception.Message
        Write-Warning "[$($s.id)] $($rec.error)"
    }
    $rec.utc_end = (Get-Date).ToUniversalTime().ToString('o')
    $Results.Add($rec)
    Start-Sleep -Seconds 2
}
if ($DryRun) { return }

# artifacts first (cleanup destroys them), then each cleanup once, last stage first, given only the marker
$ran = @($Results | Where-Object { $_.status -ne 'skipped' })
$done = @{}
for ($i = $camp.stages.Count - 1; $i -ge 0; $i--) {
    $s = $camp.stages[$i]
    $mine = @($ran | Where-Object { $_.stage -eq $s.id })
    if (-not $mine.Count -or -not $s.cleanup) { continue }
    $folder = Join-Path $Root $s.folder
    $key = "$folder|$($s.cleanup)"
    if ($done.ContainsKey($key)) { foreach ($r in $mine) { $r.cleanup = $done[$key] }; continue }
    $artifacts = @()
    if ($s.collect) {
        $dir = Join-Path $OutDir $s.test
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        try {
            foreach ($p in @(& (Join-Path $folder $s.collect) -Marker $Marker -OutDir $dir)) {
                if ($p -is [string] -and (Test-Path -LiteralPath $p)) {
                    $artifacts += [pscustomobject]@{ path = $p; sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() }
                }
            }
        } catch { Write-Warning "[$($s.id)] collect: $($_.Exception.Message)" }
    }
    $global:LASTEXITCODE = 0
    try {
        & (Join-Path $folder $s.cleanup) -Marker $Marker | Out-Host
        $state = switch ($LASTEXITCODE) { 0 { 'verified' } $ExitManual { 'manual' } default { 'failed' } }
    } catch {
        $state = 'failed'
        Write-Warning "[$($s.id)] cleanup: $($_.Exception.Message)"
    }
    $done[$key] = $state
    foreach ($r in $mine) { $r.cleanup = $state; $r.artifacts = $artifacts }
}

# a stage run as a lab user removed its user at once; checked again by the marker, recorded on every such stage
$asUserRun = @($Results | Where-Object { $_.as_user -and $_.status -ne 'skipped' })
if ($asUserRun.Count) {
    $state = Remove-RasdLabUser -Marker $Marker
    foreach ($r in $asUserRun) { if ($r.lab_user_cleanup -ne 'verified' -or $state -ne 'verified') { $r.lab_user_cleanup = $state } }
}

$resultsPath = Join-Path $OutDir 'emulation-results.json'
[System.IO.File]::WriteAllText($resultsPath, (ConvertTo-Json -InputObject @($Results) -Depth 5))
$executed = @($Results | Where-Object { $_.status -eq 'executed' }).Count
$failed = @($Results | Where-Object { $_.cleanup -eq 'failed' -or $_.lab_user_cleanup -eq 'failed' }).Count
Write-Host "`n[+] campaign $($camp.id): $executed/$($Results.Count) stage(s) executed, $failed cleanup failure(s) - results: $resultsPath" -ForegroundColor Green
Write-Host ("  & '{0}' -Since '{1}' -OutFile .\lab-export.jsonl" -f (Join-Path $PSScriptRoot 'Export-LabTelemetry.ps1'), $RunStart.ToString('yyyy-MM-dd HH:mm:ss'))
Write-Host "  rasd evidence --results `"$resultsPath`" --logs lab-export.jsonl"
if ($failed) { exit 1 }

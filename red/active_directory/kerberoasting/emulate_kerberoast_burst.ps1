<#
.SYNOPSIS
    RASD-Red · T1558.003 · request one service ticket for each lab SPN of a list.
.DESCRIPTION
    Reads lab SPNs from -SpnList (5 to 12, each held by a different user account) and requests
    one service ticket for each with System.IdentityModel.Tokens.KerberosRequestorSecurityToken,
    seconds apart, so the domain controller logs one 4769 per service account from this host.
    That is the volume a Kerberoasting tool leaves, whatever the encryption type. Nothing is
    exported, saved or cracked. Lab use only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker,
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [Parameter(Mandatory)] [string] $SpnList
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot '..\..\lab\RasdLabGuard.ps1')
Assert-RasdLab

$Threshold = 5      # distinct service accounts per client in one 10-minute window (the correlation's condition)
$Guaranteed = 9     # a burst this large alerts whatever the window alignment
$Most = 12

$spns = @(Get-Content -LiteralPath $SpnList | ForEach-Object { $_.Trim() } |
          Where-Object { $_ -match '^[A-Za-z0-9\-]+/[^\s]+$' } | Select-Object -Unique)
if ($spns.Count -eq 0) { throw "no valid SPNs in $SpnList (one per line, for example MSSQLSvc/sql01.lab.local:1433)" }
if ($spns.Count -gt $Most) { throw "at most $Most lab SPNs per run" }

# The correlation counts service accounts, not SPNs: two SPNs of one account are one ServiceName in
# 4769. Resolve every SPN first and refuse a list that cannot reach the threshold, rather than
# request tickets and report a miss afterwards. Machine accounts are left out by the base rule.
$accounts = @{}
foreach ($spn in $spns) {
    $escaped = $spn -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29'
    $found = $null
    try {
        $searcher = [adsisearcher]"(servicePrincipalName=$escaped)"
        $null = $searcher.PropertiesToLoad.Add('samaccountname')
        $found = $searcher.FindOne()
    } catch {
        throw "could not read the account of $spn from AD ($($_.Exception.Message.Trim()))"
    }
    if (-not $found) { Write-Warning "${spn}: no account in the domain holds it - skipped"; continue }
    $name = [string]$found.Properties['samaccountname'][0]
    if ($name.EndsWith('$')) { Write-Warning "${spn}: held by the machine account $name, which the correlation does not count - skipped"; continue }
    if ($accounts.ContainsKey($name)) { Write-Warning "${spn}: $name is already in the list through $($accounts[$name]) - skipped"; continue }
    $accounts[$name] = $spn
}
if ($accounts.Count -lt $Threshold) {
    throw "the list reaches $($accounts.Count) user service account(s); the correlation needs $Threshold in one 10-minute window"
}
if ($accounts.Count -lt $Guaranteed) {
    # Fewer than nine can be split by a window boundary. The requests take seconds, so start them
    # well inside a window: wait out the last half minute before a boundary and its first seconds.
    $into = [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() % 600)
    if ($into -gt 570) { $wait = 600 - $into + 5 } elseif ($into -lt 5) { $wait = 5 - $into } else { $wait = 0 }
    if ($wait) {
        Write-Host "$($accounts.Count) service accounts (fewer than $Guaranteed): waiting $wait s for the next 10-minute window"
        Start-Sleep -Seconds $wait
    }
}

# A ticket already in this logon session's cache is reused and the DC logs nothing.
& klist.exe purge | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning "klist purge exited with $LASTEXITCODE; cached tickets may be reused (no new 4769)" }

Add-Type -AssemblyName System.IdentityModel
$issued = 0
foreach ($name in ($accounts.Keys | Sort-Object)) {
    $spn = $accounts[$name]
    try {
        $null = New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList $spn
        $issued++
        Write-Host "requested a service ticket for $spn ($name)"
    } catch {
        $cause = $_.Exception
        while ($cause.InnerException) { $cause = $cause.InnerException }
        Write-Warning "${spn}: no ticket ($($cause.Message.Trim()))"
    }
    Start-Sleep -Milliseconds 400
}
Write-Host "service tickets requested for $issued of $($accounts.Count) service accounts"
if ($issued -lt $Threshold) { throw "only $issued ticket(s) were issued; the correlation needs $Threshold" }

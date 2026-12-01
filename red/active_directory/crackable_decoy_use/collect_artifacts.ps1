<#
.SYNOPSIS
    RASD-Red collect · crackable_decoy_use. Prints the path of every file it writes.
.DESCRIPTION
    Saves klist output for the current logon session (the decoy's ticket, if the KDC issued one, with its
    encryption type) and the crackable decoy's AD attributes as the emulation saw them (badPwdCount,
    lastLogon, servicePrincipalName, whether every logon hour is closed), so the evidence shows the state
    of the decoy at run time.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker,
    [Parameter(Mandatory)] [string] $OutDir
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'   # the runner's 'Stop' is inherited; native stderr must not throw (Windows PowerShell 5.1)
$out = & klist.exe 2>&1
$path = Join-Path $OutDir 'klist.txt'
[System.IO.File]::WriteAllText($path, (@($out | ForEach-Object { "$_" }) -join [Environment]::NewLine))
$path

$account = 'svc_intranet_app'
$row = try {
    $searcher = [adsisearcher]"(&(objectCategory=person)(sAMAccountName=$account))"
    foreach ($p in 'samaccountname', 'badpwdcount', 'lastlogon', 'serviceprincipalname', 'description', 'logonhours') { $null = $searcher.PropertiesToLoad.Add($p) }
    $r = $searcher.FindOne()
    if ($r) {
        $hours = if ($r.Properties['logonhours'].Count) { [byte[]]$r.Properties['logonhours'][0] } else { $null }
        [pscustomobject]@{
            account = $account
            badPwdCount = if ($r.Properties['badpwdcount'].Count) { [int]$r.Properties['badpwdcount'][0] } else { $null }
            lastLogon = if ($r.Properties['lastlogon'].Count) { [long]$r.Properties['lastlogon'][0] } else { 0 }
            servicePrincipalName = @($r.Properties['serviceprincipalname'] | ForEach-Object { "$_" })
            description = [string]($r.Properties['description'] | Select-Object -First 1)
            logonHoursClosed = [bool]($hours -and $hours.Length -eq 21 -and -not @($hours | Where-Object { $_ -ne 0 }).Count)
        }
    } else { [pscustomobject]@{ account = $account; missing = $true } }
} catch { [pscustomobject]@{ account = $account; error = $_.Exception.Message } }
$path = Join-Path $OutDir 'crackable-decoy.json'
[System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject @($row) -Depth 4))
$path

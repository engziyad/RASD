<#
.SYNOPSIS
    RASD-Red · T1110.002 · present the crackable decoy's password once over NTLM and expect the refusal.
.DESCRIPTION
    Does what an attacker does after a roasted ticket cracks: tries the recovered password. Nothing is
    cracked here - the operator supplies the password with -DecoyCredential, either the one chosen at
    deployment or one recovered in a lab exercise. The step binds once to LDAP on a domain controller
    over NTLM, where the domain controller checks the password before the logon hours: the right password
    is refused by the hours (4776 with 0xC000006F and a 4625 with the same sub status - the crackable
    decoy rule's events), a wrong one as a bad password (the honey account rule's events), and neither
    creates a session. The account is a decoy from deceive/decoys.yml; the step refuses when it does not
    exist, does not carry the decoy's description, has any logon hour open (the password would then open
    a session) or is one failure away from lockout. Lab use only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker,
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [Parameter(Mandatory)] [pscredential] $DecoyCredential
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot '..\..\lab\RasdLabGuard.ps1')
Assert-RasdLab

$account = 'svc_intranet_app'          # deceive/decoys.yml: crackable_account_intranet (rasd deceive --rename keeps this in step)
$decoyDescription = 'Intranet portal application pool identity (INTRANET01)'

# The credential must be the decoy's: this step never presents a password for another account.
$given = $DecoyCredential.UserName
if ($given -match '\\') { $given = ($given -split '\\')[-1] }
if ($given -match '@') { $given = ($given -split '@')[0] }
if ($given -ne $account) { throw "-DecoyCredential names '$($DecoyCredential.UserName)'; this step presents a password for the decoy $account only" }

$domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
$root = New-Object System.DirectoryServices.DirectoryEntry
$searcher = [adsisearcher]"(&(objectCategory=person)(sAMAccountName=$account))"
foreach ($p in 'samaccountname', 'description', 'badpwdcount', 'logonhours') { $null = $searcher.PropertiesToLoad.Add($p) }
$found = $null
try { $found = $searcher.FindOne() } catch { throw "could not look up $account in AD ($($_.Exception.Message.Trim()))" }
if (-not $found) { throw "the crackable decoy $account does not exist in this domain: deploy the decoys first (deceive\Deploy-RasdDecoys.ps1 -LabConfirmed -Accounts)" }

# Never touch a real account by mistake: the decoy is recognised by the description the deployment script writes.
$description = [string]($found.Properties['description'] | Select-Object -First 1)
if ($description -ne $decoyDescription) {
    throw "$account does not carry the decoy's description from deceive/decoys.yml; refusing to present a password for an account that may be real"
}

# The lock must be closed: with one permitted hour the right password would open a session instead of proving itself.
$hours = if ($found.Properties['logonhours'].Count) { [byte[]]$found.Properties['logonhours'][0] } else { $null }
if (-not $hours -or $hours.Length -ne 21 -or @($hours | Where-Object { $_ -ne 0 }).Count) {
    throw "$account has logon hours open: a right password would log on. Run deceive\Deploy-RasdDecoys.ps1 -LabConfirmed -Accounts to close them (Test-RasdDecoys.ps1 reports the lock)"
}

# A wrong password must not lock the decoy: a locked decoy answers the same for every password.
$threshold = [int]($root.lockoutThreshold.Value)
$bad = if ($found.Properties['badpwdcount'].Count) { [int]$found.Properties['badpwdcount'][0] } else { 0 }
if ($threshold -gt 0 -and $bad + 1 -ge $threshold) {
    throw "$account has $bad recent failure(s) and the domain locks at $threshold; refusing (wait for the observation window to pass)"
}

Add-Type -AssemblyName System.DirectoryServices.Protocols
$dc = $domain.FindDomainController().Name
$identifier = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier($dc, 389)
$connection = New-Object System.DirectoryServices.Protocols.LdapConnection($identifier)
$connection.AuthType = [System.DirectoryServices.Protocols.AuthType]::Ntlm       # NTLM: the password is checked before the hours
$network = New-Object System.Net.NetworkCredential($account, $DecoyCredential.GetNetworkCredential().Password, $domain.Name)
$answer = $null
try {
    $connection.Bind($network)
    $answer = 'bound'
} catch [System.DirectoryServices.Protocols.LdapException] {
    # AcceptSecurityContext error, data 530: logon hours (the password was right) · data 52e: bad password · data 775: locked out
    $server = [string]$_.Exception.ServerErrorMessage
    $answer = if ($server -match 'data\s+([0-9a-fA-F]+)') { $Matches[1].ToLowerInvariant() } else { "$($_.Exception.Message.Trim()) $server" }
} finally { $connection.Dispose() }

switch ($answer) {
    '530'   { Write-Host "the domain controller $dc found the password of $account right and refused the logon by its logon hours (4776 with 0xC000006F logged); no session was created" }
    '52e'   { throw "the password supplied is not the decoy's: $dc logged a wrong-password attempt (the honey account rule's event), not the crackable decoy rule's" }
    '775'   { throw "$account is locked out: $dc answers the same for every password until the lockout ends" }
    'bound' { throw "the bind as $account SUCCEEDED - the lock is not in place and a session was opened; stop and check the account" }
    default { throw "the bind did not reach $dc as a password check ($answer); nothing this step is for was logged" }
}

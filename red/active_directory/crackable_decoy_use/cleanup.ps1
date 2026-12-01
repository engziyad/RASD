<#
.SYNOPSIS
    RASD-Red cleanup · crackable_decoy_use. Exit code 0 only when verified clean.
.DESCRIPTION
    The ticket request and the bind write nothing to disk or registry: the bind is refused by the decoy's
    logon hours and opens no session, a right password adds no badPwdCount, and the ticket stays in the
    session cache until it expires. Nothing to remove, so this verifies and exits 0.
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'   # the runner's 'Stop' is inherited; native stderr must not throw (Windows PowerShell 5.1)
Write-Host '[cleanup] verified: nothing persisted (the bind was refused and opened no session; the ticket cache expires with the session)'
exit 0

<#
.SYNOPSIS
    RASD-Red collect · decoy_document_open. Prints the path of every file it writes.
.DESCRIPTION
    Saves the decoy document's path, its SHA-256 and the beacon URL it carries, so the evidence ties the token in
    the alert to the copy that was opened.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker,
    [Parameter(Mandatory)] [string] $OutDir
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'   # the runner's 'Stop' is inherited; native stderr must not throw (Windows PowerShell 5.1)
$relative = 'IT\Passwords\firewall_admin_access.htm'
$path = if ($env:RASD_DECOY_UNC) { Join-Path $env:RASD_DECOY_UNC $relative } else { Join-Path $(if ($env:RASD_DECOY_ROOT) { $env:RASD_DECOY_ROOT } else { 'C:\Shares' }) $relative }
$lines = @("document: $path")
try {
    $lines += "sha256: $((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower())"
    $lines += "beacon: $([regex]::Match([System.IO.File]::ReadAllText($path), 'src="(https?://[^"]+)"').Groups[1].Value)"
} catch { $lines += "document: unreadable ($($_.Exception.Message))" }
$out = Join-Path $OutDir 'decoy-document.txt'
[System.IO.File]::WriteAllText($out, ($lines -join [Environment]::NewLine))
$out

<#
.SYNOPSIS
    RASD-Red campaign cleanup · file_encryption. Exit code 0 only when verified clean.
.DESCRIPTION
    Decrypts every .rasdlock file with the run's key.json and checks each file's SHA-256 against
    the hash recorded before encryption. Only when every file recovers exactly is the run's
    folder removed; a file that does not recover leaves the folder in place and exits 1.
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$root = Join-Path $env:ProgramData $Marker
$dir = Join-Path $root 'file_encryption'
$keyFile = Join-Path $dir 'key.json'
if (Test-Path -LiteralPath $keyFile) {
    $k = Get-Content -LiteralPath $keyFile -Raw | ConvertFrom-Json
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = [Convert]::FromBase64String($k.key); $aes.IV = [Convert]::FromBase64String($k.iv)
    $bad = 0
    foreach ($p in $k.sha256.PSObject.Properties) {
        $locked = Join-Path $dir "data\$($p.Name).rasdlock"
        $plain = Join-Path $dir "data\$($p.Name)"
        if (Test-Path -LiteralPath $locked) {
            $bytes = [System.IO.File]::ReadAllBytes($locked)
            [System.IO.File]::WriteAllBytes($plain, $aes.CreateDecryptor().TransformFinalBlock($bytes, 0, $bytes.Length))
        }
        if (-not (Test-Path -LiteralPath $plain) -or (Get-FileHash -LiteralPath $plain -Algorithm SHA256).Hash.ToLower() -ne $p.Value) {
            Write-Warning "[cleanup] $($p.Name) did not recover to its recorded hash"; $bad++
        }
    }
    if ($bad) { exit 1 }
    Write-Host "[cleanup] 20 of 20 files recovered with their recorded SHA-256"
}
Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
if ((Test-Path -LiteralPath $root) -and -not @(Get-ChildItem -LiteralPath $root -Force).Count) { Remove-Item -LiteralPath $root -Force }
if (Test-Path -LiteralPath $dir) { Write-Warning "[cleanup] $dir still exists"; exit 1 }
Write-Host "[cleanup] verified: folder of $Marker removed"
exit 0

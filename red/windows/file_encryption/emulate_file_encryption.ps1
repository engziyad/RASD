<#
.SYNOPSIS
    RASD-Red · T1486 · encrypt files this run created, keeping the key to recover them.
.DESCRIPTION
    Writes 20 small documents under C:\ProgramData\<marker>\file_encryption\data, records the
    SHA-256 of each, encrypts each with AES-256 into <name>.rasdlock, removes the plain copy and
    leaves a note. The key, IV and hashes are kept in that folder's key.json, so cleanup.ps1
    decrypts every file and proves each hash before it removes anything. No file outside the
    run's own folder is read or written. Each encrypted copy is a new file named after its document
    with .rasdlock appended, which is what T1486_file_encryption_burst counts.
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

$dir = Join-Path $env:ProgramData "$Marker\file_encryption"
$data = Join-Path $dir 'data'
New-Item -ItemType Directory -Path $data -Force | Out-Null
$aes = [System.Security.Cryptography.Aes]::Create()
$aes.KeySize = 256
$aes.GenerateKey(); $aes.GenerateIV()
$hashes = [ordered]@{}
foreach ($i in 1..20) {
    $name = 'doc{0:d2}.txt' -f $i
    $plain = Join-Path $data $name
    [System.IO.File]::WriteAllText($plain, "RASD campaign document $i of run $Marker")
    $hashes[$name] = (Get-FileHash -LiteralPath $plain -Algorithm SHA256).Hash.ToLower()
}
[System.IO.File]::WriteAllText((Join-Path $dir 'key.json'), (ConvertTo-Json -InputObject ([ordered]@{
    key = [Convert]::ToBase64String($aes.Key); iv = [Convert]::ToBase64String($aes.IV); sha256 = $hashes })))
foreach ($name in @($hashes.Keys)) {
    $plain = Join-Path $data $name
    $bytes = [System.IO.File]::ReadAllBytes($plain)
    $enc = $aes.CreateEncryptor().TransformFinalBlock($bytes, 0, $bytes.Length)
    [System.IO.File]::WriteAllBytes("$plain.rasdlock", $enc)
    Remove-Item -LiteralPath $plain -Force
}
[System.IO.File]::WriteAllText((Join-Path $data "README-$Marker.txt"), "RASD lab exercise $Marker. Files are recoverable with key.json.")
Write-Host "[T1486] 20 files of $Marker encrypted to .rasdlock; key kept in $dir\key.json"

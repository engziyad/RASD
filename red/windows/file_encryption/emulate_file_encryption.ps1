<#
.SYNOPSIS
    RASD-Red · T1486 · encrypt files this run created, keeping the key to recover them.
.DESCRIPTION
    Writes one small document into each of 20 folders under C:\ProgramData\<marker>\file_encryption\data,
    records the SHA-256 of each, encrypts each with AES-256 into <name>.rasdlock, removes the plain
    copy and leaves a note in each folder. The key, IV and hashes are kept in key.json, so
    cleanup.ps1 decrypts every file and proves each hash before it removes anything. No file outside
    the run's own folder is read or written. Each encrypted copy is a new file named after its document
    with .rasdlock appended, which is what T1486_file_encryption_burst counts; the twenty notes of one
    name, one per folder, are what T1486_ransom_note_burst counts.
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
Assert-RasdIsolatedLab      # deletes or encrypts: the isolated lab only, never a hosted runner

$dir = Join-Path $env:ProgramData "$Marker\file_encryption"
$data = Join-Path $dir 'data'
New-Item -ItemType Directory -Path $data -Force | Out-Null
$aes = [System.Security.Cryptography.Aes]::Create()
$aes.KeySize = 256
$aes.GenerateKey(); $aes.GenerateIV()
$hashes = [ordered]@{}
$folders = @(foreach ($i in 1..20) { 'share{0:d2}' -f $i })
foreach ($i in 1..20) {
    $folder = $folders[$i - 1]
    New-Item -ItemType Directory -Path (Join-Path $data $folder) -Force | Out-Null
    $name = Join-Path $folder ('doc{0:d2}.txt' -f $i)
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
foreach ($folder in $folders) {
    [System.IO.File]::WriteAllText((Join-Path (Join-Path $data $folder) "README-$Marker.txt"), "RASD lab exercise $Marker. Files are recoverable with key.json.")
}
Write-Host "[T1486] 20 files of $Marker encrypted to .rasdlock in 20 folders, a note in each; key kept in $dir\key.json"

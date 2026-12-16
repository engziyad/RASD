<#
.SYNOPSIS
    RASD-Deceive · per-run decoys: plant them under one run marker, watch them, remove them by that marker alone.
.DESCRIPTION
    The static decoys of deceive/decoys.yml are planted once by Deploy-RasdDecoys.ps1. This script plants decoys
    that live for one run, each different from the last, and are named in a manifest under the run marker:

      CanaryDocuments  decoy pages written under -DecoyRoot with realistic names, each with a beacon token of its
                       own (a 16-hex-character path under /assets/t/ on -BeaconHost). Rendering one fetches its
                       token, which T1039_decoy_document_beacon reads; the token names the copy that was opened.
                       Each file also carries the File System audit entry the honey files carry (Security 4663).
      WebTokens        a URL under the decoy web path (-WebPath, default /api/v1/backup) with a token of its own,
                       written into an operations note under -DecoyRoot. T1595.003_decoy_web_path_request reads the
                       decoy path and every name under it.
      Credentials      decoy credentials of three kinds, each naming a honey account of the inventory: a generic
                       Windows credential (cmdkey) for a NAS that names svc_backup_adm, an unattended-install answer
                       file that names adm_helpdesk_tier2, and a remote desktop file for the reporting server that
                       names svc_sqlreport. Harvesting one is quiet; using one is the honey account's alert
                       (T1078.002_honey_account_authentication, T1558.003_honey_spn_ticket_request). The password
                       written is plausible and wrong; the accounts' real passwords are written nowhere.

    -Action Create   plants the kinds asked for and writes the manifest (ProgramData\RASD\lifecycle\<marker>.json),
                     which names every object with its SHA-256; every file also carries the marker in an alternate
                     data stream (rasd.marker), so it is identified by the marker, not by its name
    -Action Monitor  reads this host's Security log since the run began for the objects of the manifest: 4663 on a
                     planted file and 5379 on the planted credential, and prints the searches that find the rest
                     (the beacon and web requests, the honey account's logons) in the SIEM
    -Action Cleanup  removes exactly what the manifest names, each object only after its marker stream (or, for
                     the credential, its user name) and its hash match what Create wrote, then the manifest

    Nothing runs without -LabConfirmed on a machine its owner marked as a RASD lab (red/lab/README.md, Lab guard).
.EXAMPLE
    .\Invoke-RasdDecoyLifecycle.ps1 -LabConfirmed -Action Create -Kinds CanaryDocuments,WebTokens,Credentials -DecoyRoot D:\Shares
    .\Invoke-RasdDecoyLifecycle.ps1 -LabConfirmed -Action Monitor -RunMarker rasd_1a2b3c4d
    .\Invoke-RasdDecoyLifecycle.ps1 -LabConfirmed -Action Cleanup -RunMarker rasd_1a2b3c4d
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [Parameter(Mandatory)] [ValidateSet('Create', 'Monitor', 'Cleanup')] [string] $Action,
    [ValidateSet('CanaryDocuments', 'WebTokens', 'Credentials')] [string[]] $Kinds = @('CanaryDocuments', 'WebTokens', 'Credentials'),
    [string] $RunMarker,
    [string] $DecoyRoot = 'C:\Shares',
    [string] $BeaconHost = 'http://intranet01.lab.local',
    [string] $WebPath = '/api/v1/backup',
    [ValidateRange(1, 10)] [int] $Documents = 3,
    [switch] $DryRun
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot '..\red\lab\RasdLabGuard.ps1')
Assert-RasdLab -DryRun:$DryRun
if ($DryRun) { $WhatIfPreference = $true }

$MarkerPattern = '^rasd_[0-9a-f]{8}$'
$Stream = 'rasd.marker'
$StateDir = Join-Path $env:ProgramData 'RASD\lifecycle'
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function New-Token([int] $Bytes) {
    $b = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    -join ($b | ForEach-Object { $_.ToString('x2') })
}
function Get-Sha256([string] $Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Get-ManifestPath([string] $Marker) {
    if ($Marker -notmatch $MarkerPattern) { throw "Refusing: '$Marker' is not a run marker (rasd_ and 8 hex characters)." }
    Join-Path $StateDir "$Marker.json"
}
function Write-Planted([string] $Path, [string] $Text, [string] $Marker) {
    New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
    if (Test-Path -LiteralPath $Path) { throw "Refusing to overwrite ${Path}: a planted object is always a new file." }
    [System.IO.File]::WriteAllText($Path, $Text, $Utf8)
    Set-Content -LiteralPath $Path -Stream $Stream -Value $Marker
    $when = (Get-Date).AddDays(-(Get-Random -Minimum 30 -Maximum 300))
    (Get-Item -LiteralPath $Path).CreationTime = $when
    (Get-Item -LiteralPath $Path).LastWriteTime = $when.AddDays((Get-Random -Minimum 1 -Maximum 20))
    Get-Sha256 $Path
}
function Test-Elevated {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Set-DecoyAudit([string] $Path) {
    if (-not (Test-Elevated)) { Write-Warning "not elevated: $Path has no audit entry, so no 4663 is written for it"; return }
    $acl = Get-Acl -LiteralPath $Path -Audit
    $rights = [System.Security.AccessControl.FileSystemRights]::ReadData -bor [System.Security.AccessControl.FileSystemRights]::WriteData -bor `
              [System.Security.AccessControl.FileSystemRights]::AppendData -bor [System.Security.AccessControl.FileSystemRights]::Delete
    $acl.SetAuditRule((New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone', $rights, [System.Security.AccessControl.AuditFlags]::Success)))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

$DocumentNames = @(
    @{ Folder = 'IT\Passwords'; Name = 'vpn_gateway_admin_{0}.htm'; Title = 'VPN gateway - admin access' },
    @{ Folder = 'IT\Passwords'; Name = 'backup_console_access_{0}.htm'; Title = 'Backup console - access notes' },
    @{ Folder = 'IT\Tools'; Name = 'switch_config_notes_{0}.htm'; Title = 'Core switch - configuration notes' },
    @{ Folder = 'Public\Onboarding'; Name = 'it_contacts_{0}.htm'; Title = 'IT contacts and remote access' }
)

function New-CanaryDocuments([string] $Marker) {
    $out = @()
    foreach ($i in 1..$Documents) {
        $shape = $DocumentNames[($i - 1) % $DocumentNames.Count]
        $token = '/assets/t/' + (New-Token 8) + '.png'
        $rel = Join-Path $shape.Folder ($shape.Name -f (Get-Date).AddDays(-$i * 37).ToString('yyyyMM'))
        $path = Join-Path $DecoyRoot $rel
        $html = @('<!DOCTYPE html>', "<html><head><meta charset=""utf-8""><title>$($shape.Title)</title></head>",
                  '<body style="font-family:Calibri,Arial,sans-serif;font-size:11pt">',
                  "<p><img src=""$($BeaconHost.TrimEnd('/'))$token"" width=""180"" height=""40"" alt=""IT Operations""></p>",
                  "<h2>$($shape.Title) (internal)</h2>",
                  '<p>Break-glass sign-in: svc_backup_adm, temporary password in \\LAB-FS01\IT\Passwords\service_accounts.xlsx.</p>',
                  '<p>Owner: IT Operations.</p>', '</body></html>') -join "`r`n"
        if (-not $PSCmdlet.ShouldProcess($path, 'plant canary document')) { continue }
        $sha = Write-Planted $path ($html + "`r`n") $Marker
        Set-DecoyAudit $path
        $out += [ordered]@{ kind = 'canary_document'; path = $path; share_path = '\' + $rel; token = $token; sha256 = $sha
                            detection = 'T1039_decoy_document_beacon' }
    }
    $out
}

function New-WebToken([string] $Marker) {
    $token = $WebPath.TrimEnd('/') + '/' + (New-Token 6)
    $path = Join-Path $DecoyRoot 'IT\Tools\backup_api_runbook.txt'
    $text = @('Configuration backup API (intranet portal)', '', "Export endpoint: $($BeaconHost.TrimEnd('/'))$token",
              'Use the backup service account (svc_backup_adm). Do not share outside IT Operations.') -join "`r`n"
    if (-not $PSCmdlet.ShouldProcess($path, 'plant web token note')) { return @() }
    $sha = Write-Planted $path ($text + "`r`n") $Marker
    @([ordered]@{ kind = 'web_token'; path = $path; token = $token; sha256 = $sha; detection = 'T1595.003_decoy_web_path_request' })
}

function Test-DecoyCredential([string] $Target) {
    # cmdkey /list:TARGET names the target in its header ("Currently stored credentials for TARGET:") even when it
    # holds none ("* NONE *"): only a "Target:" line is a stored credential. Matching the bare name refused every
    # Create on the first live run (lab-fs01, 16 Dec 2026).
    [bool](& cmdkey.exe "/list:$Target" | Select-String -Pattern ('^\s*Target:.*' + [regex]::Escape($Target)))
}

function New-DecoyCredentials([string] $Marker) {
    $out = @()
    $wrong = 'Backup' + (Get-Random -Minimum 2019 -Maximum 2025) + '!'
    $target = 'nas01.lab.local'
    if ($PSCmdlet.ShouldProcess($target, 'save decoy Windows credential')) {
        if (Test-DecoyCredential $target) { throw "Refusing: a credential for $target already exists on this host." }
        & cmdkey.exe "/generic:$target" '/user:LAB\svc_backup_adm' "/pass:$wrong" | Out-Null
        $out += [ordered]@{ kind = 'credential_manager'; target = $target; user = 'LAB\svc_backup_adm'; account = 'svc_backup_adm'
                            detection = 'T1078.002_honey_account_authentication' }
    }
    $unattend = Join-Path $DecoyRoot 'IT\Tools\Deploy\autounattend.xml'
    $xml = @('<?xml version="1.0" encoding="utf-8"?>', '<unattend xmlns="urn:schemas-microsoft-com:unattend">',
             '  <settings pass="oobeSystem"><component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64">',
             '    <AutoLogon><Domain>LAB</Domain><Username>adm_helpdesk_tier2</Username>',
             "      <Password><Value>Helpdesk$(Get-Random -Minimum 10 -Maximum 99)!</Value><PlainText>true</PlainText></Password></AutoLogon>",
             '  </component></settings>', '</unattend>') -join "`r`n"
    if ($PSCmdlet.ShouldProcess($unattend, 'plant decoy answer file')) {
        $out += [ordered]@{ kind = 'unattend_file'; path = $unattend; account = 'adm_helpdesk_tier2'
                            sha256 = (Write-Planted $unattend ($xml + "`r`n") $Marker); detection = 'T1078.002_honey_account_authentication' }
    }
    $rdp = Join-Path $DecoyRoot 'IT\Tools\Remote\sqlrpt01.rdp'
    $rdpText = @('full address:s:sqlrpt01.lab.local', 'username:s:LAB\svc_sqlreport', 'prompt for credentials:i:0',
                 'administrative session:i:1') -join "`r`n"
    if ($PSCmdlet.ShouldProcess($rdp, 'plant decoy remote desktop file')) {
        $out += [ordered]@{ kind = 'rdp_file'; path = $rdp; account = 'svc_sqlreport'
                            sha256 = (Write-Planted $rdp ($rdpText + "`r`n") $Marker); detection = 'T1558.003_honey_spn_ticket_request' }
    }
    $out
}

function Read-Manifest([string] $Marker) {
    $path = Get-ManifestPath $Marker
    if (-not (Test-Path -LiteralPath $path)) { throw "No manifest for $Marker at ${path}: nothing to watch or remove." }
    $m = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if ($m.marker -ne $Marker) { throw "Refusing: the manifest at $path names $($m.marker), not $Marker." }
    $m
}

switch ($Action) {
    'Create' {
        $marker = if ($RunMarker) { $RunMarker } else { 'rasd_' + [guid]::NewGuid().ToString('N').Substring(0, 8) }
        $manifest = Get-ManifestPath $marker
        if (Test-Path -LiteralPath $manifest) { throw "Refusing: $marker already has a manifest; a run marker plants once." }
        # what can refuse is asked before anything is planted
        if ($Kinds -contains 'Credentials' -and -not ($WhatIfPreference -or $DryRun) -and (Test-DecoyCredential 'nas01.lab.local')) {
            throw 'Refusing: a credential for nas01.lab.local already exists on this host; nothing planted.'
        }
        $objects = @()
        $created = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        try {
            if ($Kinds -contains 'CanaryDocuments') { $objects += @(New-CanaryDocuments $marker) }
            if ($Kinds -contains 'WebTokens') { $objects += @(New-WebToken $marker) }
            if ($Kinds -contains 'Credentials') { $objects += @(New-DecoyCredentials $marker) }
        } finally {
            # the manifest names whatever was planted, also when a later kind failed: without it nothing could be
            # removed by the marker (the first live run left four planted files and no manifest)
            if (-not ($WhatIfPreference -or $DryRun) -and $objects.Count) {
                New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
                $doc = [ordered]@{ marker = $marker; host = [System.Net.Dns]::GetHostName(); user = "$env:USERDOMAIN\$env:USERNAME"
                                   created = $created; decoy_root = $DecoyRoot; beacon_host = $BeaconHost; objects = $objects }
                [System.IO.File]::WriteAllText($manifest, ($doc | ConvertTo-Json -Depth 6), $Utf8)
            }
        }
        if ($WhatIfPreference -or $DryRun) { Write-Host "dry run: $($objects.Count) object(s), nothing written"; return }
        Write-Host "run marker $marker : $($objects.Count) object(s) planted; manifest $manifest"
    }
    'Monitor' {
        $m = Read-Manifest $RunMarker
        $since = ([datetime]$m.created).ToUniversalTime()
        $paths = @($m.objects | Where-Object { $_.PSObject.Properties['path'] } | ForEach-Object { $_.path })
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663, 5379; StartTime = $since.ToLocalTime() } -ErrorAction SilentlyContinue)
        $touched = 0
        foreach ($e in $events) {
            $x = [xml]$e.ToXml()
            $data = @{}
            foreach ($d in $x.Event.EventData.Data) { $data[$d.Name] = [string]$d.'#text' }
            $hit = if ($e.Id -eq 4663) { $paths | Where-Object { $data['ObjectName'] -and $data['ObjectName'].EndsWith((Split-Path -Leaf $_)) } | Select-Object -First 1 }
                   else { $m.objects | Where-Object { $_.kind -eq 'credential_manager' -and $data['TargetName'] -like "*$($_.target)*" } | Select-Object -First 1 }
            if ($hit) {
                $touched++
                '{0:u}  {1}  {2}  {3}  {4}' -f $e.TimeCreated.ToUniversalTime(), $e.Id, $data['SubjectUserName'], $data['ProcessName'], ($data['ObjectName'] + $data['TargetName'])
            }
        }
        Write-Host "$touched touch(es) of $($m.objects.Count) planted object(s) in this host's Security log since $($m.created)"
        foreach ($o in $m.objects) {
            $what = if ($o.PSObject.Properties['token']) { "a request for $($o.token)" } else { "a logon or ticket for $($o.account)" }
            Write-Host "  in the SIEM: $($o.detection) on $what"
        }
    }
    'Cleanup' {
        $m = Read-Manifest $RunMarker
        $left = 0
        foreach ($o in $m.objects) {
            if ($o.kind -eq 'credential_manager') {
                $listed = & cmdkey.exe "/list:$($o.target)" | Out-String
                if ($listed -notmatch [regex]::Escape($o.user)) { Write-Warning "kept $($o.target): it no longer names $($o.user)"; $left++; continue }
                if ($PSCmdlet.ShouldProcess($o.target, 'remove decoy Windows credential')) { & cmdkey.exe "/delete:$($o.target)" | Out-Null }
                continue
            }
            if (-not (Test-Path -LiteralPath $o.path)) { continue }
            $mark = (Get-Content -LiteralPath $o.path -Stream $Stream -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($mark -ne $RunMarker -or (Get-Sha256 $o.path) -ne $o.sha256) {
                Write-Warning "kept $($o.path): its marker or content is not what run $RunMarker planted"; $left++; continue
            }
            if ($PSCmdlet.ShouldProcess($o.path, 'remove planted object')) { Remove-Item -LiteralPath $o.path -Force }
        }
        if ($left) { throw "$left object(s) kept: not removed by marker $RunMarker. The manifest stays at $(Get-ManifestPath $RunMarker)." }
        if ($PSCmdlet.ShouldProcess((Get-ManifestPath $RunMarker), 'remove manifest')) { Remove-Item -LiteralPath (Get-ManifestPath $RunMarker) -Force }
        Write-Host "run marker $RunMarker : every planted object removed"
    }
}

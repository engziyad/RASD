<#
.SYNOPSIS
    RASD-Deceive · plant the decoys of deceive/decoys.yml in the lab, or remove them.
.DESCRIPTION
    Creates what the deception detections read, exactly as the inventory describes it:

      -Accounts   the honey accounts and the honey SPN account in the lab domain (needs the
                  ActiveDirectory module and a lab domain admin): svc_backup_adm with the lure in its
                  description, adm_helpdesk_tier2 with Kerberos pre-authentication disabled,
                  svc_sqlreport with its service principal name and RC4-only encryption so that
                  opsec-aware roasting tools still select it. Each of these gets a random 40-character
                  password that is written nowhere - the "password" in the lures is a plausible wrong
                  one - and belongs to no group, so a decoy credential never grants access: every
                  attempt to use one fails, and every attempt is the alert.
                  svc_intranet_app is the crackable decoy: an SPN, RC4-only encryption, and a password
                  that is weak on purpose (a dictionary word and four digits picked here and written
                  nowhere, or your own with -CrackableSecret), so its roasted ticket gives up the
                  password. Its logon hours are closed for the whole week before the account is
                  enabled, so the password opens nothing; over NTLM the domain controller answers a
                  right password (0xC000006F) differently from a wrong one (0xC000006A), and that
                  answer is the alert. Running -Accounts again closes the hours again and, with
                  -CrackableSecret, sets the password you give.
      -Files      the three honey files under -DecoyRoot (C:\Shares by default): a real spreadsheet
                  of decoy service accounts, a password-manager database that carries the KDBX
                  signature and random content, and an onboarding note; each with an audit entry that
                  makes Windows write 4663 for every data access by Everyone, and the File System
                  audit subcategory enabled (needs an elevated session).
      -Shares     the IT and Public SMB shares over the decoy root, so the files are reached as the
                  inventory names them (needs an elevated session).
      -Documents  the decoy documents under -DecoyRoot: a saved web page whose letterhead image is a per-document
                  token path on the beacon server (-BeaconHost), so rendering it fetches that one URL and the
                  server's access log is the alert. No audit entry: the document is caught by its beacon, wherever
                  the copy is opened.
      -Carriers   the files that lead to decoys without being decoys: a logon script in SYSVOL with a net use line
                  for svc_backup_adm and a plausible wrong password (on a domain controller), and a configuration
                  backup with the reporting connection string for svc_sqlreport under -DecoyRoot. Neither has an
                  audit entry: reading them is ordinary, and the alert is the decoy account they name.
      -Remove     deletes the decoys this script created (accounts and files), for a lab reset.

    The decoy host (OpenCanary) is configured from deceive/opencanary/settings.json on its own VM.
    Nothing here runs outside a machine its owner marked as a RASD lab (red/lab/README.md, Lab guard);
    for a production deployment, take the identities from the inventory through your change process -
    the script is the specification, not the tool.
.EXAMPLE
    .\Deploy-RasdDecoys.ps1 -LabConfirmed -Accounts -Files -Shares
    .\Deploy-RasdDecoys.ps1 -LabConfirmed -Accounts -CrackableSecret (Read-Host -AsSecureString 'decoy password')
    .\Deploy-RasdDecoys.ps1 -LabConfirmed -Files -DecoyRoot D:\Shares -WhatIf
    .\Deploy-RasdDecoys.ps1 -LabConfirmed -Documents -DecoyRoot D:\Shares -BeaconHost http://192.168.56.130
    .\Deploy-RasdDecoys.ps1 -LabConfirmed -Remove -Accounts -Files
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [switch] $Accounts,
    [switch] $Files,
    [switch] $Shares,
    [switch] $Carriers,
    [switch] $Documents,
    [switch] $Remove,
    [string] $DecoyRoot = 'C:\Shares',
    [string] $BeaconHost = 'http://intranet01.lab.local',
    [securestring] $CrackableSecret
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot '..\red\lab\RasdLabGuard.ps1')
Assert-RasdLab
if (-not ($Accounts -or $Files -or $Shares -or $Carriers -or $Documents)) { throw 'Choose what to deploy: -Accounts, -Files, -Shares, -Carriers and/or -Documents (add -Remove to take them away).' }

# ---------------------------------------------------------------- the inventory, as the rules read it
# deceive/decoys.yml is the source; rasd deceive --rename rewrites these literals with it.
$HoneyAccounts = @(
    [pscustomobject]@{ Name = 'svc_backup_adm';     Description = 'Backup service account - pw reset 2024-03, temp pw in \\LAB-FS01\IT\Passwords\service_accounts.xlsx'; PreAuth = $true;  Spn = $null;                               Crackable = $false }
    [pscustomobject]@{ Name = 'adm_helpdesk_tier2'; Description = 'Helpdesk tier 2 - legacy admin, do not remove (ticket 48112)';                                          PreAuth = $false; Spn = $null;                               Crackable = $false }
    [pscustomobject]@{ Name = 'svc_sqlreport';      Description = 'SQL Server Reporting (SQLRPT01) service account';                                                      PreAuth = $true;  Spn = 'MSSQLSvc/sqlrpt01.lab.local:1433'; Crackable = $false }
    [pscustomobject]@{ Name = 'svc_intranet_app';   Description = 'Intranet portal application pool identity (INTRANET01)';                                               PreAuth = $true;  Spn = 'HTTP/intranet01.lab.local';        Crackable = $true }
)
$HoneyFiles = @(
    [pscustomobject]@{ Path = '\IT\Passwords\service_accounts.xlsx';     Kind = 'xlsx' }
    [pscustomobject]@{ Path = '\IT\Tools\credentials_backup.kdbx';       Kind = 'kdbx' }
    [pscustomobject]@{ Path = '\Public\Onboarding\vpn_and_wifi_codes.txt'; Kind = 'txt' }
)
$DecoyDocuments = @(
    [pscustomobject]@{ Path = '\IT\Passwords\firewall_admin_access.htm'; Beacon = '/assets/t/d32544814766adc7.png' }
)
$DecoyShares = @(
    [pscustomobject]@{ Name = 'IT';     Folder = 'IT' }
    [pscustomobject]@{ Name = 'Public'; Folder = 'Public' }
)
$DecoyPortal = 'http://nas01.lab.local'       # the decoy host of the inventory (lab-canary-01)

function New-RandomPassword {
    $bytes = New-Object byte[] 30
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    ConvertTo-SecureString -String ([Convert]::ToBase64String($bytes)) -AsPlainText -Force   # 40 characters, kept nowhere
}

function Get-RandomIndex([int] $Below) {
    # uniform in [0, $Below) from the system generator; Get-Random is not meant for secrets
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buffer = New-Object byte[] 4
    $limit = [uint32]::MaxValue - ([uint32]::MaxValue % [uint32]$Below)
    do { $rng.GetBytes($buffer); $value = [System.BitConverter]::ToUInt32($buffer, 0) } while ($value -ge $limit)
    [int]($value % [uint32]$Below)
}

function New-CrackablePassword {
    # Weak on purpose: a capitalised dictionary word and four digits, about 600,000 candidates. An offline
    # attack on the roasted ticket covers that at once; an online guesser cannot, because the lockout policy
    # stops it and every wrong guess is a honey account alert. Seasons, months and year-like digits are left
    # out so that a password spray does not land on it by pattern. Kept nowhere, like the random ones.
    $words = 'Anchor', 'Basket', 'Bridge', 'Butter', 'Candle', 'Carpet', 'Castle', 'Cherry', 'Circle', 'Coffee', 'Copper', 'Cotton',
             'Dragon', 'Engine', 'Falcon', 'Finger', 'Flower', 'Forest', 'Garden', 'Ginger', 'Guitar', 'Hammer', 'Harbor', 'Island',
             'Jacket', 'Jungle', 'Kitten', 'Ladder', 'Lizard', 'Magnet', 'Marble', 'Market', 'Meadow', 'Mirror', 'Monkey', 'Museum',
             'Needle', 'Orange', 'Oyster', 'Parrot', 'Pencil', 'Pepper', 'Pillow', 'Planet', 'Pocket', 'Rabbit', 'Ribbon', 'Rocket',
             'Saddle', 'Shadow', 'Silver', 'Spider', 'Stream', 'Thunder', 'Ticket', 'Tunnel', 'Turtle', 'Valley', 'Velvet', 'Violet',
             'Walnut', 'Window', 'Wizard', 'Zipper'
    do { $digits = Get-RandomIndex 10000 } while ($digits -ge 1900 -and $digits -le 2099)
    ConvertTo-SecureString -String ($words[(Get-RandomIndex $words.Count)] + $digits.ToString('0000')) -AsPlainText -Force
}

function Close-LogonHours([string] $Name) {
    # logonHours is 21 bytes, one bit per hour of the week; all zero permits no hour. Read back before trusting it.
    Set-ADUser -Identity $Name -Replace @{ logonHours = (New-Object byte[] 21) }
    $hours = (Get-ADUser -Identity $Name -Properties logonHours).logonHours
    if (-not $hours -or $hours.Length -ne 21 -or @($hours | Where-Object { $_ -ne 0 }).Count) { throw "could not close the logon hours of $Name" }
}

function Test-Elevated {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ---------------------------------------------------------------- accounts
function Deploy-Accounts {
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain = Get-ADDomain
    foreach ($a in $HoneyAccounts) {
        $existing = Get-ADUser -Filter "sAMAccountName -eq '$($a.Name)'" -Properties Description -ErrorAction SilentlyContinue
        if ($Remove) {
            if ($existing) {
                if ($existing.Description -ne $a.Description) { Write-Warning "$($a.Name) does not carry the decoy's description; not removing an account that may be real"; continue }
                if ($PSCmdlet.ShouldProcess($a.Name, 'remove decoy account')) { Remove-ADUser -Identity $existing -Confirm:$false; Write-Host "removed $($a.Name)" }
            } else { Write-Host "$($a.Name) is not present" }
            continue
        }
        if ($existing) {
            if ($existing.Description -ne $a.Description) { throw "$($a.Name) already exists without the decoy's description; refusing to turn an account that may be real into a decoy" }
            if ($a.Crackable -and $PSCmdlet.ShouldProcess($a.Name, 'close the logon hours of the crackable decoy again')) {
                # the lock first, then the password: the weak password must never meet an open hour
                Close-LogonHours $a.Name
                if ($CrackableSecret) { Set-ADAccountPassword -Identity $a.Name -Reset -NewPassword $CrackableSecret; Write-Host "$($a.Name) already deployed: logon hours closed, password set to the one supplied" }
                else { Write-Host "$($a.Name) already deployed: logon hours closed" }
                continue
            }
            Write-Host "$($a.Name) already deployed"
            continue
        }
        if (-not $PSCmdlet.ShouldProcess($a.Name, 'create decoy account')) { continue }
        $password = if (-not $a.Crackable) { New-RandomPassword } elseif ($CrackableSecret) { $CrackableSecret } else { New-CrackablePassword }
        $params = @{
            Name = $a.Name; SamAccountName = $a.Name; UserPrincipalName = "$($a.Name)@$($domain.DNSRoot)"
            Description = $a.Description; AccountPassword = $password; Enabled = (-not $a.Crackable)
            PasswordNeverExpires = $true; CannotChangePassword = $true
        }
        if ($a.Spn) { $params['ServicePrincipalNames'] = @($a.Spn) }
        New-ADUser @params
        if ($a.Crackable) {
            # created disabled; enabled only once the hours are closed and read back, so the weak password
            # never exists on an account that can log on
            try { Close-LogonHours $a.Name; Enable-ADAccount -Identity $a.Name }
            catch { Remove-ADUser -Identity $a.Name -Confirm:$false; throw "$($a.Name) was removed again: $($_.Exception.Message)" }
        }
        if (-not $a.PreAuth) {
            # the AS-REP roasting lure: a TGT without pre-authentication (4768, PreAuthType 0). The password
            # is 40 random characters, so the roasted hash is worth nothing
            Set-ADAccountControl -Identity $a.Name -DoesNotRequirePreAuth $true
        }
        if ($a.Spn) {
            # RC4 only (msDS-SupportedEncryptionTypes 4): tools that skip AES-enabled accounts to avoid the RC4
            # downgrade signature still select the decoy
            Set-ADUser -Identity $a.Name -Replace @{ 'msDS-SupportedEncryptionTypes' = 4 }
        }
        $detail = if ($a.Crackable) { " with SPN $($a.Spn), RC4 only, a crackable password and no logon hours" } elseif ($a.Spn) { " with SPN $($a.Spn), RC4 only" } elseif (-not $a.PreAuth) { ' with pre-authentication disabled' } else { ' with the lure in its description' }
        Write-Host "created $($a.Name)$detail"
    }
    if (-not $Remove) {
        Write-Host 'the honey SPN hosts must resolve: add sqlrpt01, intranet01 (and nas01) to the lab DNS, pointing at the decoy host (10.0.0.40)' -ForegroundColor DarkGray
    }
}

# ---------------------------------------------------------------- files
function New-MinimalXlsx([string] $Path, [string[][]] $Rows) {
    # A real OOXML spreadsheet (inline strings) that Excel opens, without Excel: one sheet, one table.
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $esc = { param($s) [System.Security.SecurityElement]::Escape([string]$s) }
    $sheetRows = for ($r = 0; $r -lt $Rows.Count; $r++) {
        $cells = for ($c = 0; $c -lt $Rows[$r].Count; $c++) {
            $ref = [char](65 + $c) + [string]($r + 1)
            "<c r=`"$ref`" t=`"inlineStr`"><is><t>$(& $esc $Rows[$r][$c])</t></is></c>"
        }
        "<row r=`"$($r + 1)`">$($cells -join '')</row>"
    }
    $parts = [ordered]@{
        '[Content_Types].xml' = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>'
        '_rels/.rels' = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
        'xl/workbook.xml' = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Service accounts" sheetId="1" r:id="rId1"/></sheets></workbook>'
        'xl/_rels/workbook.xml.rels' = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>'
        'xl/worksheets/sheet1.xml' = "<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`"?><worksheet xmlns=`"http://schemas.openxmlformats.org/spreadsheetml/2006/main`"><sheetData>$($sheetRows -join '')</sheetData></worksheet>"
    }
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew)
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($name in $parts.Keys) {
                $entry = $zip.CreateEntry($name)
                $writer = New-Object System.IO.StreamWriter($entry.Open(), (New-Object System.Text.UTF8Encoding($false)))
                try { $writer.Write($parts[$name]) } finally { $writer.Dispose() }
            }
        } finally { $zip.Dispose() }
    } finally { $stream.Dispose() }
}

function New-DecoyKdbx([string] $Path) {
    # The KDBX 4 signature (0x9AA2D903, 0xB54BFB67), then random bytes: a database no password opens,
    # which is the point - it only needs to be worth taking, and taking it is a read.
    $bytes = New-Object byte[] 24576
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $sig = [byte[]](0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00)
    [Array]::Copy($sig, 0, $bytes, 0, $sig.Length)
    [System.IO.File]::WriteAllBytes($Path, $bytes)
}

function Set-DecoyAudit([string] $Path) {
    # Everyone, success, the data accesses the rule reads: ReadData, WriteData, AppendData, Delete.
    $acl = Get-Acl -LiteralPath $Path -Audit
    $rights = [System.Security.AccessControl.FileSystemRights]::ReadData -bor [System.Security.AccessControl.FileSystemRights]::WriteData -bor `
              [System.Security.AccessControl.FileSystemRights]::AppendData -bor [System.Security.AccessControl.FileSystemRights]::Delete
    $rule = New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone', $rights, [System.Security.AccessControl.AuditFlags]::Success)
    $acl.SetAuditRule($rule)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Deploy-Files {
    foreach ($f in $HoneyFiles) {
        $path = Join-Path $DecoyRoot $f.Path.TrimStart('\')
        if ($Remove) {
            if (Test-Path -LiteralPath $path) { if ($PSCmdlet.ShouldProcess($path, 'remove decoy file')) { Remove-Item -LiteralPath $path -Force; Write-Host "removed $path" } }
            else { Write-Host "$path is not present" }
            continue
        }
        if (-not $PSCmdlet.ShouldProcess($path, 'create decoy file with audit entry')) { continue }
        New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
        switch ($f.Kind) {
            'xlsx' {
                # the lure: plausible accounts with plausible WRONG passwords; the decoys' real passwords are random and kept nowhere
                New-MinimalXlsx -Path $path -Rows @(
                    @('Account', 'Purpose', 'Password', 'Owner', 'Notes'),
                    @('svc_backup_adm', 'Backup agent (all file servers)', 'Backup#2024!', 'IT Ops', 'reset 2024-03, rotate when the new vault is ready'),
                    @('svc_sqlreport', 'SQL Server Reporting - SQLRPT01', 'Rep0rting@sql', 'DBA', 'runs the nightly report jobs'),
                    @('adm_helpdesk_tier2', 'Helpdesk tier 2 admin (legacy)', 'Helpdesk2019$', 'Service desk', 'do not remove - ticket 48112'),
                    @('nas01 admin', "NAS portal $DecoyPortal", 'nas-admin-01', 'IT Ops', 'local account on the NAS')
                )
            }
            'kdbx' { New-DecoyKdbx -Path $path }
            'txt' {
                $text = @(
                    'Onboarding - network access (keep this file in the Public share for new joiners)',
                    '',
                    "Wi-Fi (staff):  LAB-Staff / W1fi-Staff-2024",
                    "Wi-Fi (guest):  LAB-Guest / welcome-guest",
                    "VPN:            https://vpn.lab.local  - use your domain account; the helpdesk admin account adm_helpdesk_tier2 is for emergencies (ask IT Ops for the password)",
                    "NAS:            $DecoyPortal  - shared folders and backups (login: nas01 admin, see IT Ops)",
                    ''
                ) -join "`r`n"
                [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
            }
        }
        Set-DecoyAudit -Path $path
        # a file that was never touched looks planted: give the decoys an ordinary history
        $when = (Get-Date).AddDays(-(Get-Random -Minimum 40 -Maximum 400))
        (Get-Item -LiteralPath $path).CreationTime = $when
        (Get-Item -LiteralPath $path).LastWriteTime = $when.AddDays((Get-Random -Minimum 1 -Maximum 30))
        Write-Host "created $path with its audit entry"
    }
    if (-not $Remove) {
        if (Test-Elevated) {
            if ($PSCmdlet.ShouldProcess('File System audit subcategory', 'enable success auditing')) {
                & auditpol.exe /set /subcategory:'File System' /success:enable | Out-Null
                Write-Host 'audit policy: File System = Success'
            }
        } else {
            Write-Warning 'not elevated: enable the audit policy yourself (auditpol /set /subcategory:"File System" /success:enable), or 4663 is never written'
        }
    }
}

# ---------------------------------------------------------------- shares
function Deploy-Shares {
    if (-not (Test-Elevated)) { throw 'creating or removing SMB shares needs an elevated session' }
    foreach ($s in $DecoyShares) {
        $folder = Join-Path $DecoyRoot $s.Folder
        $existing = Get-SmbShare -Name $s.Name -ErrorAction SilentlyContinue
        if ($Remove) {
            if ($existing) { if ($PSCmdlet.ShouldProcess($s.Name, 'remove share')) { Remove-SmbShare -Name $s.Name -Force; Write-Host "removed share $($s.Name)" } }
            continue
        }
        if ($existing) { Write-Host "share $($s.Name) already exists ($($existing.Path))"; continue }
        if (-not $PSCmdlet.ShouldProcess($s.Name, "share $folder")) { continue }
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        New-SmbShare -Name $s.Name -Path $folder -ReadAccess 'Authenticated Users' -FullAccess 'Administrators' | Out-Null
        Write-Host "shared $folder as \\$env:COMPUTERNAME\$($s.Name)"
    }
}

# ---------------------------------------------------------------- carriers
function Deploy-Carriers {
    # files an attacker reads for their own reasons; they name a decoy account and a plausible WRONG password
    # USERDNSDOMAIN is empty for a service or SYSTEM session, so ask the machine
    $domain = if ($env:USERDNSDOMAIN) { $env:USERDNSDOMAIN } else { (Get-CimInstance Win32_ComputerSystem).Domain }
    $sysvol = Join-Path $env:SystemRoot "SYSVOL\sysvol\$domain\scripts"
    $items = @(
        [pscustomobject]@{ Path = (Join-Path $sysvol 'map_backup_share.cmd'); Needs = $sysvol; Text = @(
            '@echo off',
            'rem map the backup share for IT operators (ticket 31877) - remove once the vault is live',
            'net use Z: \\LAB-FS01\Backups /user:LAB\svc_backup_adm Backup#2024! /persistent:no') }
        [pscustomobject]@{ Path = (Join-Path $DecoyRoot 'IT\Tools\sqlrpt_web.config.bak'); Needs = (Join-Path $DecoyRoot 'IT\Tools'); Text = @(
            '<?xml version="1.0" encoding="utf-8"?>',
            '<configuration>',
            '  <connectionStrings>',
            '    <add name="Reports" connectionString="Server=sqlrpt01.lab.local,1433;Database=Reports;User Id=svc_sqlreport;Password=Rep0rting@sql;" />',
            '  </connectionStrings>',
            '</configuration>') }
    )
    foreach ($i in $items) {
        if ($Remove) {
            if (Test-Path -LiteralPath $i.Path) { if ($PSCmdlet.ShouldProcess($i.Path, 'remove carrier')) { Remove-Item -LiteralPath $i.Path -Force; Write-Host "removed $($i.Path)" } }
            continue
        }
        if (-not (Test-Path -LiteralPath $i.Needs)) { Write-Warning "skipped $($i.Path): $($i.Needs) does not exist on this host"; continue }
        if (-not $PSCmdlet.ShouldProcess($i.Path, 'create carrier file')) { continue }
        [System.IO.File]::WriteAllText($i.Path, ($i.Text -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
        $when = (Get-Date).AddDays(-(Get-Random -Minimum 60 -Maximum 500))
        (Get-Item -LiteralPath $i.Path).CreationTime = $when
        (Get-Item -LiteralPath $i.Path).LastWriteTime = $when.AddDays((Get-Random -Minimum 1 -Maximum 30))
        Write-Host "created $($i.Path)"
    }
}

# ---------------------------------------------------------------- documents
function Deploy-Documents {
    foreach ($d in $DecoyDocuments) {
        $path = Join-Path $DecoyRoot $d.Path.TrimStart('\')
        if ($Remove) {
            if (Test-Path -LiteralPath $path) { if ($PSCmdlet.ShouldProcess($path, 'remove decoy document')) { Remove-Item -LiteralPath $path -Force; Write-Host "removed $path" } }
            continue
        }
        if (-not $PSCmdlet.ShouldProcess($path, 'create decoy document')) { continue }
        New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
        $image = $BeaconHost.TrimEnd('/') + $d.Beacon
        $html = @(
            '<!DOCTYPE html>',
            '<html><head><meta charset="utf-8"><title>Firewall management - admin access</title></head>',
            '<body style="font-family:Calibri,Arial,sans-serif;font-size:11pt">',
            "<p><img src=""$image"" width=""180"" height=""40"" alt=""IT Operations""></p>",
            '<h2>Firewall management - admin access (internal)</h2>',
            '<p>Management interface: https://fw-mgmt.lab.local:8443 (reach it from the jump host only)</p>',
            '<p>Break-glass: the backup service account svc_backup_adm can also sign in; its temporary password is in \\LAB-FS01\IT\Passwords\service_accounts.xlsx until the vault is live.</p>',
            '<p>Owner: IT Operations. Last reviewed 2024-03.</p>',
            '</body></html>'
        ) -join "`r`n"
        [System.IO.File]::WriteAllText($path, $html + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
        $when = (Get-Date).AddDays(-(Get-Random -Minimum 40 -Maximum 400))
        (Get-Item -LiteralPath $path).CreationTime = $when
        (Get-Item -LiteralPath $path).LastWriteTime = $when.AddDays((Get-Random -Minimum 1 -Maximum 30))
        # the same audit entry the honey files carry: opening the document also writes Security 4663 on this
        # server, a second record that does not depend on the opener reaching the beacon server
        Set-DecoyAudit -Path $path
        Write-Host "created $path with its audit entry (its image calls $image)"
    }
}

if ($Accounts) { Deploy-Accounts }
if ($Files)    { Deploy-Files }
if ($Shares)   { Deploy-Shares }
if ($Carriers) { Deploy-Carriers }
if ($Documents) {
    Deploy-Documents
    if (-not $Remove) {
        if (Test-Elevated) {
            if ($PSCmdlet.ShouldProcess('File System audit subcategory', 'enable success auditing')) {
                & auditpol.exe /set /subcategory:'File System' /success:enable | Out-Null
                Write-Host 'audit policy: File System = Success'
            }
        } else {
            Write-Warning 'not elevated: enable the audit policy yourself (auditpol /set /subcategory:"File System" /success:enable), or 4663 is never written'
        }
    }
}
if (-not $Remove) { Write-Host "done. Check the decoys any time with: .\Test-RasdDecoys.ps1 -DecoyRoot '$DecoyRoot'" }

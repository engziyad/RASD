<#
Lab only. Touches the planned decoy classes once, as an ordinary domain user, so each class's draft rule can be
proved against the event Windows really writes (item 2.10, tools/draftlive.py). Not for production.

  -Role Dc    on the domain controller: turns on Directory Service Access auditing, puts a read SACL on the decoy
              user, creates the throwaway probe user
  -Role Fs    on the file server: turns on file-share auditing, creates the decoy share, then reads the decoy
              directory object, opens the share and reads Credential Manager, all as the probe user
  -Role Cred  on the file server: reads Credential Manager as the probe through a one-off scheduled task (a service
              session cannot start a process as another user directly)
  -Role Clean removes everything this made (run on both hosts)

The probe is not SYSTEM on purpose: the draft rules ignore machine accounts, so a touch by SYSTEM proves nothing.
#>
param(
    [Parameter(Mandatory)][ValidateSet("Dc", "Fs", "Cred", "Clean")][string]$Role,
    [string]$Probe = "rasd_probe",
    [string]$Secret = "Rp!9xQ2-lab-only-7vK",
    [string]$DecoyUser = "svc_backup_adm",
    [string]$Share = "Finance_Archive",
    [string]$Target = "TERMSRV/vpn-gw-legacy"
)
$ErrorActionPreference = "Continue"
$domain = (Get-CimInstance Win32_ComputerSystem).Domain
$netbios = ($domain -split "\.")[0].ToUpper()

if ($Role -eq "Dc") {
    Import-Module ActiveDirectory
    auditpol /set /subcategory:"Directory Service Access" /success:enable | Out-Null
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$Probe'")) {
        New-ADUser -Name $Probe -SamAccountName $Probe -AccountPassword (ConvertTo-SecureString $Secret -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true
    }
    $dn = (Get-ADUser $DecoyUser).DistinguishedName
    $acl = Get-Acl "AD:$dn"
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule ([System.Security.Principal.NTAccount]"Everyone"),
        "ReadProperty", "Success", ([guid]::Empty), "None", ([guid]::Empty)
    $acl.AddAuditRule($rule)
    Set-Acl "AD:$dn" $acl
    "dc ready: " + (auditpol /get /subcategory:"Directory Service Access" | Select-String "Directory Service Access")
    "decoy: $dn"
    "decoy guid: " + (Get-ADUser $DecoyUser).ObjectGUID
}

if ($Role -eq "Fs") {
    auditpol /set /subcategory:"File Share" /success:enable | Out-Null
    auditpol /set /subcategory:"Detailed File Share" /success:enable | Out-Null
    auditpol /set /subcategory:"User Account Management" /success:enable | Out-Null
    $path = "C:\Shares\$Share"
    New-Item -ItemType Directory -Force $path | Out-Null
    Set-Content -Path "$path\readme.txt" -Value "archive" -Encoding ASCII
    if (-not (Get-SmbShare -Name $Share -ErrorAction SilentlyContinue)) { New-SmbShare -Name $Share -Path $path -FullAccess "Everyone" | Out-Null }
    try { Add-LocalGroupMember -Group "Administrators" -Member "$netbios\$Probe" -ErrorAction Stop } catch { "local admin: $($_.Exception.Message)" }
    $cred = New-Object System.Management.Automation.PSCredential ("$netbios\$Probe", (ConvertTo-SecureString $Secret -AsPlainText -Force))
    # 1 directory object: an LDAP bind as the probe, read one attribute of the decoy user
    $e = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domain", "$netbios\$Probe", $Secret)
    $s = New-Object System.DirectoryServices.DirectorySearcher($e, "(sAMAccountName=$DecoyUser)")
    $s.PropertiesToLoad.AddRange(@("description", "memberOf", "pwdLastSet"))
    $one = $s.FindOne()
    "decoy read: " + [bool]$one
    # 2 share: open it over the network as the probe
    $unc = "\\$env:COMPUTERNAME\$Share"
    cmd /c "net use $unc /user:$netbios\$Probe $Secret" 2>&1 | Out-String
    Get-ChildItem $unc -ErrorAction SilentlyContinue | Out-Null
    cmd /c "net use $unc /delete /y" 2>&1 | Out-Null
    "touched at epoch " + [int][double]::Parse((Get-Date -UFormat %s))
}

if ($Role -eq "Cred") {
    # the entry is stored, then read BY NAME through the Credential Manager API: that is what fills TargetName in 5379
    # (listing the vault, as vaultcmd does, reads entries without naming one)
    $ps1 = "C:\Windows\Temp\rasd_probe_cred.ps1"
    $body = @'
cmdkey /generic:TARGET /user:legacy /pass:Zz-lab-only-1 | Out-Null
Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public class C{[DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]public static extern bool CredRead(string t,int type,int f,out IntPtr p);[DllImport("advapi32.dll")]public static extern void CredFree(IntPtr p);}'
$p=[IntPtr]::Zero
$ok=[C]::CredRead("TARGET",1,0,[ref]$p)
"read by name: $ok" | Out-File C:\Windows\Temp\rasd_probe_vault.txt
if($ok){[C]::CredFree($p)}
cmdkey /delete:TARGET | Out-Null
'@
    Set-Content -Path $ps1 -Value ($body -replace "TARGET", $Target) -Encoding ASCII
    $bat = "powershell -NoProfile -ExecutionPolicy Bypass -File $ps1"
    schtasks /create /tn RasdProbeCred /tr "$bat" /sc once /st 00:00 /ru "$netbios\$Probe" /rp $Secret /rl HIGHEST /f | Out-String
    schtasks /run /tn RasdProbeCred | Out-String
    Start-Sleep 20
    schtasks /query /tn RasdProbeCred /fo list /v | Select-String "Last Result|Last Run Time"
    schtasks /delete /tn RasdProbeCred /f | Out-Null
    Remove-Item $ps1 -Force -ErrorAction SilentlyContinue
    "vault listing: " + (Get-Content C:\Windows\Temp\rasd_probe_vault.txt -ErrorAction SilentlyContinue | Select-Object -First 3) -join " / "
    "touched at epoch " + [int][double]::Parse((Get-Date -UFormat %s))
}

if ($Role -eq "Clean") {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
        if (Get-ADUser -Filter "SamAccountName -eq '$Probe'") { Remove-ADUser $Probe -Confirm:$false; "probe user removed" }
        $dn = (Get-ADUser $DecoyUser).DistinguishedName
        $acl = Get-Acl "AD:$dn"
        foreach ($r in @($acl.GetAuditRules($true, $false, [System.Security.Principal.NTAccount]))) { $null = $acl.RemoveAuditRule($r) }
        Set-Acl "AD:$dn" $acl
        "decoy SACL removed"
    } else {
        try { Remove-LocalGroupMember -Group "Administrators" -Member "$netbios\$Probe" -ErrorAction Stop } catch { }
        Remove-SmbShare -Name $Share -Force -ErrorAction SilentlyContinue
        Remove-Item "C:\Shares\$Share" -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item C:\Windows\Temp\rasd_probe_vault.txt -Force -ErrorAction SilentlyContinue
        "fs cleaned"
    }
}

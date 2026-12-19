<#
.SYNOPSIS
    RASD-Red: run one step as a temporary lab user named after the run marker, then remove the user.

.DESCRIPTION
    A rule that leaves machine accounts out (the honey file rule: backup and antivirus read files as SYSTEM all
    day) stays quiet when its step runs through the VM run command, because that runs as SYSTEM and the record
    names the machine account. Invoke-RasdAsLabUser runs the step as a local user named after the run marker
    instead:

      1. creates the local user <marker> with a random password that is never printed or saved (the account
         described as the run's) and adds it to Administrators for the run: the step reads audit settings,
         and a batch logon is a right plain users do not hold on a member server;
      2. logs that user on as a batch job (LogonUser), which loads no profile, and runs the step in this
         process under that token (WindowsIdentity.RunImpersonated): every file the step opens is opened as
         the user, so the object access record names the user, not the machine account;
      3. removes the user and any profile left by its name, whatever happened (Remove-RasdLabUser).

    The first live run (19 Dec 2026) logged the user on through a scheduled task instead: the batch logon of a
    task loaded the user's profile and kept it loaded after the task had ended and the user was removed, so the
    profile could only be removed after a restart. A LogonUser token loads none.

    Remove-RasdLabUser takes the marker alone, removes the user and its profile by that name and returns
    'verified' only when neither is left. A domain controller has no local users: the step refuses there.
#>
Set-StrictMode -Version Latest

function Assert-RasdLabUserParameters([hashtable] $Parameters) {
    <# Only a text or a switch crosses to a step run as a lab user: a credential or an object would run as someone else's. #>
    foreach ($k in $Parameters.Keys) {
        $v = $Parameters[$k]
        if ($k -notmatch '^[A-Za-z][A-Za-z0-9]*$') { throw "parameter name $k" }
        if ($null -ne $v -and -not ($v -is [string] -or $v -is [bool] -or $v -is [System.Management.Automation.SwitchParameter])) {
            throw "the parameter -$k cannot be handed to a step run as a lab user"
        }
    }
}

function Add-RasdLabLogon {
    if ('RasdLabLogon' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class RasdLabLogon {
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out IntPtr token);
}
'@
}

function Invoke-RasdAsLabUser {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker,
        [Parameter(Mandatory)] [string] $Script,
        [hashtable] $Parameters = @{}
    )
    $ErrorActionPreference = 'Stop'
    $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
    if ($role -ge 4) { throw 'a domain controller has no local users: run this stage on a member server or a workstation' }
    if (-not (Test-Path -LiteralPath $Script -PathType Leaf)) { throw "no step script $Script" }
    Assert-RasdLabUserParameters $Parameters
    Add-RasdLabLogon
    $user = "$env:COMPUTERNAME\$Marker"
    try {
        $bytes = New-Object byte[] 24
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $plain = [Convert]::ToBase64String($bytes) + 'aA1!'
        $secret = New-Object System.Security.SecureString
        foreach ($ch in $plain.ToCharArray()) { $secret.AppendChar($ch) }
        # a local account's description holds at most 48 characters (New-LocalUser refused 50 on the lab, 19 Dec 2026)
        New-LocalUser -Name $Marker -Password $secret -Description "RASD lab run $Marker" `
            -AccountNeverExpires -UserMayNotChangePassword -ErrorAction Stop | Out-Null
        $secret.Dispose()
        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $Marker -ErrorAction Stop
        $token = [IntPtr]::Zero
        # 4 = a batch logon: no profile is loaded, and UAC does not filter it as it filters a local administrator's network logon
        $ok = [RasdLabLogon]::LogonUser($Marker, '.', $plain, 4, 0, [ref] $token)
        $plain = $null
        if (-not $ok) { throw "LogonUser refused $user (Win32 error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }
        $handle = New-Object Microsoft.Win32.SafeHandles.SafeAccessTokenHandle($token)
        $run = @{ output = ''; error = $null }
        $step = {
            try { $run.output = (& $Script @Parameters *>&1 | Out-String) }
            catch { $run.error = $_.Exception.Message }
        }
        try { [System.Security.Principal.WindowsIdentity]::RunImpersonated($handle, [Action] $step) }
        finally { $handle.Dispose() }
        $text = $run.output + $(if ($run.error) { "error: $($run.error)" } else { '' })
        [pscustomobject]@{ user = $user; exit = $(if ($run.error) { 1 } else { 0 }); output = $text }
    } finally {
        $left = Remove-RasdLabUser -Marker $Marker
        if ($left -ne 'verified') { Write-Warning "the lab user $user or its profile is still there: Remove-RasdLabUser -Marker $Marker" }
    }
}

function Remove-RasdLabUser {
    <# Removes the user named after the marker and any profile by that name; 'verified' when neither is left. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker)
    $account = Get-LocalUser -Name $Marker -ErrorAction SilentlyContinue
    $mine = { param($p) $p.LocalPath -and ((Split-Path -Leaf $p.LocalPath) -match ('^' + [regex]::Escape($Marker) + '(\.|$)')) }
    foreach ($p in @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue)) {
        if (($account -and $p.SID -eq $account.SID.Value) -or (& $mine $p)) {
            Remove-CimInstance -InputObject $p -ErrorAction SilentlyContinue
        }
    }
    if ($account) {
        Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $Marker -ErrorAction SilentlyContinue
        Remove-LocalUser -Name $Marker -ErrorAction SilentlyContinue
    }
    $left = @()
    if (Get-LocalUser -Name $Marker -ErrorAction SilentlyContinue) { $left += 'user' }
    $still = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { & $mine $_ })
    if ($still.Count) { $left += 'profile' + $(if (@($still | Where-Object { $_.Loaded }).Count) { ' (loaded: it goes after a restart)' } else { '' }) }
    if ($left.Count) { Write-Warning ("left after the lab user's removal: " + ($left -join ', ')); return 'failed' }
    return 'verified'
}

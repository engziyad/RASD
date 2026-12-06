<#
.SYNOPSIS
    RASD-Deceive · export what each decoy account can do, as the directory itself reports it.
.DESCRIPTION
    A lure account looks privileged and holds nothing: its description and claimed groups say "backup" or
    "admin", and the directory gives it no group, no admin count, no delegation. This reads that back so
    `rasd decoylab safety --from decoy-rights.csv` can prove it. Besides the direct groups it reads the
    account's TOKEN groups (tokenGroups, the groups a logon would carry, nested ones included), which is what a
    right is checked against, and the logon hours. Read-only: it changes nothing.
.EXAMPLE
    .\\Export-RasdDecoyRights.ps1 | Set-Content decoy-rights.csv
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
# the decoy account names of deceive/decoys.yml; rasd deceive --rename rewrites these literals with it
$Names = @('svc_backup_adm', 'adm_helpdesk_tier2', 'svc_sqlreport', 'svc_intranet_app')
$rows = foreach ($n in $Names) {
    $u = Get-ADUser -Identity $n -Properties Description, MemberOf, AdminCount, TrustedForDelegation, TrustedToAuthForDelegation, Enabled, LogonHours, PasswordNeverExpires, PasswordLastSet, LogonCount, PrimaryGroupID
    # tokenGroups is a constructed attribute that only a base search returns, so ask through ADSI, not Get-ADUser
    $entry = [ADSI]("LDAP://" + $u.DistinguishedName)
    $entry.RefreshCache(@('tokenGroups'))
    $tokens = foreach ($raw in $entry.Properties['tokenGroups']) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($raw, 0)
        try { $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\\')[-1] } catch { $sid.Value }
    }
    $hours = if ($u.LogonHours -and -not ($u.LogonHours | Where-Object { $_ -ne 0 })) { 'none' } elseif ($u.LogonHours) { 'some' } else { 'all' }
    [pscustomobject]@{
        name = $u.SamAccountName
        description = $u.Description
        member_of = (($u.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ';')
        token_groups = ($tokens -join ';')
        admin_count = if ($u.AdminCount) { $u.AdminCount } else { 0 }
        trusted_for_delegation = [bool]($u.TrustedForDelegation -or $u.TrustedToAuthForDelegation)
        enabled = $u.Enabled
        logon_hours = $hours
        password_never_expires = $u.PasswordNeverExpires
        pwd_age_days = if ($u.PasswordLastSet) { [int]((Get-Date) - $u.PasswordLastSet).TotalDays } else { '' }
        logon_count = $u.LogonCount
    }
}
$rows | ConvertTo-Csv -NoTypeInformation

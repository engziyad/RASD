# dc-prep.ps1 - the domain side of RASD's live demonstration (lab only), run on lab-dc01 as SYSTEM.
#
#   az vm run-command invoke -g rasd-lab -n lab-dc01 --command-id RunPowerShellScript \
#       --scripts @dc-prep.ps1 --parameters "Secret=<a random password>"
#
# Reports the crackable decoy as item 2.1 left it (its SPN, RC4 only, logon hours closed), and makes
# the one ordinary account of the scenario: c.harris, a treasury analyst of the simulated bank,
# whose Kerberos ticket the intruder reuses from the Linux host. The password is random, passed in
# by the operator and never printed; the ticket is requested on lab-kali with kali-ticket.sh.
param([string]$Secret)
$ErrorActionPreference = 'Stop'
if ([Environment]::GetEnvironmentVariable('RASD_LAB_HOST', 'Machine') -ne $env:COMPUTERNAME) { throw 'not a RASD lab host (RASD_LAB_HOST)' }
Import-Module ActiveDirectory

$d = Get-ADUser svc_intranet_app -Properties servicePrincipalName, 'msDS-SupportedEncryptionTypes', logonHours, Enabled, Description
$open = if ($d.logonHours) { ($d.logonHours | Where-Object { $_ -ne 0 }).Count } else { 'all' }
"decoy svc_intranet_app: enabled=$($d.Enabled) spn=$($d.servicePrincipalName -join ',') etypes=$($d.'msDS-SupportedEncryptionTypes') open-hour-bytes=$open"

if (-not $Secret) { throw 'no secret given for c.harris' }
$pw = ConvertTo-SecureString $Secret -AsPlainText -Force
$u = Get-ADUser -Filter "SamAccountName -eq 'c.harris'"
if (-not $u) {
    New-ADUser -Name 'Claire Harris' -GivenName Claire -Surname Harris -SamAccountName c.harris `
        -UserPrincipalName 'c.harris@lab.local' -Description 'Corvane Financial (simulated) - treasury analyst' `
        -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true
    'c.harris created'
} else {
    Set-ADAccountPassword c.harris -Reset -NewPassword $pw
    Enable-ADAccount c.harris
    'c.harris password reset'
}
Get-ADUser -Filter 'servicePrincipalName -like "*"' -Properties servicePrincipalName |
    ForEach-Object { "spn account: $($_.SamAccountName) -> $($_.servicePrincipalName -join ', ')" }
(Get-Date).ToUniversalTime().ToString("'clock 'HH:mm:ss'Z'")

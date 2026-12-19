<#
.SYNOPSIS
    RASD lab: where does Windows PowerShell accept a backtick inside a word? Harmless commands only.
.DESCRIPTION
    The backtick is PowerShell's escape character. Before a character that begins no escape sequence it stands
    for that character alone, so a name or a path written with one inside can still be read whole, while the
    logged command line keeps the backtick. `rasd fuzz` tries a backticked spelling against a rule only where
    PowerShell was seen to accept it, so each place is run here once, and what it did is written in
    detect/evasion/programs.yml.

    Every case is one PowerShell given on its command line (-Command) a line of code that ends in an exit code:
      7   the code did what the same code does without the backtick (a date read, a log list read, a path found,
          two strings equal)
      5   the code was read, and the name it then held was not found or not accepted
      3   the code ran and gave another answer (another path, another string)
      1   PowerShell refused the code as written
    A case that only ended without an error would say nothing: a command that is not found lets the next
    statement run, so every case compares a result.

    Nothing is created, changed or cleared outside one folder made for the run, which is removed at the end:
    Get-Date, Get-EventLog -List, Test-Path and string comparisons are all that run. Every process starts in the
    folder -Tag names, so its Sysmon record carries the tag in CurrentDirectory and an alert on it is counted as
    a canary's (the three encoded cases are read by the encoded-command rule).

    Every statement is one line and none is a here-string, so the file can also be given to a run command that
    joins its lines. Lab use only: an elevated Windows PowerShell 5.1 on a VM marked as a RASD lab host.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [string] $Tag = 'rasd-canary-d1362f4cbfbb'
)
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
if ([Environment]::GetEnvironmentVariable('RASD_LAB_HOST','Machine') -ne $env:COMPUTERNAME) { throw 'not marked as a RASD lab host' }
$d = Join-Path $env:ProgramData $Tag
New-Item -ItemType Directory -Force -Path $d | Out-Null
$ps = Join-Path $PSHOME 'powershell.exe'
Write-Host ((Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version + ' PowerShell ' + $PSVersionTable.PSVersion + ' ' + $Tag + ' ' + [DateTime]::UtcNow.ToString('o'))
function Run($name, $arguments) { $p = Start-Process -FilePath $ps -ArgumentList $arguments -WorkingDirectory $d -Wait -PassThru -WindowStyle Hidden; Write-Host ($name + ' => ' + $p.ExitCode) }
function Case($name, $code) { Run $name ('-NoProfile -NonInteractive -Command "' + $code.Replace('"', [string][char]92 + '"') + '"') }
$year = 'try {{ if (({0}) -eq (Get-Date).Year) {{ exit 7 }} else {{ exit 3 }} }} catch {{ exit 5 }}'
$true7 = 'try {{ if ({0}) {{ exit 7 }} else {{ exit 3 }} }} catch {{ exit 5 }}'
Case 'control_year' ($year -f 'Get-Date -Format yyyy')
Case 'name_first' ($year -f '`Get-Date -Format yyyy')
Case 'name_dash' ($year -f 'Get`-Date -Format yyyy')
Case 'name_capital' ($year -f 'Get-`Date -Format yyyy')
Case 'name_e' ($year -f 'G`et-Date -Format yyyy')
Case 'name_t' ($year -f 'Ge`t-Date -Format yyyy')
Case 'name_t_capital' ($year -f 'Ge`T-Date -Format yyyy')
Case 'name_a' ($year -f 'Get-D`ate -Format yyyy')
Case 'name_a_capital' ($year -f 'Get-D`Ate -Format yyyy')
Case 'name_many' ($year -f 'G`ET-`D`A`TE -Format yyyy')
Case 'control_logs' ($true7 -f '(Get-EventLog -List).Count -gt 0')
Case 'name_v' ($true7 -f '(Get-E`ventLog -List).Count -gt 0')
Case 'name_v_capital' ($true7 -f '(Get-E`VentLog -List).Count -gt 0')
Case 'name_n' ($true7 -f '(Get-Eve`ntLog -List).Count -gt 0')
Case 'name_l' ($true7 -f '(Get-Event`Log -List).Count -gt 0')
Case 'parameter_o' ($year -f 'Get-Date -F`ormat yyyy')
Case 'parameter_m' ($year -f 'Get-Date -For`mat yyyy')
Case 'parameter_r' ($year -f 'Get-Date -Fo`rmat yyyy')
Case 'parameter_r_capital' ($year -f 'Get-Date -Fo`Rmat yyyy')
Case 'parameter_dash' ($year -f 'Get-Date `-Format yyyy')
Case 'parameter_list' ($true7 -f '(Get-EventLog -Li`st).Count -gt 0')
Case 'control_type' ($year -f '[System.DateTime]::Now.Year')
Case 'type_y' ($year -f '[S`ystem.DateTime]::Now.Year')
Case 'type_e' ($year -f '[Syst`em.DateTime]::Now.Year')
Case 'type_dot' ($year -f '[System`.DateTime]::Now.Year')
Case 'member_instance' ($year -f '(Get-Date).Y`ear')
Case 'member_static' ($year -f '[System.DateTime]::N`ow.Year')
Case 'control_path' ($true7 -f 'Test-Path C:\Windows')
Case 'path_bare' ($true7 -f 'Test-Path C:\Win`dows')
Case 'path_double_quoted' ($true7 -f 'Test-Path "C:\Win`dows"')
Case 'path_single_quoted' ($true7 -f 'Test-Path ''C:\Win`dows''')
Case 'path_separator' ($true7 -f 'Test-Path C:`\Windows')
Case 'path_n' ($true7 -f 'Test-Path C:\Wi`ndows')
Case 'path_n_capital' ($true7 -f 'Test-Path C:\Wi`Ndows')
Case 'url_double_quoted' ($true7 -f '"https`://a" -eq "https://a"')
Case 'url_bare' ($true7 -f '(Write-Output https`://a) -eq "https://a"')
Case 'url_slash' ($true7 -f '(Write-Output https:`/`/a) -eq "https://a"')
Case 'word_bare' ($true7 -f '(Write-Output http`s) -eq "https"')
Case 'variable_plain' ($true7 -f '$env:TE`MP -eq $env:TEMP')
Case 'variable_braced' ($true7 -f '${env:TE`MP} -eq $env:TEMP')
Case 'variable_braced_scope' ($true7 -f '${e`nv:TEMP} -eq $env:TEMP')
Case 'variable_braced_t' ($true7 -f '${env:`tEMP} -eq $env:TEMP')
$b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('exit 7'))
Run 'control_switch' ('-NoProfile -NonInteractive -enc ' + $b)
Run 'switch_short' ('-NoProfile -NonInteractive -e`nc ' + $b)
Run 'switch_long' ('-NoProfile -NonInteractive -E`ncodedCommand ' + $b)
Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue
Write-Host ('end ' + [DateTime]::UtcNow.ToString('o'))

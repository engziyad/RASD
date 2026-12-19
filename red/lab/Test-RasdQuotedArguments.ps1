<#
.SYNOPSIS
    RASD lab: does a Windows program accept a quoted part inside an argument? Harmless commands only.
.DESCRIPTION
    The C runtime drops quotes when it splits a command line, so /cr""eate reaches a program built on it as /create
    while the logged command line keeps the quotes. Some programs read the command line themselves and refuse such
    a spelling. `rasd fuzz` tries a quoted spelling against a rule only for a program seen to accept it, so each
    program is run here once, and what it did is written in detect/evasion/programs.yml.

    Nothing is created, changed or cleared outside one folder made for the run:
      schtasks   reads one existing task (/query)
      wevtutil   reads the settings of the System log (get-log)
      wmic       reads the owner of wininit.exe (call getowner)
      rundll32   advpack.dll,DelNodeRunDLL32 deletes an empty folder the run made; a spelling rundll32 refuses
                 leaves the folder in place and its error box up, so the process is ended after a few seconds
    Every process starts in the folder -Tag names, so its Sysmon record carries the tag in CurrentDirectory and
    an alert on it is counted as a canary's.

    Every statement is one line and none is a here-string, so the file can also be given to a run command that
    joins its lines. Lab use only: an elevated Windows PowerShell 5.1 on a VM marked as a RASD lab host.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [Parameter(Mandatory)] [string] $Task,
    [string] $Tag = 'rasd-canary-aa895b5f7829'
)
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
if ([Environment]::GetEnvironmentVariable('RASD_LAB_HOST','Machine') -ne $env:COMPUTERNAME) { throw 'not marked as a RASD lab host' }
$d = Join-Path $env:ProgramData $Tag
New-Item -ItemType Directory -Force -Path $d | Out-Null
Write-Host ((Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version + ' ' + [DateTime]::UtcNow.ToString('o'))
function Run($exe, $a, $ms) { $i = New-Object System.Diagnostics.ProcessStartInfo; $i.FileName = $exe; $i.Arguments = $a; $i.WorkingDirectory = $d; $i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true; $p = [System.Diagnostics.Process]::Start($i); $so = $p.StandardOutput.ReadToEndAsync(); $se = $p.StandardError.ReadToEndAsync(); if ($p.WaitForExit($ms)) { $c = $p.ExitCode } else { $p.Kill(); $c = 'timeout' }; $o = (($so.Result + ' ' + $se.Result) -replace '\s+', ' ').Trim(); if ($o.Length -gt 90) { $o = $o.Substring(0, 90) }; Write-Host ('{0} {1} => {2} | {3}' -f (Split-Path $exe -Leaf), $a, $c, $o) }
$s = Join-Path $env:SystemRoot 'System32\schtasks.exe'
$w = Join-Path $env:SystemRoot 'System32\wevtutil.exe'
$m = Join-Path $env:SystemRoot 'System32\wbem\WMIC.exe'
$r = Join-Path $env:SystemRoot 'System32\rundll32.exe'
Run $s ('/query /tn "{0}" /fo list' -f $Task) 20000
Run $s ('/qu""ery /tn "{0}" /fo li""st' -f $Task) 20000
Run $s ('/qu"ery" /tn "{0}" /fo li"st"' -f $Task) 20000
Run $s ('"/query" "/tn" "{0}" "/fo" list' -f $Task) 20000
Run $w 'get-log System' 20000
Run $w 'get""-log Sys""tem' 20000
Run $w 'get"-log" Sys"tem"' 20000
Run $m 'process where "name=''wininit.exe''" call getowner' 40000
Run $m 'proc""ess wh""ere "name=''wininit.exe''" ca""ll getow""ner' 40000
Run $m 'proc"ess" wh"ere" "name=''wininit.exe''" ca"ll" getow"ner"' 40000
Run $m 'proc""ess where "name=''wininit.exe''" call getowner' 40000
Run $m 'process wh""ere "name=''wininit.exe''" call getowner' 40000
Run $m 'process where "name=''wininit.exe''" ca""ll getowner' 40000
Run $m 'process where "name=''wininit.exe''" call getow""ner' 40000
Run $m 'process where name=""''wininit.exe'' call getowner' 40000
function Gui($n, $a) { $f = Join-Path $d $n; New-Item -ItemType Directory -Force -Path $f | Out-Null; $i = New-Object System.Diagnostics.ProcessStartInfo; $i.FileName = $r; $i.Arguments = $a.Replace('@F', $f); $i.WorkingDirectory = $d; $i.UseShellExecute = $false; $p = [System.Diagnostics.Process]::Start($i); if ($p.WaitForExit(12000)) { $c = $p.ExitCode } else { $p.Kill(); $c = 'timeout' }; Start-Sleep -Milliseconds 700; Write-Host ('rundll32 {0} => {1} | folder {2}' -f $a, $c, $(if (Test-Path $f) { 'still there' } else { 'deleted' })) }
Gui 'c0' 'advpack.dll,DelNodeRunDLL32 "@F"'
Gui 'c1' 'advpack.dll,NoSuchExportRasd "@F"'
Gui 'q1' 'adv""pack.dll,DelNodeRunDLL32 "@F"'
Gui 'q2' 'advpack.dll,DelNode""RunDLL32 "@F"'
Gui 'q3' 'advpack.dll"",DelNodeRunDLL32 "@F"'
Gui 'h1' 'adv"pack.dll,DelNodeRunDLL32" "@F"'
Gui 'h2' 'advpack.dll,DelNode"RunDLL32" "@F"'
Gui 'w1' '"advpack.dll",DelNodeRunDLL32 "@F"'
Gui 'w2' 'advpack.dll,"DelNodeRunDLL32" "@F"'
Gui 'a1' 'advpack.dll,DelNodeRunDLL32 @F'
Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue
Write-Host ('end ' + [DateTime]::UtcNow.ToString('o'))

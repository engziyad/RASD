<#
.SYNOPSIS
    RASD lab: what does Windows PowerShell take as the value of -EncodedCommand? Harmless text only.
.DESCRIPTION
    PowerShell runs the text its -EncodedCommand value decodes to: Base64 of UTF-16LE text. A command line can
    therefore run a cmdlet without spelling its name, and a rule that reads the name inside the Base64 text has to
    know every way that text can be written and still be taken. Each way is run here once, and what PowerShell
    did with it is written in detect/evasion/programs.yml; `rasd certify` models the decoding from the same list
    (tools/encoded.py).

    Every case starts one PowerShell with an encoded text that ends the process with a code of its own:
      7       the text ran (exit 7, or a comparison that held)
      3       the text ran and its comparison did not hold
      other   PowerShell refused the value or the text, and the code is its own
    The three cases named api_ ask Convert.FromBase64String directly, through -Command: 5 it refused the text,
    100 + n it returned n bytes, and for api_three_then_two_pads_value the first byte it returned. The three
    cases named three_then_two_pads write the last byte of the text the way that answer allows: one character
    that means nothing, the two that hold the byte, and `==`.

    Nothing is created, changed or cleared outside one folder made for the run, which is removed at the end:
    Get-Date and exit are all that run. Every process starts in the folder -Tag names, so its Sysmon record carries
    the tag in CurrentDirectory and the alert of the encoded-command rule on it is counted as a canary's.

    Every statement is one line and none is a here-string, so the file can also be given to a run command that
    joins its lines. Lab use only: an elevated Windows PowerShell 5.1 on a VM marked as a RASD lab host.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [string] $Tag = 'rasd-canary-e2d6bd2b8a9c'
)
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
if ([Environment]::GetEnvironmentVariable('RASD_LAB_HOST','Machine') -ne $env:COMPUTERNAME) { throw 'not marked as a RASD lab host' }
$d = Join-Path $env:ProgramData $Tag
New-Item -ItemType Directory -Force -Path $d | Out-Null
$ps = Join-Path $PSHOME 'powershell.exe'
Write-Host ((Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version + ' PowerShell ' + $PSVersionTable.PSVersion + ' ' + $Tag + ' ' + [DateTime]::UtcNow.ToString('o'))
function Run($name, $arguments) { $p = Start-Process -FilePath $ps -ArgumentList $arguments -WorkingDirectory $d -Wait -PassThru -WindowStyle Hidden; Write-Host ($name + ' => ' + $p.ExitCode) }
function Enc($name, $value) { Run $name ('-NoProfile -NonInteractive -EncodedCommand ' + $value) }
function Case($name, $code) { Run $name ('-NoProfile -NonInteractive -Command "' + $code.Replace('"', [string][char]92 + '"') + '"') }
function B64($text) { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text)) }
$q = [string][char]34
$plain = B64 'exit 7'
$a = $plain.Substring(0, 6); $z = $plain.Substring(6)
Enc 'control' $plain
Enc 'cmdlet_case' (B64 'if ((gEt-dAtE -Format yyyy) -eq (Get-Date).Year) { exit 7 } else { exit 3 }')
Enc 'quote_inside' ($a + $q + $z.Substring(0, 5) + $q + $z.Substring(5))
Enc 'empty_quotes_inside' ($a + $q + $q + $z)
Enc 'blank_inside_quotes' ($q + $a + ' ' + $z + $q)
Enc 'tab_inside_quotes' ($q + $a + [char]9 + $z + $q)
Enc 'line_feed_inside_quotes' ($q + $a + [char]10 + $z + $q)
Enc 'line_feed_bare' ($a + [char]10 + $z)
Enc 'return_bare' ($a + [char]13 + $z)
Enc 'vertical_tab_inside_quotes' ($q + $a + [char]11 + $z + $q)
Enc 'form_feed_inside_quotes' ($q + $a + [char]12 + $z + $q)
Enc 'no_break_space_inside_quotes' ($q + $a + [char]160 + $z + $q)
$one = B64 'exit 7 '
Enc 'one_pad' $one
Enc 'one_pad_loose_bits' ($one.Substring(0, $one.Length - 2) + 'B=')
Enc 'one_pad_blank_after' ($q + $one + ' ' + $q)
Enc 'one_pad_missing' $one.TrimEnd('=')
$two = B64 'exit 7  '
Enc 'two_pads' $two
Enc 'two_pads_loose_bits' ($two.Substring(0, $two.Length - 3) + 'P==')
Enc 'two_pads_blank_between' ($q + $two.Substring(0, $two.Length - 1) + ' =' + $q)
Enc 'two_pads_one_missing' $two.Substring(0, $two.Length - 1)
$cut = $two.Substring(0, $two.Length - 4)
Enc 'three_then_two_pads' ($cut + 'ZAA==')
Enc 'three_then_two_pads_loose_bits' ($cut + 'ZAP==')
Enc 'three_then_two_pads_blank_between' ($q + $cut + 'ZAA= =' + $q)
Enc 'text_after_padding' ($one + $plain)
Enc 'odd_byte' ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('exit 7 #') + [byte[]]@(65)))
Enc 'wide_character' (B64 ('exit 7 #' + [char]0x3A9))
Enc 'nul_in_comment' (B64 ('exit 7 #' + [char]0 + 'x'))
Enc 'nul_then_broken_text' (B64 ('exit 7' + [char]0 + ')))'))
Case 'api_url_safe_alphabet' 'try { [Convert]::FromBase64String("ab-_") | Out-Null; exit 3 } catch { exit 5 }'
Case 'api_three_then_two_pads' 'try { $x = [Convert]::FromBase64String("QUI=="); exit (100 + $x.Length) } catch { exit 5 }'
Case 'api_three_then_two_pads_value' 'try { $x = [Convert]::FromBase64String("QUI=="); exit [int]$x[0] } catch { exit 5 }'
Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue
Write-Host ('end ' + [DateTime]::UtcNow.ToString('o'))

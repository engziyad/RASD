<#
.SYNOPSIS
    RASD lab run of the per-run decoys: plant them, touch two of them as an intruder would, watch, remove by marker.
.DESCRIPTION
    One run of deceive\Invoke-RasdDecoyLifecycle.ps1 from planting to removal, with the touches in between:

      1. Create plants the per-run decoys (canary documents, the web token note, decoy credentials) under a new
         run marker and writes the manifest;
      2. one canary document is rendered by the Windows HTML renderer (the reader the Explorer preview pane uses),
         which fetches the document's own beacon token from the beacon host;
      3. the web token written in the planted note is followed, with the run marker in the user agent;
      4. Monitor reads this host's Security log for the touches of the planted objects; Cleanup removes exactly what
         the manifest names, each object after its marker and hash match;
      5. the host's telemetry since the run began is exported (red\Export-LabTelemetry.ps1) beside the transcript
         and the manifest, so `rasd evidence` and `rasd deceive lifecycle` can read the run.

    The beacon and web token requests are logged by the beacon host's web server: export its access log for the
    run's window with red\web\export_access_log.py. Nothing runs without -LabConfirmed on a machine its owner marked
    as a RASD lab (red\lab\README.md, Lab guard).
.EXAMPLE
    .\red\lab\Invoke-RasdDecoyLifecycleRun.ps1 -LabConfirmed -OutDir C:\RASD\out\lifecycle
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [string] $OutDir = (Join-Path $PSScriptRoot ('results\lifecycle-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [string] $DecoyRoot = 'C:\Shares',
    [string] $BeaconHost = 'http://intranet01.lab.local'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot 'RasdLabGuard.ps1')
Assert-RasdLab
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Lifecycle = Join-Path $Root 'deceive\Invoke-RasdDecoyLifecycle.ps1'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$start = Get-Date
$Marker = 'rasd_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
Write-Host "lifecycle run $Marker from $($start.ToUniversalTime().ToString('o'))"

& $Lifecycle -LabConfirmed -Action Create -RunMarker $Marker -DecoyRoot $DecoyRoot -BeaconHost $BeaconHost
$manifest = Join-Path $env:ProgramData "RASD\lifecycle\$Marker.json"
Copy-Item -LiteralPath $manifest -Destination (Join-Path $OutDir 'manifest.json')
$m = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
$doc = @($m.objects | Where-Object { $_.kind -eq 'canary_document' })[0]
$web = @($m.objects | Where-Object { $_.kind -eq 'web_token' })[0]
Start-Sleep -Seconds 5

$render = Join-Path $env:TEMP "rasd-render-$Marker.ps1"
Set-Content -LiteralPath $render -Encoding UTF8 -Value @(
    'param([string] $Uri)', 'Add-Type -AssemblyName System.Windows.Forms',
    '$wb = New-Object System.Windows.Forms.WebBrowser', '$wb.ScriptErrorsSuppressed = $true', '$wb.Navigate($Uri)',
    '$sw = [Diagnostics.Stopwatch]::StartNew()',
    'while ($sw.Elapsed.TotalSeconds -lt 15) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 100; if ($wb.ReadyState -eq ''Complete'' -and $sw.Elapsed.TotalSeconds -gt 4) { break } }',
    '"$($wb.ReadyState) $(if ($wb.Document) { $wb.Document.Images.Count }) image(s)"', '$wb.Dispose()')
$ErrorActionPreference = 'Continue'   # native stderr must not throw (Windows PowerShell 5.1)
$said = & powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File $render -Uri ([System.Uri]$doc.path).AbsoluteUri 2>&1 | Out-String
Remove-Item -LiteralPath $render -Force -ErrorAction SilentlyContinue
Write-Host "touch 1: rendered $($doc.path) ($($said.Trim())), beacon $($doc.token), $((Get-Date).ToUniversalTime().ToString('o'))"
$answer = try {
    (Invoke-WebRequest -UseBasicParsing -Uri ($BeaconHost.TrimEnd('/') + $web.token) -UserAgent "RASD-Red/$Marker" -TimeoutSec 15).StatusCode
} catch { $_.Exception.Response.StatusCode.value__ }
Write-Host "touch 2: followed the web token $($web.token) of $($web.path): answered $answer, $((Get-Date).ToUniversalTime().ToString('o'))"
$ErrorActionPreference = 'Stop'
Start-Sleep -Seconds 20

& $Lifecycle -LabConfirmed -Action Monitor -RunMarker $Marker
& $Lifecycle -LabConfirmed -Action Cleanup -RunMarker $Marker
$left = @(Get-ChildItem -LiteralPath $DecoyRoot -Recurse -File | Where-Object {
    (Get-Content -LiteralPath $_.FullName -Stream rasd.marker -ErrorAction SilentlyContinue | Select-Object -First 1) -eq $Marker }).Count
Write-Host "after cleanup: manifest present $(Test-Path -LiteralPath $manifest), files carrying $Marker $left"
Start-Sleep -Seconds 10
& (Join-Path $Root 'red\Export-LabTelemetry.ps1') -Since $start.AddSeconds(-10) -OutFile (Join-Path $OutDir 'lab-export.jsonl')
Write-Host "lifecycle run $Marker ended $((Get-Date).ToUniversalTime().ToString('o')); beacon host log: red\web\export_access_log.py --since $($start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
if ($left) { exit 1 }

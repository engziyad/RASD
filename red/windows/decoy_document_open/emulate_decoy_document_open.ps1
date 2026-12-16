<#
.SYNOPSIS
    RASD-Red · T1039 · render the decoy document from the file share.
.DESCRIPTION
    Does what an intruder who browses a share and opens a promising file does: renders the decoy document
    IT\Passwords\firewall_admin_access.htm (deceive\Deploy-RasdDecoys.ps1 -Documents) once in Microsoft Edge,
    without a window, through a throwaway profile folder, or, where Edge cannot render (the SYSTEM account), in the
    Windows HTML renderer the Explorer preview pane uses. Rendering fetches the document's letterhead image, a
    per-document token on the beacon server, and that request in the server's access log is the document beacon
    rule's event. The decoy root is C:\Shares, or RASD_DECOY_ROOT; RASD_DECOY_UNC opens it over the share instead.
    The step refuses when the document is missing or carries no beacon URL. Lab use only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker,
    [Parameter(Mandatory)] [switch] $LabConfirmed
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot '..\..\lab\RasdLabGuard.ps1')
Assert-RasdLab

$relative = '\IT\Passwords\firewall_admin_access.htm'      # deceive/decoys.yml: decoy_document_firewall_access
$path = if ($env:RASD_DECOY_UNC) { $env:RASD_DECOY_UNC.TrimEnd('\') + $relative }
        else { Join-Path $(if ($env:RASD_DECOY_ROOT) { $env:RASD_DECOY_ROOT } else { 'C:\Shares' }) $relative.TrimStart('\') }
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "the decoy document $path does not exist: deploy it first (deceive\Deploy-RasdDecoys.ps1 -LabConfirmed -Documents), or set RASD_DECOY_ROOT"
}
$beacon = [regex]::Match([System.IO.File]::ReadAllText($path), 'src="(https?://[^"]+/assets/t/[^"]+)"').Groups[1].Value
if (-not $beacon) { throw "$path carries no beacon image: redeploy it with -Documents" }
Write-Host "decoy document $path calls $beacon"

$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $edge) { throw 'Microsoft Edge is not installed on this host: the step needs a reader that renders the document' }
$profileDir = Join-Path $env:TEMP "rasd-edge-$Marker"
$uri = ([System.Uri]$path).AbsoluteUri
$edgeArgs = @('--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', "--user-data-dir=$profileDir",
              '--virtual-time-budget=5000', '--dump-dom', $uri)
$p = Start-Process -FilePath $edge -ArgumentList $edgeArgs -Wait -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $env:TEMP "rasd-edge-$Marker.dom")
Write-Host "rendered by msedge.exe (exit $($p.ExitCode)) as $env:USERDOMAIN\$env:USERNAME"
if ($p.ExitCode -ne 0) {
    # Edge does not render in the SYSTEM account's session 0 (a VM run command, a scheduled job): on lab-fs01 it exited
    # 1002 and wrote no page, so no beacon left the host (16 Dec 2026). The Windows HTML renderer is the reader the
    # Explorer preview pane and Office use for a saved web page; it fetches the image the same way.
    $render = Join-Path $env:TEMP "rasd-render-$Marker.ps1"
    Set-Content -LiteralPath $render -Encoding UTF8 -Value @(
        'param([string] $Uri)', 'Add-Type -AssemblyName System.Windows.Forms',
        '$wb = New-Object System.Windows.Forms.WebBrowser', '$wb.ScriptErrorsSuppressed = $true', '$wb.Navigate($Uri)',
        '$sw = [Diagnostics.Stopwatch]::StartNew()',
        'while ($sw.Elapsed.TotalSeconds -lt 15) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 100; if ($wb.ReadyState -eq ''Complete'' -and $sw.Elapsed.TotalSeconds -gt 4) { break } }',
        '"$($wb.ReadyState) $(if ($wb.Document) { $wb.Document.Images.Count }) image(s)"', '$wb.Dispose()')
    $ErrorActionPreference = 'Continue'   # native stderr must not throw (Windows PowerShell 5.1)
    $said = & powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File $render -Uri $uri 2>&1 | Out-String
    $ErrorActionPreference = 'Stop'
    Remove-Item -LiteralPath $render -Force -ErrorAction SilentlyContinue
    Write-Host "rendered by the Windows HTML renderer (WebBrowser control): $($said.Trim())"
}

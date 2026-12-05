<#
.SYNOPSIS
    RASD lab: measure the SIEM pipeline on one rule many times over, then cut the forwarder and see what is lost.
.DESCRIPTION
    Phase one runs the encoded-command step -Count times, -IntervalSeconds apart, so the delay from event to alert is
    measured as a distribution and not as one number. Phase two stops the Splunk forwarder on this host (the sensor
    and its log are left alone), runs the step -OutageEvents times while nothing is forwarded, keeps the forwarder
    down for -OutageMinutes, and starts it again; the forwarder is started again whatever happens. Each step has its
    own payload, so every event can be told apart in the SIEM. The run file lists every step's command line and UTC
    time and when the forwarder was stopped and started, for red/lab/pipeline_lab.py to set beside what Splunk holds.
    Lab use only: an elevated Windows PowerShell 5.1 on a disposable VM marked as a RASD lab host.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [switch] $LabConfirmed,
    [string] $OutFile = (Join-Path $env:ProgramData 'rasd-pipeline\run.json'),
    [ValidateRange(1, 200)] [int] $Count = 30,
    [ValidateRange(10, 3600)] [int] $IntervalSeconds = 60,
    [ValidateRange(0, 20)] [int] $OutageEvents = 3,
    [ValidateRange(1, 120)] [int] $OutageMinutes = 15,
    [string] $Forwarder = 'SplunkForwarder'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }
. (Join-Path $PSScriptRoot 'RasdLabGuard.ps1')
Assert-RasdLab

$service = Get-Service -Name $Forwarder
if ($service.Status -ne 'Running') { throw "$Forwarder is $($service.Status); the run needs it running to begin with." }
$m = 'rasd_' + -join ((48..57) + (97..102) | Get-Random -Count 8 | ForEach-Object { [char]$_ })
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null

function Invoke-Step([string] $Phase, [int] $N) {
    $payload = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output '$m-$Phase-$N'"))
    $p = New-Object Diagnostics.Process
    $p.StartInfo.FileName = $ps
    $p.StartInfo.Arguments = "-NoProfile -enc $payload"
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.CreateNoWindow = $true
    $p.StartInfo.RedirectStandardOutput = $true
    $at = [DateTime]::UtcNow
    [void] $p.Start()
    $null = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    [pscustomobject][ordered]@{ phase = $Phase; n = $N; command_line = "`"$ps`" -NoProfile -enc $payload"
                               utc = $at.ToString('o'); exit_code = $p.ExitCode }
}

$steps = [Collections.Generic.List[object]]::new()
$outage = [ordered]@{ stopped_utc = $null; started_utc = $null; minutes = $OutageMinutes }
for ($i = 1; $i -le $Count; $i++) {
    $steps.Add((Invoke-Step 'measure' $i))
    if ($i -lt $Count) { Start-Sleep -Seconds $IntervalSeconds }
}
if ($OutageEvents -gt 0) {
    Start-Sleep -Seconds $IntervalSeconds
    try {
        Stop-Service -Name $Forwarder -Force
        (Get-Service -Name $Forwarder).WaitForStatus('Stopped', [TimeSpan]::FromMinutes(2))
        $outage.stopped_utc = [DateTime]::UtcNow.ToString('o')
        $down = [DateTime]::UtcNow
        Start-Sleep -Seconds 30
        for ($i = 1; $i -le $OutageEvents; $i++) {
            $steps.Add((Invoke-Step 'outage' $i))
            Start-Sleep -Seconds 60
        }
        $left = $down.AddMinutes($OutageMinutes) - [DateTime]::UtcNow
        if ($left.TotalSeconds -gt 0) { Start-Sleep -Seconds ([int][Math]::Ceiling($left.TotalSeconds)) }
    } finally {
        Start-Service -Name $Forwarder
        (Get-Service -Name $Forwarder).WaitForStatus('Running', [TimeSpan]::FromMinutes(2))
        $outage.started_utc = [DateTime]::UtcNow.ToString('o')
    }
}
$run = [ordered]@{ marker = $m; host = [Net.Dns]::GetHostName(); interval_seconds = $IntervalSeconds
                   forwarder = $Forwarder; outage = $outage; steps = $steps }
[IO.File]::WriteAllText($OutFile, (ConvertTo-Json -InputObject $run -Depth 5))
Write-Host "[+] $($steps.Count) step(s), marker $($m): $OutFile"

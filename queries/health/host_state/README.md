# Host state

[`Write-RasdHostState.ps1`](Write-RasdHostState.ps1) writes event 7101 (source `RASD-HostState`) to the Application log: the SHA-256 of the running Sysmon configuration, the SHA-256 of the audit policy settings, and the state of the Sysmon and forwarder services. It changes nothing on the host.

[`Register-RasdHostState.ps1`](Register-RasdHostState.ps1) runs it every fifteen minutes as SYSTEM (`-Remove` takes it away), and the RASD forwarder app sends event 7101, and nothing else from the Application log, to the `wineventlog` index.

When a feed goes silent, `rasd health audit cause --export EXPORT --host HOST --since TIME` reads those records and names the cause: the records stopped too (the way out of the host broke, not one sensor), a service that is not running, or a Sysmon configuration or audit policy that changed shortly before. A hash listed in [`purple/health/host_state.yml`](../../../purple/health/host_state.yml) as Sysmon's default says the host fell back to it; a hash is listed only after it was read from a real host.

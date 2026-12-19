# Per-run decoy lifecycle runs

Runs of `red/lab/Invoke-RasdDecoyLifecycleRun.ps1`, kept because every file in them may be public: a lab that
existed for the run and decoy objects that mean nothing outside it. Each folder holds the zip the run wrote (the
manifest of what `deceive/Invoke-RasdDecoyLifecycle.ps1 -Action Create` planted, the run's console and the host's
exported telemetry) with its `.sha256`, the beacon server's access log for the run, and a `run.yml` naming them.

`rasd campaign proof` reads them again with today's rules on every build: what was planted, every touch a watching
detection fired on, and what the run's console says of the removal. The result is the last section of
[docs/ATTACK_PROOF.md](../../docs/ATTACK_PROOF.md).

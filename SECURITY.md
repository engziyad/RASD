# Security

## Reporting a flaw

Report a flaw in RASD privately through GitHub: the repository's **Security** tab, then **Report a vulnerability**. Please do not open a public issue for it. A report is most useful with the command that shows the flaw, the version (`rasd --version`) and what you expected instead.

Flaws that matter most here:

- a detection RASD calls Verified that its own evidence does not support
- a check that passes when the thing it guards is broken (a control that cannot fail)
- an offensive test that can run on a host its owner has not marked as a lab, touch something it did not create, or reach a target outside the lab
- a way to change kept evidence, a certificate or the ledger without `rasd attest --check` or `rasd verify` noticing
- a secret, a production log or a real account in the repository

A way round a detection rule is not a vulnerability in RASD: it is a gap, and RASD keeps gaps in the open. Open a normal issue with the event that slips past, or add it as a test.

## What RASD does on a machine

- Every command reads files on the machine it runs on. Network connections are opened only by the commands asked to: `rasd datasets fetch` (public recordings, pinned by commit and SHA-256), the live checks against a SIEM whose address you give (`livediff`, `kqllive`, `liveness`, `canary`), and a language model for `rasd advise` and `rasd grow` only when one is configured.
- Offensive tests run only with an explicit lab confirmation and only on a host its owner marked as a lab ([lab guard](red/lab/README.md#lab-guard)). Credential access and Security-log clearing are opt-in.
- The lab Sysmon configuration is verbose on purpose. Do not deploy `red/lab/sysmon-rasd.xml` to production.
- No production logs belong in this repository, in an issue or in a pull request.

## Supported version

The `main` branch.

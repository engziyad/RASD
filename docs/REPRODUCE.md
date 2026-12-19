# Reproduce the public results

RASD says its rules fire, and stay quiet, on 219 public attack recordings in a specific way. That is a claim anyone can test without a lab, without a SIEM and without trusting this repository's CI.

## One command

With Docker and nothing else:

```bash
git clone https://github.com/engziyad/RASD.git && cd RASD
docker build -t rasd-reproduce . && docker run --rm rasd-reproduce
```

Without Docker, with Python 3.10 or later:

```bash
git clone https://github.com/engziyad/RASD.git && cd RASD
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[datasets]"
rasd reproduce
```

The repository also opens as a dev container (`.devcontainer/`), where `rasd reproduce` runs as it is.

## What it does

1. Downloads every file of [`datasets/catalog.yml`](../datasets/catalog.yml), each pinned to a commit of its source, and verifies each SHA-256. About 700 MB.
2. Replays every rule over every file and writes the result files.
3. Computes one fingerprint over those files and compares it with [`datasets/expected.json`](../datasets/expected.json).

The last line is `REPRODUCED` or `DIFFERENT`, and `reproduction.json` holds the platform, the commit, both fingerprints, the time each step took and any file that differs. Nothing is sent anywhere.

## What to expect

`rasd reproduce --expected` prints the fingerprint this commit publishes. It changes whenever a rule, a tuning, a profile or the catalog changes, because the result files do. Two machines on the same commit must print the same one.

The fingerprint is a SHA-256 over the path and SHA-256 of every result file: `datasets/results.json`, the reduced events under `datasets/extracts/`, [the result page](PUBLIC_DATA_VALIDATION.md) and each detection's `public_evidence.md`. A run reproduces when the replay writes those files byte for byte as committed.

## Who has run it

| Where | Result |
|---|---|
| GitHub-hosted runners, Ubuntu and Windows, from a clean checkout | the [Reproduce the public results](../.github/workflows/reproduce.yml) workflow, weekly and on every change to a rule or a dataset: each run's summary shows both fingerprints |
| A second machine of the author's (Ubuntu 22.04, Python 3.10) | recorded in [datasets/README.md](../datasets/README.md#run-on-a-second-machine) |
| Someone who is not the author | not yet. If you run it, please [send a reproduction report](https://github.com/engziyad/RASD/issues/new?template=reproduction_report.yml), whichever way it came out |

## What this does and does not show

It shows the rules give these verdicts on telemetry recorded from real attack tooling in other people's labs. It does not show anything about a SIEM: ingestion, field extraction, scheduling and alerting are what the [lab runs](../purple/lab_runs/README.md) and the [live differential](LIVEDIFF.md) are for.

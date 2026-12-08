# Review ledger

What has been read, how, and what it found. The repository holds about 113,000 lines of text in 1,575 tracked files. This ledger does not claim more reading than was done: a file is listed as read in full only when every line was read by a person or reviewer, and everything else says which machine check covers it.

## Read in full

| File | Lines | Findings |
|---|---:|---|
| [`tools/sigma_engine.py`](../tools/sigma_engine.py) | 515 | A field holding an empty list neither existed nor was absent (`exists: true` and `exists: false` were both false). Fixed: an empty list is a missing field, with tests. Regular expressions use Python's Unicode classes; the Lucene and PCRE forms are ASCII, a stated limit of the live differential. A whole number that arrives as a float (`4769.0`) does not equal `4769`: recorded, not changed, because no export seen so far writes event ids that way |
| [`rasd.py`](../rasd.py) | 300 | Three tools had no command (`rasd_verify.py`, `sigmahq.py`, `canary.py`): wired. The help text said Elastic was not covered after it was: corrected |
| [`tools/attest.py`](../tools/attest.py), the build, check, refresh and decay paths | 250 of 800 | A refresh re-stamped old runs with today's environment. Fixed: an attestation keeps the environment it was first drawn in |
| [`tools/convert.py`](../tools/convert.py), the ES|QL backend and Lucene translator | 300 of 690 | A `\b` was refused even where it is exactly expressible; field names were RASD's own. Both closed. The check for `\b` matched an escaped backslash before a `b`: fixed before it shipped |
| [`tools/elasticlive.py`](../tools/elasticlive.py) | 250 | No way to index or query in ECS shape: added |
| [`tools/silencelive.py`](../tools/silencelive.py), the cut and restore script | 120 of 330 | The restore counted the filter being listed, not Sysmon recording: now a fresh event 1 is required. A reinstall rung was added, run live on 8 December, found to break the install, and removed |
| [`deceive/Deploy-RasdDecoys.ps1`](../deceive/Deploy-RasdDecoys.ps1), files and documents | 160 of 390 | The decoy document had no audit entry: added |
| [`README.md`](../README.md), [`docs/README.md`](README.md), [`docs/ENTERPRISE_ADOPTION.md`](ENTERPRISE_ADOPTION.md), [`docs/COMMANDS.md`](COMMANDS.md), [`CONTRIBUTING.md`](../CONTRIBUTING.md) | 600 | Two names for one state: unified under Verified, with a glossary and a check. The live checks were listed under "in code". A second "chain" in the index that was not the model's. The front page listed every detection id in one table cell |
| The beacon detection: rule, contract, decoy inventory entry, its page in [`DECEPTION.md`](DECEPTION.md) | 200 | The rule said an off-network copy calls home with an internal-only server: corrected |
| [`.github/workflows/detection-ci.yml`](../.github/workflows/detection-ci.yml) | 120 | The drift check did not cover `status/`: added |

## Read in part

The start of each tool (its statement of purpose and options) and the functions touched by a change: `status.py`, `chain.py`, `datasets.py`, `doctor.py`, `replay.py`, `health.py`, `profiles.py`, `parity.py`, `livediff.py`, `red/lab/start_splunk.sh`, `tests/test_tools.py`, `tests/test_status.py`.

## Covered by machine checks only

Everything else, about 100,000 lines: the other tools, the tests, the offensive steps under `red/`, the playbooks under `dfir/`, the generated queries and pages, the kept lab runs and the public extracts.

| Check | What it covers |
|---|---|
| `ruff check .` and `mypy` | every Python file: lint, security rules, types |
| the unit suite (1,088 tests) | the engine, every tool, the lab kit, the PowerShell scripts' structure |
| `rasd ci` | every rule against its samples, mutations, fuzzer, automata, parity, kept evidence, attestations, links, terms, the model |
| `rasd links` | every relative link in 451 Markdown pages |
| `rasd terms --check` | no retired state name in any tracked text file |
| the reproduce workflow | the public results, rebuilt on clean Ubuntu and Windows runners |

A machine check finds what it was written to find. The offensive steps and the DFIR playbooks in particular have not had a line-by-line read in this pass, and a reader with lab experience would be the right second pair of eyes for them.

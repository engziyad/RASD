# The second layer of each assurance tool

Each of seven tools has a companion that answers the next question: not what the tool concludes, but how that conclusion could be wrong, and what it would take to find out. Every companion runs offline against the sample data in the repository and has a `--check` in `rasd ci`. Where a step needs something the repository does not have (a lab host, a SIEM, a domain controller, hashcat) the tool writes the plan and reads the result back, and says "not measured" until a result exists.

| Command | Companion of | Runs offline | Needs a lab, a SIEM or hashcat |
|---|---|---|---|
| `rasd attest` | evidence | bundles, verification, ledger, ageing, two-run agreement | a real lab run to attest |
| `rasd decoylab` | the crackable decoy | NTLM hashing, strength estimate, name realism, the attacker's view, drafts | cracking speed on a real GPU (`measure`) |
| `rasd pathplan` | blind path | replay, patches, intruder models, dwell and budget | the live fleet export for `live` |
| `rasd shadow ops` | shadow | closer cost, second-order spellings, lifecycle, gap ledger | the lab events that `lab-plan` writes |
| `rasd infer audit` | infer | proof trees, confidence, removal self-test, Navigator and STIX | a real export for any conclusion about a real fleet |
| `rasd health audit` | health | chaos days, shape drift, peers, calendar, SLO, ledger | the heartbeat and liveness hosts |
| `rasd certify audit` | certify, silence, gates | every item below except the two marked | `corpus --verify` (a SIEM), `cuts --verify` (a real export) |

## Health that reaches the verdict by itself

`rasd health audit record --health health.json` appends one production verdict per detection to `purple/health/history.jsonl`. When that record exists, `rasd status` reads it without any flag: a detection whose last recorded verdict is blind or degraded, or which was blind longer than its error budget allows over the 30 days that end at the last record (`purple/health/slo.yml`, 99% by default: 7.2 hours), is Degraded. The window ends at the last record rather than at today, so a build gives the same status on any day. An explicit `rasd status --health FILE` still wins for the detections it names.

## Why a feed went silent

[`queries/health/host_state`](../queries/health/host_state/README.md) records each host's sensor settings every fifteen minutes as event 7101, and `rasd health audit cause` names what changed before a silence: the records stopped with the feed (the way out of the host broke), a service that is not running, or a Sysmon configuration or audit policy that changed. Collecting those records needs the scripts registered on the hosts.

## Signed ledgers

`purple/ledger.jsonl` (evidence) and `purple/gap_ledger.jsonl` (every change of a gap's state) are hash chains: editing an entry breaks every later hash. A chain alone does not stop someone from rewriting it and recomputing every hash. `rasd attest checkpoint --key KEY` signs the head of each chain with Ed25519 into `purple/ledger_checkpoints.jsonl`, and `rasd attest --check` verifies each signature against `purple/keys/ledger.pub` and requires the signed entry to still be in its chain. Entries added after the last checkpoint are counted and shown as unsigned until the key holder signs again. The private key is not in the repository.

## certify audit

- `corpus` writes the events certify builds, with the verdict each must get, and runs them through the engine and the KQL and SPL the rule converts to. `corpus --verify results.jsonl` compares what a real SIEM returned (`{"case": id, "fired": bool}` per line) with the expected verdicts.
- `dialects` reads every `|re` with Python's own parser and lists the constructs a dialect treats differently: lookarounds, back-references, atomic groups and possessive quantifiers (not in RE2 or Lucene), lazy quantifiers, class shorthands, non-capturing groups, inline flags and anchors (not in Lucene). Which dialect a SIEM really uses is the vendor's documented behaviour, not something this tool tests.
- `cuts` lists, for each silence cut, the red steps or intruder actions that produce it. The self-test in `--check` puts each cut's own record into the sample fleet (removing the records of the cleared channel before a clear, as a real clear does) and requires silence to report it. A cut whose named erasure does not exist as a red step is printed as such.
- `mini` evaluates every witness, test and example with a second, small Sigma evaluator written apart from the engine and compares verdicts. It does not read keyword selections; those are counted as skipped.
- `strength` records per rule: true positives, true negatives, mutations, behaviour variants, proven variants, documented gaps and level, in `detect/strength.json`. A number that got worse needs an entry in `detect/waivers.yml` for that rule, metric and rule digest, with an approver, a reason and an expiry within 180 days. A waiver may carry an Ed25519 signature over those fields.
- `gaps RULE.yml` says what RASD's engine and certify cannot read in a Sigma file from elsewhere, which fields are outside `tools/fields.yml`, which dialect problems its regexes have, and which of a RASD detection's files it lacks.
- `selftest` runs rules and variants whose answer is known by construction through certify.
- `ids EXPORT` finds the gaps in each host's and channel's record numbers and prints one digest over the ranges seen.
- `shrink RULE` cuts each evading event down to the shortest text that still slips past the rule and still belongs to its variant.
- `history RULE` certifies the last versions of a rule from git against today's behaviour spec and says whether each change altered any verdict.
- `seal` writes one certificate per rule to `detect/certificates/<id>.json`: the SHA-256 of the rule file, a digest of the rule's automata (every field's character classes and every atom's transition table), and the events with the verdict each must get (the shortest event that fires, the nearest that stays quiet, every behaviour example and every test case). `tools/rasd_verify.py` checks them with no code from the repository: about two hundred lines and PyYAML. It confirms the certificate is intact, that the rule file is the one it names and that its own small evaluator gives every listed event the listed verdict. The automaton digest needs the engine, so `--check` recomputes it and the standalone verifier only reports it. It also depends on the Unicode version of the Python that built it, because character classes such as `\s` and a letter's case come from Python's Unicode database; each certificate records that version, and under another one `--check` holds the certificate to everything but the automaton. Today: 23 certificates, 569 verdicts reproduced.
- `random` builds random rules from the supported Sigma subset (plain values with wildcards, `contains`, `startswith`, `endswith`, `all`, `cased`, `exists`, `re` with its flags, nested conditions and quantifiers) over text that mixes ASCII with letters whose lower case is not plain ASCII, and judges random events with the automaton, the engine and the second evaluator; every firing and quiet witness is replayed through the engine. `detect/certify_random.json` keeps the recorded run: three seeds, 14,868 rules, 594,720 verdicts, about 31% of them fires, no disagreement. A test plants three bugs in the second evaluator and requires this run to find each.
- `timeline` re-certifies every commit that changed a rule with today's engine against today's behaviour specs, so the proven blind surface can be read across the library's history: [CERTIFY_TIMELINE](CERTIFY_TIMELINE.md). On 13 October 13 rules caught 4 documented variants and missed 28; today 23 rules catch 48 and miss 20, and no exclusion breaks.

Waiver file:

```yaml
waivers:
  - rule: T1003.001_lsass_memory_access
    metric: true_negatives
    digest: <rule digest from `rasd certify audit strength`>
    approver: <name>
    reason: <why the number fell>
    expires: 2027-03-01
    signature: <optional, base64 Ed25519 over the five fields above>
```

## Measured in the lab

- `deceive/measurements/2026-12-04-hashcat-cpu.json`: hashcat 7.1.2 on the Kali VM of the RASD Azure lab (two CPU cores, no GPU) recovered five decoy passwords of the shape the crackable decoy uses, from their NTLM hashes, every one of them; once hashcat was warm each took under three seconds. The decoy's password is meant to fall, and it does, so the alert comes from its use.

## What is not claimed

Nothing here measures a live system. The cracking time of a decoy password, the route a real intruder takes, whether a SIEM returns what the converted query says it will, and whether a forwarder is alive are all things a result file from the real system has to show. The tools make those results easy to collect and refuse to treat a missing result as a pass.

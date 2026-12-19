#!/usr/bin/env python3
"""
RASD - Continuous Detection Assurance Framework. Every command, by layer (`rasd help` shows where to start).

Three layers. The Foundation is what a detection is made of: its rule, its telemetry contract, the offensive step
that reaches it, its triage and response. The Assurance layer is everything that tests it, in code and in a lab.
The Decision layer keeps one record per detection: its verdict, what proves it, the reason for every gap and the
next action. Code checks can fail a detection; only a lab run with a live SIEM can verify one.

One question runs through all of it: when a detection is quiet, is that evidence that nothing happened? Only while
five links hold (Seen, Delivered, Matched, Carried, Raised). `rasd model` shows each link, the commands that state
it, try to break it and control it, and every detection's weakest link.

  decision    status     where every detection stands, what proves it, and what to do next: one record
                         (status/status.json) for its page, the front page and this command; --gaps, --critical,
                         --next, --detection ID, --health FILE (production health), --as-of today, --json
              model      the one model behind every command: five links between a behaviour and an alert, each
                         detection's grade on every link, its weakest link and what its quiet is worth; --chains,
                         --detection ID, --where COMMAND
              readiness  per detection: Strength, Evasion Resistance, DFIR Readiness and Public Evidence scores, the
                         telemetry it needs and a recommendation (Lab Only / Staging / Production Candidate)
              gap-analysis
                         every open gap worst first: techniques, quiet campaign stages, rewritings that slip past,
                         public recordings to review, readiness blockers
              report     readiness, coverage, campaigns and gaps in one document; --json
              export     readiness, gaps or the report to a file as clean Markdown or JSON (--format, --out)
              terms      the glossary: every verdict, grade, level and decision defined once; --check fails
                         when a retired word comes back or the code uses a state with no definition
              adopt      your own export against the library, one decision per detection: deploy, deploy silent,
                         prove first, fix first or hold; --out writes the adoption report
              scan       the techniques you choose, once, on one export, each taking what the one before it
                         found: certify, shadow, health, evidence, silence, blindpath, deceive, infer; ends with
                         one decision per detection; --only and --skip choose, --out writes the report, --rules
                         and --mine give it rules and decoys of your own
              techniques the eight techniques by the question each answers: what it takes, what it gives,
                         whether it stands alone, and the technique its answer leads to
              advise     RASD-Agent: what to do next, computed from what the repository proves, for the analyst, the
                         engineer, the purple team and the executive; --logs reads your own telemetry, --explain reads an
                         alert, --propose drafts a verified change, --decide records what you decided (the agent learns),
                         --ask answers a question; a language model is optional and everything it writes is gated

  assurance   test       true-positive / true-negative samples
   in code    mutate     hand-written + generic evasion mutations
              fuzz       automatic evasion fuzzing against a regression baseline
                resistance the Evasion Resistance Score of every detection: fuzz variants, encodings and LOLBin
                         substitutions, what slips past, the rule change that closes it, and a gate on the record
              prove      rule mutation testing: is every value, field and branch proven by a test?
              parity     the generated KQL / SPL / Defender / Elastic EQL return exactly what the tested rule returns (modelled
                         semantics, not a live SIEM); --write keeps the counts in detect/parity.json, --check holds them
                siems    what each SIEM does differently with each detection: case, a missing field, regular expressions,
                         numbers, field names, the backends with no form and why, and which verdicts a live SIEM confirmed
              certify    every rule as exact automata over every character: a firing event and its nearest quiet event, built and
                         replayed; each behaviour spec proven for every event, or its gaps shown
                audit    the proofs checked apart from their prover: a second evaluator, each regular expression
                         under PCRE, RE2 and Lucene, the shortest evading event, an alarm for a rule weakened unannounced
              reproduce  the public results rebuilt from their sources on your own machine and held against the
                         published fingerprint: REPRODUCED or DIFFERENT, with a report to send back
              verify     a rule's certificate checked by a small verifier that shares no code with the engine
              sigmahq    a public Sigma library through the same proofs: what RASD reads, and where a rule slips
              shadow     RASD-Shadow: a second rule for each known gap a rule can close, composed to fire only where
                         the rule is blind; proven to close the gap, stay apart from the rule and quiet on its exclusions
                ops      the shadows run as a service: the lab plan, what each closer costs against the true negatives,
                         second-order spellings, and how long each gap stayed open
                encoded  the patterns that read a name inside a PowerShell encoded command: Base64 of UTF-16LE text,
                         at the three places the name's first byte can take, for a rule's CommandLine|re
                path     the pattern that reads a URL path under the spellings a web server routes to it: percent
                         escapes, runs of slashes, self-references and one-segment detours, for a rule's cs-uri-stem|re
              board      the evasion board: each way round a rule run on a lab host beside the rule's spelling and a
                         harmless twin, and which search fired on the lab's Splunk; every shadow fired or excused
              pipeline   one detection's event-to-alert delay measured many times on a lab Splunk (median, 95th), held
                         against its schedule, and what a forwarder outage did to the same step
              correlate  Sigma correlations: scenarios, parameter mutants, aggregation parity, burst guarantee
              nearmiss   traffic one field edit away from an alert, and how close quiet windows come to a threshold
              tune       security cost vs noise benefit of every tuning
              diff       semantic diff: which events change verdict vs a git ref
              overlap    detections that co-fire on the same events
              explain    why a rule matched (or did not) an event, field by field
              score      Engineering Score and Operational Score
              decoylab   the crackable decoy measured: password strength against a cracking rate, name realism, the
                         attacker's view of the decoy, and drafts of the next decoy classes
   in a lab   datasets   public attack datasets: fetch them pinned and hashed, replay every rule, record the result
                score    the Public Evidence Score per detection, each quiet public recording with its cause computed
                         from the replay beside the catalog's note, and the lab run beside the public result
                sigmahq  SigmaHQ's regression samples (events its contributors recorded for their own rules) for every
                         technique a detection carries, replayed through every detection: what fired, and why the rest
                         stayed quiet; --refresh and run read a checkout of SigmaHQ/sigma, --check holds the results
              campaign   multi-step attack chains (ransomware, APT, living off the land, deception) built from the
                         offensive tests: one run marker, cleanup by that marker alone, and the detection chain the
                         rules return on each stage, gaps proven quiet; proof reads each campaign's kept lab run
                         again: what fired at each stage, what stayed quiet, and why (docs/ATTACK_PROOF.md)
              evidence   turn a real lab run into verifiable evidence.md (fired / missed);
                         --run reads the lab run's zip or folder (--strict: hashes and manifest required);
                         --keep stores a run that may be public in purple/lab_runs, and --check recomputes the
                         evidence of every kept run (--refresh rewrites it, --prune drops a run a later one replaced)
              attest     a signed, hash-chained bundle of what each detection's evidence rests on: verify it, keep the
                         ledger, see how old each proof is and where two runs disagree
              health     RASD-Health: is every detection still being fed? today's export against a baseline, a verdict
                         per detection (healthy / degraded / blind / nothing to compare) and each break named once with
                         the detections it takes with it; --sample runs the bundled day, --json FILE is what
                         `rasd status --health` reads, --rules PATH judges Sigma rules of your own beside the
                         library's, --write generates the SPL and KQL watchdogs
                audit    the watch tested: a healthy day broken on purpose, field shapes that drift, hosts far below
                         their peers, the blind-window ledger and each detection's availability
              livediff   every witness event judged by the engine and by a live Splunk, and the PCRE differential
              kqllive    the same differential on a live Log Analytics workspace
              elasticlive  the same differential on a live Elasticsearch through ES|QL or EQL (--lang eql), with ECS field
                         names; a control that must diverge shows the comparison can fail
              pilot      a lab kept running under ordinary activity and read every hour: export the last hour
                         from the lab SIEM, read it with health, report who has reached standing in the pilot
              canary     one synthetic event per source and host, written by the source itself and followed into the
                         SIEM: no token is a break in that host's pipe, whatever the baseline says
              liveness   every deployed detection alive on the live SIEM, with a control that breaks a search and must
                         be caught
              silencelive
                         a log cut made on purpose on a lab host (driver unloaded, log cleared, audit off), and whether
                         RASD-Silence saw the cut
              modelscore how far to trust the blind-path model: its predictions against what the live SIEM did
              draftlive  a planned decoy class's rule on the live SIEM, over a touch window and a quiet control window
   in your    doctor     check YOUR log export: READY / DEGRADED / QUIET / BLIND per rule (--profile for ECS, CIM ...)
              assets     the asset inventory from the directory and the SIEM: dark, unmanaged and stale duplicate hosts
   logs       replay     run every rule over logs: risk-ranked alerts, noise forecast, storylines,
                         --case-dir: one case folder per storyline
              trace      RASD-Trace: for every detection, can the evidence an investigation needs be taken away, at what
                         cost, and does a rule see the attempt; --lost: what can still be proven once logs are gone
              silence    RASD-Silence: for every detection and host of an export, is its quiet evidence that nothing
                         happened (fired / attested / unattested), and every break in the record; with no export, on
                         Windows, this host's own logs; --certificate writes the certificate
              blindpath  RASD-Blindpath: from each origin to each target of an export, can every leg be walked through
                         behaviours the rules claim to detect with no alert; every unseen step proven by a witness
                         the engine replays or by a sensor the export does not hold, and the fewest changes that
                         end it; with no export, on Windows, this host's own logs
              pathplan   the blind-path ladder replayed and priced: each plan walked again, the patches that move it,
                         and what a skilled, a privileged and a patient intruder still get past
              infer      RASD-Infer: for every alert of an export, the steps the route puts before it; each one that
                         raised no alert answered with what is proven there: a break in the record, a dark sensor,
                         a way past the rules and whether its shadow fires, or no way known
                audit    inference you can doubt: a proof tree and a confidence for each implied step, what happens when
                         its supporting alerts are removed, and the result as ATT&CK Navigator and STIX
              benchmark  events/s, memory, slowest rule and regex - on an export or N synthetic events
              chain      the 20-point attack-to-defense map, maturity, matrices, metrics

  foundation  new        scaffold a detection that fails CI until it is complete
              lint       rules, contracts, tuning guides, evidence, deep static checks
              sigma      the Sigma subset RASD supports, proven in the engine and RASD's SPL / KQL models; the rest refused
              red        validate and render every offensive test from its test.yml
              playbook   every DFIR playbook made operational per detection: evidence checklist, the timeline of
                         its kept lab run, host commands, jq, SPL and KQL, L1 / L2 / L3 escalation, a computed
                         DFIR readiness score and the contract it is bound to
              deceive    RASD-Deceive: the decoy inventory against the rules, tests, red tests and the decoy host's
                         configuration; --rename adopts your own decoy identities, --gaps ranks the classes not built
                lifecycle  every decoy from planting to removal: how each is planted, watched and removed, and the
                         per-run decoys (canary documents with their own beacon token, web tokens, decoy credentials)
                         planted under one run marker and removed by it alone; --manifest reads what a run planted
                         and, with --export, every touch of it
              convert    print queries for one backend
              splunk     the detections as a Splunk app: scheduled alerts, indexes, forwarder inputs
              profiles   telemetry profiles: which one fits an export (--detect), what each covers
              views      the audience views (SOC L1, incident response, purple team, GRC)
              coverage   the ATT&CK Navigator layer and the coverage matrix
                matrix   every technique the record names as Verified / Partial / Blocked / Gap, a priority for
                         each, the critical gaps with their next step, a Navigator layer and SigmaHQ's count beside it
              grow       RASD-Agent's own lane (detect/candidates): the whole ATT&CK matrix as a queue, each technique
                         drafted by the configured model and kept only when every gate accepts it, with the missing
                         tests computed; no person in the loop, and never counted with the core; --run drafts,
                         --check proves every candidate again, --sync reads a new ATT&CK release, --guard holds an
                         unattended run to the lane's own files
              review     the people's side of the lane: the board of candidates, one candidate's dossier, and a verdict
                         (--approve / --revise / --reject --by NAME) recorded against the exact rule text; --promote
                         moves an approved text into the core, --withdraw and --rollback undo, --audit reads the
                         hash-chained trail of every decision

  all         build      every generated file: KQL + SPL (rules and correlations), Defender XDR queries, Splunk app, cards,
                         views, coverage, scores, Sigma support page, banner, red docs, profiles README, public dataset
                         pages, certify page, chain outputs, the status record and its page
              ci         the full pipeline, in order (the CI workflow adds ruff, mypy, script parse checks and the drift check)
              links      every relative link in every Markdown file resolves

Install the `rasd` command into a virtual environment with `pip install -e .` and run `rasd <command>`;
without installing, `python rasd.py <command>` from a clone runs the same command. The companions' earlier
names (certifyplus, healthplus, inferplus, shadowops) still run.

Examples
  rasd status
  rasd status --gaps
  rasd status --next
  rasd status --detection T1558.003_kerberoasting_rc4_tgs
  rasd model --detection T1003.001
  rasd model --where blindpath
  rasd adopt my-export.jsonl --profile auto --out adoption.md
  rasd scan my-export.jsonl --profile auto --assets assets.csv --out scan.md
  rasd scan my-export.jsonl --only silence,blindpath,infer
  rasd techniques silence
  rasd certify my-rule.yml
  rasd health my-export.jsonl --baseline last-week.jsonl --json health.json && rasd status --health health.json
  rasd ci
  rasd chain
  rasd advise --for engineer
  rasd advise --logs my-export.jsonl --profile auto
  rasd advise --explain T1078.002 --event alert.json
  rasd advise --propose backlog.T1083
  rasd grow
  rasd grow --run --max 5
  rasd grow --run --drafts my-drafts/
  rasd prove --filter T1218 --suggest
  rasd parity --filter T1558 -v
  rasd parity siems --detection T1039
  rasd convert --backend eql --rule "detect/detections/T1059.001_*/rule.yml"
  rasd certify -v
  rasd certify audit strength
  rasd health audit chaos
  rasd shadow --filter T1059.001 -v
  rasd deceive --check
  rasd deceive --rename svc_backup_adm <your account name>
  rasd deceive lifecycle --manifest rasd_1a2b3c4d.json --export splunk-export.jsonl
  rasd trace
  rasd trace T1059.001 --lost sysmon_log,siem
  rasd silence
  rasd silence my-export.jsonl --profile auto --assets assets.csv --certificate silence.md
  rasd blindpath
  rasd blindpath my-export.jsonl --assets assets.csv --certificate blindpath.md --html blindpath.html
  rasd blindpath my-export.jsonl --baseline last.json --witnesses witnesses.jsonl
  rasd infer my-export.jsonl --assets assets.csv
  rasd correlate -v
  rasd correlate --logs dc-export.jsonl
  rasd nearmiss my-export.jsonl --profile auto --suggest
  rasd explain T1218 --tp 5
  rasd replay samples/replay/lab-day.jsonl --assets samples/replay/assets.csv --html report.html
  rasd replay my-export.jsonl --assets assets.csv --case-dir reports/cases
  rasd doctor my-export.jsonl --profile auto
  rasd benchmark --generate 100000
  rasd evidence --run lab-20261012-101500.zip dc-export.jsonl siem-alerts.csv
  rasd datasets fetch && rasd datasets run
  rasd evidence --results emulation-results.json --logs lab-export.jsonl --siem-alerts siem-alerts.csv
  rasd diff --base origin/main --fuzz
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

FRONT = """\
RASD - Continuous Detection Assurance Framework
Foundation → Assurance → Decision. Start from the question you have: each command answers it by itself.

  rasd certify RULE.yml                       Can this rule be walked around?
  rasd shadow --filter ID -v                  What closes a gap a rule is proven to have?
  rasd blindpath EXPORT --assets assets.csv   Where can an intruder walk with no alert?
  rasd deceive                                What catches whoever walks where the rules are blind?
  rasd evidence --run RUN.zip                 Did the alert fire when the attack really ran?
  rasd health TODAY --baseline EARLIER        Is every detection still fed today?
  rasd silence EXPORT                         Is this quiet evidence, or a sensor that was not recording?
  rasd infer EXPORT                           An alert fired. What came before it, and what passed unseen?

  rasd scan EXPORT                            all of them or the ones you choose, once: one decision per detection

  rasd techniques NAME                        what one of them takes, what it gives, and the step after it
  rasd status                                 where the library's own detections stand (rasd ci proves them again)
  rasd help all                               every command, by layer
"""

for _stream in (sys.stdout, sys.stderr):    # UTF-8 on every platform: a Windows pipe takes the ANSI code page
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT / "tools"
PY = sys.executable

COMMANDS = {
    "new": ["new_detection.py"], "lint": ["validate.py"], "test": ["run_tests.py"],
    "mutate": ["mutation_test.py"], "fuzz": ["fuzz.py"], "prove": ["prove.py"], "parity": ["parity.py"],
    "tune": ["tune.py"], "diff": ["diff.py"], "overlap": ["overlap.py"], "explain": ["explain.py"],
    "score": ["score.py"], "convert": ["convert.py"], "doctor": ["doctor.py"], "red": ["red.py"],
    "replay": ["replay.py"], "evidence": ["evidence.py"], "chain": ["chain.py"], "links": ["links.py"],
    "coverage": ["coverage.py"], "views": ["generate_views.py"], "splunk": ["splunk_app.py"],
    "profiles": ["profiles.py"], "benchmark": ["benchmark.py"], "correlate": ["correlate.py"],
    "nearmiss": ["nearmiss.py"], "sigma": ["sigma_support.py"], "datasets": ["datasets.py"], "certify": ["certify.py"],
    "deceive": ["deceive.py"], "advise": ["advise.py"], "trace": ["survivability.py"], "silence": ["silence.py"],
    "blindpath": ["blindpath.py"], "grow": ["grow.py"], "health": ["health.py"],
    "review": ["review.py"], "status": ["status.py"], "shadow": ["shadow.py"], "infer": ["infer.py"], "attest": ["attest.py"], "decoylab": ["decoylab.py"], "pathplan": ["pathplan.py"],
    "board": ["evasionboard.py"], "pipeline": ["pipeline.py"],
    "livediff": ["livediff.py"], "kqllive": ["kqllive.py"], "elasticlive": ["elasticlive.py"], "liveness": ["liveness.py"], "silencelive": ["silencelive.py"], "assets": ["assets.py"],
    "modelscore": ["modelscore.py"], "draftlive": ["draftlive.py"],
    "model": ["model.py"], "adopt": ["adopt.py"], "verify": ["rasd_verify.py"], "sigmahq": ["sigmahq.py"],
    "canary": ["canary.py"], "terms": ["terms.py"], "reproduce": ["reproduce.py"], "pilot": ["pilot.py"],
    "scan": ["scan.py"], "techniques": ["techniques.py"], "campaign": ["campaign.py"], "playbook": ["playbook.py"], "readiness": ["operate.py", "readiness"],
    "gap-analysis": ["operate.py", "gap-analysis"], "report": ["operate.py", "report"], "export": ["operate.py", "export"],
}
SECOND = {("certify", "audit"): "certify_audit.py", ("health", "audit"): "health_audit.py",
          ("infer", "audit"): "infer_audit.py", ("shadow", "ops"): "shadow_ops.py", ("shadow", "encoded"): "encoded.py",
          ("shadow", "path"): "urlpath.py", ("coverage", "matrix"): "coverage_matrix.py",
          ("fuzz", "resistance"): "resistance.py", ("datasets", "score"): "public_score.py",
          ("parity", "siems"): "siems.py", ("deceive", "lifecycle"): "decoy_lifecycle.py",
          ("datasets", "sigmahq"): "regression_data.py"}
OLD_NAMES = {"certifyplus": ("certify", "audit"), "healthplus": ("health", "audit"), "inferplus": ("infer", "audit"),
             "shadowops": ("shadow", "ops")}
BUILD = [["convert.py", "--all", "--out", "queries"], ["parity.py", "--write"], ["siems.py", "--write"], ["correlate.py", "--write"], ["generate_views.py"], ["coverage.py"], ["score.py"],
         ["sigma_support.py"],
         ["banner.py", "--svg", "docs/assets/banner.svg"], ["red.py"], ["campaign.py", "--write"], ["playbook.py", "--write"], ["coverage_matrix.py", "--write"], ["deceive.py"], ["splunk_app.py"], ["profiles.py", "--readme"],
         ["datasets.py", "render"], ["public_score.py", "--write"], ["certify.py", "--write"], ["shadow.py", "--write"], ["evasionboard.py", "--write"], ["pipeline.py", "--write"], ["survivability.py", "--write"], ["silence.py", "--write"], ["blindpath.py", "--write"], ["infer.py", "--write"], ["grow.py", "--write"], ["evidence.py", "--page"], ["campaign.py", "proof", "--write"], ["health.py", "--write"], ["attest.py", "--refresh"], ["shadow_ops.py", "--write"], ["chain.py"],
         ["operate.py", "readiness", "--write"], ["status.py", "--write"], ["model.py", "--write"], ["terms.py", "--write"], ["techniques.py", "--write"], ["reproduce.py", "--write"], ["advise.py", "--write"]]
CI = [["validate.py"], ["sigma_support.py", "--check"], ["-m", "unittest", "discover", "-s", "tests"], ["run_tests.py"], ["mutation_test.py"],
      ["fuzz.py", "--check"], ["resistance.py", "--check"], ["prove.py"], ["parity.py", "--check"], ["siems.py", "--check"], ["certify.py", "--check"], ["shadow.py", "--check"], ["evasionboard.py", "--check"], ["pipeline.py", "--check"], ["correlate.py", "--check"], ["nearmiss.py", "--check"], ["tune.py", "--check"], ["red.py", "--check"], ["campaign.py", "--check"], ["playbook.py", "--check"], ["coverage_matrix.py", "--check"], ["deceive.py", "--check"], ["decoy_lifecycle.py", "--check"], ["survivability.py", "--check"], ["silence.py", "--check"], ["blindpath.py", "--check"], ["infer.py", "--check"], ["grow.py", "--check"], ["splunk_app.py", "--check"], ["profiles.py", "--check"],
      ["datasets.py", "check"], ["public_score.py", "--check"], ["regression_data.py", "--check"], ["evidence.py", "--check"], ["campaign.py", "proof", "--check"], ["health.py", "--check"], ["review.py", "--check"],
      *BUILD, ["chain.py", "--check"], ["operate.py", "readiness", "--check"], ["status.py", "--check"], ["model.py", "--check"], ["terms.py", "--check"], ["techniques.py", "--check"], ["reproduce.py", "--check"], ["advise.py", "--check"], ["attest.py", "--check"], ["decoylab.py", "--check"], ["pathplan.py", "--check"], ["shadow_ops.py", "--check"], ["infer_audit.py", "--check"], ["health_audit.py", "--check"],
    ["certify_audit.py", "--check"], ["links.py"]]


def resolve(args: list[str]) -> list[str] | None:
    """The tool and arguments a command line runs: `rasd certify audit strength` runs certify_audit.py with
    `strength`, and a companion's earlier name (`rasd certifyplus strength`) runs the same."""
    cmd, rest = args[0], args[1:]
    if cmd in OLD_NAMES:
        cmd, rest = OLD_NAMES[cmd][0], [OLD_NAMES[cmd][1], *rest]
    if rest and (cmd, rest[0]) in SECOND:
        return [SECOND[cmd, rest[0]], *rest[1:]]
    return [*COMMANDS[cmd], *rest] if cmd in COMMANDS else None


def run(argv: list[str], cwd: Path = ROOT) -> int:
    """Run one tool. The build and CI steps run from the repository root; a single command runs
    from the folder it was typed in, so the paths it is given mean what they mean there (the
    tools find the repository's own files from their location)."""
    cmd = [PY, *argv] if argv[0] == "-m" else [PY, str(TOOLS / argv[0]), *argv[1:]]
    return subprocess.call(cmd, cwd=cwd, env={"PYTHONUTF8": "1", **os.environ, "NO_BANNER": "1"})


def steps(seq: list[list[str]], title: str) -> int:
    if seq is CI and not (os.environ.get("RASD_PWSH") or shutil.which("pwsh")):
        print("note: pwsh (PowerShell 7) was not found, so the PowerShell script tests are skipped; "
              "install it or set RASD_PWSH to run them")
    timings: list[tuple[str, float]] = []
    for argv in seq:
        label = " ".join(argv).replace(".py", "")
        print(f"\n\033[38;5;180m▸ {label}\033[0m" if sys.stdout.isatty() else f"\n> {label}")
        start = time.monotonic()
        rc = run(argv)
        took = time.monotonic() - start
        timings.append((label, took))
        print(f"  ({took:.1f} s)")
        if rc:
            print(f"\n{title} failed at: {label}")
            return rc
    slowest = ", ".join(f"{label} {took:.0f} s" for label, took in sorted(timings, key=lambda x: -x[1])[:3])
    print(f"\n{title} passed in {sum(took for _, took in timings):.0f} s (slowest: {slowest}).")
    return 0


def main() -> int:
    if not TOOLS.is_dir():
        # a plain `pip install .` copies only this file; the detections and tools live in the clone
        print("rasd runs from a clone of the repository. Inside the clone: pip install -e .", file=sys.stderr)
        return 2
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help", "help"):
        subprocess.call([PY, str(TOOLS / "banner.py")])
        print(__doc__ if args[1:2] == ["all"] else FRONT)
        return 0
    if args[0] in ("--version", "version"):
        sys.path.insert(0, str(TOOLS))
        from common import VERSION
        print(f"RASD {VERSION}")
        return 0
    cmd = args[0]
    if cmd in ("ci", "build"):
        subprocess.call([PY, str(TOOLS / "banner.py")])
        return steps(CI if cmd == "ci" else BUILD, cmd)
    argv = resolve(args)
    if argv is None:
        print(f"Unknown command '{cmd}'. Run: rasd help all")
        return 2
    return run(argv, cwd=Path.cwd())


if __name__ == "__main__":
    sys.exit(main())

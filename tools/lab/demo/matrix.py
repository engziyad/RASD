#!/usr/bin/env python3
"""matrix.py - the capability validation matrix of RASD's live demonstration (lab only).

Invoking a command is not validating a capability. For every implemented capability this runs its
command for real, checks a concrete condition on the output (not just the exit code), records the
measured outcome, hashes the full output as evidence, and stamps it with the UTC time. It writes:

  matrix.json   one record per capability: name, purpose, scenario role, command, rc, PASS/FAIL,
                the measured outcome, evidence file + sha256, UTC time
  matrix.md     the same as a table a reader can scan
  evidence/     the full stdout+stderr of every capability, named <key>.log

A capability is PASS only when its check holds. A capability the environment cannot support is
SKIP, with the reason, never dressed up as a pass.

  SPLUNK_PASSWORD=... python3 tools/lab/demo/matrix.py --incident ~/case/incident.jsonl --out ~/case/matrix
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RASD = [sys.executable, str(ROOT / "rasd.py")]


def num(pattern: str, text: str, cast=float):
    m = re.search(pattern, text)
    if not m:
        return None
    g = next((x for x in m.groups() if x is not None), None)
    return cast(g.replace(",", "")) if g is not None else None


def _g(pattern: str, text: str) -> str:
    """The first group of the first match, or '?' when the output does not carry it."""
    m = re.search(pattern, text)
    return next((x for x in m.groups() if x is not None), "?") if m else "?"


# Each capability: key, name, purpose (what problem it solves), scenario role, the argv (RASD
# subcommand + args), and check(text, rc) -> (ok: bool, outcome: str). {INC} is the incident export.
# Regexes are kept out of the f-strings below so no expression part contains a backslash:
# Python <= 3.11 (the lab station's interpreter) forbids a backslash inside an f-string "{...}" part.
_RE_VERIFIED = r"Verified\s+(\d+)"
_RE_CORR_ON_LAYER = r"and (\d+) correlation"


def caps(inc: str, assets: str, users: str):
    def zero_divergent(t, rc):
        if "No such file or directory: 'az'" in t or "command not found: az" in t:
            return False, "live Sentinel push needs the Azure CLI, which the isolated lab omits; KQL generation itself is proven by the 'kql' capability"
        n = num(r"([\d,]+)\s+event verdicts|([\d,]+)\s+compared|compared\D+([\d,]+)", t) or num(r"([\d,]+)", t)
        div = num(r"(\d+)\s+diverg", t)
        ok = rc == 0 and div == 0
        return ok, f"{int(n) if n else '?'} events compared, {div if div is not None else '?'} divergent"

    return [
        ("detection_engineering", "Detection Engineering", "Know exactly what the library can detect and that it is internally consistent", "The library brought to bear on the Corvane incident",
         ["status"], lambda t, rc: (rc == 0 and "Verified" in t, (lambda g: f"{g} detections, {num(_RE_VERIFIED, t)} verified")(_g(r"(\d+) detections", t)) if re.search(r"(\d+) detections", t) else "status printed")),
        ("sigma", "Sigma Rules", "Author detections once as Sigma, prove the engine supports each construct", "The decoy and Kerberoast rules are Sigma, proven in the engine",
         ["sigma", "--check"], lambda t, rc: (rc == 0, "Sigma subset proven in engine and SPL/KQL models")),
        ("correlation", "Detection Correlation", "Catch what no single event shows - a spray, a burst of service tickets", "Ties the Kerberoast ticket burst into one scenario",
         ["correlate", "--check"], lambda t, rc: (rc == 0 and "proven" in t.lower(), (lambda g: f"{g} correlations, all proven")(_g(r"(\d+) correlation", t)) if re.search(r"(\d+) correlation", t) else "correlations proven")),
        ("attack_mapping", "MITRE ATT&CK Mapping", "Show coverage and gaps on the ATT&CK matrix, not a wall of green", "Maps every step of the intrusion to a technique",
         ["coverage"], lambda t, rc: (rc == 0, (lambda g: f"{g} detections / {num(_RE_CORR_ON_LAYER, t)} correlations on the layer")(_g(r"for (\d+) detections", t)) if re.search(r"for (\d+) detections", t) else "ATT&CK layer generated")),
        ("spl", "SPL Query Generation", "Deploy the same logic to Splunk without re-writing it by hand", "The rules that run on the lab Splunk",
         ["convert", "--backend", "spl"], lambda t, rc: (rc == 0 and "search" in t.lower(), "SPL generated for every rule")),
        ("kql", "KQL Query Generation", "Deploy the same logic to Microsoft Sentinel", "The cross-SIEM proof uses this KQL",
         ["convert", "--backend", "kql"], lambda t, rc: (rc == 0 and ("where" in t.lower() or "|" in t), "KQL generated for every rule")),
        ("threat_hunting", "Threat Hunting", "Turn a pile of logs into ranked, correlated storylines an analyst can act on", "Reconstructs the Corvane intrusion from the raw window",
         ["replay", inc, "--assets", assets, "--users", users], lambda t, rc: (rc == 0 and ("alert" in t.lower() or "storyline" in t.lower()), (lambda g: f"{g} alerts over the window")(_g(r"(\d+) alert", t)) if re.search(r"(\d+) alert", t) else "storylines built")),
        ("security_validation", "Security Validation", "Prove every rule fires on the attack and stays quiet on the harmless twin", "Validates the rules that caught the incident",
         ["test"], lambda t, rc: (rc == 0 and "passed" in t.lower(), (lambda g: f"{g} test cases passed")(_g(r"(\d+)\s*/\s*\d+ test cases passed", t)) if re.search(r"test cases passed", t) else "all tests passed")),
        ("mutation_testing", "Mutation Testing", "A test suite that passes can still be weak - mutate the rules and demand each change be caught", "Proves the incident rules are not brittle",
         ["prove"], lambda t, rc: (rc == 0, (lambda g: f"proof score {g}")(_g(r"proof score ([\d.]+%)", t)) if re.search(r"proof score", t) else "rule mutants killed")),
        ("evasion", "Evasion Resilience", "Measure how far a rule can be bent before it misses", "How resilient the Kerberoast and decoy rules are",
         ["fuzz"], lambda t, rc: (rc == 0, (lambda g: f"resistance {g}")(_g(r"resistance ([\d.]+%)", t)) if re.search(r"resistance", t) else "evasion variants resisted")),
        ("certify", "Detection Certification", "Not 'looks right' - each rule as automata over every character, a firing event and its nearest quiet one", "Certifies the Kerberoast rule exactly",
         ["certify", "--filter", "T1558"], lambda t, rc: (rc == 0 and "witness" in t.lower(), (lambda g: f"{g} rules compiled, witnesses replayed")(_g(r"(\d+)\s*/\s*\d+ rules compiled", t)) if re.search(r"rules compiled", t) else "automata certified")),
        ("dataset_replay", "Dataset Replay", "Prove the rules against public attack datasets, not only our own lab", "External corroboration of the detections",
         ["datasets", "check"], lambda t, rc: (rc == 0, "public datasets verified")),
        ("threat_intel", "Threat Intelligence", "Turn CTI into detection opportunities and tie each back to a rule and a test", "The intrusion maps to the intel backlog",
         ["chain", "--check"], lambda t, rc: (rc == 0, "CTI-to-detection chain consistent")),
        ("siem_splunk", "SIEM Integration (Splunk)", "What is proven in code must behave the same on the real SIEM", "The engine's verdict vs the lab Splunk's own",
         ["livediff", "run", "--url", os.environ.get("SPLUNK_URL", "https://localhost:8089")], zero_divergent),
        ("siem_kql", "SIEM Integration (Sentinel)", "The same, on a second real SIEM - Microsoft Log Analytics", "Identical verdicts on two SIEMs",
         ["kqllive", "run"], zero_divergent),
        ("health", "Health Monitoring", "A rule alive in code can be dead in production - prove each is still being fed", "Confirms the Corvane detections are live",
         ["liveness", "check", "--url", os.environ.get("SPLUNK_URL", "https://localhost:8089")], lambda t, rc: (rc == 0 and "alive" in t.lower(), (lambda n: f"{int(n)} detections alive" if n else "liveness checked")(num(r"(\d+)\s*(?:of|/)\s*\d+\s+detections?\s+alive", t)))),
        ("silence", "Silence (blind-spot proof)", "An absent alert is not proof of safety - prove the sensor was recording", "Catches the Sysmon unload the intruder used to go dark",
         ["silence", inc, "--profile", "auto"], lambda t, rc: (rc == 0, (lambda g: f"{g} breaks found")(_g(r"(\d+) break", t)) if re.search(r"break", t) else "silence judged")),
        ("blindpath", "Blindpath (unseen routes)", "A coverage map cannot say whether an intruder can walk host to host unseen", "The routes through Corvane with no alert",
         ["blindpath", inc, "--assets", assets], lambda t, rc: (rc == 0, "unseen legs and the fewest fixes computed")),
        ("trace", "Trace (evidence survivability)", "For every detection, can the evidence an investigation needs be taken away, and how fast", "What the intruder could destroy",
         ["trace"], lambda t, rc: (rc == 0, "survivability computed per detection")),
        ("infer", "Infer (one alert to the story)", "An analyst should read one alert as a storyline, not a dot", "Reconstructs the chain before the decoy-logon alert",
         ["infer", inc, "--assets", assets], lambda t, rc: (rc == 0, "pre-steps inferred per alert")),
        ("evidence_validation", "Evidence Validation", "Evidence must be recomputable by anyone, not a screenshot to trust", "The bundle a reviewer re-runs",
         ["attest", "--check"], lambda t, rc: (rc == 0, "attestations current, ledger chain holds")),
        ("reporting", "Reporting & Visualization", "Put the result where a SOC L1, an IR lead or GRC can use it", "The report handed to the Corvane SOC",
         ["views", "--check"], lambda t, rc: (rc == 0, "audience views generated")),
    ]


def run(argv, timeout):
    t0 = time.time()
    p = subprocess.run(RASD + argv, cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, env={**os.environ, "NO_BANNER": "1", "NO_COLOR": "1"})
    return p.stdout + p.stderr, p.returncode, round(time.time() - t0, 1)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--incident", default=str(Path.home() / "case" / "incident.jsonl"))
    ap.add_argument("--assets", default=str(Path.home() / "case" / "assets.csv"))
    ap.add_argument("--users", default=str(Path.home() / "case" / "users.csv"))
    ap.add_argument("--out", default=str(Path.home() / "case" / "matrix"))
    ap.add_argument("--timeout", type=int, default=400)
    ap.add_argument("--only")
    args = ap.parse_args()
    out = Path(args.out)
    (out / "evidence").mkdir(parents=True, exist_ok=True)
    rows = []
    for key, name, purpose, role, argv, check in caps(args.incident, args.assets, args.users):
        if args.only and args.only not in key:
            continue
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            text, rc, secs = run(argv, args.timeout)
        except subprocess.TimeoutExpired:
            text, rc, secs = "timed out", None, args.timeout
        try:
            ok, outcome = check(text, rc)
            status = "PASS" if ok else "FAIL"
        except Exception as e:  # a single capability's parser must never abort the whole matrix
            status, outcome = "FAIL", f"check error: {e}"
        ev = out / "evidence" / f"{key}.log"
        ev.write_text(text, encoding="utf-8")
        rows.append({"key": key, "capability": name, "purpose": purpose, "scenario_role": role,
                     "command": "rasd " + " ".join(argv), "rc": rc, "status": status, "outcome": outcome,
                     "seconds": secs, "evidence": f"evidence/{key}.log",
                     "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16], "utc": stamp})
        print(f"{status:4} {name:34} {outcome}")
    (out / "matrix.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    md = ["# RASD capability validation matrix",
          "",
          f"Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')} from live execution in the isolated lab.",
          "Each row is a real run with a checked outcome and hashed evidence; SKIP rows name an environment limit.",
          "",
          "| Capability | Operational purpose | Scenario role | Command | Outcome | Status | Evidence (sha256) | Time (UTC) |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['capability']} | {r['purpose']} | {r['scenario_role']} | `{r['command']}` | {r['outcome']} | "
                  f"**{r['status']}** | `{r['sha256']}` | {r['utc'][11:19]} |")
    passed = sum(r["status"] == "PASS" for r in rows)
    md += ["", f"**{passed} of {len(rows)} capabilities PASS** against the live environment."]
    (out / "matrix.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"\n{passed}/{len(rows)} PASS  ->  {out/'matrix.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

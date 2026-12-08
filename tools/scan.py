#!/usr/bin/env python3
"""
scan.py - every technique that reads an export, once, in one report.

RASD can be kept running against a SIEM, and it can be run once. This is the once: give it an export of
your logs and it answers, in order, the questions a single export can answer.

  doctor      do the logs hold what each rule reads?
  adopt       one decision per detection: deploy, deploy silent, prove first, fix first or hold
  silence     where a rule stayed quiet, is the quiet evidence?
  blindpath   which routes can be walked with no alert?
  infer       what do the alerts that did fire imply about the steps before them?
  health      is each detection fed as it was? (only with --baseline, an earlier export)
  certify     can your own rules be walked around? (only with --rules, Sigma files or folders of them)

Each part is the technique's own command, run as it runs by itself, and each ends with the step its result
points to. Nothing is installed, scheduled or left running. What one export cannot show is said where it
applies: whether a record keeps arriving is health's question and needs a second export.

  rasd scan EXPORT.jsonl [...]
    --profile NAME|auto       the schema the export is written in (ECS, CIM, ASIM ...)
    --assets FILE             CSV ip,host,role
    --users FILE              as for `rasd replay`
    --baseline PATH [...]     an earlier export, or a saved baseline: adds health
    --rules PATH [...]        your own Sigma rules: adds certify, each rule against every spelling RASD knows
    --only a,b  --skip a,b    choose the parts
    --out REPORT.md           one report of every part
    --json FILE               the parts' own JSON under one document
    --sample                  the bundled lab day
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import techniques
from common import BOLD, DIM, GREEN, RED, RESET, VERSION, YELLOW, write_output

TOOLS = Path(__file__).resolve().parent
SAMPLE = TOOLS.parent / "samples" / "replay"
PARTS = ("certify", "doctor", "adopt", "silence", "blindpath", "infer", "health")
ASKS = {
    "certify": "Can your own rules be walked around?",
    "doctor": "Do the logs hold what each rule reads?",
    "adopt": "What to do with each detection?",
    "silence": "Is the quiet evidence?",
    "blindpath": "Which routes can be walked with no alert?",
    "infer": "What do the alerts imply about the steps before them?",
    "health": "Is each detection fed as it was?",
}
TAKES_ASSETS = ("adopt", "silence", "blindpath", "infer")


class ScanError(Exception):
    pass


def command(part: str, args: argparse.Namespace, out: Path) -> list[str]:
    cmd = [sys.executable, str(TOOLS / f"{part}.py"), *args.logs, "--json", str(out)]
    if args.profile:
        cmd += ["--profile", args.profile]
    if args.assets and part in TAKES_ASSETS:
        cmd += ["--assets", args.assets]
    if args.users and part == "adopt":
        cmd += ["--users", args.users]
    if part == "health":
        cmd += ["--baseline", *args.baseline]
    return cmd


def run_certify(args: argparse.Namespace) -> dict:
    start = time.monotonic()
    cmd = [sys.executable, str(TOOLS / "certify.py"), *args.rules, "--json"]
    done = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    took = round(time.monotonic() - start, 1)
    try:
        rows = json.loads(done.stdout)
    except json.JSONDecodeError:
        tail = (done.stderr or done.stdout).strip().splitlines()[-1:] or ["no output"]
        return {"part": "certify", "seconds": took, "failed": tail[0]}
    return {"part": "certify", "seconds": took, "result": {"rules": rows}}


def run_part(part: str, args: argparse.Namespace, folder: Path) -> dict:
    if part == "certify":
        return run_certify(args)
    out = folder / f"{part}.json"
    start = time.monotonic()
    done = subprocess.run(command(part, args, out), capture_output=True, text=True, encoding="utf-8", errors="replace")
    took = time.monotonic() - start
    if not out.is_file():
        tail = (done.stderr or done.stdout).strip().splitlines()[-1:] or ["no output"]
        return {"part": part, "seconds": round(took, 1), "failed": tail[0]}
    raw = json.loads(out.read_text(encoding="utf-8"))
    return {"part": part, "seconds": round(took, 1), "result": {"rows": raw} if isinstance(raw, list) else raw}


def rule_states(r: dict) -> Counter:
    states: Counter = Counter()
    for row in r["rules"]:
        told = row.get("outside") or {}
        states["refused" if row.get("refused") else "slips" if told.get("evasions") else "may slip" if told.get("plausible")
               else "held" if told.get("state") == "held" else "not tried"] += 1
    return states


def headline(part: str, r: dict) -> str:
    c = r.get("counts") or {}
    if part == "certify":
        t = rule_states(r)
        return (f"{len(r['rules'])} rules · {t['slips']} with a spelling that slips past · {t['may slip']} with one that may · "
                f"{t['held']} held · {t['not tried']} not tried · {t['refused']} RASD cannot read")
    if part == "doctor":
        t = Counter(x["verdict"] for x in r["rows"])
        return f"{t.get('READY', 0)} ready · {t.get('DEGRADED', 0)} degraded · {t.get('QUIET', 0)} quiet · {t.get('BLIND', 0)} blind"
    if part == "adopt":
        return " · ".join(f"{n} {k}" for k, n in c.items())
    if part == "silence":
        return (f"{c['attested']} attested · {c['fired']} fired · {c['unattested']} unattested of {c['pairs']} "
                f"detection-host pairs · {c['coverage']:.1%} of the watched time attested · {len(r.get('breaks') or [])} "
                "breaks in the record")
    if part == "blindpath":
        return (f"{c['routes_unseen']} of {c['routes']} routes can be walked unseen · {c['unseen']} of {c['walked']} "
                f"steps unseen ({c['by_witness']} by a replayed event, {c['by_dark']} by a sensor the export does not hold)")
    if part == "infer":
        return (f"{c['alerts']} alerts · {c['steps']} steps implied before them · {c['seen']} seen · {c['unseen']} "
                "raised no alert")
    s = r.get("summary") or {}
    return " · ".join(f"{s.get(k, 0)} {k}" for k in ("healthy", "degraded", "blind", "unknown"))


def findings(part: str, r: dict, most: int = 5) -> list[str]:
    """The few lines of a part worth reading first. The part's own command prints all of them."""
    if part == "certify":
        out = []
        for row in r["rules"]:
            told = row.get("outside") or {}
            if row.get("refused"):
                out.append(f"cannot read {Path(row['id']).name}: {row['refused']}")
            elif told.get("evasions"):
                first = told["evasions"][0]
                out.append(f"{Path(row['id']).name}: {len(told['evasions'])} slip past, the first `{first['variant']}` "
                           f"{json.dumps(first['changed'], ensure_ascii=False)}")
        return out[:most]
    if part == "doctor":
        rows = [x for x in r["rows"] if x["verdict"] in ("BLIND", "DEGRADED")]
        return [f"{x['verdict']:<8} {x['detection']}: {(x['issues'] or ['no detail'])[0]}" for x in rows[:most]]
    if part == "adopt":
        rows = [x for x in r["detections"] if x["decision"] in ("fix first", "hold", "prove first")]
        return [f"{x['decision']:<11} {x['detection']}: {x['why']}" for x in rows[:most]]
    if part == "silence":
        rows = sorted(r.get("breaks") or [], key=lambda b: -(b.get("seconds") or 0))
        return [f"{b['host']} {'/'.join(b.get('channels') or [])}: {b['detail']}" for b in rows[:most]]
    if part == "blindpath":
        return [f"{x['what']} ({x['changes']} change(s), {x['routes_seen']} route(s) seen after it)"
                for x in (r.get("leverage") or [])[:most]]
    if part == "infer":
        out = []
        for a in r.get("alerts") or []:
            for step in a.get("before") or []:
                if not step.get("seen"):
                    out.append(f"{a['rule']} on {a['host']} at {a['time']}: `{step['title']}` raised no alert")
        return out[:most]
    rows = [x for x in r.get("detections") or [] if x["verdict"] in ("blind", "degraded")]
    return [f"{x['verdict']:<8} {x['detection']}: {x['findings'][0]['text'] if x.get('findings') else 'no detail'}"
            for x in rows[:most]]


def after(part: str, r: dict, export: str) -> str:
    if part == "certify":
        t = rule_states(r)
        if t["slips"]:
            return f"next: rasd certify RULE.yml on each of the {t['slips']} rule(s) lists every spelling; widen the rule and run it again"
        if t["may slip"]:
            return (f"next: {t['may slip']} rule(s) have a spelling that may slip; rasd certify RULE.yml lists them to run "
                    "against the program each rule names")
        return f"next: rasd doctor {export} says whether your logs hold what the library's rules read"
    if part == "health":
        r = {"verdicts": [x["verdict"] for x in r.get("detections") or []]}
    return techniques.after(part, r, export)


def assess(args: argparse.Namespace) -> dict:
    parts = [p for p in PARTS if (p != "health" or args.baseline) and (p != "certify" or args.rules)]
    if args.only:
        parts = [p for p in parts if p in args.only]
    parts = [p for p in parts if p not in args.skip]
    if not parts:
        raise ScanError("nothing left to run: --only and --skip removed every part")
    export = " ".join(args.logs)
    done = []
    with tempfile.TemporaryDirectory() as tmp:
        for part in parts:
            if not args.quiet:
                print(f"{DIM}  {part} ...{RESET}", end="\r", flush=True)
            one = run_part(part, args, Path(tmp))
            if "result" in one:
                one["headline"] = headline(part, one["result"])
                one["findings"] = findings(part, one["result"])
                one["next"] = after(part, one["result"], export)
            done.append(one)
    return {"rasd_scan": 1, "rasd": VERSION, "export": args.logs, "profile": args.profile, "assets": args.assets,
            "baseline": args.baseline, "rules": args.rules, "parts": done, "not_read": not_read(args)}


def not_read(args: argparse.Namespace) -> list[str]:
    out = []
    if not args.baseline:
        out.append("health: one export cannot show whether a record keeps arriving; give an earlier export with --baseline")
    if args.rules:
        out.append("your own rules are certified, and the other parts read the export through the library's rules, not yours; "
                   "`rasd new` brings a rule into the library")
    else:
        out.append("certify: no rule of your own was given; --rules FILE_OR_FOLDER adds them")
    return out


def show(doc: dict) -> None:
    print(f"{BOLD}RASD scan{RESET} · {', '.join(Path(p).name for p in doc['export'])}\n")
    for one in doc["parts"]:
        part = one["part"]
        print(f"{BOLD}{part:<10}{RESET} {ASKS[part]}  {DIM}({one['seconds']} s){RESET}")
        if "failed" in one:
            print(f"  {RED}did not finish{RESET}: {one['failed']}\n  run it alone for the whole message: rasd {part} ...\n")
            continue
        print(f"  {one['headline']}")
        for line in one["findings"]:
            print(f"  {DIM}- {line}{RESET}")
        print(f"  {GREEN}{one['next']}{RESET}\n")
    for line in doc["not_read"]:
        print(f"{YELLOW}not read{RESET}  {line}")
    print(f"{DIM}Each part is its own command: rasd PART {' '.join(doc['export'])} prints everything it found.{RESET}")


def report(doc: dict) -> str:
    out = ["# RASD scan", "", f"Export: {', '.join(f'`{Path(p).name}`' for p in doc['export'])}. RASD {doc['rasd']}. "
           "One run, nothing left running. Each section is one technique's own answer in short; its command prints "
           "the rest.", ""]
    for one in doc["parts"]:
        part = one["part"]
        out += [f"## {part}", "", f"**{ASKS[part]}**", ""]
        if "failed" in one:
            out += [f"Did not finish: {one['failed']}", ""]
            continue
        out += [one["headline"], ""]
        out += [f"- {line}" for line in one["findings"]]
        out += ["", one["next"][0].upper() + one["next"][1:], ""]
    if doc["not_read"]:
        out += ["## Not read", ""] + [f"- {line}" for line in doc["not_read"]] + [""]
    return "\n".join(out)


def names(value: str | None) -> list[str]:
    asked = [x.strip().lower() for x in (value or "").split(",") if x.strip()]
    unknown = [x for x in asked if x not in PARTS]
    if unknown:
        raise ScanError(f"no part named {', '.join(unknown)}: {', '.join(PARTS)}")
    return asked


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="*", help="JSONL exports")
    ap.add_argument("--profile")
    ap.add_argument("--assets")
    ap.add_argument("--users")
    ap.add_argument("--baseline", nargs="+", default=[], metavar="PATH")
    ap.add_argument("--rules", nargs="+", default=[], metavar="PATH")
    ap.add_argument("--only")
    ap.add_argument("--skip")
    ap.add_argument("--out")
    ap.add_argument("--json")
    ap.add_argument("--sample", action="store_true")
    ap.add_argument("--quiet", action="store_true", help="no progress line")
    args = ap.parse_args()
    if args.sample:
        args.logs = [str(SAMPLE / "lab-day.jsonl")]
        args.assets, args.users = str(SAMPLE / "assets.csv"), str(SAMPLE / "users.csv")
    if not args.logs:
        ap.error("give an export (JSON lines), or --sample")
    try:
        missing = [p for p in [*args.logs, *args.baseline, args.assets, args.users] if p and not Path(p).is_file()]
        missing += [p for p in args.rules if not Path(p).exists()]
        if missing:
            raise ScanError(f"no such file: {', '.join(missing)}")
        if not any(line.strip() for p in args.logs for line in Path(p).read_text(encoding="utf-8", errors="replace").splitlines()):
            raise ScanError("the export holds no record")
        args.only, args.skip = names(args.only), names(args.skip)
        doc = assess(args)
    except ScanError as e:
        print(f"rasd scan: {e}", file=sys.stderr)
        return 2
    show(doc)
    if args.out:
        write_output(args.out, report(doc))
        print(f"[+] report: {args.out}")
    if args.json:
        write_output(args.json, json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        print(f"[+] JSON: {args.json}")
    return 1 if any("failed" in one for one in doc["parts"]) else 0


if __name__ == "__main__":
    sys.exit(main())

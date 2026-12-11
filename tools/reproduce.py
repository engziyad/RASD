#!/usr/bin/env python3
"""
reproduce.py - the public results, rebuilt from their sources on your own machine.

RASD's public-data results are a claim anyone can test: 219 public attack recordings, each pinned to a
commit and a SHA-256, replayed through every rule. This command downloads them, runs the replay and holds
what it produced against the fingerprint published in datasets/expected.json.

  rasd reproduce                  fetch, verify every hash, replay, compare; prints REPRODUCED or DIFFERENT
    --out FILE                    write the report (default reproduction.json)
    --skip-fetch                  the files are already in datasets/cache
  rasd reproduce --expected       print the published fingerprint
  rasd reproduce --write          datasets/expected.json from the committed result files (part of rasd build)
  rasd reproduce --check          CI, offline: the published fingerprint is the committed files'

The fingerprint is one SHA-256 over the path and SHA-256 of every result file: datasets/results.json, the
reduced events under datasets/extracts, the result page and each detection's public evidence page. A run
reproduces when the replay writes those files byte for byte as committed.

From a clean machine, with Docker and nothing else:

  docker build -t rasd-reproduce . && docker run --rm rasd-reproduce

What it shows: the rules fire, and stay quiet, on other people's recordings exactly as this repository
says. What it does not show: anything about a SIEM or a lab. Those are the lab runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

from common import VERSION

ROOT = Path(__file__).resolve().parent.parent
TOOLS = Path(__file__).resolve().parent
EXPECTED = ROOT / "datasets" / "expected.json"
TARGET_SECONDS = 15 * 60


def result_files() -> list[Path]:
    files = [ROOT / "datasets" / "results.json", ROOT / "docs" / "PUBLIC_DATA_VALIDATION.md"]
    files += sorted(p for p in (ROOT / "datasets" / "extracts").rglob("*") if p.is_file())
    files += sorted((ROOT / "detect" / "detections").glob("*/public_evidence.md"))
    return [p for p in files if p.is_file()]


def digests() -> dict[str, str]:
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in result_files()}


def fingerprint(files: dict[str, str]) -> str:
    h = hashlib.sha256()
    for name in sorted(files):
        h.update(name.encode("utf-8") + b"\0" + files[name].encode("ascii") + b"\n")
    return h.hexdigest()


def summary_of_results() -> dict:
    """The headline counts of datasets/results.json, for a reader comparing two reports by eye."""
    try:
        doc = json.loads((ROOT / "datasets" / "results.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    datasets = [d for d in (doc.get("datasets") or {}).values() if isinstance(d, dict)]
    return {"datasets": len(datasets), "events_read": sum(int(d.get("events") or 0) for d in datasets),
            "datasets_with_alerts": sum(1 for d in datasets if d.get("alerts") or d.get("correlations"))}


def expected_doc() -> dict:
    files = digests()
    return {"rasd_expected": 1, "fingerprint": fingerprint(files), "files": len(files), **summary_of_results(),
            "by_file": files}


def expected_text() -> str:
    return json.dumps(expected_doc(), indent=1, sort_keys=True) + "\n"


def commit() -> str:
    given = os.environ.get("RASD_COMMIT") or os.environ.get("GITHUB_SHA")
    if given:
        return given
    done = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=False)  # noqa: S607
    return done.stdout.strip() or "unknown"


def step(name: str, argv: list[str]) -> dict:
    started = time.time()
    done = subprocess.run([sys.executable, str(TOOLS / argv[0]), *argv[1:]], cwd=ROOT, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", check=False)
    tail = [line for line in (done.stdout + done.stderr).splitlines() if line.strip()][-4:]
    record = {"step": name, "seconds": round(time.time() - started, 1), "ok": done.returncode == 0, "tail": tail}
    print(f"  {'ok  ' if record['ok'] else 'FAIL'} {name:<34} {record['seconds']:>7.1f} s")
    if not record["ok"]:
        for line in tail:
            print(f"       {line[:200]}")
    return record


def where_they_differ(before: bytes | None, after: bytes | None, limit: int = 8) -> list[str]:
    """Where a result file left the committed one: the JSON paths whose values differ, or the first lines."""
    if before is None or after is None:
        return ["the file is missing on one side"]
    try:
        old, new = json.loads(before), json.loads(after)
    except ValueError:
        pairs = zip(before.decode("utf-8", "replace").splitlines(), after.decode("utf-8", "replace").splitlines(), strict=False)
        found = [f"line {n}: {a[:120]!r} became {b[:120]!r}" for n, (a, b) in enumerate(pairs, 1) if a != b][:limit]
        return found or [f"{len(before)} bytes became {len(after)} bytes: the lines are equal, the line endings are not"]
    found = []

    def walk(a: object, b: object, path: str) -> None:
        if len(found) >= limit or a == b:
            return
        if isinstance(a, dict) and isinstance(b, dict):
            for key in sorted(set(a) | set(b)):
                walk(a.get(key), b.get(key), f"{path}/{key}")
        elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
            for i, (x, y) in enumerate(zip(a, b, strict=True)):
                walk(x, y, f"{path}[{i}]")
        else:
            found.append(f"{path}: {json.dumps(a, default=str)[:120]} became {json.dumps(b, default=str)[:120]}")

    walk(old, new, "")
    return found or ["the values are equal: the bytes differ in spacing or line endings"]


def reproduce(out: str, skip_fetch: bool) -> int:
    if not EXPECTED.is_file():
        print("datasets/expected.json is missing: run `rasd reproduce --write` in the repository first")
        return 2
    published = json.loads(EXPECTED.read_text(encoding="utf-8"))
    started = time.time()
    committed = {p.relative_to(ROOT).as_posix(): p.read_bytes() for p in result_files()}
    print(f"RASD {VERSION} at {commit()[:12]} on {platform.system()} {platform.release()}, Python {platform.python_version()}")
    print(f"published fingerprint {published['fingerprint']} over {published['files']} files\n")
    steps = []
    if not skip_fetch:
        steps.append(step("fetch and verify every SHA-256", ["datasets.py", "fetch"]))
    if all(s["ok"] for s in steps):
        steps.append(step("replay every rule and write", ["datasets.py", "run", "--write"]))
    if all(s["ok"] for s in steps):
        steps.append(step("check the written result", ["datasets.py", "check"]))
    after = digests()
    got = fingerprint(after)
    different = sorted(name for name in set(after) | set(published["by_file"]) if after.get(name) != published["by_file"].get(name))
    reproduced = all(s["ok"] for s in steps) and got == published["fingerprint"]
    seconds = round(time.time() - started, 1)
    report = {"rasd_reproduction": 1, "reproduced": reproduced, "rasd_version": VERSION, "commit": commit(),
              "platform": f"{platform.system()} {platform.release()} {platform.machine()}", "python": platform.python_version(),
              "published_fingerprint": published["fingerprint"], "obtained_fingerprint": got, "files": len(after),
              "different_files": different[:50],
              "differences": {name: where_they_differ(committed.get(name), (ROOT / name).read_bytes() if (ROOT / name).is_file() else None)
                              for name in different[:5]},
              "seconds": seconds, "within_15_minutes": seconds <= TARGET_SECONDS,
              "steps": steps, **summary_of_results()}
    Path(out).write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"\nobtained fingerprint  {got}")
    print(("REPRODUCED" if reproduced else "DIFFERENT") + f" in {seconds:.0f} s; report {out}")
    for name in different[:10]:
        print(f"  differs: {name}")
        for line in report["differences"].get(name, [])[:8]:
            print(f"    {line}")
    if not reproduced:
        print("Please send the report: the repository's Issues, 'Reproduction report'.")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(f"### RASD public results: {'REPRODUCED' if reproduced else 'DIFFERENT'}\n\n"
                         f"| | |\n|---|---|\n| Platform | {report['platform']}, Python {report['python']} |\n"
                         f"| Commit | `{report['commit'][:12]}` |\n| Published fingerprint | `{published['fingerprint']}` |\n"
                         f"| Obtained fingerprint | `{got}` |\n| Result files | {len(after)} |\n| Time | {seconds:.0f} s |\n"
                         + "".join(f"| {s['step']} | {'ok' if s['ok'] else 'failed'}, {s['seconds']} s |\n" for s in steps))
    return 0 if reproduced else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="reproduction.json")
    ap.add_argument("--skip-fetch", action="store_true")
    ap.add_argument("--expected", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.write:
        EXPECTED.write_text(expected_text(), encoding="utf-8", newline="\n")
        print(f"[+] {EXPECTED.relative_to(ROOT).as_posix()}")
        return 0
    if args.check:
        current = EXPECTED.is_file() and EXPECTED.read_text(encoding="utf-8") == expected_text()
        print("reproduce: the published fingerprint is the committed result files'" if current
              else "  FAIL  datasets/expected.json is out of date: run `rasd reproduce --write`")
        return 0 if current else 1
    if args.expected:
        doc = json.loads(EXPECTED.read_text(encoding="utf-8"))
        print(f"{doc['fingerprint']}  {doc['files']} files")
        return 0
    return reproduce(args.out, args.skip_fetch)


if __name__ == "__main__":
    sys.exit(main())

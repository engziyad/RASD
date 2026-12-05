#!/usr/bin/env python3
"""
modelscore.py - how far RASD's model of a pipeline can be trusted, scored against a live SIEM (item 3.10).

RASD predicts three kinds of things about a SIEM. Each has a live check that already exists, and each check
gives a list of cases where the prediction and the SIEM either agree or do not:

  blind    a route the model calls unseen: its witness events must raise no alert      (liveness.py witnesses)
  seen     a detection the model says fires on its malicious event and stays quiet on its benign twin
                                                                                      (liveness.py check)
  logic    the engine's verdict on an event against the SIEM's own verdict on the same event
                                                                                      (livediff.py run)

This reads the three reports and gives, per kind, the cases, the agreements and a 95% lower bound on the
agreement rate (Wilson), then one score for the model: the lowest of the three bounds. A model that was
checked on six cases cannot claim more than the six allow, so the score says how much was checked as well as
how often it was right.

  python3 tools/modelscore.py --witnesses w.json --liveness l.json --livediff d.json [--out score.json]
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path


def wilson_lower(ok: int, n: int, z: float = 1.96) -> float:
    if n == 0:
        return 0.0
    p = ok / n
    d = 1 + z * z / n
    centre = p + z * z / (2 * n)
    spread = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (centre - spread) / d)


def load(path: str | None) -> dict | None:
    return json.loads(Path(path).read_text(encoding="utf-8")) if path else None


def kinds(witnesses: dict | None, liveness: dict | None, livediff: dict | None) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if witnesses:
        rows = witnesses["witnesses"]
        out["blind"] = {"claim": "a route the model calls unseen raises no alert", "cases": len(rows),
                        "agree": sum(r["state"] == "confirmed unseen" for r in rows),
                        "unit": "witnesses (each a group of events)"}
    if liveness:
        rows = liveness["detections"]
        fires = sum("fires on witness" in str(r["checks"].get("replay", "")) and "DEAD" not in str(r["checks"].get("replay", "")) for r in rows)
        quiet = sum("quiet on benign" in str(r["checks"].get("replay", "")) for r in rows)
        # two predictions per detection: it fires on its malicious event, and stays quiet on its benign one
        out["seen"] = {"claim": "a detection fires on its malicious witness and is quiet on its benign twin",
                       "cases": 2 * len(rows), "agree": fires + quiet, "unit": "predictions (2 per detection)"}
    if livediff:
        t = livediff["totals"]
        out["logic"] = {"claim": "the engine's verdict on an event equals the SIEM's", "cases": t["compared"],
                        "agree": t["compared"] - t["divergent"], "unit": "event verdicts"}
    for k in out.values():
        k["rate"] = round(k["agree"] / k["cases"], 4) if k["cases"] else None
        k["lower95"] = round(wilson_lower(k["agree"], k["cases"]), 4)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--witnesses")
    ap.add_argument("--liveness")
    ap.add_argument("--livediff")
    ap.add_argument("--out")
    args = ap.parse_args()
    k = kinds(load(args.witnesses), load(args.liveness), load(args.livediff))
    if not k:
        print("no report given")
        return 2
    score = min(v["lower95"] for v in k.values())
    weakest = min(k, key=lambda n: k[n]["lower95"])
    report = {"kinds": k, "score": score, "weakest": weakest,
              "reading": "the lowest 95% lower bound of the three kinds: how much of the model is shown to hold, not how often it was right"}
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    for name, v in k.items():
        print(f"{name:<6} {v['agree']:>6}/{v['cases']:<6} agree {v['rate']:.1%}  95% lower bound {v['lower95']:.1%}  ({v['unit']})")
    print(f"model score {score:.1%} (held back by '{weakest}': the fewer the cases, the lower the bound)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

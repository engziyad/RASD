#!/usr/bin/env python3
"""Judge a run of k8s_secret_read on a kind cluster: replay the API server's audit log through every rule and hold the
result against what the run did.

The run's namespace is rasd-<marker hex>. The cluster admin's get of the run's Secret and the service account's list of
the namespace's Secrets must each fire T1552.007_kubernetes_secret_read; the RequestReceived records of the same reads,
the namespace controller's reads during the deletion and every other record of the namespace must stay quiet. The
verdict is printed and written as JSON; the exit code is 0 only when every check holds.

  python3 red/linux/k8s_secret_read/kind/judge.py --results RESULTS_DIR --audit AUDIT.jsonl --out judge.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools"))

from common import load_detections  # noqa: E402
from replay import replay  # noqa: E402

RULE = "T1552.007_kubernetes_secret_read"


def marker_of(results: Path) -> str:
    for path in sorted(results.rglob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        for entry in doc if isinstance(doc, list) else [doc]:
            found = entry.get("marker") if isinstance(entry, dict) else None
            if isinstance(found, str) and found.startswith("rasd_"):
                return found
    raise SystemExit(f"no run marker in the results under {results}")


def key(ev: dict) -> tuple:
    ref = ev.get("objectRef") or {}
    return (ev.get("verb"), ref.get("resource"), (ev.get("user") or {}).get("username"), ev.get("stage"))


def judge(events: list[dict], marker: str) -> dict:
    ns = "rasd-" + marker.removeprefix("rasd_")
    mine = [e for e in events if (e.get("objectRef") or {}).get("namespace") == ns
            or (e.get("objectRef") or {}).get("name") == ns]
    alerts, stats = replay(mine, load_detections(), {})
    fired = [a for a in alerts if a["rule"] == RULE]
    others = sorted({a["rule"] for a in alerts if a["rule"] != RULE})
    sa = f"system:serviceaccount:{ns}:{ns}"
    want = {
        "admin_get": lambda e: e.get("verb") == "get" and (e.get("user") or {}).get("username") != sa,
        "service_account_list": lambda e: e.get("verb") == "list" and (e.get("user") or {}).get("username") == sa,
    }
    served = [e for e in mine if (e.get("objectRef") or {}).get("resource") == "secrets"
              and e.get("verb") in ("get", "list", "watch") and e.get("stage") in ("ResponseComplete", "ResponseStarted")
              and (e.get("responseStatus") or {}).get("status") != "Failure"]
    checks: dict[str, dict[str, Any]] = {}
    for name, test in want.items():
        expected = [e for e in served if test(e)]
        hit = [a for a in fired if test(a["_event"])]
        checks[name] = {"records": len(expected), "fired": len(hit), "ok": bool(expected) and len(hit) == len(expected)}
    quiet = [a for a in fired if not any(t(a["_event"]) for t in want.values())]
    checks["nothing_else_fired"] = {"alerts": [list(key(a["_event"])) for a in quiet] + others,
                                    "ok": not quiet and not others}
    controller = [e for e in mine if (e.get("user") or {}).get("username", "").startswith("system:serviceaccount:kube-system:")
                  and (e.get("objectRef") or {}).get("resource") == "secrets"]
    return {"marker": marker, "namespace": ns, "records": len(events), "records_of_the_run": len(mine),
            "routed": stats["routed"], "secret_reads_served": len(served), "controller_secret_records": len(controller),
            "alerts": [{"time": str(a["time"]), "rule": a["rule"], "record": list(key(a["_event"]))} for a in alerts],
            "checks": checks, "verdict": "PASS" if all(c["ok"] for c in checks.values()) else "FAIL"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", required=True, help="the runner's results folder (holds the run marker)")
    ap.add_argument("--audit", required=True, help="the API server's audit log, one JSON record per line")
    ap.add_argument("--out", help="write the verdict as JSON")
    args = ap.parse_args()
    events = []
    for line in Path(args.audit).read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                events.append(json.loads(line))
            except ValueError:
                continue
    verdict = judge(events, marker_of(Path(args.results)))
    text = json.dumps(verdict, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8", newline="\n")
    print(text)
    return 0 if verdict["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

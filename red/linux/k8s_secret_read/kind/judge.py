#!/usr/bin/env python3
"""Judge the Kubernetes offensive tests run on a kind cluster: replay the API server's whole audit log through every
rule and hold the result against what each run did.

Each run works in its own namespace, rasd-<marker hex> (and, for k8s_cluster_admin_binding, a ClusterRole and a
ClusterRoleBinding of the same name and a ClusterRoleBinding named system:controller:rasd-<marker hex>). For each run
the records it was meant to raise must each fire its rule exactly once, and every other
record of the run must stay quiet:

  k8s_secret_read            the admin's get of the run's Secret and the service account's list fire
                             T1552.007_kubernetes_secret_read; RequestReceived records and the namespace controller's
                             reads during the deletion stay quiet
  k8s_pod_exec               the admin's exec over WebSocket (get) and over SPDY (create), the service account's exec
                             and the debug container fire T1609_kubernetes_pod_exec once each (ResponseStarted for a
                             stream); the refused exec (403) and the stream's other stages stay quiet
  k8s_cluster_admin_binding  the ClusterRoleBinding and the RoleBinding of cluster-admin and the near-admin ClusterRole
                             bound as system:controller:<namespace> fire T1098.006_kubernetes_cluster_admin_binding;
                             the edit binding and the refused one stay quiet

Outside the runs, the cluster's own traffic must stay quiet but for what is written down here as expected: kubeadm's
binding of cluster-admin to its administrators' group when the cluster is created. The verdict is printed and written
as JSON; the exit code is 0 only when every check holds.

  python3 red/linux/k8s_secret_read/kind/judge.py --results RUN_DIR [RUN_DIR ...] --audit AUDIT.jsonl --out judge.json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools"))

from common import load_detections  # noqa: E402
from replay import replay  # noqa: E402

Event = dict[str, Any]
Test = Callable[[Event], bool]


def ref(ev: Event) -> dict:
    return ev.get("objectRef") or {}


def who(ev: Event) -> str:
    return str((ev.get("user") or {}).get("username") or "")


def failed(ev: Event) -> bool:
    return (ev.get("responseStatus") or {}).get("status") == "Failure"


def role(ev: Event) -> str:
    body = ev.get("requestObject")
    return str(((body or {}).get("roleRef") or {}).get("name") or "") if isinstance(body, dict) else ""


def runs_of(results: list[Path]) -> list[dict[str, str]]:
    """The (test, marker) pairs the runner wrote in the results folders, one per run."""
    runs: dict[str, dict[str, str]] = {}
    for folder in results:
        for path in sorted(folder.rglob("*.json")):
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            for entry in doc if isinstance(doc, list) else [doc]:
                if not isinstance(entry, dict):
                    continue
                marker, test = entry.get("marker"), entry.get("test")
                if isinstance(marker, str) and marker.startswith("rasd_") and isinstance(test, str):
                    runs.setdefault(marker, {"test": test, "marker": marker})
    if not runs:
        raise SystemExit(f"no run marker in the results under {', '.join(map(str, results))}")
    return list(runs.values())


def expectations(test: str, ns: str) -> tuple[str, dict[str, Test]]:
    """The rule a run must raise and, by name, the records that must each fire it."""
    sa = f"system:serviceaccount:{ns}:{ns}"
    if test == "k8s_secret_read":
        def read(e: Event) -> bool:
            return (ref(e).get("resource") == "secrets" and e.get("verb") in ("get", "list", "watch")
                    and e.get("stage") in ("ResponseComplete", "ResponseStarted") and not failed(e))
        return "T1552.007_kubernetes_secret_read", {
            "admin_get": lambda e: read(e) and e.get("verb") == "get" and who(e) != sa,
            "service_account_list": lambda e: read(e) and e.get("verb") == "list" and who(e) == sa,
        }
    if test == "k8s_pod_exec":
        def stream(e: Event, verb: str) -> bool:
            return (ref(e).get("subresource") == "exec" and e.get("verb") == verb
                    and e.get("stage") == "ResponseStarted" and not failed(e))
        return "T1609_kubernetes_pod_exec", {
            "admin_exec_websocket": lambda e: stream(e, "get") and who(e) != sa,
            "admin_exec_spdy": lambda e: stream(e, "create") and who(e) != sa,
            "service_account_exec": lambda e: (stream(e, "get") or stream(e, "create")) and who(e) == sa,
            "debug_container": lambda e: (ref(e).get("subresource") == "ephemeralcontainers"
                                          and e.get("stage") == "ResponseComplete" and not failed(e)),
        }
    if test == "k8s_cluster_admin_binding":
        def bound(e: Event, resource: str) -> bool:
            return (ref(e).get("resource") == resource and e.get("verb") == "create"
                    and e.get("stage") == "ResponseComplete" and role(e) == "cluster-admin" and not failed(e))
        return "T1098.006_kubernetes_cluster_admin_binding", {
            "cluster_role_binding": lambda e: bound(e, "clusterrolebindings"),
            "role_binding": lambda e: bound(e, "rolebindings"),
            "controller_lookalike_binding": lambda e: (ref(e).get("resource") == "clusterrolebindings"
                                                       and e.get("verb") == "create" and e.get("stage") == "ResponseComplete"
                                                       and ref(e).get("name") == f"system:controller:{ns}" and not failed(e)),
        }
    raise SystemExit(f"no expectations written for the test {test}")


def mine(e: Event, ns: str) -> bool:
    """A record of the run: in its namespace, or naming one of its objects (the namespace, its ClusterRoleBinding)."""
    name = str(ref(e).get("name") or "")
    body = e.get("requestObject")
    body_name = str(((body or {}).get("metadata") or {}).get("name") or "") if isinstance(body, dict) else ""
    return (ref(e).get("namespace") == ns or name in (ns, f"system:controller:{ns}") or name.startswith(ns + "-")
            or body_name in (ns, f"system:controller:{ns}"))


EXPECTED_OUTSIDE = {   # the cluster's own records that fire a rule by design, each with its reason
    ("T1098.006_kubernetes_cluster_admin_binding", "kubernetes-super-admin", "kubeadm:cluster-admins"):
        "kubeadm binds cluster-admin to its administrators' group once, when the cluster is created",
}


def judge(events: list[Event], runs: list[dict[str, str]]) -> dict:
    alerts, stats = replay(events, load_detections(), {})
    verdict_runs: list[dict[str, Any]] = []
    claimed: set[int] = set()
    for run in runs:
        ns = "rasd-" + run["marker"].removeprefix("rasd_")
        rule, want = expectations(run["test"], ns)
        records = [e for e in events if mine(e, ns)]
        claimed.update(id(e) for e in records)
        fired = [a for a in alerts if id(a["_event"]) in {id(e) for e in records}]
        checks: dict[str, dict[str, Any]] = {}
        for name, test in want.items():
            expected = [e for e in records if test(e)]
            hit = [a for a in fired if a["rule"] == rule and test(a["_event"])]
            checks[name] = {"records": len(expected), "fired": len(hit), "ok": bool(expected) and len(hit) == len(expected)}
        stray = [a for a in fired if not (a["rule"] == rule and any(t(a["_event"]) for t in want.values()))]
        checks["nothing_else_fired"] = {"alerts": [describe(a) for a in stray], "ok": not stray}
        verdict_runs.append({"test": run["test"], "marker": run["marker"], "namespace": ns, "rule": rule,
                             "records_of_the_run": len(records), "checks": checks,
                             "verdict": "PASS" if all(c["ok"] for c in checks.values()) else "FAIL"})
    outside = [a for a in alerts if id(a["_event"]) not in claimed]
    unexplained = [describe(a) for a in outside
                   if (a["rule"], who(a["_event"]), str(ref(a["_event"]).get("name") or "")) not in EXPECTED_OUTSIDE]
    explained = [describe(a) | {"why": EXPECTED_OUTSIDE[(a["rule"], who(a["_event"]), str(ref(a["_event"]).get("name") or ""))]}
                 for a in outside
                 if (a["rule"], who(a["_event"]), str(ref(a["_event"]).get("name") or "")) in EXPECTED_OUTSIDE]
    quiet = {"expected": explained, "unexplained": unexplained, "ok": not unexplained}
    ok = all(r["verdict"] == "PASS" for r in verdict_runs) and quiet["ok"]
    return {"records": len(events), "routed": stats["routed"], "alerts": len(alerts), "runs": verdict_runs,
            "outside_the_runs": quiet, "verdict": "PASS" if ok else "FAIL"}


def describe(a: dict) -> dict:
    e = a["_event"]
    return {"time": str(a["time"]), "rule": a["rule"], "verb": e.get("verb"), "stage": e.get("stage"),
            "resource": ref(e).get("resource"), "subresource": ref(e).get("subresource"),
            "namespace": ref(e).get("namespace"), "name": ref(e).get("name"), "user": who(e)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", required=True, nargs="+", help="the runner's results folders (each holds a run marker)")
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
    verdict = judge(events, runs_of([Path(p) for p in args.results]))
    text = json.dumps(verdict, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8", newline="\n")
    print(text)
    return 0 if verdict["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

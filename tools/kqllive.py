#!/usr/bin/env python3
"""
kqllive.py - the differential test on a live Kusto engine: the engine's verdict against Log Analytics' own.

livediff.py does this for Splunk. This sends the same corpus (every sample, mutation, fuzzer variant, probe,
the replay day, the public extracts and each rule's certificate witnesses) through the `where` clause of the
generated KQL to a Log Analytics workspace, the store and query engine Microsoft Sentinel runs on, and compares
its verdict on each event with the engine's. Nothing is ingested: each batch travels inside the query as a
`datatable`, so the run costs no ingestion and leaves nothing in the workspace.

Each column the rule reads is filled the way parity.py's model of Sentinel reads it: a string column holds the
value as text and an absent field as "", a column the rule compares with a number holds a number and an absent
or non-numeric value as null. Values travel base64-encoded and are decoded in the query, so no escaping of the
literal can change what Kusto sees. The table and its own filter in front of the `where` clause are not part of
the comparison, as in parity.py and livediff.py.

  run      send the corpus to the workspace and compare; --model asks parity.py's KQL model instead, which
           proves the harness before a workspace is involved
  run --control always|never   replace every where clause with one that keeps every event or none: the
           divergences must then equal the events the engine rejects or accepts
  show     print a saved report

Usage
  export KQL_WORKSPACE=<workspace id (GUID)>
  python3 tools/kqllive.py run --model --out /tmp/kql-model.json
  python3 tools/kqllive.py run --out kqllive.json

The bearer token is read from KQL_TOKEN, or asked of the Azure CLI (`az account get-access-token`).
Standard library plus the repository's own modules.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from convert import convert
from livediff import build_plan
from parity import KQL_TOKEN, KQLParser, _tokens, make_lookup, where_clause

API = "https://api.loganalytics.io/v1/workspaces/{}/query"
BATCH = 40
INDEX_FIELD = "rasd_idx"
WORDS = {"and", "or", "not", "matches", "regex", "isempty", "isnotempty", "contains", "contains_cs", "startswith",
         "startswith_cs", "endswith", "endswith_cs", "in", "has"}
LOOKUP = make_lookup("kql")


def columns(where: str) -> tuple[list[str], set[str]]:
    """The columns a where clause reads, in order, and those it compares with a number."""
    toks = _tokens(KQL_TOKEN, where)
    names: list[str] = []
    numeric: set[str] = set()
    for i, tok in enumerate(toks):
        if re.fullmatch(r"[A-Za-z_][\w.]*", tok) and tok not in WORDS and (i + 1 >= len(toks) or toks[i + 1] != "("):
            if tok not in names:
                names.append(tok)
            if i + 2 < len(toks) and toks[i + 1] == "==" and re.fullmatch(r"-?\d+(\.\d+)?", toks[i + 2]):
                numeric.add(tok)
    return names, numeric


def cell(ev: dict, col: str, numeric: bool) -> str:
    v = LOOKUP(ev, col)
    if v is None:
        text = ""
    else:
        text = str(v)
        if numeric:
            try:
                float(text)
            except ValueError:
                text = ""
    return base64.b64encode(text.encode("utf-8")).decode()


def batch_query(where: str, cols: list[str], numeric: set[str], batch: list[tuple[int, dict]]) -> str:
    raw = [f"c{n}" for n in range(len(cols))]
    schema = ", ".join([f"{INDEX_FIELD}:long"] + [f"{r}:string" for r in raw])
    rows = ", ".join(", ".join([str(i)] + [f'"{cell(ev, c, c in numeric)}"' for c in cols]) for i, ev in batch)
    decode = ", ".join(f"['{c}'] = " + (f"todouble(base64_decode_tostring({r}))" if c in numeric else f"base64_decode_tostring({r})")
                       for c, r in zip(cols, raw, strict=True))
    lines = [f"datatable({schema}) [{rows}]"]
    if cols:
        lines += [f"| extend {decode}", f"| project-away {', '.join(raw)}"]
    return "\n".join(lines + [f"| where {where}", f"| project {INDEX_FIELD}"])


class Workspace:
    def __init__(self, workspace: str):
        self.url = API.format(workspace)
        self.workspace = workspace
        ask = ["az", "account", "get-access-token", "--resource", "https://api.loganalytics.io", "--query", "accessToken", "-o", "tsv"]
        self.token = os.environ.get("KQL_TOKEN") or subprocess.run(
            ask, capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()

    def query(self, kql: str) -> tuple[set[int], list[str]]:
        body = json.dumps({"query": kql}).encode()
        req = urllib.request.Request(self.url, data=body, method="POST",  # noqa: S310
                                     headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310
                    doc = json.loads(r.read())
                break
            except urllib.error.HTTPError as e:
                text = e.read().decode("utf-8", "replace")
                if e.code == 429 and attempt < 3:
                    time.sleep(10 * (attempt + 1))
                    continue
                try:
                    err = json.loads(text).get("error", {})
                    inner = err.get("innererror") or {}
                    while inner.get("innererror"):
                        inner = inner["innererror"]
                    return set(), [f"{e.code} {err.get('code', '')}: {inner.get('message') or err.get('message', text[:300])}"]
                except ValueError:
                    return set(), [f"{e.code}: {text[:300]}"]
        else:
            return set(), ["throttled four times"]
        table = doc["tables"][0]
        at = [c["name"] for c in table["columns"]].index(INDEX_FIELD)
        return {int(row[at]) for row in table["rows"]}, []


def run(args: argparse.Namespace) -> int:
    plan = build_plan(args.filter)
    ws = None if args.model else Workspace(args.workspace or os.environ.get("KQL_WORKSPACE", ""))
    started = time.time()
    h = hashlib.sha256()
    report: dict[str, Any] = {"backend": "rasd-kql-model" if args.model else "log-analytics",
                              "siem": None if ws is None else {"workspace": ws.workspace},
                              "control": args.control, "detections": {}}
    for p in plan:
        where = where_clause(convert(p["rule"], "kql"))
        if args.control:
            where = {"always": "1 == 1", "never": "1 == 0"}[args.control]
        h.update(p["id"].encode() + where.encode())
        cols, numeric = columns(where)
        got: dict[int, bool] = {}
        errors: list[str] = []
        if ws is None:
            node = KQLParser(where, LOOKUP).parse() if not args.control else (lambda ev: args.control == "always")
            got = {i: node(it["event"]) is True for i, it in enumerate(p["items"])}
        else:
            indexed = list(enumerate(p["items"]))
            for start in range(0, len(indexed), args.batch):
                chunk = [(i, it["event"]) for i, it in indexed[start:start + args.batch]]
                hits, errs = ws.query(batch_query(where, cols, numeric, chunk))
                if errs:
                    errors += errs
                    continue
                for i, _ in chunk:
                    got[i] = i in hits
        for it in p["items"]:
            h.update(json.dumps([it["label"], it["event"], it["engine"]], sort_keys=True, default=str).encode())
        divergent = [{"event": p["items"][i]["label"], "engine": p["items"][i]["engine"], "siem": v,
                      "raw": {c: LOOKUP(p["items"][i]["event"], c) for c in cols}}
                     for i, v in sorted(got.items()) if v != p["items"][i]["engine"]]
        report["detections"][p["id"]] = {
            "events": len(p["items"]), "compared": len(got), "engine_matches": sum(1 for it in p["items"] if it["engine"]),
            "siem_matches": sum(got.values()), "divergent": divergent, "errors": errors[:20], "where": where,
            "columns": cols, "numeric": sorted(numeric)}
        print(f"{p['id']:<58} {len(got)}/{len(p['items'])}  divergent {len(divergent)}  errors {len(errors)}", flush=True)
    d = report["detections"].values()
    report["corpus_sha256"] = h.hexdigest()
    report["totals"] = {"events": sum(v["events"] for v in d), "compared": sum(v["compared"] for v in d),
                        "divergent": sum(len(v["divergent"]) for v in d), "errors": sum(len(v["errors"]) for v in d)}
    report["seconds"] = round(time.time() - started, 1)
    Path(args.out).write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    t = report["totals"]
    print(f"{t['compared']} of {t['events']} compared, {t['divergent']} divergent, {t['errors']} errors; report {args.out}")
    return 1 if t["errors"] or (t["divergent"] and not args.control) else 0


def show(args: argparse.Namespace) -> int:
    rep = json.loads(Path(args.report).read_text(encoding="utf-8"))
    print(f"backend {rep['backend']}  corpus {rep['corpus_sha256'][:16]}  control {rep.get('control')}")
    for det, v in rep["detections"].items():
        if args.detection and args.detection not in det:
            continue
        print(f"  {det:<58} {v['compared']}/{v['events']}  divergent {len(v['divergent'])}  errors {len(v['errors'])}")
        for x in v["divergent"][: args.limit]:
            print(f"      {x['event']}: engine={x['engine']} siem={x['siem']}  {json.dumps(x['raw'], default=str)[:200]}")
        for e in v["errors"][:2]:
            print(f"      error: {e[:200]}")
    t = rep["totals"]
    print(f"{t['compared']} of {t['events']} compared, {t['divergent']} divergent, {t['errors']} errors")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--workspace")
    r.add_argument("--filter")
    r.add_argument("--model", action="store_true")
    r.add_argument("--batch", type=int, default=BATCH)
    r.add_argument("--control", choices=("always", "never"))
    r.add_argument("--out", default="kqllive.json")
    r.set_defaults(fn=run)
    s = sub.add_parser("show")
    s.add_argument("report")
    s.add_argument("--limit", type=int, default=5)
    s.add_argument("--detection")
    s.set_defaults(fn=show)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

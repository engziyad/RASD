#!/usr/bin/env python3
"""
elasticlive.py - the differential test on a live Elasticsearch: the engine's verdict against ES|QL's and EQL's own.

livediff.py does this for Splunk and kqllive.py for Kusto. This sends the same corpus (every sample, mutation,
fuzzer variant, probe, the replay day, the public extracts and each rule's certificate witnesses) through the
`where` clause of the generated ES|QL (`rasd convert --backend esql`) on a real Elasticsearch, and compares its
verdict on each event with the engine's.

ES|QL has no inline table, so each detection's events are indexed into a throwaway index and deleted after the
query. Each field the rule reads is mapped the way the generated query reads it: a field the rule compares with a
number as a double (a non-numeric value is left out, as Elasticsearch would reject it), every other field as a
keyword holding the value's text. A rule whose regular expression Lucene cannot express (a word boundary, a
lookaround, an anchor inside the pattern) has no ES|QL query; it is reported as not translatable, not compared.

  run      index the corpus, query, compare; --control always|never replaces every where clause with one that
           keeps every event or none: the divergences must then equal the events the engine rejects or accepts;
           --lang eql sends the generated EQL (`rasd convert --backend eql`) through POST /<index>/_eql/search
           instead of ES|QL through POST /_query (each document then carries a @timestamp, which EQL requires)
  show     print a saved report
  summary  read a folder of reports (<lang>-<schema>.json and its -always and -never controls), hold each run to
           0 divergent and 0 errors with every event compared, and each control to exactly the events the engine
           rejects or accepts; prints one line per run (and a GitHub notice when run in Actions), fails otherwise

Usage
  python3 tools/elasticlive.py run --url http://127.0.0.1:9200 --out elasticlive.json
  python3 tools/elasticlive.py run --lang eql --schema ecs --out eql-ecs.json

ES_USER and ES_PASSWORD are used when set (basic authentication). Standard library plus the repository's modules.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from convert import convert, ecs_columns, eql_where, numeric_fields, referenced_fields
from livediff import build_plan
from parity import make_lookup, where_clause
from sigma_engine import SigmaError

INDEX_FIELD = "rasd_idx"
TIMESTAMP = "2026-12-01T00:00:00Z"                   # one instant for every document: EQL needs the field, not an order
LIMIT = 10000
BULK = 2000
LOOKUP = make_lookup("esql")


class Cluster:
    def __init__(self, url: str):
        self.url = url.rstrip("/")
        user, password = os.environ.get("ES_USER"), os.environ.get("ES_PASSWORD")
        self.headers = {"Content-Type": "application/json"}
        if user and password:
            self.headers["Authorization"] = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def call(self, method: str, path: str, body: Any = None, ndjson: bool = False) -> tuple[int, Any]:
        data = None
        headers = dict(self.headers)
        if ndjson:
            data = body.encode("utf-8")
            headers["Content-Type"] = "application/x-ndjson"
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=300) as r:  # noqa: S310
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(text)
            except ValueError:
                return e.code, {"error": text[:500]}

    def about(self) -> dict:
        _, doc = self.call("GET", "/")
        return {"cluster": doc.get("cluster_name"), "version": (doc.get("version") or {}).get("number"),
                "build": (doc.get("version") or {}).get("build_hash")}


def text_of(v: Any) -> str:
    """A value as an ECS keyword holds it: a whole number with no trailing .0."""
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def doc_of(ev: dict, fields: list[str], numeric: set[str], idx: int,
           columns: dict[str, tuple[str, str]] | None = None) -> dict:
    """One event as the document Elasticsearch indexes. With `columns` (the ECS schema) each rule field is
    written under its ECS column and every value is text, as ECS keywords are."""
    doc: dict[str, Any] = {INDEX_FIELD: idx}
    for f in fields:
        v = LOOKUP(ev, f)
        if v is None:
            continue
        name = columns[f][0] if columns else f
        if columns and columns[f][1] == "ip" and str(v).strip() in ("", "-"):
            continue          # an ip column refuses a value that is no address; an integration leaves the field out
        if columns:
            doc[name] = [text_of(x) for x in v if x is not None] if isinstance(v, list) else text_of(v)
        elif f in numeric:
            try:
                doc[name] = float(str(v))
            except ValueError:
                continue
        elif isinstance(v, list):
            doc[name] = [str(x) for x in v if x is not None]
        else:
            doc[name] = str(v)
    return doc


def error_text(doc: Any) -> str:
    err = doc.get("error") if isinstance(doc, dict) else doc
    if isinstance(err, dict):
        return f"{err.get('type', '')}: {err.get('reason', '')}"[:400]
    return str(err)[:400]


def run_detection(es: Cluster, name: str, where: str, fields: list[str], numeric: set[str],
                  events: list[dict], columns: dict[str, tuple[str, str]] | None = None,
                  lang: str = "esql") -> tuple[dict[int, bool], list[str]]:
    index = "rasd-diff-" + hashlib.sha256(name.encode()).hexdigest()[:12]
    es.call("DELETE", f"/{index}")
    props: dict[str, Any] = {INDEX_FIELD: {"type": "long"}}
    if lang == "eql":
        props["@timestamp"] = {"type": "date"}
        props.setdefault("event.category", {"type": "keyword"})
    for f in fields:
        if columns:
            props[columns[f][0]] = {"type": columns[f][1]}
        else:
            props[f] = {"type": "double"} if f in numeric else {"type": "keyword"}
    status, doc = es.call("PUT", f"/{index}", {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
                                               "mappings": {"dynamic": False, "properties": props}})
    if status >= 300:
        return {}, [f"create index: {error_text(doc)}"]
    errors: list[str] = []
    indexed: set[int] = set()
    for start in range(0, len(events), BULK):
        lines = []
        for i in range(start, min(start + BULK, len(events))):
            lines.append(json.dumps({"index": {"_id": str(i)}}))
            doc = doc_of(events[i], fields, numeric, i, columns)
            if lang == "eql":
                doc["@timestamp"] = TIMESTAMP
            lines.append(json.dumps(doc, ensure_ascii=False))
        status, doc = es.call("POST", f"/{index}/_bulk?refresh=wait_for", "\n".join(lines) + "\n", ndjson=True)
        if status >= 300:
            errors.append(f"bulk: {error_text(doc)}")
            continue
        for item in doc.get("items", []):
            op = item.get("index", {})
            if op.get("status", 500) >= 300:
                errors.append(f"event {op.get('_id')}: {error_text(op)}")
            else:
                indexed.add(int(op["_id"]))
    hits: set[int] = set()
    for lo in range(0, len(events), LIMIT):
        if lang == "eql":
            query = f"any where {INDEX_FIELD} >= {lo} and {INDEX_FIELD} < {lo + LIMIT} and ({where})"
            status, doc = es.call("POST", f"/{index}/_eql/search", {"query": query, "size": LIMIT,
                                                                   "timestamp_field": "@timestamp"})
        else:
            query = (f"FROM {index} | WHERE {INDEX_FIELD} >= {lo} AND {INDEX_FIELD} < {lo + LIMIT} AND ({where}) "
                     f"| KEEP {INDEX_FIELD} | LIMIT {LIMIT}")
            status, doc = es.call("POST", "/_query", {"query": query})
        if status >= 300:
            errors.append(f"query: {error_text(doc)}")
            es.call("DELETE", f"/{index}")
            return {}, errors
        if lang == "eql":
            hits |= {int(e["_id"]) for e in (doc.get("hits") or {}).get("events", [])}
            continue
        at = [c["name"] for c in doc["columns"]].index(INDEX_FIELD)
        hits |= {int(row[at]) for row in doc["values"]}
    es.call("DELETE", f"/{index}")
    return {i: i in hits for i in sorted(indexed)}, errors


def run(args: argparse.Namespace) -> int:
    plan = build_plan(args.filter)
    es = Cluster(args.url)
    started = time.time()
    h = hashlib.sha256()
    backend = args.lang + ("-ecs" if args.schema == "ecs" else "")
    report: dict[str, Any] = {"backend": f"elasticsearch-{args.lang}", "schema": args.schema, "siem": es.about(), "control": args.control,
                              "detections": {}, "not_translatable": {}}
    for p in plan:
        try:
            query = convert(p["rule"], backend)
            where = eql_where(query) if args.lang == "eql" else where_clause(query)
        except SigmaError as e:
            report["not_translatable"][p["id"]] = str(e)
            print(f"{p['id']:<58} not translatable: {e}", flush=True)
            continue
        if args.control:
            where = {"always": "true", "never": "false"}[args.control]
        h.update(p["id"].encode() + where.encode())
        fields = referenced_fields(p["rule"]["detection"])
        numeric = numeric_fields(p["rule"])
        columns = ecs_columns(p["rule"]) if args.schema == "ecs" else None
        got, errors = run_detection(es, p["id"], where, fields, numeric, [it["event"] for it in p["items"]], columns, args.lang)
        for it in p["items"]:
            h.update(json.dumps([it["label"], it["event"], it["engine"]], sort_keys=True, default=str).encode())
        divergent = [{"event": p["items"][i]["label"], "engine": p["items"][i]["engine"], "siem": v,
                      "raw": {f: LOOKUP(p["items"][i]["event"], f) for f in fields}}
                     for i, v in got.items() if v != p["items"][i]["engine"]]
        report["detections"][p["id"]] = {
            "events": len(p["items"]), "compared": len(got), "engine_matches": sum(1 for it in p["items"] if it["engine"]),
            "siem_matches": sum(got.values()), "divergent": divergent, "errors": errors[:20], "where": where,
            "fields": fields, "numeric": sorted(numeric),
            "columns": {f: c for f, (c, _) in columns.items()} if columns else None}
        print(f"{p['id']:<58} {len(got)}/{len(p['items'])}  divergent {len(divergent)}  errors {len(errors)}", flush=True)
    d = report["detections"].values()
    report["corpus_sha256"] = h.hexdigest()
    report["totals"] = {"events": sum(v["events"] for v in d), "compared": sum(v["compared"] for v in d),
                        "divergent": sum(len(v["divergent"]) for v in d), "errors": sum(len(v["errors"]) for v in d),
                        "not_translatable": len(report["not_translatable"])}
    report["seconds"] = round(time.time() - started, 1)
    Path(args.out).write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    t = report["totals"]
    print(f"{t['compared']} of {t['events']} compared, {t['divergent']} divergent, {t['errors']} errors, "
          f"{t['not_translatable']} detections not translatable; report {args.out}")
    return 1 if t["errors"] or (t["divergent"] and not args.control) else 0


def show(args: argparse.Namespace) -> int:
    rep = json.loads(Path(args.report).read_text(encoding="utf-8"))
    siem = rep.get("siem") or {}
    print(f"backend {rep['backend']} ({rep.get('schema', 'native')}) {siem.get('version')}  corpus {rep['corpus_sha256'][:16]}  control {rep.get('control')}")
    for det, v in rep["detections"].items():
        if args.detection and args.detection not in det:
            continue
        print(f"  {det:<58} {v['compared']}/{v['events']}  divergent {len(v['divergent'])}  errors {len(v['errors'])}")
        for x in v["divergent"][: args.limit]:
            print(f"      {x['event']}: engine={x['engine']} siem={x['siem']}  {json.dumps(x['raw'], default=str)[:200]}")
        for e in v["errors"][:2]:
            print(f"      error: {e[:200]}")
    for det, why in rep.get("not_translatable", {}).items():
        print(f"  {det:<58} not translatable: {why}")
    t = rep["totals"]
    print(f"{t['compared']} of {t['events']} compared, {t['divergent']} divergent, {t['errors']} errors, "
          f"{t.get('not_translatable', 0)} not translatable")
    return 0


def summary(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    failed, lines = 0, []
    for path in sorted(folder.glob("*.json")):
        if path.stem.endswith(("-always", "-never")) or path.name == "about.json":
            continue
        rep = json.loads(path.read_text(encoding="utf-8"))
        t, d = rep["totals"], rep["detections"]
        problems = []
        if t["divergent"] or t["errors"] or t["compared"] != t["events"]:
            problems.append(f"{t['divergent']} divergent, {t['errors']} errors, {t['events'] - t['compared']} not compared")
        for control, want in (("always", sum(v["events"] - v["engine_matches"] for v in d.values())),
                              ("never", sum(v["engine_matches"] for v in d.values()))):
            cpath = folder / f"{path.stem}-{control}.json"
            if not cpath.exists():
                problems.append(f"no {control} control")
                continue
            got = json.loads(cpath.read_text(encoding="utf-8"))["totals"]["divergent"]
            if got != want:
                problems.append(f"control {control}: {got} divergent, {want} expected")
        siem = rep.get("siem") or {}
        line = (f"{rep['backend']} {rep['schema']} on Elasticsearch {siem.get('version')} (build {str(siem.get('build'))[:12]}): "
                f"{t['compared']} of {t['events']} verdicts over {len(d)} detections, {t['divergent']} divergent, {t['errors']} errors, "
                f"{t.get('not_translatable', 0)} not translatable; corpus {rep['corpus_sha256'][:16]}; "
                + ("controls exact" if not problems else "; ".join(problems)))
        failed += bool(problems)
        lines.append(line)
        print(line)
        details = [f"{det}: error: {e}" for det, v in d.items() for e in v.get("errors", [])[:1]]
        details += [f"{det}: {x['event']} engine={x['engine']} siem={x['siem']} {json.dumps(x['raw'], default=str, ensure_ascii=True)}"
                    for det, v in d.items() for x in v.get("divergent", [])[:2]]
        for text in details:
            print("   " + text[:600])
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::{'error' if problems else 'notice'} title=Elasticsearch live {rep['backend']} {rep['schema']}::{line}")
            for text in details[:2]:                  # Actions keeps ten annotations of a kind per step: two per run
                print(f"::warning title={rep['backend']} {rep['schema']}::{text[:900]}")
    if not lines:
        print(f"no reports in {folder}")
        return 1
    return 1 if failed else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--url", default=os.environ.get("ES_URL", "http://127.0.0.1:9200"))
    r.add_argument("--filter")
    r.add_argument("--control", choices=("always", "never"))
    r.add_argument("--schema", choices=("native", "ecs"), default="native")
    r.add_argument("--lang", choices=("esql", "eql"), default="esql")
    r.add_argument("--out", default="elasticlive.json")
    r.set_defaults(fn=run)
    m = sub.add_parser("summary")
    m.add_argument("folder")
    m.set_defaults(fn=summary)
    s = sub.add_parser("show")
    s.add_argument("report")
    s.add_argument("--limit", type=int, default=5)
    s.add_argument("--detection")
    s.set_defaults(fn=show)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

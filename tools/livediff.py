#!/usr/bin/env python3
"""
livediff.py - the differential test on a live Splunk: the engine's verdict against Splunk's own.

`rasd parity` proves the generated SPL with RASD's model of Splunk. A model is an opinion about
the SIEM, and a place where Splunk and the model disagree is exactly the place a rule goes blind
without an error. This sends the same corpus parity.py builds (every sample of the log source,
mutations, fuzzer variants, probes with a field removed or emptied, the replay day, the public
extracts, and the shortest event that fires and the nearest one that stays quiet from each rule's
automaton certificate) to a running Splunk, as events, through the `where` clause of the generated query, and
compares Splunk's verdict on each event with the engine's.

  corpus   write the corpus and the engine's verdicts, and print its hash (no SIEM needed)
  run      send the corpus to Splunk and compare; --model sends it to RASD's own SPL model instead,
           which proves the harness before a SIEM is involved
  regex    send every regular expression the generated SPL carries, with the strings the corpus gives it
           and their case, whitespace and Unicode variants, to Splunk's match(), and compare each answer
           with Python's re (the engine's dialect): the regex certificate of this Splunk build
  probe    run the searches of a file (one per line) and print what Splunk answers, to look at how
           Splunk treats a value or a function before deciding what a divergence means
  inspect  send the first events of one detection three ways (as the run does, without the filter,
           one at a time) to see where the two verdicts part
  show     print a saved report
  run --control always|never   replace every where clause with one that keeps every event or none: the
           divergences must then equal the events the engine rejects or accepts, which shows the run
           reads Splunk's answers and does not pass by construction

The event goes in as a JSON line and is read back with `spath`, the way the lab's Splunk reads the
events of a forwarder that has no vendor add-on: a field that is absent from the JSON is absent in
the search, an empty string is whatever Splunk makes of it. The index and source filter in front of
the `where` clause is not part of the comparison, as in parity.py. KQL is not covered: it needs a
Sentinel or Azure Data Explorer workspace.

Usage
  export SPLUNK_PASSWORD=...
  python3 tools/livediff.py corpus --out corpus-summary.json
  python3 tools/livediff.py run --url https://localhost:8089 --out livediff.json
  python3 tools/livediff.py run --model --filter T1003 --out /tmp/model.json

The password is read from the environment only. The management port's certificate is accepted
unverified on the host itself or on a private address and nowhere else. Standard library plus the
repository's own modules.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, load_detections, load_jsonl, selected
from parity import pcre_compile
from convert import MAPPINGS, convert
from parity import REPLAY_CORPUS, compile_query, corpus_for, where_clause
from sigma_engine import SigmaError, matches

INDEX_FIELD = "rasd_idx"
BATCH = 80


def siem_event(ev: dict) -> dict[str, str]:
    names = MAPPINGS["spl"].get("fields") or {}
    out: dict[str, str] = {}
    for key, value in ev.items():
        if isinstance(value, (list, tuple)):
            value = "|".join(str(v) for v in value)
        elif isinstance(value, bool):
            value = str(value).lower()
        out[names.get(key, key)] = "" if value is None else str(value)
    return out


def build_plan(filter_: str | None) -> list[dict]:
    dets = load_detections()
    replay = load_jsonl(REPLAY_CORPUS) if REPLAY_CORPUS.exists() else []
    from datasets import public_events
    public = public_events()
    plan = []
    for det in dets:
        if not selected(det.id, filter_):
            continue
        items, skipped = [], []
        corpus = list(corpus_for(det, dets, replay, public))
        cert = ROOT / "detect" / "certificates" / f"{det.id}.json"
        if cert.exists():
            seen = {json.dumps(ev, sort_keys=True, default=str) for _, ev in corpus}
            for w in json.loads(cert.read_text(encoding="utf-8")).get("witnesses", []):
                if json.dumps(w["event"], sort_keys=True, default=str) not in seen:
                    corpus.append((f"certificate: {w['name']}", w["event"]))
        for label, ev in corpus:
            try:
                items.append({"label": label, "event": ev, "engine": matches(det.rule, ev)})
            except SigmaError as e:
                skipped.append(f"{label}: {e}")
        plan.append({"id": det.id, "rule": det.rule, "where": where_clause(convert(det.rule, "spl")),
                     "items": items, "skipped": skipped})
    return plan


def corpus_hash(plan: list[dict]) -> str:
    h = hashlib.sha256()
    for p in plan:
        h.update(p["id"].encode())
        h.update(p["where"].encode())
        for it in p["items"]:
            h.update(json.dumps([it["label"], it["event"], it["engine"]], sort_keys=True, default=str).encode())
    return h.hexdigest()


def spl_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def batch_search(where: str, batch: list[tuple[int, dict]]) -> str:
    rows = ", ".join(spl_string(json.dumps({**siem_event(ev), INDEX_FIELD: str(i)}, sort_keys=True))
                     for i, ev in batch)
    return (f"| makeresults | eval data=mvappend({rows}) | mvexpand data | eval _raw=data | spath "
            f"| where {where} | table {INDEX_FIELD}")


EXPORT = "/services/search/jobs/export"


def final_rows(raw: bytes) -> bytes:
    """Splunk's export stream without its previews. While a search runs, the stream repeats what it has so far
    as rows marked "preview": true, and ends with the rows marked false: a reader that takes every row counts
    the same result again and again. On the lab's Splunk a search with a join answered 24 preview rows before
    its 3 final ones (2026-12-10)."""
    kept = []
    for line in raw.split(b"\n"):
        if b'"preview"' in line:
            try:
                if json.loads(line).get("preview") is True:
                    continue
            except ValueError:
                pass
        kept.append(line)
    return b"\n".join(kept)


class SplunkRefused(RuntimeError):
    """Splunk refused to run a search. Its export stream answers a refused search with HTTP 200 and an empty body,
    the same answer it gives a search that found nothing: read as "no records", the refusal looks like a silent
    hour. The lab pilot's SIEM went over its licence's daily volume for the fifth time in 30 days on 12 December
    2026 and refused every search from then on, and the pilot recorded 97 empty hours as readings."""


class Splunk:
    def __init__(self, url: str, user: str, password: str):
        host = urllib.parse.urlparse(url).hostname or ""
        self.url = url.rstrip("/")
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        ctx = ssl.create_default_context()
        if host in ("localhost", "127.0.0.1", "::1") or _private(host):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.ctx = ctx

    def call(self, path: str, data: dict | None = None) -> bytes:
        body = None if data is None else urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(self.url + path, data=body, headers={"Authorization": self.auth})  # noqa: S310
        with urllib.request.urlopen(req, context=self.ctx, timeout=300) as r:  # noqa: S310
            raw = r.read()
        if path != EXPORT:
            return raw
        kept = final_rows(raw)
        if data and b'"result"' not in kept:
            why = self.refusal(data)
            if why:
                raise SplunkRefused(why)
        return kept

    def refusal(self, data: dict) -> str | None:
        """Why Splunk refuses this search, or None. An export with no row is run again as a oneshot job, which
        names the reason in a FATAL or ERROR message where the export stream says nothing."""
        probe = {k: v for k, v in data.items() if k in ("search", "earliest_time", "latest_time")}
        probe.update({"exec_mode": "oneshot", "count": "1", "output_mode": "json"})
        req = urllib.request.Request(self.url + "/services/search/jobs", data=urllib.parse.urlencode(probe).encode(),  # noqa: S310
                                     headers={"Authorization": self.auth})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=300) as r:  # noqa: S310
                raw = r.read()
        except urllib.error.HTTPError as e:
            raw = e.read()
        try:
            doc = json.loads(raw or b"{}")
        except ValueError:
            return None
        messages = doc.get("messages") if isinstance(doc, dict) else None
        texts = [str(m.get("text") or "") for m in messages or [] if isinstance(m, dict) and m.get("type") in ("FATAL", "ERROR")]
        return "; ".join(dict.fromkeys(t for t in texts if t)) or None

    def about(self) -> dict:
        info = json.loads(self.call("/services/server/info?output_mode=json"))["entry"][0]["content"]
        return {"version": info.get("version"), "build": info.get("build"), "os": info.get("os_name"),
                "server": info.get("serverName")}

    def search(self, spl: str) -> tuple[set[int], list[str]]:
        raw = self.call("/services/search/jobs/export", {"search": spl, "output_mode": "json",
                                                         "earliest_time": "-5m", "latest_time": "now"})
        hits, problems = set(), []
        for line in raw.decode("utf-8", "replace").splitlines():
            if not line.strip():
                continue
            doc = json.loads(line)
            if "result" in doc and INDEX_FIELD in doc["result"]:
                hits.add(int(doc["result"][INDEX_FIELD]))
            for m in doc.get("messages") or []:
                if m.get("type") in ("FATAL", "ERROR"):
                    problems.append(m.get("text", ""))
        return hits, problems


def _private(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def verdicts_model(p: dict) -> tuple[dict[int, bool], list[str]]:
    q = compile_query(p["rule"], "spl")
    return {i: q(it["event"]) is True for i, it in enumerate(p["items"])}, []


def verdicts_live(p: dict, splunk: Splunk, batch: int) -> tuple[dict[int, bool], list[str]]:
    got: dict[int, bool] = {}
    problems: list[str] = []
    indexed = list(enumerate(p["items"]))
    for start in range(0, len(indexed), batch):
        chunk = [(i, it["event"]) for i, it in indexed[start:start + batch]]
        hits, errs = splunk.search(batch_search(p["where"], chunk))
        if errs:
            problems += errs
            continue
        for i, _ in chunk:
            got[i] = i in hits
    return got, problems


def run(args: argparse.Namespace) -> int:
    plan = build_plan(args.filter)
    splunk = None
    if not args.model:
        password = os.environ.get("SPLUNK_PASSWORD", "")
        if not password:
            print("SPLUNK_PASSWORD is not set", file=sys.stderr)
            return 2
        splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), password)
    started = time.time()
    report: dict[str, Any] = {"backend": "rasd-spl-model" if args.model else "splunk",
                              "siem": None if splunk is None else splunk.about(),
                              "corpus_sha256": corpus_hash(plan), "batch": args.batch, "control": args.control,
                              "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
                              "detections": {}}
    for p in plan:
        if args.control:
            p = {**p, "where": {"always": "1=1", "never": "1=0"}[args.control]}
        got, problems = verdicts_model(p) if splunk is None else verdicts_live(p, splunk, args.batch)
        divergent = [{"event": p["items"][i]["label"], "engine": p["items"][i]["engine"], "siem": v,
                      "raw": p["items"][i]["event"]}
                     for i, v in sorted(got.items()) if v != p["items"][i]["engine"]]
        report["detections"][p["id"]] = {"events": len(p["items"]), "compared": len(got),
                                         "engine_matches": sum(1 for it in p["items"] if it["engine"]),
                                         "siem_matches": sum(1 for v in got.values() if v),
                                         "divergent": divergent, "errors": problems, "skipped": p["skipped"]}
        mark = "ok" if not divergent and not problems and len(got) == len(p["items"]) else "DIFF"
        print(f"{mark:4} {p['id']:<58} {len(got)}/{len(p['items'])} compared, {len(divergent)} divergent"
              + (f", {len(problems)} error(s)" if problems else ""), flush=True)
    d = report["detections"]
    report["totals"] = {"events": sum(v["events"] for v in d.values()),
                        "compared": sum(v["compared"] for v in d.values()),
                        "divergent": sum(len(v["divergent"]) for v in d.values()),
                        "detections_with_errors": sum(1 for v in d.values() if v["errors"])}
    report["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    Path(args.out).write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    t = report["totals"]
    print(f"{t['compared']} of {t['events']} verdicts compared, {t['divergent']} divergent, "
          f"{t['detections_with_errors']} detection(s) with search errors")
    return 1 if t["divergent"] or t["detections_with_errors"] or t["compared"] != t["events"] else 0


def probe(args: argparse.Namespace) -> int:
    password = os.environ.get("SPLUNK_PASSWORD", "")
    if not password:
        print("SPLUNK_PASSWORD is not set", file=sys.stderr)
        return 2
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), password)
    for line in Path(args.file).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        raw = splunk.call("/services/search/jobs/export", {"search": line, "output_mode": "json",
                                                         "earliest_time": "-5m", "latest_time": "now"})
        print(">", line[:160])
        for out in raw.decode("utf-8", "replace").splitlines():
            if out.strip():
                doc = json.loads(out)
                print("  ", json.dumps(doc.get("result", doc.get("messages")), sort_keys=True)[:400])
    return 0


def inspect_cmd(args: argparse.Namespace) -> int:
    password = os.environ.get("SPLUNK_PASSWORD", "")
    if not password:
        print("SPLUNK_PASSWORD is not set", file=sys.stderr)
        return 2
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), password)
    plan = build_plan(args.detection)
    p = plan[0]
    chunk = [(i, it["event"]) for i, it in enumerate(p["items"][: args.count])]
    full = batch_search(p["where"], chunk)
    variants = {
        "as sent": full,
        "no where": full.replace(f"| where {p['where']} | table {INDEX_FIELD}", f"| table {INDEX_FIELD} EventCode Provider_Name"),
        "each alone": None,
    }
    for name, spl in variants.items():
        print(">", name)
        if spl is None:
            for i, ev in chunk:
                hits, errs = splunk.search(batch_search(p["where"], [(i, ev)]))
                print(f"   item {i} engine={p['items'][i]['engine']} splunk={i in hits} {errs[:1]}")
            continue
        raw = splunk.call("/services/search/jobs/export", {"search": spl, "output_mode": "json",
                                                         "earliest_time": "-5m", "latest_time": "now"})
        for out in raw.decode("utf-8", "replace").splitlines():
            if out.strip():
                doc = json.loads(out)
                print("  ", json.dumps(doc.get("result", doc.get("messages")), sort_keys=True)[:300])
    return 0


MATCH_LITERAL = re.compile(r'match\((?:lower\()?(?:coalesce\()?\'[^\']+\'(?:, "")?\)?\)?, ("(?:[^"\\]|\\.)*")\)')
LOOKALIKES = {"i": "\u0131", "I": "\u0130", "k": "\u212a", "s": "\u017f", "a": "\uff41", "e": "\u00e9"}


def unescape_spl(token: str) -> str:
    body, out, i = token[1:-1], [], 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            out.append(body[i + 1])
            i += 2
            continue
        out.append(body[i])
        i += 1
    return "".join(out)


def variants_of(value: str) -> list[str]:
    out = [value, value.upper(), value.lower(), value + "\n", "\n" + value, " " + value, value + " ",
           value + "\u00e9", value + "\r\n"]
    for ch, other in LOOKALIKES.items():
        if ch in value:
            out.append(value.replace(ch, other, 1))
    if value:
        out += [value[:-1], value[1:]]
    return out


def regex_cases(plan: list[dict], per_pattern: int) -> dict[str, dict]:
    cases: dict[str, dict] = {}
    for p in plan:
        values: list[str] = []
        for it in p["items"]:
            for v in siem_event(it["event"]).values():
                if v and len(v) <= 400:
                    values.append(v)
        seen = list(dict.fromkeys(values))
        for tok in MATCH_LITERAL.findall(p["where"]):
            pattern = unescape_spl(tok)
            entry = cases.setdefault(pattern, {"detections": set(), "strings": []})
            entry["detections"].add(p["id"])
            entry["strings"] += seen
    out = {}
    for pattern, entry in cases.items():
        try:
            rx = pcre_compile(pattern)
        except re.error:
            continue
        hits = [v for v in entry["strings"] if rx.search(v)]
        misses = [v for v in entry["strings"] if not rx.search(v)]
        base = list(dict.fromkeys(hits[: per_pattern // 4] + misses[: per_pattern // 4]))
        strings = list(dict.fromkeys(x for v in base for x in variants_of(v)))[:per_pattern * 3]
        out[pattern] = {"detections": sorted(entry["detections"]), "strings": strings, "rx": rx}
    return out


def regex_cmd(args: argparse.Namespace) -> int:
    password = os.environ.get("SPLUNK_PASSWORD", "")
    if not password and not args.model:
        print("SPLUNK_PASSWORD is not set", file=sys.stderr)
        return 2
    splunk = None if args.model else Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), password)
    plan = build_plan(args.filter)
    cases = regex_cases(plan, args.per_pattern)
    results = []
    for pattern, case in cases.items():
        strings, rx = case["strings"], case["rx"]
        divergent: list[dict[str, Any]] = []
        problems: list[str] = []
        compared = 0
        for start in range(0, len(strings), args.batch):
            chunk = list(enumerate(strings[start:start + args.batch], start))
            if splunk is None:
                hits = {i for i, v in chunk if rx.search(v)}
            else:
                rows = ", ".join(spl_string(json.dumps({"v": v, INDEX_FIELD: str(i)}, sort_keys=True)) for i, v in chunk)
                spl = (f"| makeresults | eval data=mvappend({rows}) | mvexpand data | eval _raw=data | spath "
                       f"| where match('v', {spl_string(pattern)}) | table {INDEX_FIELD}")
                hits, errs = splunk.search(spl)
                if errs:
                    problems += errs
                    continue
            compared += len(chunk)
            for i, v in chunk:
                want = rx.search(v) is not None
                if (i in hits) != want:
                    divergent.append({"string": v, "python": want, "splunk": i in hits})
        results.append({"pattern": pattern, "sha256": hashlib.sha256(pattern.encode()).hexdigest(),
                        "detections": case["detections"], "strings": len(strings), "compared": compared,
                        "divergent": divergent, "errors": problems})
        mark = "ok" if not divergent and not problems and compared == len(strings) else "DIFF"
        print(f"{mark:4} {len(strings):5} strings {len(divergent):4} divergent  {pattern[:70]}", flush=True)
    report = {"backend": "python-re" if args.model else "splunk", "siem": None if splunk is None else splunk.about(),
              "patterns": len(results), "strings": sum(r["strings"] for r in results),
              "compared": sum(r["compared"] for r in results),
              "divergent": sum(len(r["divergent"]) for r in results),
              "errors": sum(len(r["errors"]) for r in results),
              "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": results}
    Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"{report['patterns']} patterns, {report['compared']} of {report['strings']} strings compared, "
          f"{report['divergent']} divergent, {report['errors']} search error(s)")
    return 1 if report["divergent"] or report["errors"] or report["compared"] != report["strings"] else 0


def corpus_cmd(args: argparse.Namespace) -> int:
    plan = build_plan(args.filter)
    summary: dict[str, Any] = {"corpus_sha256": corpus_hash(plan),
               "detections": {p["id"]: {"events": len(p["items"]),
                                        "engine_matches": sum(1 for it in p["items"] if it["engine"])}
                              for p in plan}}
    summary["events"] = sum(v["events"] for v in summary["detections"].values())
    Path(args.out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{summary['events']} events across {len(plan)} detections, corpus {summary['corpus_sha256'][:16]}")
    return 0


def category(text: str) -> str:
    if any(ord(c) > 127 for c in text):
        return "non-ASCII character"
    if "\n" in text or "\r" in text:
        return "line break"
    return "ASCII, no line break"


def show_regex(rep: dict, limit: int) -> int:
    siem = rep.get("siem") or {}
    print(f"regex certificate, backend {rep['backend']} {siem.get('version', '')} build {siem.get('build', '')}: "
          f"{rep['patterns']} patterns, {rep['compared']} of {rep['strings']} strings, "
          f"{rep['divergent']} divergent, {rep['errors']} errors")
    groups: dict[tuple[str, str], list[tuple[str, dict]]] = {}
    for r in rep["results"]:
        for d in r["divergent"]:
            side = "Python matches, Splunk does not" if d["python"] else "Splunk matches, Python does not"
            groups.setdefault((side, category(d["string"])), []).append((r["pattern"], d))
    for (side, cat), rows in sorted(groups.items()):
        print(f"  {len(rows):4}  {side}  [{cat}]")
        for pattern, d in rows[:limit]:
            print(f"        {pattern[:48]!r} <- {d['string'][:70]!r}")
    return 0


def show(args: argparse.Namespace) -> int:
    rep = json.loads(Path(args.report).read_text(encoding="utf-8"))
    if "results" in rep:
        return show_regex(rep, args.limit)
    siem = rep.get("siem") or {}
    print(f"backend {rep['backend']} {siem.get('version', '')} build {siem.get('build', '')}  corpus {rep['corpus_sha256'][:16]}")
    for det, v in rep["detections"].items():
        if args.detection and args.detection not in det:
            continue
        missed = sum(1 for d in v["divergent"] if d["engine"] and not d["siem"])
        extra = len(v["divergent"]) - missed
        print(f"  {det:<58} {v['compared']}/{v['events']}  divergent {len(v['divergent'])} "
              f"(engine match, Splunk none {missed}; Splunk match, engine none {extra})  errors {len(v['errors'])}")
        for d in v["divergent"][: args.limit]:
            print(f"      {d['event']}: engine={d['engine']} siem={d['siem']}  {json.dumps(d['raw'])[:200]}")
        for e in v["errors"][:2]:
            print(f"      error: {e[:200]}")
    t = rep["totals"]
    engine = sum(v["engine_matches"] for v in rep["detections"].values())
    siem = sum(v["siem_matches"] for v in rep["detections"].values())
    print(f"{t['compared']} of {t['events']} compared, {t['divergent']} divergent; "
          f"the engine matched {engine} events, {rep['backend']} matched {siem}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("corpus")
    c.add_argument("--filter")
    c.add_argument("--out", default="corpus-summary.json")
    c.set_defaults(fn=corpus_cmd)
    r = sub.add_parser("run")
    r.add_argument("--url", default="https://localhost:8089")
    r.add_argument("--filter")
    r.add_argument("--model", action="store_true")
    r.add_argument("--batch", type=int, default=BATCH)
    r.add_argument("--control", choices=("always", "never"))
    r.add_argument("--out", default="livediff.json")
    r.set_defaults(fn=run)
    rg = sub.add_parser("regex")
    rg.add_argument("--url", default="https://localhost:8089")
    rg.add_argument("--filter")
    rg.add_argument("--model", action="store_true")
    rg.add_argument("--batch", type=int, default=BATCH)
    rg.add_argument("--per-pattern", type=int, default=120)
    rg.add_argument("--out", default="regex-certificate.json")
    rg.set_defaults(fn=regex_cmd)
    ins = sub.add_parser("inspect")
    ins.add_argument("detection")
    ins.add_argument("--count", type=int, default=4)
    ins.add_argument("--url", default="https://localhost:8089")
    ins.set_defaults(fn=inspect_cmd)
    pr = sub.add_parser("probe")
    pr.add_argument("file")
    pr.add_argument("--url", default="https://localhost:8089")
    pr.set_defaults(fn=probe)
    s = sub.add_parser("show")
    s.add_argument("report")
    s.add_argument("--limit", type=int, default=5)
    s.add_argument("--detection")
    s.set_defaults(fn=show)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

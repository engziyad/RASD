#!/usr/bin/env python3
"""
deceive_own.py - RASD-Deceive for decoys of your own: the rule that reads each, its proof, and what your logs say.

`rasd deceive` keeps the library's own decoys in step with their rules. This is the same technique for decoys you
planted yourself, under your own names:

  rasd deceive --mine account:svc_old_backup spn:svc_sql_legacy "file:\\Finance\\Budget\\passwords.xlsx"
  rasd deceive --mine webpath:/internal/config-export --scanner 10.20.0.9
  rasd deceive --mine my-decoys.yml --export my-logs.jsonl --out my-decoys/

A decoy is given as KIND:IDENTITY, or in a YAML file as a list under `decoys:` (each with kind and one of name,
path, node_id, beacon). The kinds are the library's:

  account   an account nobody should use: its name                     (Security 4624, 4625, 4768, 4771, 4776)
  spn       an account with a service principal name nobody requests: its name          (Security 4769)
  file      a file nobody should open: its path from the share root, or a full path     (Security 4663)
  service   a decoy host that runs OpenCanary: its node_id                              (the decoy's own log)
  beacon    a document that fetches a token when opened: the token's URL path           (the web server's log)
  webpath   a web path published only where someone mapping the server looks: the path  (the web server's log)

For each kind it writes one rule: the library's rule for that kind with your identities in the place of the
library's, and nothing else changed. Then it proves the rule on the library's own test events with your identities
written into them: every decoy of yours fires it, every event the library's rule stays quiet on leaves it quiet,
and the KQL and SPL it converts to agree with the engine on all of them.

A web path gets a second rule, the library's shadow for it with the pattern of each of your paths: it reads a
path asked for under another spelling (percent escapes, runs of slashes, self-references, a one-segment detour),
which the server routes as the decoy and the first rule reads as other text. It is held to one request of each
spelling for each path: the shadow fires, the rule does not, and the two never fire together.

  --scanner IP     an address allowed to touch the decoy host or fetch the token (your vulnerability scanner); the
                   library's rule excepts its own lab's scanner, which is not yours, so without this nobody is excepted
  --export FILE    your own logs: whether the kind of record each rule reads is in them at all (a decoy whose log
                   never arrives is dark, and looks exactly like one nobody touched), and every touch they hold
  --proved FILE    the report of `rasd canary verify`: a kind of record the export holds none of counts as arriving
                   where a canary made one
  --out DIR        write each rule as Sigma with its KQL and SPL, and the report
  --json           the whole answer as JSON

What it does not do: plant the decoy, or judge whether it fits its surroundings. A crackable decoy is not offered
here, because its lock on the logon hours is part of the decoy: plant it with deceive/Deploy-RasdDecoys.ps1.
"""
from __future__ import annotations

import copy
import json
import re
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DETECTIONS, DIM, GREEN, RED, RESET, VERSION, YELLOW, load_jsonl, md_text, write_output
from convert import convert, logsource_key
import urlpath
from parity import compile_query
from replay import CANARY, HOST_FIELDS, first, parse_time, route
from sigma_engine import SigmaError, compile_rule, matches

FORMAT = 1
NAMESPACE = uuid.UUID("b4c1c8c2-6c1e-4d0e-8a57-3d7c2c0c9e21")
# kind -> the library's detection, the matcher that holds its identities, the selection that excepts the lab's
# own scanner (not the user's), the key a YAML entry names the identity with, and who a touch is read from
KINDS: dict[str, dict[str, Any]] = {
    "account": {"detection": "T1078.002_honey_account_authentication", "field": "TargetUserName", "key": "name",
                "who": ("IpAddress", "WorkstationName", "Workstation")},
    "spn": {"detection": "T1558.003_honey_spn_ticket_request", "field": "ServiceName", "key": "name", "who": ("IpAddress", "TargetUserName")},
    "file": {"detection": "T1552.001_honey_file_access", "field": "ObjectName|endswith", "key": "path", "who": ("SubjectUserName",)},
    "service": {"detection": "T1046_decoy_service_interaction", "field": "node_id", "key": "node_id", "who": ("src_host",),
                "scanner": ("filter_authorised_scanner", "src_host")},
    "beacon": {"detection": "T1039_decoy_document_beacon", "field": "cs-uri-stem|startswith", "key": "beacon", "who": ("c-ip",),
               "scanner": ("filter_authorised_scanner", "c-ip"), "shadow": "token_path_spelled_another_way"},
    "webpath": {"detection": "T1595.003_decoy_web_path_request", "field": "cs-uri-stem|startswith", "key": "path", "who": ("c-ip",),
                "scanner": ("filter_authorised_scanner", "c-ip"), "shadow": "path_spelled_another_way"},
}
ALIASES = {"document_beacon": "beacon", "web_path": "webpath"}          # the inventory's names for two of the kinds
STATES = {"READY": "armed", "PROVED": "armed", "QUIET": "not shown", "DEGRADED": "degraded", "BLIND": "dark"}


class OwnError(Exception):
    """A decoy or an input that cannot be read as what it was given as."""


# --------------------------------------------------------------------------- #
# What the user gave
# --------------------------------------------------------------------------- #
def clean(kind: str, identity: str) -> str:
    text = str(identity).strip()
    if kind not in KINDS:
        raise OwnError(f"'{kind}' is not a kind of decoy this reads ({', '.join(KINDS)}); a crackable decoy is planted "
                       "with deceive/Deploy-RasdDecoys.ps1")
    if not text or any(ch in text for ch in '\r\n\t*?"'):
        raise OwnError(f"{kind} '{identity}': an identity is one line with no wildcard and no quote")
    if kind == "file":
        unc = re.match(r"^\\\\[^\\]+\\[^\\]+(\\.+)$", text)
        text = unc.group(1) if unc else text            # the server stores \\server\share\a\b as <root>\a\b
        if not (text.startswith("\\") or re.match(r"^[A-Za-z]:\\", text)):
            raise OwnError(f"file '{identity}': give the path from the share root (\\Finance\\file.xlsx), a full path or a UNC path")
    if kind == "beacon" and not text.startswith("/"):
        raise OwnError(f"beacon '{identity}': a token is a URL path that starts with /")
    if kind == "webpath":
        try:
            urlpath.examples(text)
        except ValueError as e:
            raise OwnError(f"webpath '{identity}': {e}") from None
    if kind in ("account", "spn") and ("@" in text or "\\" in text):
        raise OwnError(f"{kind} '{identity}': give the account name alone, without its domain")
    return text


def read_decoys(items: list[str]) -> dict[str, list[str]]:
    """kind -> the user's identities, in the order given."""
    out: dict[str, list[str]] = {}

    def add(kind: str, identity: str) -> None:
        kind = ALIASES.get(kind, kind)
        value = clean(kind, identity)
        if value.lower() in (v.lower() for v in out.setdefault(kind, [])):
            raise OwnError(f"{kind} '{value}' is given twice")
        out[kind].append(value)

    for item in items:
        if Path(item).is_file():
            try:
                doc = yaml.safe_load(Path(item).read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as e:
                raise OwnError(f"{item}: {str(e).splitlines()[0]}") from e
            rows = doc.get("decoys") if isinstance(doc, dict) else doc
            if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
                raise OwnError(f"{item}: decoys are a list under `decoys:`, each with a kind and its identity")
            for n, row in enumerate(rows, 1):
                kind = str(row.get("kind") or "")
                kind = ALIASES.get(kind, kind)
                key = (KINDS.get(kind) or {}).get("key")
                value = row.get(key) if key else None
                if not value:
                    raise OwnError(f"{item}: decoy {n} needs a kind ({', '.join(KINDS)}) and its "
                                   f"{key or 'identity (name, path, node_id or beacon)'}")
                add(kind, str(value))
            continue
        kind, sep, identity = item.partition(":")
        if not sep:
            raise OwnError(f"'{item}': give a decoy as KIND:IDENTITY (account:svc_old_backup), or a YAML file that exists")
        add(kind.strip().lower(), identity)
    if not out:
        raise OwnError("no decoy was given")
    return out


# --------------------------------------------------------------------------- #
# The library's rule, with the user's identities
# --------------------------------------------------------------------------- #
def library(kind: str) -> tuple[dict, dict, list[str]]:
    """The library's rule and contract for a kind, and the identities the rule names today."""
    folder = DETECTIONS / KINDS[kind]["detection"]
    rule = yaml.safe_load((folder / "rule.yml").read_text(encoding="utf-8"))
    contract = yaml.safe_load((folder / "contract.yml").read_text(encoding="utf-8")) or {}
    values = _holder(rule, kind)[KINDS[kind]["field"]]
    names = [str(v) for v in (values if isinstance(values, list) else [values]) if not str(v).endswith("@*")]
    return rule, contract, names


def _holder(rule: dict, kind: str) -> dict:
    field = KINDS[kind]["field"]
    for name, sel in rule["detection"].items():
        if name != "condition" and not name.startswith("filter") and isinstance(sel, dict) and field in sel:
            return sel
    raise OwnError(f"the library's rule for {kind} no longer names its decoys in {field}")


def own_rule(kind: str, identities: list[str], scanners: list[str]) -> dict:
    """The library's rule for this kind, reading the user's decoys instead of the library's."""
    base, _contract, _names = library(kind)
    rule = copy.deepcopy(base)
    values: list[str] = []
    for ident in identities:
        values += [ident, f"{ident}@*"] if kind in ("account", "spn") else [ident]
    _holder(rule, kind)[KINDS[kind]["field"]] = values if len(values) > 1 else values[0]
    spec = KINDS[kind].get("scanner")
    if spec:
        name, field = spec
        if scanners:
            rule["detection"][name] = {field: scanners if len(scanners) > 1 else scanners[0]}
        else:
            del rule["detection"][name]
            cond = str(rule["detection"]["condition"])
            cond = re.sub(rf"\s+and\s+not\s+{re.escape(name)}\b", "", cond)
            if re.search(rf"\b{re.escape(name)}\b", cond):
                raise OwnError(f"the library's rule for {kind} names its scanner exception in a way this cannot take out")
            if not any(k.startswith("filter") for k in rule["detection"]):
                cond = re.sub(r"\s+and\s+not\s+1\s+of\s+filter_\*", "", cond)
            rule["detection"]["condition"] = cond
    rule["id"] = str(uuid.uuid5(NAMESPACE, f"{kind}:{'|'.join(i.lower() for i in identities)}:{'|'.join(scanners)}"))
    rule["related"] = [{"id": base["id"], "type": "derived"}]
    rule["x_rasd_decoys"] = {"kind": kind, "identities": list(identities)}
    for key in ("x_rasd", "date", "modified"):
        rule.pop(key, None)
    return rule


def _swap(value: Any, pairs: list[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        for old, new in pairs:
            value = re.compile(re.escape(old), re.IGNORECASE).sub(new.replace("\\", "\\\\"), value)
        return value
    if isinstance(value, dict):
        return {k: _swap(v, pairs) for k, v in value.items()}
    if isinstance(value, list):
        return [_swap(v, pairs) for v in value]
    return value


def prove(kind: str, rule: dict, identities: list[str], scanners: list[str]) -> dict:
    """The user's rule on the library's own test events, each written with one of the user's identities."""
    base, _contract, names = library(kind)
    folder = DETECTIONS / KINDS[kind]["detection"] / "tests"
    positives, negatives = load_jsonl(folder / "true_positive.jsonl"), load_jsonl(folder / "true_negative.jsonl")
    problems: list[str] = []
    fired: dict[str, int] = dict.fromkeys(identities, 0)
    corpus: list[dict] = []
    lab_scanner = None
    spec = KINDS[kind].get("scanner")
    if spec:
        was = base["detection"][spec[0]][spec[1]]
        lab_scanner = str(was[0] if isinstance(was, list) else was)
    for n, mine in enumerate(identities):
        pairs = [(old, mine) for old in sorted(names, key=len, reverse=True)]
        for ev in positives:
            new = _swap({k: v for k, v in ev.items() if not k.startswith("_")}, pairs)
            corpus.append(new)
            if matches(rule, new):
                fired[mine] += 1
            else:
                problems.append(f"a record of {mine} does not fire the rule ({ev.get('_case')})")
        if n:
            continue                                # the quiet events are the same whichever decoy is written in
        for ev in negatives:
            new = _swap({k: v for k, v in ev.items() if not k.startswith("_")}, pairs)
            if lab_scanner and spec and str(new.get(spec[1])) == lab_scanner:
                if not scanners:
                    continue                        # the lab's own scanner: nobody is excepted in the user's rule
                new[spec[1]] = scanners[0]
            corpus.append(new)
            if matches(rule, new):
                problems.append(f"the rule fires on an event the library's rule stays quiet on ({ev.get('_case')})")
    for mine, count in fired.items():
        if not count:
            problems.append(f"no test event fires the rule for {mine}")
    parity = 0
    try:
        queries = {b: compile_query(rule, b) for b in ("kql", "spl")}
        for ev in corpus:
            parity += 1
            for b, q in queries.items():
                if (q(ev) is True) != matches(rule, ev):
                    problems.append(f"{b.upper()} disagrees with the engine on {json.dumps(ev, ensure_ascii=False)[:160]}")
    except Exception as e:                          # a query that cannot be built is a finding, not a crash
        problems.append(f"queries: {str(e).splitlines()[0]}")
    return {"fired": fired, "events": len(corpus), "quiet": len(corpus) - sum(fired.values()), "parity_events": parity,
            "problems": list(dict.fromkeys(problems))}


def own_shadow(kind: str, rule: dict, identities: list[str]) -> dict | None:
    """For a kind whose library rule has a shadow made from the identity itself: that shadow, made from the user's
    identities and composed with the user's rule, and what one request of each spelling does to both."""
    name = KINDS[kind].get("shadow")
    if not name:
        return None
    import shadow as shadows
    folder = DETECTIONS / KINDS[kind]["detection"]
    listed = (yaml.safe_load((folder / "shadows.yml").read_text(encoding="utf-8")) or {}).get("shadows") or []
    entry = copy.deepcopy(next((sh for sh in listed if sh.get("name") == name), None))
    if entry is None:
        raise OwnError(f"the library's rule for {kind} no longer has the shadow {name}")
    holder = next((sel for sel in entry["detection"].values() if isinstance(sel, dict) and "cs-uri-stem|re" in sel), None)
    if holder is None:
        raise OwnError(f"the library's shadow {name} no longer holds its pattern under cs-uri-stem|re")
    patterns = [urlpath.spelled(i) for i in identities]
    holder["cs-uri-stem|re"] = patterns if len(patterns) > 1 else patterns[0]
    spec = KINDS[kind].get("scanner")
    if spec and spec[0] not in rule["detection"]:           # nobody is excepted in the user's rule, so nobody is in its shadow
        cond = re.sub(rf"\s+and\s+not\s+{re.escape(spec[0])}\b", "", str(entry["detection"]["condition"]))
        if re.search(rf"\b{re.escape(spec[0])}\b", cond):
            raise OwnError(f"the library's shadow {name} names its scanner exception in a way this cannot take out")
        entry["detection"]["condition"] = cond
    entry["id"] = str(uuid.uuid5(NAMESPACE, f"{kind}-shadow:{'|'.join(i.lower() for i in identities)}"))
    entry.pop("date", None)
    composed = shadows.compose(rule, {**entry, "date": "0000-00-00"}, f"your {kind} decoys")
    composed.pop("date", None)
    composed["x_rasd_decoys"] = {"kind": kind, "identities": list(identities)}
    problems: list[str] = []
    read = 0
    left_out = []
    for ident in identities:
        plain = {"cs-uri-stem": ident, "c-ip": "192.0.2.10"}
        if not matches(rule, plain) or matches(composed, plain):
            problems.append(f"{ident} as written should fire the rule and leave its shadow quiet")
        for spelling, raw in urlpath.examples(ident).items():
            ev = {"cs-uri-stem": raw, "c-ip": "192.0.2.10"}
            by_rule, by_shadow = matches(rule, ev), matches(composed, ev)
            if spelling == "deep":
                if not by_rule and not by_shadow:
                    left_out.append(raw)
                continue
            read += 1
            if by_rule and by_shadow:
                problems.append(f"the rule and its shadow both fire on {raw}")
            elif not by_rule and not by_shadow:
                problems.append(f"neither the rule nor its shadow reads {raw}")
    return {"name": name, "rule": composed, "queries": {b: convert(composed, b) for b in ("kql", "spl")}, "spellings_read": read,
            "left_out": left_out, "problems": problems}


# --------------------------------------------------------------------------- #
# The user's logs
# --------------------------------------------------------------------------- #
def reads(rule: dict, events: list[dict]) -> list[dict]:
    """The records of an export a rule reads."""
    source = logsource_key(rule)
    match = compile_rule(rule)
    out = []
    for ev in events:
        if route(ev) != source:
            continue
        try:
            if match(ev):
                out.append(ev)
        except SigmaError:
            continue
    return out


def named(value: str, identities: list[str]) -> str | None:
    """The decoy a record names: the longest identity its field holds, or none of them."""
    value = value.lower()
    return next((i for i in sorted(identities, key=len, reverse=True) if i.lower() in value), None)


def summed(records: list[dict], who: tuple[str, ...]) -> dict[str, Any]:
    """The touches of one decoy as one row: how many, a canary's counted apart, the first, the last and by whom."""
    row: dict[str, Any] = {"touches": 0, "canary": 0, "first": None, "last": None, "by": []}
    for ev in records:
        if any(isinstance(v, str) and CANARY.search(v) for v in ev.values()):
            row["canary"] += 1
            continue
        row["touches"] += 1
        t = parse_time(ev)
        stamp = t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None
        row["first"] = stamp if row["first"] is None or (stamp and stamp < row["first"]) else row["first"]
        row["last"] = stamp if row["last"] is None or (stamp and stamp > row["last"]) else row["last"]
        by = next((str(ev[f]) for f in who if ev.get(f) not in (None, "", "-")), "")
        where = str(first(ev, HOST_FIELDS) or "")
        label = f"{by} (recorded on {where})" if by and where and where != by else by or where
        if label and label not in row["by"] and len(row["by"]) < 5:
            row["by"].append(label)
    return row


def touches_of(rule: dict, identities: list[str], events: list[dict], field: str, who: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    """Every touch of each decoy the export holds: a record the rule reads, given to the decoy its field names."""
    mine: dict[str, list[dict]] = {i: [] for i in identities}
    for ev in reads(rule, events):
        mine[named(str(ev.get(field) or ""), identities) or identities[0]].append(ev)
    return {i: summed(records, who) for i, records in mine.items()}


def in_export(kind: str, rule: dict, identities: list[str], events: list[dict], proofs: list[dict]) -> dict:
    """Whether the export holds the kind of record the rule reads, and every touch of a decoy it holds."""
    import adopt
    import doctor
    _base, contract, _names = library(kind)
    seen = doctor.diagnose(events, [SimpleNamespace(id=f"your {kind} decoys", rule=rule, contract=contract)])[0]
    verdict = seen["verdict"]
    proved = adopt.proof_of(seen, proofs) if verdict == "QUIET" or (verdict == "BLIND" and not seen.get("events")) else []
    if proved:
        verdict = "PROVED"
    touches = touches_of(rule, identities, events, KINDS[kind]["field"].split("|")[0], KINDS[kind]["who"])
    why = "; ".join(seen.get("issues") or [])
    if proved:
        hosts = ", ".join(sorted({str(p.get("host")) for p in proved}))
        why = f"a canary made the record once and it arrived (run {proved[0].get('run')}, {hosts}); the export itself holds none"
    return {"state": STATES[verdict], "doctor": seen["verdict"], "why": why, "records": seen.get("events", 0), "decoys": touches}


# --------------------------------------------------------------------------- #
# One answer
# --------------------------------------------------------------------------- #
def assess(decoys: dict[str, list[str]], *, scanners: list[str] | None = None, events: list[dict] | None = None,
           proofs: list[dict] | None = None) -> dict:
    rows = []
    for kind, identities in decoys.items():
        applies = [s for s in scanners or [] if KINDS[kind].get("scanner")]
        rule = own_rule(kind, identities, applies)
        _base, contract, _names = library(kind)
        row: dict[str, Any] = {"kind": kind, "identities": identities, "library_rule": KINDS[kind]["detection"], "title": rule.get("title"),
                               "rule": rule, "needs": list((contract.get("data_contract") or {}).get("required_events") or []),
                               "scanner_excepted": applies if KINDS[kind].get("scanner") else None,
                               "queries": {b: convert(rule, b) for b in ("kql", "spl")}, **prove(kind, rule, identities, applies)}
        extra = own_shadow(kind, rule, identities)
        if extra:
            row["shadow"] = extra
            row["problems"] = list(dict.fromkeys([*row["problems"], *extra["problems"]]))
        if events is not None:
            row["export"] = in_export(kind, rule, identities, events, proofs or [])
        rows.append(row)
    return {"rasd_deceive_own": FORMAT, "rasd": VERSION, "kinds": rows,
            "limits": ["The rules are proven on the library's test events with your identities written into them, not on records "
                       "your own decoys produced: touch each decoy once and read the export again to see its own record.",
                       "A decoy is armed when the kind of record its rule reads is in the export. Whether the decoy exists, and "
                       "whether it fits its surroundings, is not read here.",
                       "A touch is counted from the export you gave; nothing here says what a SIEM raised."]}


def show(doc: dict) -> None:
    total = sum(len(r["identities"]) for r in doc["kinds"])
    print(f"{BOLD}RASD-Deceive · decoys of your own{RESET}  {total} decoys · {len(doc['kinds'])} rules\n")
    for r in doc["kinds"]:
        ok = not r["problems"]
        print(f"  {GREEN if ok else RED}{'proven' if ok else 'NOT proven'}{RESET}  {r['kind']:<8} {BOLD}{', '.join(r['identities'])}{RESET}")
        print(f"          {DIM}the rule: {r['title']} (the library's {r['library_rule']}, with your identities){RESET}")
        print(f"          {DIM}{sum(r['fired'].values())} test events fire it, every decoy at least once · {r['quiet']} leave it quiet · "
              f"KQL and SPL agree on {r['parity_events']} events{RESET}")
        if r["scanner_excepted"] is not None:
            print(f"          {DIM}excepted: {', '.join(r['scanner_excepted']) or 'nobody (--scanner IP excepts your scanner)'}{RESET}")
        if r.get("shadow"):
            sh = r["shadow"]
            print(f"          {DIM}its shadow ({sh['name']}): {sh['spellings_read']} other spellings of the paths, each read by the rule or by "
                  f"the shadow and never by both" + (f" · left out: {', '.join(sh['left_out'])}" if sh["left_out"] else "") + f"{RESET}")
        for p in r["problems"]:
            print(f"          {RED}✗{RESET} {p}")
        e = r.get("export")
        if e:
            colour = GREEN if e["state"] == "armed" else YELLOW if e["state"] == "not shown" else RED
            print(f"          in your export: {colour}{e['state']}{RESET}" + (f" · {e['why']}" if e["why"] else f" · {e['records']} records of its kind of log"))
            for ident, t in e["decoys"].items():
                if t["touches"] or t["canary"]:
                    print(f"            {RED if t['touches'] else DIM}{ident}: {t['touches']} touch(es){RESET}"
                          + ("" if not t["touches"] else f" at {t['first']}" if t["first"] == t["last"] else f" from {t['first']} to {t['last']}")
                          + (f" by {'; '.join(t['by'])}" if t["by"] else "")
                          + (f" · {t['canary']} by a canary" if t["canary"] else ""))
                else:
                    print(f"            {DIM}{ident}: not touched{RESET}")
            if e["state"] != "armed" and r["needs"]:
                print(f"            {DIM}it needs: {r['needs'][0]}{RESET}")
        print()
    bad = sum(1 for r in doc["kinds"] if r["problems"])
    touched = sum(1 for r in doc["kinds"] for t in (r.get("export") or {}).get("decoys", {}).values() if t["touches"])
    print(f"{BOLD}{len(doc['kinds']) - bad} of {len(doc['kinds'])} rules proven"
          + (f" · {touched} decoy(s) touched in your export" if any("export" in r for r in doc["kinds"]) else "") + f"{RESET}")


def report(doc: dict) -> str:
    lines = ["# Decoys of your own", "",
             "Each rule is the library's rule for that kind of decoy with your identities in the place of the library's, proven on "
             "the library's test events with those identities written in.", "",
             "| Kind | Decoys | Rule | Proof |" + (" In your export |" if any("export" in r for r in doc["kinds"]) else ""),
             "|---|---|---|---|" + ("---|" if any("export" in r for r in doc["kinds"]) else "")]
    for r in doc["kinds"]:
        proof = (f"{sum(r['fired'].values())} test events fire it, {r['quiet']} leave it quiet, KQL and SPL agree on {r['parity_events']}"
                 if not r["problems"] else "NOT proven: " + "; ".join(r["problems"]))
        cell = ""
        if "export" in r:
            e = r["export"]
            touched = [f"{i}: {t['touches']}" for i, t in e["decoys"].items() if t["touches"]]
            cell = f" {e['state']}" + (f"; touched: {', '.join(touched)}" if touched else "; not touched") + " |"
        lines.append(f"| {r['kind']} | {', '.join(f'`{md_text(i)}`' for i in r['identities'])} | {md_text(r['title'])} | {md_text(proof)} |{cell}")
    lines += ["", "## What each needs to be on", ""]
    for r in doc["kinds"]:
        for need in r["needs"]:
            lines.append(f"- **{r['kind']}**: {md_text(need)}")
    lines += ["", "## What this does not say", "", *(f"- {md_text(x)}" for x in doc["limits"]), ""]
    return "\n".join(lines)


def write_files(doc: dict, out: Path) -> list[Path]:
    written = []
    for r in doc["kinds"]:
        if r["problems"]:
            continue
        header = (f"# The library's {r['library_rule']} with your own decoys in the place of the library's, written by\n"
                  "# `rasd deceive --mine`.\n")
        written.append(write_output(out / f"decoys.{r['kind']}.yml", header + yaml.safe_dump(r["rule"], sort_keys=False, allow_unicode=True, width=110)))
        for backend, text in r["queries"].items():
            written.append(write_output(out / f"decoys.{r['kind']}.{backend}", text if text.endswith("\n") else text + "\n"))
        if r.get("shadow"):
            sh = r["shadow"]
            header = (f"# The shadow of the rule beside it (the library's {sh['name']}), with the pattern of each of your own paths,\n"
                      "# written by `rasd deceive --mine`.\n")
            written.append(write_output(out / f"decoys.{r['kind']}.shadow.yml",
                                        header + yaml.safe_dump(sh["rule"], sort_keys=False, allow_unicode=True, width=110)))
            for backend, text in sh["queries"].items():
                written.append(write_output(out / f"decoys.{r['kind']}.shadow.{backend}", text if text.endswith("\n") else text + "\n"))
    written.append(write_output(out / "decoys.md", report(doc)))
    return written


def run(items: list[str], *, scanners: list[str] | None = None, export: list[str] | None = None, profile: str | None = None,
        proved: str | None = None, out: str | None = None, as_json: bool = False) -> int:
    try:
        decoys = read_decoys(items)
        events = None
        proofs: list[dict] = []
        if export:
            import profiles
            for p in export:
                if not Path(p).exists():
                    raise OwnError(f"{p}: no such file")
            events, _used = profiles.apply([e for p in export for e in load_jsonl(Path(p))], profile)
        if proved:
            import adopt
            if not Path(proved).exists():
                raise OwnError(f"{proved}: no such file")
            proofs = adopt.read_proofs(Path(proved))
        doc = assess(decoys, scanners=scanners, events=events, proofs=proofs)
    except OwnError as e:
        print(f"  {RED}✗{RESET} {e}")
        return 2
    if as_json:
        print(json.dumps(doc, indent=2, ensure_ascii=False, default=str))
    else:
        show(doc)
    if out:
        for path in write_files(doc, Path(out)):
            if not as_json:
                print(f"[+] {path}")
    return 1 if any(r["problems"] for r in doc["kinds"]) else 0

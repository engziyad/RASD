#!/usr/bin/env python3
"""
shadow_ops.py - `rasd shadow ops`: run the shadows like a service, not like a file.

`rasd shadow` proves a shadow closes its gap. `rasd shadow ops` answers what an operator asks next:

  lab-plan     the lab run that would show each shadow firing and its rule staying silent, one row per example
  lab-verify   check the results of that run against the plan (a shadow that did not alert, or a rule that did)
  price        the noise of each shadow: hits on a corpus of benign events (every true negative of the library, or
               your own export), per shadow and per thousand events; --public replays every shadow and every
               promoted part over the cached public datasets, read as `rasd datasets run` reads them
  promote      a shadow starts in `observe`; it may be promoted when it has watched enough days under a ceiling
  propose      a candidate shadow for a gap, mined from the gap's own event and checked against the engine; a
               candidate is a draft for a human to review, never a deployed rule. With --pr the shadow (mined,
               or given with --shadow FILE) is put on its own branch, proven there and committed with the pull
               request text; --open pushes the branch and opens the pull request with gh
  closers      for each gap no shadow can close, what does: a normalization the pipeline applies (decimal access
               masks), a floor in the rule priced against the corpus, a cmdlet added to the rule - each tried by the engine -
               or the statement that the event carries nothing to read
  deeper       the shadow of a shadow: the spellings of the spellings; the gap's event is varied the way an
               evader would vary it, and what the rule and its shadows together still miss is listed
  intent       evasion alerts are not equal: one is a hint, three on one host in an hour is a person at work
  economics    each gap against its closing price and its attacker effort: what to close first
  (ledger)     purple/gap_ledger.jsonl: every change of a gap's state, in a hash chain, appended by --write
               and verified by --check; `rasd attest checkpoint --key KEY` signs its head

  --write      write detect/shadows/lifecycle.yml (state, and the digest of the rule each shadow was proven against)
  --check      CI: lifecycle current and honest (a rule edited after the proof is stale), closers hold, no
               shadow fires on the library's benign events, the ledger holds and records every gap's state

Usage
  rasd shadow ops price
  rasd shadow ops price --public
  rasd shadow ops closers
  rasd shadow ops deeper
  rasd shadow ops propose --detection T1059.001 --gap "Base64 text shorter than 16 characters"
  rasd shadow ops intent --events alerts.jsonl
  rasd shadow ops --check
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import attest
import fuzz
import shadow as sh
import urlpath
from common import BOLD, DETECT, DIM, GREEN, RED, RESET, ROOT, YELLOW, load_jsonl, write_output
from sigma_engine import SigmaError, matches

LIFECYCLE = DETECT / "shadows" / "lifecycle.yml"
CLOSERS = DETECT / "shadows" / "closers.yml"
LEDGER = ROOT / "purple" / "gap_ledger.jsonl"
STATES = ("observe", "promoted")
CLOSER_KINDS = ("normalize", "floor", "add_alternative", "no_signal", "covered_by", "hunt")
HUNTS = ROOT / "queries" / "hunts"
OBSERVE_DAYS = 14
MAX_PER_DAY = 1.0


class OpsError(Exception):
    pass


def digest(folder: Path) -> str:
    return attest.rule_digest(folder) or ""


def dets() -> list[dict]:
    out = sh.load()
    for d in out:
        d["usable"] = list(d["doc"].get("shadows") or [])
    return out


def composed(d: dict, s: dict) -> dict:
    return sh.compose(d["rule"], s, d["id"])


def key(d: dict, s: dict) -> str:
    return f"{d['id']}.{s['name']}"


def corpus(extra: list[dict] | None = None) -> list[dict]:
    events = list(extra or [])
    if extra is None:
        for folder in sorted(p for p in sh.DETECTIONS.iterdir() if p.is_dir()):
            events += load_jsonl(folder / "tests" / "true_negative.jsonl")
    return events


def lab_plan(ds: list[dict]) -> list[dict]:
    rows = []
    for d in ds:
        for s in d["usable"]:
            for gap in sh.closed_by(s):
                for i, ev in enumerate(d["gaps"][gap].examples, 1):
                    rows.append({"shadow": key(d, s), "gap": gap, "example": i, "event": ev,
                                 "command": ev.get("CommandLine") or ev.get("command_line"),
                                 "expect": {"shadow_alerts": True, "rule_alerts": False}})
    return rows


def lab_verify(plan: list[dict], results: list[dict]) -> dict:
    by = {(r["shadow"], int(r["example"])): r for r in results}
    rows = []
    for p in plan:
        r = by.get((p["shadow"], p["example"]))
        if r is None:
            rows.append({"shadow": p["shadow"], "example": p["example"], "state": "not run"})
        elif not r.get("shadow_alerted"):
            rows.append({"shadow": p["shadow"], "example": p["example"], "state": "shadow silent in the lab"})
        elif r.get("rule_alerted"):
            rows.append({"shadow": p["shadow"], "example": p["example"], "state": "rule alerted too: not a gap in the lab"})
        else:
            rows.append({"shadow": p["shadow"], "example": p["example"], "state": "verified"})
    return {"rows": rows, "verified": sum(1 for r in rows if r["state"] == "verified"), "planned": len(plan)}


def price(ds: list[dict], events: list[dict]) -> list[dict]:
    rows = []
    for d in ds:
        for s in d["usable"]:
            rule = composed(d, s)
            hits = [ev for ev in events if safe_match(rule, ev)]
            rows.append({"shadow": key(d, s), "events": len(events), "hits": len(hits),
                         "per_thousand": round(1000 * len(hits) / len(events), 3) if events else None,
                         "samples": [h.get("_case") or h.get("CommandLine") for h in hits[:3]]})
    return rows


def price_records(ds: list[dict], stream) -> dict:
    """Every shadow and every promoted part over records that are already normalized and routed: `stream` yields
    (file, route, event). A hit is listed with its file, so it can be read for what it is."""
    from convert import logsource_key
    from replay import CANARY
    from sigma_engine import compile_rule
    readers: dict[str, list[tuple[str, str, Any]]] = defaultdict(list)
    for d in ds:
        for s in d["usable"]:
            rule = composed(d, s)
            readers[logsource_key(rule)].append((key(d, s), "shadow", compile_rule(rule)))
            if sh.promoted_part(s) is not None:
                part = sh.compose_promoted(d["rule"], s, d["id"])
                readers[logsource_key(part)].append((key(d, s), "promoted", compile_rule(part)))
    rows: dict[tuple[str, str], dict[str, Any]] = {
        (k, tier): {"shadow": k, "tier": tier, "read": 0, "hits": 0, "canary_hits": 0, "files": Counter(), "samples": []}
        for src in readers.values() for k, tier, _fn in src}
    files: set[str] = set()
    records = 0
    for file, route, ev in stream:
        files.add(file)
        records += 1
        for k, tier, fn in readers.get(route or "", ()):
            row = rows[(k, tier)]
            row["read"] += 1
            try:
                fired = bool(fn(ev))
            except SigmaError:
                continue
            if not fired:
                continue
            if any(isinstance(v, str) and CANARY.search(v) for v in ev.values()):
                row["canary_hits"] += 1
                continue
            row["hits"] += 1
            row["files"][file] += 1
            if len(row["samples"]) < 3:
                row["samples"].append({"file": file, "record": {f: ev.get(f) for f in ("CommandLine", "Details", "ImagePath",
                                                                                         "TargetObject", "Image") if ev.get(f)}})
    out = sorted(({**r, "files": dict(r["files"])} for r in rows.values()), key=lambda r: (r["shadow"], r["tier"]))
    return {"files": len(files), "records": records, "rows": out}


def public_stream(cache: Path):
    """The cached public datasets as `rasd datasets run` reads them: each record of each file whose SHA-256 matches
    the catalog, normalized by the file's telemetry profile and routed to its log source."""
    import datasets as pub
    import profiles
    from replay import route
    cat = pub.load_catalog()
    for dataset in cat.datasets:
        path = dataset.cached(cache)
        if not path.exists():
            yield dataset.id, None, None
            continue
        prof = profiles.load(dataset.profile)
        for _rec, _sha, raw in pub.records(dataset, cache):
            if raw is not None:
                ev = profiles.normalize(raw, prof)
                yield dataset.id, route(ev), ev


def price_public(ds: list[dict], cache: Path) -> dict:
    missing: list[str] = []

    def present():
        for file, src, ev in public_stream(cache):
            if ev is None:
                missing.append(file)
                continue
            yield file, src, ev
    res = price_records(ds, present())
    res["missing"] = missing
    return res


def safe_match(rule: dict, ev: dict) -> bool:
    try:
        return bool(matches(rule, ev))
    except SigmaError:
        return False


def promote_ready(days_observed: float, hits_per_day: float) -> dict:
    ok = days_observed >= OBSERVE_DAYS and hits_per_day <= MAX_PER_DAY
    why = []
    if days_observed < OBSERVE_DAYS:
        why.append(f"observed {days_observed:g} of {OBSERVE_DAYS} days")
    if hits_per_day > MAX_PER_DAY:
        why.append(f"{hits_per_day:g} alerts a day, ceiling {MAX_PER_DAY:g}")
    return {"promote": ok, "why": why}


def candidate(d: dict, gap: str) -> dict:
    spec_gap = d["gaps"].get(gap)
    if spec_gap is None:
        raise OpsError(f"{d['id']} has no known gap '{gap}'")
    event = spec_gap.examples[0]
    folder = d["folder"] / "tests"
    quiet = load_jsonl(folder / "true_negative.jsonl") + load_jsonl(folder / "true_positive.jsonl")
    best = None
    for field, value in event.items():
        if field.startswith("_") or not isinstance(value, str):
            continue
        seen = " ".join(str(ev.get(field, "")) for ev in quiet).lower()
        for tok in sorted(set(re.findall(r"[A-Za-z0-9_.\-\\/$:]{4,}", value)), key=lambda t: (-len(t), t)):
            if tok.lower() not in seen and (best is None or len(tok) > len(best[1])):
                best = (field, tok)
    if best is None:
        return {"gap": gap, "candidate": None, "why": "no token of the gap's event is absent from the rule's own quiet events"}
    field, tok = best
    shadow = {"name": "candidate_" + re.sub(r"[^a-z0-9]+", "_", gap.lower()).strip("_")[:40],
              "id": str(uuid.uuid5(uuid.NAMESPACE_URL, d["id"] + gap)), "closes": gap, "kind": "evasion",
              "title": f"Evasion - candidate for: {gap}", "description": f"Candidate mined from the gap event of '{gap}'; review before use.",
              "date": "2026-01-01", "level": "medium",
              "detection": {"candidate": {f"{field}|contains": tok}, "condition": "candidate"},
              "falsepositives": ["unreviewed"]}
    rule = sh.compose(d["rule"], shadow, d["id"])
    checks = {
        "fires_on_the_gap_event": safe_match(rule, event),
        "quiet_on_the_rules_events": not any(safe_match(rule, ev) for ev in quiet),
    }
    return {"gap": gap, "candidate": shadow, "field": field, "token": tok, "checks": checks, "accepted": all(checks.values()),
            "note": "a draft for review: the token is copied from the gap's event, so it matches that spelling and little else; widen it by hand, then rasd shadow proves it"}


def shadow_block(entry: dict) -> str:
    """One shadow as the YAML lines that go under `shadows:` (two spaces in, a dash first)."""
    text = yaml.safe_dump([entry], sort_keys=False, allow_unicode=True, width=110)
    return "".join("  " + line if line.strip() else line for line in text.splitlines(keepends=True))


def with_shadow(text: str, entry: dict, gap: str) -> str:
    """shadows.yml with the entry appended to its shadows list and the gap taken off its open list."""
    lines = text.rstrip("\n").split("\n")
    start = next((i for i, x in enumerate(lines) if x.startswith("shadows:")), None)
    if start is None:
        lines += ["shadows:"]
        start = len(lines) - 1
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^[A-Za-z_]+:", lines[i])), len(lines))
    block = shadow_block(entry).rstrip("\n").split("\n")
    lines = lines[:end] + block + lines[end:]
    top = next((i for i, x in enumerate(lines) if x.startswith("open:")), None)
    if top is not None:
        items: list[list[str]] = []
        for x in lines[top + 1:]:
            if x.startswith("  - "):
                items.append([x])
            elif items:
                items[-1].append(x)
        kept = [it for it in items if not re.match(rf"^  - gap:\s*['\"]?{re.escape(gap)}['\"]?\s*$", it[0])]
        lines = lines[:top] + ((["open:"] + [x for it in kept for x in it]) if kept else [])
    return "\n".join(lines).rstrip("\n") + "\n"


def _run(cmd: list[str], cwd: Path) -> tuple[int, str]:
    import subprocess
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", env={**__import__("os").environ, "NO_BANNER": "1"})
    return p.returncode, (p.stdout + p.stderr).strip()


def propose_pr(d: dict, gap: str, shadow: dict | None = None, open_pr: bool = False) -> dict:
    """The shadow for a gap as a reviewable change: a branch in a worktree with the shadow added to the rule's
    shadows.yml, the generated queries and lifecycle written, `rasd shadow --check` run on it, one commit, and the
    pull request text. Nothing leaves the machine unless open_pr is set (then `git push` and `gh pr create`)."""
    import tempfile
    entry = shadow or candidate(d, gap).get("candidate")
    if not entry:
        raise OpsError(f"no shadow to propose for '{gap}': write one and pass it with --shadow")
    entry = {**entry, "closes": entry.get("closes", gap)}
    slug = re.sub(r"[^a-z0-9]+", "-", gap.lower()).strip("-")[:40]
    branch = f"shadow/{d['id'].split('_')[0].lower()}-{slug}"
    work = Path(tempfile.mkdtemp(prefix="rasd-propose-"))
    code, out = _run(["git", "worktree", "add", "-q", "-b", branch, str(work), "HEAD"], ROOT)
    if code != 0:
        raise OpsError(f"git worktree: {out}")
    try:
        path = work / d["folder"].relative_to(ROOT) / "shadows.yml"
        head = (f"# Shadow rules of {d['id']}: one for each known gap of behavior.yml that a second rule can close.\n"
                "# rasd shadow composes the deployed rule as (the widened condition) and not (the rule's own condition).\n"
                "shadows:\n")
        text = path.read_text(encoding="utf-8") if path.exists() else head
        path.write_text(with_shadow(text, entry, gap), encoding="utf-8", newline="\n")
        steps = [["python3", "rasd.py", "shadow", "--write"], ["python3", "tools/shadow_ops.py", "--write"]]
        for cmd in steps:
            code, out = _run(cmd, work)
            if code != 0:
                raise OpsError(f"{' '.join(cmd)} failed in the proposal: {out[-400:]}")
        code, proof = _run(["python3", "rasd.py", "shadow", "--check"], work)
        _c, price = _run(["python3", "tools/shadow_ops.py", "price"], work)
        line = next((x for x in price.splitlines() if entry["name"] in x), "not priced")
        title = f"shadow: close '{gap}' of {d['id']}"
        body = "\n".join([
            f"Closes the known gap **{gap}** of `{d['id']}` with a shadow rule, `{entry['name']}`.", "",
            f"**Why the rule misses it:** {(d['gaps'][gap].reason or '').strip() if gap in d['gaps'] else ''}", "",
            "**What the shadow reads:**", "", "```yaml", shadow_block(entry).rstrip(), "```", "",
            f"**Proof (`rasd shadow --check` on this branch):** {'passed' if code == 0 else 'FAILED'}", "", "```",
            proof.splitlines()[-1] if proof else "", "```", "",
            f"**Noise on the library's benign events (`rasd shadow ops price`):** {line.strip()}", "",
            "**Review before merging:**",
            "- Does the widened condition describe the behaviour, not only the one spelling of the gap's example?",
            "- Would an administrator do this for a normal reason here? The shadow starts in `observe`.",
            "- After merging, run the lab plan for it: `rasd shadow ops lab-plan`."])
        if code != 0:
            raise OpsError(f"the shadow does not hold on the branch:\n{proof[-800:]}")
        _run(["git", "add", "-A"], work)
        code, out = _run(["git", "commit", "-q", "-m", f"Close the known gap '{gap}' of {d['id']} with a shadow rule"], work)
        if code != 0:
            raise OpsError(f"git commit: {out}")
        _c, sha = _run(["git", "rev-parse", "--short", "HEAD"], work)
        result = {"branch": branch, "commit": sha, "title": title, "body": body, "opened": False}
        if open_pr:
            code, out = _run(["git", "push", "-u", "origin", branch], work)
            if code != 0:
                raise OpsError(f"git push: {out}")
            code, out = _run(["gh", "pr", "create", "--title", title, "--body", body, "--head", branch], work)
            if code != 0:
                raise OpsError(f"gh pr create: {out}")
            result.update(opened=True, url=out.splitlines()[-1])
        return result
    finally:
        _run(["git", "worktree", "remove", "--force", str(work)], ROOT)


def decimal_to_hex(ev: dict) -> dict:
    out = dict(ev)
    v = str(out.get("GrantedAccess", ""))
    if v.isdigit():
        out["GrantedAccess"] = hex(int(v))
    return out


def routed_path(ev: dict) -> dict:
    """The record as a web server writes it when its log holds the path it routed (%U in Apache httpd's LogFormat,
    $uri in nginx's log_format) and not the request line as it was sent."""
    out = dict(ev)
    raw = out.get("cs-uri-stem")
    path = urlpath.routed(raw) if isinstance(raw, str) else None
    if path is not None:
        out["cs-uri-stem"] = path
    return out


TRANSFORMS = {"decimal_access_mask": decimal_to_hex, "routed_url_path": routed_path}


def floor_price(d: dict, n: int, events: list[dict]) -> dict:
    text = json.dumps(d["rule"], default=str)
    new = json.loads(re.sub(r"\{16,\}", f"{{{n},}}", text))
    gap_events = [e for g in d["gaps"].values() for e in g.examples if g.name == "Base64 text shorter than 16 characters"]
    return {"floor": n, "fires_on_the_gap": all(safe_match(new, e) for e in gap_events),
            "hits_on_corpus": sum(1 for ev in events if safe_match(new, ev) and not safe_match(d["rule"], ev))}


def add_alternative(rule: dict, anchor: str, new: str) -> dict:
    out = json.loads(json.dumps(rule, default=str))
    for sel in out["detection"].values():
        blocks = sel if isinstance(sel, list) else [sel]
        for block in blocks:
            if not isinstance(block, dict):
                continue
            for v in block.values():
                if isinstance(v, list) and any(anchor.lower() in str(x).lower() for x in v) and new not in v:
                    v.append(new)
    return out


def load_closers() -> list[dict]:
    if not CLOSERS.exists():
        raise OpsError(f"{CLOSERS.relative_to(ROOT)} is missing")
    return (yaml.safe_load(CLOSERS.read_text(encoding="utf-8")) or {}).get("closers") or []


def closer_row(d: dict, c: dict, events: list[dict]) -> dict:
    gap = d["gaps"][c["gap"]]
    row = {"detection": d["id"], "gap": c["gap"], "kind": c["kind"], "proven": False, "detail": ""}
    kind = c["kind"]
    if kind == "normalize":
        fn = TRANSFORMS[c["transform"]]
        fires = [safe_match(d["rule"], fn(e)) for e in gap.examples]
        noise = sum(1 for ev in events if safe_match(d["rule"], fn(ev)) and not safe_match(d["rule"], ev))
        row.update(proven=all(fires) and noise == 0, detail=f"after '{c['transform']}' the rule fires on {sum(fires)} of {len(fires)} gap events; "
                                                             f"{noise} benign event(s) newly fire")
    elif kind == "floor":
        table = [floor_price(d, n, events) for n in c["options"]]
        chosen = next((t for t in table if t["floor"] == c["chosen"]), None)
        row.update(proven=bool(chosen and chosen["fires_on_the_gap"] and chosen["hits_on_corpus"] == 0), table=table,
                   detail="floor " + ", ".join(f"{t['floor']}: {'closes' if t['fires_on_the_gap'] else 'open'}, +{t['hits_on_corpus']} benign hit(s)" for t in table))
    elif kind == "add_alternative":
        new = add_alternative(d["rule"], c["anchor"], c["add"])
        fires = [safe_match(new, e) for e in gap.examples]
        noise = sum(1 for ev in events if safe_match(new, ev) and not safe_match(d["rule"], ev))
        row.update(proven=all(fires) and noise == 0, detail=f"with '{c['add']}' in the rule the gap fires on {sum(fires)} of {len(fires)}; {noise} benign event(s) newly fire")
    elif kind == "covered_by":
        import certify
        from common import load_detections
        other = next((x for x in load_detections() if x.id == c.get("by")), None)
        if other is None:
            row.update(detail=f"no detection named {c.get('by')}")
            return row
        found = certify.VariantCheck(certify.RuleModel(other.rule, other.id), gap).counterexample()
        row.update(proven=found is None, closed=found is None, detail=(
            f"{other.id} fires on every event of the gap, proven by certify" if found is None
            else f"{other.id} misses an event of the gap: {found[1]}"))
    elif kind == "hunt":
        files = [HUNTS / f"{c.get('query')}.{ext}" for ext in ("spl", "kql")]
        missing = [f.name for f in files if not f.is_file()]
        flt = {"title": "hunt filter", "detection": c.get("filter") or {}}
        fires = [safe_match(flt, e) for e in gap.examples]
        row.update(proven=not missing and bool(fires) and all(fires),
                   detail=(f"queries/hunts/{c.get('query')} (SPL and KQL) ranks it by rarity; its filter reads {sum(fires)} of "
                           f"{len(fires)} gap events" + (f"; missing {', '.join(missing)}" if missing else "")))
    else:
        row.update(proven=bool(c.get("reason")) and len(str(c["reason"]).split()) >= 6, detail=str(c.get("reason", "")))
    if kind == "normalize" and c.get("applied"):
        target = ROOT / str(c["applied"]["file"])
        here = target.is_file() and str(c["applied"]["marker"]) in target.read_text(encoding="utf-8")
        row["closed"] = bool(row["proven"] and here)
        row["detail"] += (f"; applied in {c['applied']['file']}" if here else f"; NOT found in {c['applied']['file']}")
        row["proven"] = row["proven"] and here
    return row


def closers(ds: list[dict], events: list[dict]) -> tuple[list[dict], list[str]]:
    errs, rows = [], []
    by_id = {d["id"]: d for d in ds}
    declared = set()
    for c in load_closers():
        d = by_id.get(c.get("detection"))
        if d is None or c.get("gap") not in d["gaps"]:
            errs.append(f"closers.yml: {c.get('detection')} / {c.get('gap')} is not a known gap")
            continue
        if c.get("kind") not in CLOSER_KINDS:
            errs.append(f"closers.yml: {c.get('gap')}: kind must be one of {', '.join(CLOSER_KINDS)}")
            continue
        declared.add((d["id"], c["gap"]))
        row = closer_row(d, c, events)
        rows.append(row)
        if not row["proven"]:
            errs.append(f"closers.yml: {d['id']} / {c['gap']}: the {c['kind']} closer does not hold ({row['detail']})")
    for d in ds:
        for o in d["doc"].get("open") or []:
            if (d["id"], o["gap"]) not in declared:
                errs.append(f"{d['id']}: the open gap '{o['gap']}' has no entry in closers.yml")
    return rows, errs


def spellings(ev: dict) -> list[dict]:
    return [new for _n, _c, new in fuzz.variants(ev)]


def deeper(d: dict) -> list[dict]:
    rows = []
    family = sh.family(d["rule"], d["usable"]) if d["usable"] else d["rule"]
    for s in d["usable"]:
        for gap in sh.closed_by(s):
            for ev in d["gaps"][gap].examples:
                variants = spellings(ev)
                missed = [v for v in variants if not safe_match(family, v)]
                rows.append({"shadow": key(d, s), "gap": gap, "tried": len(variants), "missed": len(missed),
                             "examples": [{k: v for k, v in m.items() if m.get(k) != ev.get(k)} for m in missed[:2]]})
    return rows


def intent(events: list[dict], window_minutes: int = 60, limit: int = 3) -> list[dict]:
    by_host: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    for ev in events:
        stamp = ev.get("_time") or ev.get("time") or ev.get("timestamp")
        if not stamp or not ev.get("shadow"):
            continue
        by_host[str(ev.get("host") or ev.get("Computer") or "unknown")].append((datetime.fromisoformat(str(stamp).replace("Z", "+00:00")), str(ev["shadow"])))
    out = []
    for host, rows in sorted(by_host.items()):
        rows.sort()
        for i, (t0, _s) in enumerate(rows):
            inside = [s for t, s in rows[i:] if t - t0 <= timedelta(minutes=window_minutes)]
            distinct = sorted(set(inside))
            level = "critical" if len(inside) >= limit and len(distinct) >= 2 else "high" if len(inside) >= limit else "medium"
            out.append({"host": host, "from": t0.isoformat(), "alerts": len(inside), "distinct_shadows": distinct, "level": level})
            break
    return out


def economics(ds: list[dict], events: list[dict]) -> list[dict]:
    closer = {(c["detection"], c["gap"]): c for c in load_closers()}
    rows = []
    for d in ds:
        closed = {g: key(d, s) for s in d["usable"] for g in sh.closed_by(s)}
        for name in d["gaps"]:
            if name in closed:
                rule = composed(d, next(s for s in d["usable"] if key(d, s) == closed[name]))
                noise = sum(1 for ev in events if safe_match(rule, ev))
                rows.append({"detection": d["id"], "gap": name, "state": "closed by shadow", "defender_price": noise,
                             "attacker_effort": "documented, free", "act": "done"})
            elif gap_state(d, name, {}).startswith("closed:"):
                rows.append({"detection": d["id"], "gap": name, "state": gap_state(d, name, {}).split(":", 1)[1].replace(":", " "),
                             "defender_price": 0, "attacker_effort": "documented, free", "act": "done"})
            else:
                c = closer.get((d["id"], name), {})
                price_ = 0 if c.get("kind") in ("normalize", "add_alternative") else None
                rows.append({"detection": d["id"], "gap": name, "state": f"open: {c.get('kind', 'unplanned')}", "defender_price": price_,
                             "attacker_effort": "documented, free", "act": "close now" if price_ == 0 else "decide"})
    return sorted(rows, key=lambda r: ({"close now": 0, "decide": 1, "done": 2}[r["act"]], r["detection"], r["gap"]))


def lifecycle_doc(ds: list[dict], old: dict | None = None) -> dict:
    old = old or {}
    shadows = {}
    for d in ds:
        for s in d["usable"]:
            k = key(d, s)
            prev = (old.get("shadows") or {}).get(k, {})
            shadows[k] = {"state": prev.get("state", "observe"), "rule_sha256": digest(d["folder"]),
                          "second_order_missed": sum(r["missed"] for r in deeper(d) if r["shadow"] == k)}
            if prev.get("evidence"):
                shadows[k]["evidence"] = prev["evidence"]
            if prev.get("promoted_part") and sh.promoted_part(s) is not None:
                shadows[k]["promoted_part"] = prev["promoted_part"]
    return {"version": 1, "observe_days": OBSERVE_DAYS, "max_alerts_per_day": MAX_PER_DAY, "shadows": dict(sorted(shadows.items()))}


def lifecycle_text(doc: dict) -> str:
    head = ("# State of every shadow and the digest of the rule it was proven against. `rasd shadow ops --write` refreshes the\n"
            "# digests after `rasd shadow` proves the shadows again; a shadow becomes `promoted` only with an `evidence` path\n"
            "# (the lab run or the observation that supports it). A shadow with a promoted part (`promoted:` in its shadows.yml)\n"
            "# keeps its own state for the rest of what it reads; the part is raised as an alert and names its evidence under\n"
            "# `promoted_part`.\n")
    return head + yaml.safe_dump(doc, sort_keys=False)


def lifecycle_errors(ds: list[dict]) -> list[str]:
    if not LIFECYCLE.exists():
        return [f"{LIFECYCLE.relative_to(ROOT)} is missing: run rasd shadow ops --write"]
    doc = yaml.safe_load(LIFECYCLE.read_text(encoding="utf-8")) or {}
    have = doc.get("shadows") or {}
    errs = []
    want = {key(d, s): d for d in ds for s in d["usable"]}
    for k in sorted(set(want) - set(have)):
        errs.append(f"lifecycle.yml: {k} has no entry: run rasd shadow ops --write")
    for k in sorted(set(have) - set(want)):
        errs.append(f"lifecycle.yml: {k} is not a shadow")
    for k, d in want.items():
        e = have.get(k)
        if not e:
            continue
        if e.get("state") not in STATES:
            errs.append(f"lifecycle.yml: {k}: state must be one of {', '.join(STATES)}")
        if e.get("state") == "promoted" and not (ROOT / str(e.get("evidence") or "/nonexistent")).exists():
            errs.append(f"lifecycle.yml: {k}: promoted needs an evidence path that exists")
        has_part = any(key(d, s) == k and sh.promoted_part(s) is not None for s in d["usable"])
        part = e.get("promoted_part")
        if has_part and not (isinstance(part, dict) and (ROOT / str(part.get("evidence") or "/nonexistent")).exists()):
            errs.append(f"lifecycle.yml: {k}: its promoted part needs promoted_part.evidence, a path that exists")
        if part and not has_part:
            errs.append(f"lifecycle.yml: {k}: promoted_part is listed, and the shadow holds no promoted part")
        now = sum(r["missed"] for r in deeper(d) if r["shadow"] == k)
        if now > int(e.get("second_order_missed", 0)):
            errs.append(f"lifecycle.yml: {k}: {now} spellings of its gap now slip past the rule and its shadows, up from {e.get('second_order_missed', 0)}")
        if e.get("rule_sha256") != digest(d["folder"]):
            errs.append(f"lifecycle.yml: {k}: the rule changed after its shadow was proven against it: run rasd shadow --check, then rasd shadow ops --write")
    return errs


def gap_state(d: dict, gap: str, ds_shadows: dict[str, str]) -> str:
    if gap in ds_shadows:
        return "closed:" + ds_shadows[gap]
    c = next((x for x in load_closers() if x.get("detection") == d["id"] and x.get("gap") == gap), None)
    if c and c.get("kind") == "covered_by":
        return "closed:covered_by:" + str(c.get("by"))
    if c and c.get("kind") == "normalize" and c.get("applied"):
        return "closed:pipeline:" + str(c.get("transform"))
    reason = next((o["reason"] for o in d["doc"].get("open") or [] if o["gap"] == gap), "")
    return "open:" + hashlib.sha256(" ".join(str(reason).split()).encode()).hexdigest()[:12]


def gap_states(ds: list[dict]) -> dict[str, str]:
    out = {}
    for d in ds:
        closed = {g: s["name"] for s in d["usable"] for g in sh.closed_by(s)}
        for gap in d["gaps"]:
            out[f"{d['id']}::{gap}"] = gap_state(d, gap, closed)
    return out


def ledger_errors(ds: list[dict], path: Path = LEDGER) -> list[str]:
    entries = attest.ledger_entries(path)
    errs = [f"gap_ledger: {p}" for p in attest.ledger_verify(entries)]
    latest = attest.ledger_latest(entries)
    for subject, state in gap_states(ds).items():
        e = latest.get(f"gap:{subject}")
        if e is None or e["digest"] != hashlib.sha256(state.encode()).hexdigest():
            errs.append(f"gap_ledger: the ledger does not record the state of {subject}: run rasd shadow ops --write")
    return errs


def ledger_refresh(ds: list[dict], path: Path = LEDGER) -> int:
    latest = attest.ledger_latest(attest.ledger_entries(path))
    added = 0
    for subject, state in gap_states(ds).items():
        h = hashlib.sha256(state.encode()).hexdigest()
        e = latest.get(f"gap:{subject}")
        if e is None or e["digest"] != h:
            attest.ledger_append("gap", subject, h, path)
            added += 1
    return added


def check() -> int:
    print(f"{BOLD}Shadow ops · lifecycle, closers, noise, ledger{RESET}")
    ds = dets()
    events = corpus()
    errs = lifecycle_errors(ds) + ledger_errors(ds)
    try:
        _rows, cerrs = closers(ds, events)
        errs += cerrs
    except OpsError as e:
        errs.append(str(e))
    for p in price(ds, events):
        if p["hits"]:
            errs.append(f"{p['shadow']} fires on {p['hits']} benign event(s) of the library: {p['samples']}")
    for d in ds:
        for r in deeper(d):
            if r["tried"] == 0:
                errs.append(f"{r['shadow']}: no spelling of its gap event could be tried")
    for msg in errs:
        print(f"  {RED}✗{RESET} {msg}")
    if errs:
        return 1
    n = sum(len(d["usable"]) for d in ds)
    print(f"{GREEN}✓{RESET} {n} shadows quiet on {len(events)} benign events, closers hold, lifecycle and ledger current")
    return 0


def write() -> int:
    ds = dets()
    old = yaml.safe_load(LIFECYCLE.read_text(encoding="utf-8")) if LIFECYCLE.exists() else None
    write_output(LIFECYCLE, lifecycle_text(lifecycle_doc(ds, old)))
    added = ledger_refresh(ds)
    print(f"wrote {LIFECYCLE.relative_to(ROOT)}; {added} gap state change(s) recorded in the ledger")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("lab-plan")
    p = sub.add_parser("lab-verify")
    p.add_argument("results")
    p = sub.add_parser("price")
    p.add_argument("--export")
    p.add_argument("--public", action="store_true", help="every shadow and promoted part over the cached public datasets")
    p.add_argument("--cache", help="with --public: the download folder of `rasd datasets fetch` (default datasets/cache)")
    p.add_argument("--json", action="store_true", help="with --public: the result as JSON")
    p = sub.add_parser("promote")
    p.add_argument("--days", type=float, required=True)
    p.add_argument("--per-day", type=float, required=True)
    p = sub.add_parser("propose")
    p.add_argument("--detection", required=True)
    p.add_argument("--gap", required=True)
    p.add_argument("--pr", action="store_true", help="put the shadow on a branch, prove it there and commit it")
    p.add_argument("--shadow", help="a YAML file holding the one shadow to propose, instead of the mined candidate")
    p.add_argument("--open", action="store_true", help="with --pr: push the branch and open the pull request with gh")
    sub.add_parser("closers")
    sub.add_parser("deeper")
    p = sub.add_parser("intent")
    p.add_argument("--events", required=True)
    sub.add_parser("economics")
    args = ap.parse_args()
    try:
        return dispatch(args)
    except OpsError as e:
        print(f"{RED}✗{RESET} {e}")
        return 1


def dispatch(args) -> int:
    if args.check:
        return check()
    if args.write:
        return write()
    ds = dets()
    if args.cmd == "lab-plan":
        print(json.dumps(lab_plan(ds), indent=2))
        return 0
    if args.cmd == "lab-verify":
        res = lab_verify(lab_plan(ds), load_jsonl(Path(args.results)))
        for r in res["rows"]:
            mark = GREEN + "✓" if r["state"] == "verified" else RED + "✗"
            print(f"  {mark}{RESET} {r['shadow']} example {r['example']}: {r['state']}")
        print(f"{res['verified']} of {res['planned']} verified in the lab")
        return 0 if res["verified"] == res["planned"] else 1
    if args.cmd == "price" and args.public:
        import datasets as pub
        res = price_public(ds, Path(args.cache) if args.cache else pub.CACHE)
        if args.json:
            print(json.dumps(res, indent=1, ensure_ascii=False))
            return 0
        for r in res["rows"]:
            where = ", ".join(f"{f} ({n})" for f, n in sorted(r["files"].items()))
            print(f"  {r['hits']:>4} hit(s) in {r['read']:>7} records of its source  {r['shadow']}"
                  + (" · promoted part" if r["tier"] == "promoted" else "")
                  + (f"  {DIM}{where}{RESET}" if where else "")
                  + (f"  {DIM}+{r['canary_hits']} on canary records{RESET}" if r["canary_hits"] else ""))
        print(f"{res['records']:,} records of {res['files']} public files read"
              + (f"; {len(res['missing'])} files not in the cache (rasd datasets fetch)" if res["missing"] else ""))
        return 0
    if args.cmd == "price":
        events = corpus(load_jsonl(Path(args.export)) if args.export else None)
        for r in price(ds, events):
            print(f"  {r['hits']:>4} hit(s) in {r['events']}  {r['shadow']}")
        return 0
    if args.cmd == "promote":
        res = promote_ready(args.days, args.per_day)
        print("promote" if res["promote"] else "keep observing: " + "; ".join(res["why"]))
        return 0 if res["promote"] else 1
    if args.cmd == "propose":
        d = next((x for x in ds if args.detection in x["id"]), None)
        if d is None:
            raise OpsError(f"no detection matches {args.detection}")
        if not args.pr:
            print(yaml.safe_dump(candidate(d, args.gap), sort_keys=False))
            return 0
        given = yaml.safe_load(Path(args.shadow).read_text(encoding="utf-8")) if args.shadow else None
        res = propose_pr(d, args.gap, given, args.open)
        print(f"{GREEN}✓{RESET} branch {res['branch']} at {res['commit']}: the shadow holds there")
        print(res["body"])
        if not res["opened"]:
            print(f"{DIM}to open it: git push -u origin {res['branch']} && gh pr create --head {res['branch']} "
                  f"--title \"{res['title']}\" (or run this again with --open){RESET}")
        else:
            print(res["url"])
        return 0
    if args.cmd == "closers":
        rows, errs = closers(ds, corpus())
        for r in rows:
            mark = GREEN + "✓" if r["proven"] else RED + "✗"
            print(f"  {mark}{RESET} {r['detection']} / {r['gap']}\n      {YELLOW}{r['kind']}{RESET}: {DIM}{r['detail']}{RESET}")
        return 1 if errs else 0
    if args.cmd == "deeper":
        for d in ds:
            for r in deeper(d):
                print(f"  {r['shadow']}: {r['missed']} of {r['tried']} spellings of '{r['gap']}' fire neither the rule nor a shadow")
        return 0
    if args.cmd == "intent":
        for r in intent(load_jsonl(Path(args.events))):
            print(f"  {r['level']:<8} {r['host']}: {r['alerts']} evasion alert(s) from {r['from']}: {', '.join(r['distinct_shadows'])}")
        return 0
    if args.cmd == "economics":
        for r in economics(ds, corpus()):
            print(f"  {r['act']:<9} {r['detection']} / {r['gap']}  {DIM}{r['state']}{RESET}")
        return 0
    return check()


if __name__ == "__main__":
    sys.exit(main())

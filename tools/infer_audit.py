#!/usr/bin/env python3
"""
infer_audit.py - `rasd infer audit`: make an inference something an analyst can act on and an engineer can test.

`rasd infer` reads an alert as a statement about the past. The audit works on its answer:

  selftest     break the sample on purpose under every step an alert saw: remove the events that raised it,
               clear their channel (the clear record in place, everything before it gone), stop the sensor
               around them (its stop and start records in place); infer must report the step unseen, and
               read a clear or a stop as a break in the record
  confidence   an ordinal weight for every implied step from the kind of proof under it (an alert, a break
               in the record, a replayed witness with the shadow firing, a dark sensor, nothing known); the
               weights are in purple/inference/confidence.yml and are a ranking, not a probability
  forward      the other direction: the steps the route puts after an alert and whether each would be seen
  requests     what to pull, from where, for which hours, for every step not seen, written as a request an
               analyst can send
  skew         clocks differ between hosts: estimate each host's offset from paired records, and decide whether
               one alert came before another by more than the uncertainty
  attested     for every step not seen, whether RASD-Silence attests the sensor alive on that host: an unseen
               step behind a live sensor is a gap, behind an unattested one it may be no record at all
  fuse         alerts that belong to one intrusion, joined by the host they share and by the route
  benign       for each alert the benign explanations to rule out, from the rule's own known false positives
               and its nearest benign twin
  confidence --feedback FILE  what analysts said about each alert (true, benign, false) as a precision per rule, applied to the weights
  calibrate --steps FILE  the analyst's verdict on each step (confirmed, denied): how often each kind of proof was right,
               the model's accuracy and Brier score, and weights moved toward what the verdicts support (--out)
  export       the inference as an ATT&CK Navigator layer and as a STIX 2.1 bundle

  --check      CI: the weights are complete, the selftest passes, every alert of the sample fuses, both exports are valid

Usage
  rasd infer audit selftest
  rasd infer audit confidence
  rasd infer audit requests
  rasd infer audit export --navigator layer.json --stix bundle.json
  rasd infer audit skew --pairs pairs.csv
  rasd infer audit --check
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import attest
import blindpath
import infer
import silence
from common import ATTACK_VERSION, BOLD, DIM, GREEN, PURPLE, RED, RESET, ROOT, VERSION, YELLOW, load_jsonl, write_output
from replay import HOST_FIELDS, first, load_assets
from sigma_engine import SigmaError, compile_rule

CONFIDENCE = PURPLE / "inference" / "confidence.yml"
FEEDBACK = PURPLE / "inference" / "feedback.jsonl"
PROOFS = ("alert", "break", "way_with_shadow_hit", "dark", "way", "no_way_known", "unwatched")
STAMP = infer.STAMP
NS = uuid.UUID("5f0c1c3e-9b0f-4a43-8a53-0a1f2b3c4d5e")


class PlusError(Exception):
    pass


def label(path: Path) -> str:
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)


def load_weights(path: Path = CONFIDENCE) -> dict:
    if not path.exists():
        raise PlusError(f"{label(path)} is missing")
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    w = doc.get("weights") or {}
    missing = [p for p in PROOFS if p not in w]
    if missing:
        raise PlusError(f"{label(path)}: no weight for {', '.join(missing)}")
    for k, v in w.items():
        if not isinstance(v, (int, float)) or not 0 <= v <= 1:
            raise PlusError(f"{label(path)}: weight {k} must be a number from 0 to 1")
    return {"weights": {k: float(v) for k, v in w.items()}, "half_life_hours": float(doc.get("half_life_hours", 24))}


class World:
    def __init__(self, events: list[dict], quiet: dict, res: dict, inferred: dict, assets: dict | None = None):
        self.events, self.quiet, self.res, self.inferred, self.assets = events, quiet, res, inferred, assets or {}

    @classmethod
    def build(cls, events: list[dict], assets: dict | None = None) -> World:
        quiet = silence.assess(events, assets=assets or {})
        res = blindpath.assess(quiet, assets=assets or {})
        return cls(events, quiet, res, infer.assess(events, quiet, res), assets)


def sample_world() -> World:
    assets = load_assets(str(silence.SAMPLE_ASSETS)) if silence.SAMPLE_ASSETS.exists() else {}
    return World.build(load_jsonl(silence.SAMPLE_EXPORT), assets)


def proof_of(step: dict, place: dict | None = None) -> str:
    if step["seen"]:
        return "alert"
    places = step.get("on") or []
    if any(p["breaks"] for p in places):
        return "break"
    ways = [w for p in places for w in p["ways"]]
    if any(w["shadow"] and w["shadow"]["hits"] for w in ways):
        return "way_with_shadow_hit"
    if any(p["dark"] for p in places):
        return "dark"
    if ways:
        return "way"
    if places and all(p["verdict"] == "unwatched" for p in places):
        return "unwatched"
    return "no_way_known"


def feedback_precision(rows: list[dict]) -> dict[str, float]:
    tally: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in rows:
        v = str(r.get("verdict", "")).lower()
        if v in ("tp", "true", "true_positive"):
            tally[r["rule"]][0] += 1
        elif v in ("fp", "benign", "bp", "false_positive"):
            tally[r["rule"]][1] += 1
    return {rule: (t + 1) / (t + f + 2) for rule, (t, f) in tally.items()}


def confidence(world: World, model: dict | None = None, feedback: list[dict] | None = None) -> list[dict]:
    model = model or load_weights()
    precision = feedback_precision(feedback or [])
    out = []
    for a in world.inferred["alerts"]:
        t0 = datetime.strptime(a["time"], STAMP)
        for s in a["before"]:
            proof = proof_of(s)
            w = model["weights"][proof]
            if s["seen"]:
                gaps = [datetime.strptime(x["time"], STAMP) for x in s.get("by", [])]
                age = min((t0 - g).total_seconds() / 3600 for g in gaps) if gaps else 0
                w *= 0.5 ** (max(age, 0) / model["half_life_hours"])
                by_rules = [x["rule"] for x in s.get("by", [])]
                if by_rules:
                    w *= min(precision.get(r, 1.0) for r in by_rules)
            w *= precision.get(a["rule"], 1.0)
            out.append({"alert": a["rule"], "host": a["host"], "time": a["time"], "leg": s["leg"], "step": s["title"],
                        "proof": proof, "weight": round(w, 3)})
    return sorted(out, key=lambda r: (-r["weight"], r["alert"], r["leg"]))


PRIOR_CASES = 10      # the existing weight counts as this many verdicts, so a few answers cannot overturn it


def calibrate(world: World, steps: list[dict], model: dict | None = None, prior: int = PRIOR_CASES) -> dict:
    """What analysts said about each inferred step, against what the model weighted it.
    A row of `steps`: alert (rule), host, time, leg, verdict (confirmed | denied)."""
    model = model or load_weights()
    said = {(r["alert"], r["host"], r["time"], str(r["leg"])): str(r.get("verdict", "")).lower() for r in steps}
    by_proof: dict[str, dict] = {}
    for c in confidence(world, model=model):
        v = said.get((c["alert"], c["host"], c["time"], str(c["leg"])))
        if v not in ("confirmed", "denied"):
            continue
        t = by_proof.setdefault(c["proof"], {"n": 0, "confirmed": 0, "weights": [], "outcomes": []})
        t["n"] += 1
        t["confirmed"] += v == "confirmed"
        t["weights"].append(c["weight"])
        t["outcomes"].append(1 if v == "confirmed" else 0)
    rows, calibrated = {}, dict(model["weights"])
    flat_w, flat_y = [], []
    for proof, t in sorted(by_proof.items()):
        w0 = model["weights"][proof]
        new = (t["confirmed"] + w0 * prior) / (t["n"] + prior)
        calibrated[proof] = round(new, 3)
        flat_w += t["weights"]
        flat_y += t["outcomes"]
        rows[proof] = {"steps": t["n"], "confirmed": t["confirmed"], "rate": round(t["confirmed"] / t["n"], 3),
                       "weight_before": w0, "weight_after": round(new, 3)}
    n = len(flat_y)
    brier = lambda ws: round(sum((w - y) ** 2 for w, y in zip(ws, flat_y, strict=True)) / n, 4) if n else None
    after = [calibrated[p] for p, t in sorted(by_proof.items()) for _ in t["outcomes"]]
    right = sum((w >= 0.5) == bool(y) for w, y in zip(flat_w, flat_y, strict=True))
    return {"steps_judged": n, "accuracy_at_half": round(right / n, 3) if n else None, "brier_before": brier(flat_w),
            "brier_after": brier(after), "by_proof": rows, "weights": calibrated,
            "note": f"weights move toward the verdicts by (confirmed + weight x {prior}) / (steps + {prior}); Brier is scored on the same verdicts, so it can only be read as fit, not as a forecast"}


def forward(world: World, alert: dict) -> list[dict]:
    legs = world.res["legs"]
    stage = alert["stage"]
    base = infer.load_model()["after"].get(stage, stage)
    position = [leg["n"] for leg in legs if leg["stage"] == base]
    if not position:
        return []
    start = min(position)
    cells = {(c["host"], c["stage"]): c for c in world.res["cells"]}
    out = []
    for leg in legs:
        if leg["n"] <= start:
            continue
        hosts = world.res["targets"] if leg["at"] == "target" else [alert["host"]]
        seen = {h: cells[(h, leg["stage"])]["verdict"] for h in hosts if (h, leg["stage"]) in cells}
        out.append({"leg": leg["n"], "title": leg["title"], "at": leg["at"], "hosts": hosts, "verdict": seen,
                    "would_be_seen": bool(seen) and all(v == "held" for v in seen.values())})
    return out


def requests(world: World) -> list[dict]:
    out = []
    for a in world.inferred["alerts"]:
        end = datetime.strptime(a["time"], STAMP)
        start = end - timedelta(hours=world.inferred["window_hours"])
        for s in a["before"]:
            if s["seen"]:
                continue
            for p in s["on"]:
                base = {"host": p["host"], "from": start.strftime(STAMP), "to": end.strftime(STAMP), "step": s["title"], "because": a["rule"]}
                for b in p["breaks"]:
                    out.append({**base, "ask": f"recover the {', '.join(b['channels'])} records of {p['host']} between {b['start']} and {b['end']} "
                                              f"from the forwarder, an archive or a backup ({b['kind']})", "why": b["detail"]})
                for d in p["dark"]:
                    out.append({**base, "ask": f"find another record of what {p['host']} did: the sensor behind {d['rule']} sends nothing",
                                "why": d["why"] or "the export holds no record of the sensor", "enable": d["enable"]})
                for w in p["ways"]:
                    hit = "the shadow rule fired" if w["shadow"] and w["shadow"]["hits"] else "no shadow rule fired"
                    out.append({**base, "ask": f"hunt on {p['host']} for the variant '{w['variant']}' of {w['rule']}",
                                "why": f"proven to pass every rule; {hit}", "needs": w["needs"]})
                if not (p["breaks"] or p["dark"] or p["ways"]):
                    out.append({**base, "ask": f"review {p['host']} for the step directly: no rule of this set watches it"
                                if p["verdict"] == "unwatched" else f"treat the silence on {p['host']} as a finding: every documented way is caught",
                                "why": "no proof either way"})
    return out


def estimate_skew(pairs: list[dict], reference: str) -> dict[str, dict]:
    offsets: dict[str, list[float]] = defaultdict(list)
    for p in pairs:
        a, b = str(p["host_a"]), str(p["host_b"])
        ta, tb = datetime.fromisoformat(str(p["time_a"]).replace("Z", "+00:00")), datetime.fromisoformat(str(p["time_b"]).replace("Z", "+00:00"))
        delta = (tb - ta).total_seconds()
        if a == reference:
            offsets[b].append(delta)
        elif b == reference:
            offsets[a].append(-delta)
    return {h: {"offset_seconds": round(statistics.median(v), 3), "uncertainty_seconds": round(max(v) - min(v), 3) if len(v) > 1 else None,
                "pairs": len(v)} for h, v in sorted(offsets.items())}


def before_robustly(t_a: datetime, host_a: str, t_b: datetime, host_b: str, skew: dict[str, dict], floor: float = 1.0) -> bool | None:
    def corrected(t, h):
        s = skew.get(h)
        return t - timedelta(seconds=s["offset_seconds"] if s else 0), (s or {}).get("uncertainty_seconds") or floor
    ca, ua = corrected(t_a, host_a)
    cb, ub = corrected(t_b, host_b)
    gap = (cb - ca).total_seconds()
    if gap > ua + ub:
        return True
    if gap < -(ua + ub):
        return False
    return None


def attested(world: World) -> list[dict]:
    rows = {(r["detection"], r["host"]): r for r in world.quiet["pairs"]}
    out = []
    for a in world.inferred["alerts"]:
        for s in a["before"]:
            if s["seen"]:
                continue
            for p in s["on"]:
                cell = next((c for c in world.res["cells"] if c["host"] == p["host"] and c["stage"] == s["stage"]), None)
                rules = sorted({r["rule"] for st in (cell or {}).get("steps", []) for r in st["rests"]})
                live = [r for r in rules if rows.get((r, p["host"]), {}).get("verdict") in ("fired", "attested")]
                out.append({"alert": a["rule"], "step": s["title"], "host": p["host"], "rules": rules, "attested": live,
                            "gap": bool(live), "reading": "unseen behind a sensor attested alive: a gap in the rules" if live
                            else "no attested sensor: the record may simply not exist"})
    return out


def fuse(world: World, gap_hours: float | None = None) -> list[dict]:
    alerts = world.inferred["alerts"]
    hours = gap_hours if gap_hours is not None else world.inferred["window_hours"]
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def join(i, j):
        parent[find(i)] = find(j)

    times = [datetime.strptime(a["time"], STAMP) for a in alerts]
    for i, a in enumerate(alerts):
        for j in range(i + 1, len(alerts)):
            b = alerts[j]
            near = abs((times[i] - times[j]).total_seconds()) <= hours * 3600
            if near and a["host"] == b["host"]:
                join(i, j)
        for s in a["before"]:
            for x in s.get("by", []):
                for j, b in enumerate(alerts):
                    if b["rule"] == x["rule"] and b["time"] == x["time"] and b["host"] == x["host"]:
                        join(i, j)
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(alerts)):
        groups[find(i)].append(i)
    out = []
    for idx in groups.values():
        members = [alerts[i] for i in sorted(idx, key=lambda k: times[k])]
        out.append({"alerts": [{"rule": m["rule"], "host": m["host"], "time": m["time"], "stage": m["stage"]} for m in members],
                    "hosts": sorted({m["host"] for m in members}), "stages": [m["stage"] for m in members],
                    "unseen_steps": sum(1 for m in members for s in m["before"] if not s["seen"])})
    return sorted(out, key=lambda g: g["alerts"][0]["time"])


def benign(rule_id: str, events: list[dict] | None = None) -> dict:
    book = blindpath.book()
    det = next((d for d in book.dets if d.id == rule_id), None)
    if det is None:
        return {"rule": rule_id, "hypotheses": [], "note": "a correlation or decoy: it has no benign twin of its own"}
    twin = attest.twin_of(det)
    return {"rule": rule_id, "hypotheses": [str(x) for x in det.rule.get("falsepositives") or []],
            "nearest_benign": {"case": twin["twin"], "similarity": twin["similarity"], "command": twin["command"]},
            "rule_out_by": "compare the alert with the nearest benign case: the field that differs is what to check first"}


def selftest(world: World | None = None) -> dict:
    world = world or sample_world()
    dets = {d.id: compile_rule(d.rule) for d in blindpath.book().dets}
    rows = []
    for a in world.inferred["alerts"]:
        for s in a["before"]:
            if not s["seen"]:
                continue
            by = [x for x in s.get("by", []) if x["rule"] in dets]
            if not by:
                continue
            gone = {(x["rule"], str(x["host"]).lower()) for x in by}
            kept = [ev for ev in world.events
                    if not any(safe(dets[r], ev) and str(first(ev, HOST_FIELDS)).lower() == h for r, h in gone)]
            if len(kept) == len(world.events):
                continue
            broken = World.build(kept, world.assets)
            now = next((r for r in broken.inferred["alerts"] if r["rule"] == a["rule"] and r["time"] == a["time"]), None)
            step = next((b for b in (now or {}).get("before", []) if b["leg"] == s["leg"]), None)
            rows.append({"alert": a["rule"], "step": s["title"], "removed": ", ".join(sorted(r for r, _h in gone)),
                         "now_unseen": bool(step and not step["seen"]), "reason": proof_of(step) if step and not step["seen"] else None})
    return {"cases": len(rows), "caught": sum(1 for r in rows if r["now_unseen"]), "rows": rows}


def _when(ev: dict) -> datetime:
    return datetime.fromisoformat(str(ev["TimeCreated"]).replace("Z", "+00:00"))


def _at(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


STOP_START = {"microsoft-windows-sysmon/operational": ("sysmon_state_stopped", "sysmon_state_started"),
              "security": ("security_logging_stopped", None), "system": ("event_log_stopped", "event_log_started")}


def break_selftest(world: World | None = None) -> dict:
    """Break the record three ways under every step an alert saw, and require infer to say the step is unseen:
    the alert's own events removed; the channel cleared after them (its clear record in place, everything
    before it gone); the sensor stopped around them (its stop and start records in place, the events between
    gone). A clear or a stop must be read as a break in the record, not as nothing known."""
    world = world or sample_world()
    dets = {d.id: compile_rule(d.rule) for d in blindpath.book().dets}
    cuts = {c.id: c for c in silence.load_model().cuts}
    rows = []
    for a in world.inferred["alerts"]:
        for s in a["before"]:
            by = [x for x in s.get("by", []) if x["rule"] in dets] if s["seen"] else []
            gone = {(x["rule"], str(x["host"]).lower()) for x in by}
            hits = [ev for ev in world.events
                    if any(safe(dets[r], ev) and str(first(ev, HOST_FIELDS)).lower() == h for r, h in gone)]
            if not hits:
                continue
            host, chan = hits[0].get("Computer"), str(hits[0].get("Channel") or "")
            t1 = max(_when(e) for e in hits)
            ids = {id(e) for e in hits}
            cases: dict[str, list[dict]] = {"alert removed": [e for e in world.events if id(e) not in ids]}
            clear = cuts["security_cleared" if chan.lower() == "security" else "channel_cleared"]
            rec = dict(clear.event or {}, Computer=host, TimeCreated=_at(t1 + timedelta(milliseconds=5)))
            if chan.lower() != "security":
                rec["Channel_Cleared"] = chan
            cases["log cleared"] = [e for e in world.events if not (
                e.get("Computer") == host and e.get("Channel") == chan and _when(e) <= t1 + timedelta(milliseconds=5))] + [rec]
            pair = STOP_START.get(chan.lower())
            if pair:
                windows = [(_when(e) - timedelta(milliseconds=200), _when(e) + timedelta(milliseconds=200)) for e in hits]
                recs = []
                for lo, hi in windows:
                    recs.append(dict(cuts[pair[0]].event or {}, Computer=host, TimeCreated=_at(lo)))
                    if pair[1]:
                        recs.append(dict(cuts[pair[1]].event or {}, Computer=host, TimeCreated=_at(hi)))
                cases["sensor stopped"] = [e for e in world.events if not (
                    e.get("Computer") == host and e.get("Channel") == chan
                    and any(lo <= _when(e) <= hi for lo, hi in windows))] + recs
            for kind, events in cases.items():
                broken = World.build(events, world.assets)
                now = next((r for r in broken.inferred["alerts"] if r["rule"] == a["rule"] and r["time"] == a["time"]), None)
                step = next((b for b in (now or {}).get("before", []) if b["leg"] == s["leg"]), None)
                proof = proof_of(step) if step and not step["seen"] else None
                want = "unseen" if kind == "alert removed" else "break"
                ok = step is not None and not step["seen"] and (want == "unseen" or proof == "break")
                rows.append({"alert": a["rule"], "step": s["title"], "break": kind, "now_unseen": bool(step and not step["seen"]),
                             "proof": proof, "expected": want, "ok": ok, "alert_survived": now is not None})
    return {"cases": len(rows), "caught": sum(r["ok"] for r in rows), "rows": rows}


def safe(fn, ev: dict) -> bool:
    try:
        return bool(fn(ev))
    except SigmaError:
        return False


def techniques(world: World) -> dict[str, dict]:
    steps = world.res["steps"]
    out: dict[str, dict] = {}
    for a in world.inferred["alerts"]:
        t = a["rule"].split("_")[0]
        out.setdefault(t, {"score": 1.0, "comments": []})["comments"].append(f"alert {a['rule']} on {a['host']} at {a['time']}")
    weights = {(r["alert"], r["step"]): r for r in confidence(world)}
    for a in world.inferred["alerts"]:
        for s in a["before"]:
            cell = next((c for c in world.res["cells"] if c["stage"] == s["stage"] and c["host"] in s["hosts"]), None)
            for st in (cell or {}).get("steps", []):
                tech = steps[st["step"]]["technique"]
                w = weights.get((a["rule"], s["title"]), {"weight": 0})["weight"]
                entry = out.setdefault(tech, {"score": 0.0, "comments": []})
                entry["score"] = max(entry["score"], w)
                entry["comments"].append(f"implied by {a['rule']}: {proof_of(s)}")
    return out


def navigator(world: World) -> dict:
    ts = techniques(world)
    return {
        "name": "RASD inference", "versions": {"attack": ATTACK_VERSION.split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack", "description": "Techniques an alert implies, scored by the kind of proof under each step (a ranking, not a probability).",
        "gradient": {"colors": ["#ffffff", "#c0392b"], "minValue": 0, "maxValue": 1},
        "techniques": [{"techniqueID": t, "score": round(v["score"], 3), "comment": "; ".join(sorted(set(v["comments"])))[:900]}
                       for t, v in sorted(ts.items())],
    }


def stix(world: World) -> dict:
    ts = techniques(world)
    objs = []
    for t, v in sorted(ts.items()):
        objs.append({"type": "attack-pattern", "spec_version": "2.1", "id": f"attack-pattern--{uuid.uuid5(NS, t)}",
                     "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z", "name": t,
                     "external_references": [{"source_name": "mitre-attack", "external_id": t,
                                              "url": f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/"}],
                     "x_rasd_score": round(v["score"], 3)})
    refs = [o["id"] for o in objs]
    report = {"type": "report", "spec_version": "2.1", "id": f"report--{uuid.uuid5(NS, 'inference' + VERSION)}",
              "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z", "name": "RASD inference",
              "published": "2026-01-01T00:00:00.000Z", "report_types": ["threat-report"], "object_refs": refs or [f"attack-pattern--{uuid.uuid5(NS, 'none')}"]}
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(NS, 'bundle' + VERSION)}", "objects": [*objs, report]}


def stix_errors(bundle: dict) -> list[str]:
    errs = []
    ids = {o["id"] for o in bundle["objects"]}
    for o in bundle["objects"]:
        if not o["id"].startswith(o["type"] + "--"):
            errs.append(f"{o['id']}: id does not carry the type {o['type']}")
        if o["type"] == "report":
            errs += [f"report refers to {r}, not in the bundle" for r in o["object_refs"] if r not in ids]
    return errs


def check() -> int:
    print(f"{BOLD}Infer audit · weights, selftest, fusion, exports{RESET}")
    errs: list[str] = []
    try:
        load_weights()
    except PlusError as e:
        print(f"  {RED}✗{RESET} {e}")
        return 1
    world = sample_world()
    st = selftest(world)
    if st["cases"] == 0:
        errs.append("selftest: no seen step of the sample could be broken")
    for r in st["rows"]:
        if not r["now_unseen"]:
            errs.append(f"selftest: removing {r['removed']} left '{r['step']}' of {r['alert']} marked seen")
    bk = break_selftest(world)
    kinds = {r["break"] for r in bk["rows"]}
    if not {"alert removed", "log cleared", "sensor stopped"} <= kinds:
        errs.append(f"break selftest: only {sorted(kinds)} could be applied to the sample")
    errs += [f"break selftest: {r['break']} under '{r['step']}' of {r['alert']} read as {r['proof'] or 'seen'}, expected {r['expected']}"
             for r in bk["rows"] if not r["ok"]]
    rows = confidence(world)
    verdicts = [{"alert": r["alert"], "host": r["host"], "time": r["time"], "leg": r["leg"],
                 "verdict": "denied" if r["proof"] == "break" else "confirmed"} for r in rows]
    cal = calibrate(world, verdicts)
    if cal["steps_judged"] != len(rows) or cal["brier_after"] is None:
        errs.append("calibrate: not every judged step was scored")
    elif "break" in cal["by_proof"] and not cal["weights"]["break"] < load_weights()["weights"]["break"]:
        errs.append("calibrate: steps all denied did not lower the weight of their proof")
    fused = fuse(world)
    if sum(len(g["alerts"]) for g in fused) != len(world.inferred["alerts"]):
        errs.append("fuse: an alert belongs to no intrusion")
    nav, bundle = navigator(world), stix(world)
    if not nav["techniques"]:
        errs.append("navigator: no technique")
    errs += stix_errors(bundle)
    for msg in errs:
        print(f"  {RED}✗{RESET} {msg}")
    if errs:
        return 1
    print(f"{GREEN}✓{RESET} selftest caught {st['caught']} of {st['cases']} broken step(s) and {bk['caught']} of {bk['cases']} "
          f"cleared, stopped or removed records; {len(world.inferred['alerts'])} alerts fuse into "
          f"{len(fused)} intrusion(s); {len(nav['techniques'])} technique(s) exported")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    for name in ("selftest", "confidence", "forward", "requests", "attested", "fuse", "benign"):
        p = sub.add_parser(name)
        p.add_argument("--export")
        p.add_argument("--assets")
        if name == "confidence":
            p.add_argument("--feedback")
    p = sub.add_parser("calibrate")
    p.add_argument("--steps", required=True, help="JSONL: alert, host, time, leg, verdict (confirmed|denied)")
    p.add_argument("--out", help="write the calibrated weights as a confidence file")
    p.add_argument("--export")
    p.add_argument("--assets")
    p = sub.add_parser("skew")
    p.add_argument("--pairs", required=True)
    p.add_argument("--reference")
    p = sub.add_parser("export")
    p.add_argument("--navigator")
    p.add_argument("--stix")
    p.add_argument("--export")
    p.add_argument("--assets")
    args = ap.parse_args()
    try:
        return dispatch(args)
    except (PlusError, infer.InferError) as e:
        print(f"{RED}✗{RESET} {e}")
        return 1


def world_from(args) -> World:
    if getattr(args, "export", None):
        assets = load_assets(args.assets) if getattr(args, "assets", None) else {}
        return World.build(load_jsonl(Path(args.export)), assets)
    return sample_world()


def dispatch(args) -> int:
    if args.check:
        return check()
    if args.cmd == "skew":
        with open(args.pairs, encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        ref = args.reference or rows[0]["host_a"]
        for h, v in estimate_skew(rows, ref).items():
            print(f"  {h:<24} offset {v['offset_seconds']:+g}s  uncertainty {v['uncertainty_seconds']}  from {v['pairs']} pair(s) against {ref}")
        return 0
    world = world_from(args)
    if args.cmd == "selftest":
        res = selftest(world)
        for r in res["rows"]:
            mark = GREEN + "✓" if r["now_unseen"] else RED + "✗"
            print(f"  {mark}{RESET} without {r['removed']}: '{r['step']}' of {r['alert']} -> {r['reason'] or 'still seen'}")
        print(f"{res['caught']} of {res['cases']} broken steps reported unseen")
        bk = break_selftest(world)
        for r in bk["rows"]:
            mark = GREEN + "✓" if r["ok"] else RED + "✗"
            print(f"  {mark}{RESET} {r['break']}: '{r['step']}' of {r['alert']} -> {r['proof'] or 'still seen'}")
        print(f"{bk['caught']} of {bk['cases']} cleared, stopped or removed records read as expected")
        return 0 if res["caught"] == res["cases"] and bk["caught"] == bk["cases"] else 1
    if args.cmd == "confidence":
        fb = load_jsonl(Path(args.feedback)) if getattr(args, "feedback", None) else (load_jsonl(FEEDBACK) if FEEDBACK.exists() else [])
        for r in confidence(world, feedback=fb):
            print(f"  {r['weight']:.3f}  {r['proof']:<20} {r['step']} <- {r['alert']} on {r['host']}")
        print(f"{DIM}a ranking from the kind of proof, not a probability{RESET}")
        return 0
    if args.cmd == "calibrate":
        res = calibrate(world, load_jsonl(Path(args.steps)))
        for proof, r in res["by_proof"].items():
            print(f"  {proof:<20} {r['confirmed']:>3}/{r['steps']:<3} confirmed ({r['rate']:.0%})  weight {r['weight_before']} -> {r['weight_after']}")
        print(f"{res['steps_judged']} steps judged: accuracy {res['accuracy_at_half']} at weight 0.5, Brier {res['brier_before']} -> {res['brier_after']}")
        if args.out:
            doc = {"version": 1, "half_life_hours": load_weights()["half_life_hours"], "weights": res["weights"]}
            Path(args.out).write_text("# Calibrated from analyst verdicts: rasd infer audit calibrate\n" + yaml.safe_dump(doc, sort_keys=False), encoding="utf-8", newline="\n")
            print(f"{args.out} written")
        return 0
    if args.cmd == "forward":
        for a in world.inferred["alerts"]:
            print(f"{a['rule']} on {a['host']}")
            for r in forward(world, a):
                print(f"   leg {r['leg']} {r['title']}: {'seen' if r['would_be_seen'] else YELLOW + 'not certain to be seen' + RESET}")
        return 0
    if args.cmd == "requests":
        for r in requests(world):
            print(f"  [{r['host']}] {r['ask']}\n     {DIM}{r['from']} .. {r['to']} · {r['why']}{RESET}")
        return 0
    if args.cmd == "attested":
        for r in attested(world):
            print(f"  {r['host']}: {r['step']} - {r['reading']}")
        return 0
    if args.cmd == "fuse":
        for i, g in enumerate(fuse(world), 1):
            print(f"  intrusion {i}: {len(g['alerts'])} alert(s) on {', '.join(g['hosts'])}; stages {' > '.join(map(str, g['stages']))}; {g['unseen_steps']} unseen")
        return 0
    if args.cmd == "benign":
        for a in world.inferred["alerts"]:
            b = benign(a["rule"])
            print(f"  {a['rule']}: {len(b['hypotheses'])} known benign cause(s); nearest benign case: {(b.get('nearest_benign') or {}).get('case')}")
        return 0
    if args.cmd == "export":
        if args.navigator:
            write_output(args.navigator, json.dumps(navigator(world), indent=2) + "\n")
        if args.stix:
            write_output(args.stix, json.dumps(stix(world), indent=2) + "\n")
        print("exported")
        return 0
    return check()


if __name__ == "__main__":
    sys.exit(main())

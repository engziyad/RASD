#!/usr/bin/env python3
"""
pathplan.py - RASD-Pathplan: what to do about an unseen route, in what order, at what price.

`rasd blindpath` answers which routes an intruder can walk unseen and the fewest changes that close them.
Pathplan works on that answer:

  rewalk       a plan is proven, not promised: put its changes in place, walk the fleet again and show
               that every route is now seen by the leg it was meant for
  patches      one change request per change of a plan, with the event that must be added to the rule's
               true positives so the closed variant stays closed
  intel        rank the unseen routes by the techniques your threat intelligence says are used against you
               (a file of technique weights), not by count alone
  dwell        how long an intruder walks unseen along each route, from stage durations you state
  budget       the changes within a cost budget that see the most routes, and the frontier of cost
               against the leg that sees them
  intruders    the same fleet walked by four intruders: careless, skilled, skilled with privileges,
               patient; a rule set that only stops the careless one is told so
  pace         for every count-based correlation, the most it lets through silently per window
  live         compare what the engine predicts for each witness with what your SIEM really alerted:
               the accuracy of the model, and every witness the model called seen that the SIEM missed
  assets       turn an Active Directory or CMDB export into the roles blindpath walks from and to
  gate         the sample fleet's answer may not get worse than purple/blindpath/gate.json

  --check      CI: the gate, and the proofs: every reachable leg of the sample fleet's plan, put in place,
               is seen by that leg

Usage
  rasd pathplan rewalk --leg 1
  rasd pathplan budget --budget 6
  rasd pathplan intruders
  rasd pathplan intel --weights weights.yml
  rasd pathplan live --live siem-replay.json
  rasd pathplan assets --from ad.csv --out assets.csv
  rasd pathplan --check
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import blindpath as bp  # noqa: E402
import silence  # noqa: E402
from common import BOLD, DIM, GREEN, RED, RESET, YELLOW, load_jsonl, write_output  # noqa: E402
from replay import load_assets  # noqa: E402

COSTS = bp.BLINDPATH / "costs.yml"
GATE = bp.BLINDPATH / "gate.json"
INTRUDERS = {
    "careless": ("an intruder who changes nothing: only the sensors that are off help them", set(), False),
    "skilled": ("one who knows the documented variants, with nothing to prepare", {"variant", "uncounted"}, False),
    "skilled-privileged": ("one who can also prepare the host (turn a protection off first)", {"variant", "uncounted"}, True),
    "patient": ("one who also stays under every count-based threshold", {"variant", "uncounted", "pace"}, True),
}
WORSE_WHEN_HIGHER = ("routes_unseen", "open", "unseen", "by_witness", "by_dark", "unwatched")
WORSE_WHEN_LOWER = ("routes_seen", "held", "seen")


class PlanError(Exception):
    pass


def load_costs(path: Path = COSTS) -> dict:
    if not path.exists():
        raise PlanError(f"{bp.rel(path)} is missing")
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    for key in ("change", "stage_hours"):
        if not isinstance(doc.get(key), dict):
            raise PlanError(f"{bp.rel(path)}: `{key}` must be a mapping")
    return doc


class Context:
    def __init__(self, sres: dict, assets: dict | None = None):
        self.sres = sres
        self.model = bp.load_model()
        self.book = bp.book()
        self.fleet = bp.Fleet(sres, self.book)
        self.ways = bp.all_ways(self.model, self.book)
        self.origins, self.targets, _how = bp.ends(self.fleet, self.model, assets, [], [])
        self.single = len(self.fleet.hosts) == 1 or (self.origins == self.targets and len(self.origins) == 1)
        self.result = bp.assess(sres, self.model, assets=assets)

    def walk(self, fixes=bp.NONE, ways: dict | None = None):
        return bp.walk(self.fleet, self.model, ways if ways is not None else self.ways, self.origins, self.targets, self.single, fixes)


def sample_context() -> Context:
    assets = load_assets(str(silence.SAMPLE_ASSETS)) if silence.SAMPLE_ASSETS.exists() else {}
    return Context(silence.sample_result(), assets)


def atoms_of(entry: dict) -> frozenset:
    return frozenset(tuple(a) for a in entry["atoms"])


def rewalk(ctx: Context, leg: int) -> dict:
    entry = next((e for e in ctx.result["ladder"] if e["leg"] == leg), None)
    if entry is None:
        raise PlanError(f"the route has no leg {leg}")
    if not entry["reachable"]:
        return {"leg": leg, "reachable": False, "cannot": entry["cannot"], "proven": False, "changes": 0}
    atoms = atoms_of(entry)
    _cells, before = ctx.walk()
    _cells, after = ctx.walk(atoms)
    unmet = [g for g in after if not g["seen_at"] or g["seen_at"] > leg]
    return {
        "leg": leg, "reachable": True, "changes": len(atoms), "atoms": sorted(atoms),
        "before": {"routes_unseen": sum(g["count"] for g in before if g["verdict"] == "unseen"),
                   "routes_seen": sum(g["count"] for g in before if g["verdict"] == "seen")},
        "after": {"routes_unseen": sum(g["count"] for g in after if g["verdict"] == "unseen"),
                  "routes_seen": sum(g["count"] for g in after if g["verdict"] == "seen")},
        "unmet": [{"origins": g["origins"], "targets": g["targets"], "seen_at": g["seen_at"]} for g in unmet],
        "proven": not unmet,
    }


def patches(ctx: Context, leg: int) -> list[dict]:
    entry = next((e for e in ctx.result["ladder"] if e["leg"] == leg and e["reachable"]), None)
    if entry is None:
        raise PlanError(f"no reachable plan for leg {leg}")
    flat = {w.atom: w for group in ctx.ways.values() for w in group if w.atom}
    out = []
    for change in entry["changes"]:
        if change["kind"] == "rule":
            way = flat[("rule", change["rule"], change["variant"])]
            out.append({"kind": "rule", "rule": change["rule"], "variant": change["variant"], "change": change["change"],
                        "add_to_true_positives": way.events[0] if way.events else None,
                        "acceptance": f"`rasd certify {change['rule'].split('_')[0]}` no longer lists the variant as a bypass"})
        else:
            out.append({"kind": "sensor", "host": change["host"], "reads": change["reads"], "change": change["change"],
                        "acceptance": "`rasd silence` reads the record from the host in a fresh export"})
    return out


def weight_of(technique: str, weights: dict) -> float:
    return float(weights.get(technique, weights.get(technique.split(".")[0], weights.get("default", 1))))


def intel(ctx: Context, weights: dict) -> list[dict]:
    steps = ctx.result["steps"]
    rows = []
    for g in ctx.result["routes"]:
        if g["verdict"] != "unseen":
            continue
        seen_at = g["seen_at"] or len(g["legs"]) + 1
        exposed, total = [], 0.0
        for leg in g["legs"]:
            if leg["n"] >= seen_at:
                break
            for u in leg["unseen"]:
                w = weight_of(steps[u["step"]]["technique"], weights)
                total += w
                exposed.append({"step": u["step"], "technique": steps[u["step"]]["technique"], "weight": w})
        rows.append({"origins": g["origins"], "targets": g["targets"], "count": g["count"], "risk": round(total * g["count"], 2),
                     "per_route": round(total, 2), "exposed": exposed})
    return sorted(rows, key=lambda r: (-r["risk"], r["targets"], r["origins"]))


def dwell(ctx: Context, costs: dict) -> list[dict]:
    hours = costs["stage_hours"]
    rows = []
    for g in ctx.result["routes"]:
        spent, legs_unseen = 0.0, 0
        for leg in g["legs"]:
            if leg["verdict"] == "held":
                break
            spent += float(hours.get(leg["stage"], 0))
            legs_unseen += 1
        rows.append({"origins": g["origins"], "targets": g["targets"], "count": g["count"], "verdict": g["verdict"],
                     "legs_unseen": legs_unseen, "seen_at": g["seen_at"], "unseen_hours": spent,
                     "end_to_end": g["verdict"] == "unseen"})
    return sorted(rows, key=lambda r: (-r["unseen_hours"], r["targets"], r["origins"]))


def cost_of(changes: list[dict], costs: dict) -> float:
    return sum(float(costs["change"].get(c["kind"], 1)) for c in changes)


def frontier(ctx: Context, costs: dict) -> list[dict]:
    rows = []
    for e in ctx.result["ladder"]:
        if e["reachable"]:
            rows.append({"leg": e["leg"], "title": e["title"], "changes": e["count"], "cost": cost_of(e["changes"], costs)})
    out = []
    for r in rows:
        if not any(o is not r and o["leg"] <= r["leg"] and o["cost"] <= r["cost"] and (o["leg"], o["cost"]) != (r["leg"], r["cost"]) for o in rows):
            out.append(r)
    return sorted(out, key=lambda r: (r["cost"], r["leg"]))


def budget(ctx: Context, costs: dict, limit: float) -> dict:
    front = frontier(ctx, costs)
    affordable = [r for r in front if r["cost"] <= limit]
    best = min(affordable, key=lambda r: (r["leg"], r["cost"])) if affordable else None
    picks, spent, seen = [], 0.0, 0
    items = []
    for lv in ctx.result["leverage"]:
        c = cost_of([{"kind": lv["kind"]}] * lv["changes"], costs)
        items.append((lv["routes_seen"] / c if c else float("inf"), c, lv))
    for _ratio, c, lv in sorted(items, key=lambda x: -x[0]):
        if spent + c <= limit and lv["routes_seen"] > 0:
            picks.append({"what": lv["what"], "cost": c, "routes_seen": lv["routes_seen"]})
            spent += c
            seen = max(seen, lv["routes_seen"])
    return {"budget": limit, "frontier": front, "best_leg": best, "single_actions": picks, "spent": spent,
            "note": "single_actions are picked by routes seen per unit of cost; routes_seen of one action is not additive"}


def restrict(ways: dict, kinds: set[str], privileged: bool) -> dict:
    return {sid: [w for w in group if w.kind in kinds and (privileged or not w.needs)] for sid, group in ways.items()}


def intruders(ctx: Context) -> list[dict]:
    rows = []
    for name, (blurb, kinds, privileged) in INTRUDERS.items():
        _cells, groups = ctx.walk(ways=restrict(ctx.ways, kinds, privileged))
        rows.append({"intruder": name, "who": blurb, "routes": sum(g["count"] for g in groups),
                     "unseen": sum(g["count"] for g in groups if g["verdict"] == "unseen")})
    return rows


def pace_matrix() -> list[dict]:
    rows = []
    for c in bp.book().corrs:
        n = bp.need(c)
        if n is None or n < 2:
            continue
        p = c.params
        rows.append({"correlation": c.id, "counts": n, "silent_per_window": n - 1, "window_seconds": p.timespan,
                     "spacing_seconds": round(bp.pace_gap(c, n - 1), 1), "counted_field": p.field if p.counted else None})
    return sorted(rows, key=lambda r: r["correlation"])


def live_check(ctx: Context, live: dict) -> dict:
    given = live.get("ways") or {}
    by_id = {str(w.id): w for group in ctx.ways.values() for w in group}
    rows = []
    for wid, alerted in sorted(given.items(), key=lambda kv: int(kv[0])):
        w = by_id.get(str(wid))
        if w is None:
            rows.append({"way": wid, "state": "unknown way"})
            continue
        predicted, real = set(w.fired), set(alerted)
        state = "agree" if predicted == real else "optimistic" if predicted - real else "pessimistic"
        rows.append({"way": int(wid), "step": w.step, "variant": w.variant, "predicted": sorted(predicted),
                     "real": sorted(real), "state": state})
    checked = [r for r in rows if r["state"] != "unknown way"]
    agree = sum(1 for r in checked if r["state"] == "agree")
    return {"replayed": len(checked), "agree": agree, "accuracy": round(100 * agree / len(checked), 1) if checked else None,
            "optimistic": [r for r in checked if r["state"] == "optimistic"],
            "pessimistic": [r for r in checked if r["state"] == "pessimistic"],
            "not_replayed": len(by_id) - len(checked), "rows": rows}


def import_assets(rows: list[dict]) -> list[dict]:
    def pick(r: dict, *names: str) -> str:
        low = {k.lower(): v for k, v in r.items()}
        for n in names:
            if low.get(n.lower()):
                return str(low[n.lower()]).strip()
        return ""

    out = []
    for r in rows:
        host = pick(r, "dnshostname", "dNSHostName", "hostname", "name", "cn")
        ip = pick(r, "ip", "ipv4address", "ipaddress")
        if not host:
            continue
        os_ = pick(r, "operatingsystem", "os").lower()
        dn = pick(r, "distinguishedname", "ou").lower()
        if "domain controllers" in dn or "domain controller" in os_:
            role = "domain-controller"
        elif "server" in os_ or "linux" in os_ and "desktop" not in os_:
            role = "server"
        else:
            role = "workstation"
        out.append({"ip": ip, "host": host, "role": role})
    return out


def snapshot(ctx: Context) -> dict:
    c = ctx.result["counts"]
    return {k: c[k] for k in (*WORSE_WHEN_HIGHER, *WORSE_WHEN_LOWER) if k in c} | {"first_sight": c["first_sight"]}


def gate_errors(now: dict, recorded: dict) -> list[str]:
    errs = []
    for k in WORSE_WHEN_HIGHER:
        if k in recorded and now.get(k, 0) > recorded[k]:
            errs.append(f"{k} rose from {recorded[k]} to {now[k]}: a change opened a route")
    for k in WORSE_WHEN_LOWER:
        if k in recorded and now.get(k, 0) < recorded[k]:
            errs.append(f"{k} fell from {recorded[k]} to {now[k]}: a change stopped seeing something")
    return errs


def check() -> int:
    print(f"{BOLD}Pathplan · the gate and the proofs of the sample fleet's plan{RESET}")
    errs: list[str] = []
    try:
        load_costs()
    except PlanError as e:
        print(f"  {RED}✗{RESET} {e}")
        return 1
    ctx = sample_context()
    if not GATE.exists():
        errs.append(f"{bp.rel(GATE)} is missing: run rasd pathplan gate --write")
    else:
        errs += gate_errors(snapshot(ctx), json.loads(GATE.read_text(encoding="utf-8")))
    proven = 0
    for e in ctx.result["ladder"]:
        if not e["reachable"]:
            continue
        r = rewalk(ctx, e["leg"])
        if r["proven"]:
            proven += 1
        else:
            errs.append(f"leg {e['leg']}: its plan, put in place, leaves {len(r['unmet'])} route group(s) not seen by that leg")
    for e in errs:
        print(f"  {RED}✗{RESET} {e}")
    if errs:
        return 1
    print(f"{GREEN}✓{RESET} gate holds, {proven} plan(s) proven by walking the fleet again")
    return 0


def context_from(args) -> Context:
    if getattr(args, "export", None):
        assets = load_assets(args.assets) if args.assets else {}
        return Context(silence.assess(load_jsonl(Path(args.export)), assets=assets), assets)
    return sample_context()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    def common(p):
        p.add_argument("--export")
        p.add_argument("--assets")
        return p

    common(sub.add_parser("rewalk")).add_argument("--leg", type=int, required=True)
    common(sub.add_parser("patches")).add_argument("--leg", type=int, required=True)
    p = common(sub.add_parser("intel"))
    p.add_argument("--weights", required=True)
    common(sub.add_parser("dwell"))
    p = common(sub.add_parser("budget"))
    p.add_argument("--budget", type=float, required=True)
    common(sub.add_parser("intruders"))
    sub.add_parser("pace")
    p = common(sub.add_parser("live"))
    p.add_argument("--live", required=True)
    p = sub.add_parser("assets")
    p.add_argument("--from", dest="src", required=True)
    p.add_argument("--out")
    p = sub.add_parser("gate")
    p.add_argument("--write", action="store_true")
    args = ap.parse_args()
    try:
        return dispatch(args)
    except PlanError as e:
        print(f"{RED}✗{RESET} {e}")
        return 1


def dispatch(args) -> int:
    if args.check:
        return check()
    if args.cmd == "pace":
        for r in pace_matrix():
            print(f"  {r['correlation']:<40} alerts at {r['counts']}; silent: {r['silent_per_window']} per {r['window_seconds']}s, spaced {r['spacing_seconds']}s")
        return 0
    if args.cmd == "assets":
        with open(args.src, encoding="utf-8", newline="") as f:
            rows = import_assets(list(csv.DictReader(f)))
        text = "ip,host,role\n" + "".join(f"{r['ip']},{r['host']},{r['role']}\n" for r in rows)
        if args.out:
            write_output(args.out, text)
            print(f"wrote {args.out}: {len(rows)} host(s)")
        else:
            sys.stdout.write(text)
        return 0
    ctx = context_from(args)
    if args.cmd == "rewalk":
        r = rewalk(ctx, args.leg)
        print(json.dumps(r, indent=2, default=list))
        return 0 if r["proven"] else 1
    if args.cmd == "patches":
        print(json.dumps(patches(ctx, args.leg), indent=2))
        return 0
    if args.cmd == "intel":
        weights = yaml.safe_load(Path(args.weights).read_text(encoding="utf-8")) or {}
        for r in intel(ctx, weights):
            print(f"  risk {r['risk']:>7}  {len(r['origins'])} origin(s) -> {', '.join(r['targets'])}  "
                  f"{DIM}{', '.join(sorted({e['technique'] for e in r['exposed']}))}{RESET}")
        return 0
    if args.cmd == "dwell":
        for r in dwell(ctx, load_costs()):
            end = f"{RED}unseen end to end{RESET}" if r["end_to_end"] else f"seen at leg {r['seen_at']}"
            print(f"  {r['unseen_hours']:>6g} h  {len(r['origins'])}->{', '.join(r['targets']):<22} {end}  {DIM}(stage durations are yours to state: costs.yml){RESET}")
        return 0
    if args.cmd == "budget":
        res = budget(ctx, load_costs(), args.budget)
        for r in res["frontier"]:
            print(f"  cost {r['cost']:>5g}  every route seen by leg {r['leg']}  {DIM}{r['title']}{RESET}")
        b = res["best_leg"]
        print(f"within {args.budget:g}: " + (f"leg {b['leg']} for {b['cost']:g}" if b else f"{YELLOW}nothing sees every route{RESET}"))
        return 0
    if args.cmd == "intruders":
        for r in intruders(ctx):
            mark = f"{RED}{r['unseen']} unseen{RESET}" if r["unseen"] else f"{GREEN}all seen{RESET}"
            print(f"  {r['intruder']:<20} {mark} of {r['routes']}  {DIM}{r['who']}{RESET}")
        return 0
    if args.cmd == "live":
        res = live_check(ctx, json.loads(Path(args.live).read_text(encoding="utf-8")))
        print(f"model accuracy {res['accuracy']}% over {res['replayed']} replayed witness(es); {res['not_replayed']} not replayed")
        for r in res["optimistic"]:
            print(f"  {RED}✗{RESET} way {r['way']} {r['variant']}: model says {r['predicted']}, SIEM alerted {r['real']}")
        for r in res["pessimistic"]:
            print(f"  {YELLOW}!{RESET} way {r['way']} {r['variant']}: SIEM alerted more than the model: {r['real']}")
        return 1 if res["optimistic"] else 0
    if args.cmd == "gate":
        snap = snapshot(ctx)
        if args.write:
            write_output(GATE, json.dumps(snap, indent=2, sort_keys=True) + "\n")
            print(f"wrote {bp.rel(GATE)}")
            return 0
        errs = gate_errors(snap, json.loads(GATE.read_text(encoding="utf-8")))
        for e in errs:
            print(f"  {RED}✗{RESET} {e}")
        return 1 if errs else 0
    return check()


if __name__ == "__main__":
    sys.exit(main())

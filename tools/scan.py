#!/usr/bin/env python3
"""
scan.py - the techniques you choose, once, on one export: each takes what the one before it found, and
every detection leaves with one decision.

RASD can be kept running against a SIEM, and it can be run once. This is the once, and it is RASD whole.
Give it an export of your logs and it runs the techniques in the order each feeds the next:

  certify     can a rule be walked around? the ways past each rule that are proven; your own rules with --rules
  shadow      was one of those ways used in this export? every shadow rule replayed on it
  health      is each detection fed as it was? (needs --baseline, an earlier export)
  evidence    do the logs hold what each rule reads, what did the rules raise, how far is each one witnessed?
  silence     where a rule stayed quiet, is the quiet evidence?
  blindpath   which routes can be walked with no alert?
  deceive     which decoys stand armed in this export, and was one touched?
  infer       what do the alerts that did fire imply about the steps before them?

Choose any of them with --only, or leave some out with --skip; with neither, every one the inputs allow
runs. A technique chosen together with one it takes from is handed that answer and does not work it out
again: shadow replays the rules that close certify's gaps, evidence reads Delivered from health, blindpath
walks the sensors silence judged and says what the walk becomes with shadow's rules deployed, deceive stands
its decoys on blindpath's routes and gives each touch in the export to the decoy it names, and infer explains each silent step
with silence's breaks, blindpath's ways and shadow's rules. Chosen alone, each still answers whole.

The scan ends with one decision for every detection, in the words of `rasd adopt`: deploy, deploy silent,
prove first, fix first or hold. It is the most cautious decision a chosen technique gives, it names the
technique that gave it, and the report says which techniques it does not rest on.

With --rules the same holds for Sigma rules of your own: each is read by every chosen technique that reads the
export, and leaves with one decision of its own; a run of your own (--witnessed) shows evidence which of them
were seen to fire. With --mine it holds for decoys of your own: deceive says
where each kind stands armed and what touched it, and the rule of each kind (the library's, with your
identities) is read as a rule of yours by the techniques that read the export.

The watch runs from the first record of the export to the last. An export taken by arrival can hold records
stamped days before the collection began; --from and --to state the watch then, for silence and for the
techniques that read its answer (blindpath, deceive, infer).

What moves a decision
  the export   its source is absent (hold), a field it reads is missing (fix first), or its log arrives and
               nothing of the kind happened (prove first). Always read: no decision stands without it
  evidence     it alerted in the export, or a link of the library's chain is not witnessed (deploy silent)
  health       its events stopped arriving or arrive changed (fix first)
  silence      its quiet is evidence on no host (prove first), or the rule cannot read what the sensor
               writes (fix first)
  certify      for a rule of your own: a spelling slips past it (fix first), one may (prove first), or
               RASD cannot read the rule (hold)
The other techniques say what they found about the detection and leave the decision where it is: a way
past a rule is closed by its shadow, not by holding the rule back.

Nothing is installed, scheduled or left running. What one export cannot show is said where it applies.

  rasd scan EXPORT.jsonl [...]
    --only a,b  --skip a,b    choose the techniques (names above)
    --profile NAME|auto       the schema the export is written in (ECS, CIM, ASIM ...)
    --assets FILE             CSV ip,host,role
    --users FILE              as for `rasd replay`
    --baseline PATH [...]     an earlier export, or a saved baseline: what health compares with
    --rules PATH [...]        your own Sigma rules, files or folders: certify, shadow, health, evidence, silence, blindpath and
                              infer read them beside the library's, and each leaves with one decision (docs/OWN_RULES.md)
    --mine KIND:IDENTITY [...]  decoys of your own (account:NAME, spn:NAME, file:PATH, service:NODE_ID, beacon:/PATH,
                              webpath:/PATH, or a YAML file): deceive answers for them, and the rule of each kind is
                              read as a rule of yours (docs/DECEPTION.md)
    --scanner IP [...]        with --mine: an address allowed to touch a decoy host or fetch a token
    --proved FILE             the report of `rasd canary verify --rare`: lifts "prove first" where a record was seen
    --witnessed FILE          the JSON of `rasd evidence --steps --json`, a run of your own: a rule of yours that fired on
                              one of its steps was seen to fire, and those alerts are the run's, not cases to read
    --out REPORT.md           one report: the decisions, then each technique
    --json FILE               the same as one document, with each technique's own answer
    --sample                  the bundled lab day
"""
from __future__ import annotations

import argparse
import contextlib
import functools
import json
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import techniques
from common import BOLD, DIM, GREEN, RED, RESET, VERSION, YELLOW, load_jsonl, write_output

TOOLS = Path(__file__).resolve().parent
SAMPLE = TOOLS.parent / "samples" / "replay"
# The order they run in: each after the ones it takes from.
TECHNIQUES = ("certify", "shadow", "health", "evidence", "silence", "blindpath", "deceive", "infer")
ASKS = {
    "certify": "Can a rule be walked around?",
    "shadow": "Was a known way past a rule used here?",
    "health": "Is each detection fed as it was?",
    "evidence": "Do the logs hold what each rule reads, and what did the rules raise?",
    "silence": "Is the quiet evidence?",
    "blindpath": "Which routes can be walked with no alert?",
    "deceive": "Which decoys stand armed, and was one touched?",
    "infer": "What do the alerts imply about the steps before them?",
}
TAKES = {"shadow": ("certify",), "evidence": ("health",), "blindpath": ("silence", "shadow"),
         "deceive": ("silence", "blindpath"), "infer": ("silence", "blindpath", "shadow")}
FORMER = {"doctor": "evidence", "adopt": "evidence", "decoy": "deceive", "decoys": "deceive"}
ORDER = ("deploy", "deploy silent", "prove first", "fix first", "hold")
EXPORT = "the export"
DECOYS = "decoys-of-yours"         # where the rules of the decoys given with --mine are written for one run
NEUTRAL: dict[str, Any] = {"weakest": None, "links": {}, "verdict": "not asked"}


class ScanError(Exception):
    pass


def count(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def tool_json(script: str, argv: list[str], out: Path | None = None) -> Any:
    """Run a sibling tool and return the JSON it writes: to `out` with --json FILE, or to its output."""
    cmd = [sys.executable, str(TOOLS / script), *argv, "--json", *([str(out)] if out else [])]
    done = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    try:
        return json.loads(out.read_text(encoding="utf-8") if out else done.stdout)
    except (OSError, ValueError):
        tail = (done.stderr or done.stdout).strip().splitlines()[-1:] or ["no output"]
        raise ScanError(tail[0]) from None


def named(s: Scan, row: dict) -> dict:
    """A row about a rule that was not read. The rule of a decoy given with --mine was written to a folder that
    lasts for one run, so it is named by where it came from."""
    if Path(str(row.get("file") or "")).parent == s.folder / DECOYS:
        return {**row, "file": "--mine"}
    return row


class Scan:
    """One run: the export, and what each technique found, kept for the technique that takes from it."""

    def __init__(self, args: argparse.Namespace, folder: Path):
        self.args, self.folder = args, folder
        self.found: dict[str, dict] = {}

    def common(self) -> list[str]:
        return [*self.args.logs, *(["--profile", self.args.profile] if self.args.profile else [])]

    @functools.cached_property
    def events(self) -> list[dict]:
        import profiles
        raw = [e for p in self.args.logs for e in load_jsonl(Path(p))]
        events, self.profile = profiles.apply(raw, self.args.profile)
        return events

    @functools.cached_property
    def assets(self) -> dict:
        from replay import load_assets
        return load_assets(self.args.assets)

    @functools.cached_property
    def mine(self) -> dict | None:
        """--mine: the rule for each kind of decoy of your own, proven as `rasd deceive --mine` proves it, and written
        as Sigma for this run so that the techniques that read the export read it as a rule of yours."""
        if not getattr(self.args, "mine", None):
            return None
        import deceive_own
        import yaml
        try:
            doc = deceive_own.assess(deceive_own.read_decoys(list(self.args.mine)), scanners=list(self.args.scanner or []))
        except deceive_own.OwnError as err:
            raise ScanError(str(err)) from err
        folder = self.folder / DECOYS
        folder.mkdir(exist_ok=True)
        for row in doc["kinds"]:
            if row["problems"]:
                continue                            # a rule that did not hold its proof is reported, and read nowhere
            (folder / f"decoys.{row['kind']}.yml").write_text(yaml.safe_dump(row["rule"], sort_keys=False, allow_unicode=True),
                                                             encoding="utf-8", newline="\n")
            if row.get("shadow"):
                (folder / f"decoys.{row['kind']}.shadow.yml").write_text(
                    yaml.safe_dump(row["shadow"]["rule"], sort_keys=False, allow_unicode=True), encoding="utf-8", newline="\n")
        return doc

    def read_rules(self) -> list[str]:
        """What the techniques that read the export are given as rules of yours: --rules, and the rules of --mine."""
        folder = self.folder / DECOYS
        return [*self.args.rules, *([str(folder)] if self.mine and any(folder.iterdir()) else [])]

    def of_a_decoy(self, rule: Any) -> bool:
        return Path(rule.file).parent == self.folder / DECOYS

    @functools.cached_property
    def own(self) -> tuple[list[Any], list[dict]]:
        """The rules given with --rules and --mine that the engine reads, and a row for each it does not, with the reason."""
        given = self.read_rules()
        if not given:
            return [], []
        import ownrules
        try:
            rules, unread = ownrules.load(given)
        except ownrules.OwnRulesError as err:
            raise ScanError(str(err)) from err
        return rules, [named(self, u) for u in unread]

    def with_rules(self) -> list[str]:
        given = self.read_rules()
        return ["--rules", *given] if given else []

    @functools.cached_property
    def seen(self) -> list[dict]:
        """`rasd doctor`: whether the export holds what each rule reads. Every decision starts here."""
        return tool_json("doctor.py", [*self.common(), *self.with_rules()], self.folder / "doctor.json")

    @functools.cached_property
    def window(self) -> dict:
        """The watch as it was given (--from, --to): an export taken by arrival holds records stamped days before
        the collection began, and the first record is then not where the watch starts."""
        import silence
        try:
            return {"start": silence.when(self.args.start, "from"), "end": silence.when(self.args.end, "to")}
        except silence.SilenceError as err:
            raise ScanError(str(err)) from err

    @functools.cached_property
    def quiet(self) -> dict:
        """`rasd silence`, judged once: blindpath, deceive and infer read the same answer."""
        import adopt
        import silence
        events = self.events
        proofs = adopt.read_proofs(Path(self.args.proved)) if self.args.proved else None
        return silence.assess(events, assets=self.assets, profile=self.profile, proofs=proofs, extra=self.own[0], **self.window)

    @functools.cached_property
    def walked(self) -> dict:
        """`rasd blindpath` on the sensors silence judged: deceive and infer read the same answer."""
        import blindpath
        own = self.own[0]
        res = blindpath.assess(self.quiet, assets=self.assets, origins=[], targets=[], extra=own)
        if own:                                     # the same walk with the library alone: what the rules given change
            res["yours"]["change"] = blindpath.since(res, blindpath.assess(self.quiet, assets=self.assets, origins=[], targets=[]))
        return res

    @functools.cached_property
    def walked_with_shadows(self) -> dict:
        """The same walk with the shadow rules deployed beside the rules: what choosing shadow with blindpath adds."""
        import adopt
        import blindpath
        import silence
        beside = [*self.own[0], *blindpath.shadows_beside()]
        proofs = adopt.read_proofs(Path(self.args.proved)) if self.args.proved else None
        judged = silence.assess(self.events, assets=self.assets, profile=self.profile, proofs=proofs, extra=beside, **self.window)
        return blindpath.assess(judged, assets=self.assets, origins=[], targets=[], extra=beside)

    @functools.cached_property
    def library(self) -> list[dict]:
        """Each rule with a behaviour spec: its proven gaps, and the shadow rules written beside it."""
        import shadow
        return shadow.load()


# --------------------------------------------------------------------------- #
# Each technique, as it runs here
# --------------------------------------------------------------------------- #
def run_certify(s: Scan) -> dict:
    import shadow
    rows = []
    for d in s.library:
        closed = {gap: sh["name"] for sh in d["doc"].get("shadows") or [] for gap in shadow.closed_by(sh)}
        rows.append({"detection": d["id"], "gaps": list(d["gaps"]), "closed": closed,
                     "open": {o["gap"]: o["reason"] for o in d["doc"].get("open") or []}})
    rules = tool_json("certify.py", list(s.args.rules)) if s.args.rules else []
    return {"library": rows, "rules": rules}


def run_shadow(s: Scan) -> dict:
    import shadow
    from convert import logsource_key
    from replay import CANARY, HOST_FIELDS, first, hit_text, route
    from sigma_engine import SigmaError, compile_rule
    by_source: dict[str, list[dict]] = defaultdict(list)
    for ev in s.events:
        by_source[str(route(ev))].append(ev)
    rows = []
    for d in s.library:
        for sh in d["doc"].get("shadows") or []:
            rule = shadow.compose(d["rule"], sh, d["id"])
            match, hits = compile_rule(rule), []
            for ev in by_source.get(logsource_key(rule), []):
                try:
                    if match(ev):
                        hits.append(ev)
                except SigmaError:
                    continue
            ours = [ev for ev in hits if any(isinstance(v, str) and CANARY.search(v) for v in ev.values())]
            row = {"shadow": f"{d['id']}.{sh['name']}", "detection": d["id"], "closes": shadow.closed_by(sh),
                   "kind": sh.get("kind"), "hits": len(hits) - len(ours), "canary_hits": len(ours),
                   "samples": [{"host": str(first(ev, HOST_FIELDS) or ""), "record": hit_text(rule, ev)}
                               for ev in [e for e in hits if e not in ours][:3]]}
            if shadow.promoted_part(sh) is not None:
                # the promoted part is the shadow and one more condition: its hits are among the shadow's own
                raised = compile_rule(shadow.compose_promoted(d["rule"], sh, d["id"]))
                row["promoted_hits"] = 0
                for ev in hits:
                    with contextlib.suppress(SigmaError):
                        row["promoted_hits"] += int(ev not in ours and bool(raised(ev)))
            rows.append(row)
    out: dict[str, Any] = {"records": len(s.events), "shadows": rows}
    if s.args.rules:
        out["own"] = own_shadows(s)
    return out


def own_shadows(s: Scan) -> list[dict]:
    """For each rule given whose spellings slip: the shadows `rasd shadow RULE.yml` writes for it, replayed on the export."""
    import shadow_own
    rows = []
    for d in s.own[0]:
        if s.of_a_decoy(d):
            continue                                # the library's rule with your identities: its shadow comes with it
        try:
            row = shadow_own.assess(str(d.file), events=s.events)
        except (shadow_own.OwnError, Exception) as err:               # one rule that cannot be shadowed does not stop the rest
            rows.append({"detection": d.id, "refused": (str(err).strip().splitlines() or [type(err).__name__])[0]})
            continue
        found = (row.get("export") or {}).get("shadows") or {}
        for sh in row.get("shadows") or []:
            if sh.get("problems"):
                continue
            hits = found.get(sh["name"]) or {"hits": 0, "canary_hits": 0, "samples": []}
            rows.append({"shadow": f"{d.id}.{sh['name']}", "detection": d.id, "closes": list(sh["closes"]), "kind": sh["kind"],
                         "hits": hits["hits"], "canary_hits": hits["canary_hits"], "samples": hits["samples"][:3]})
    return rows


def run_health(s: Scan) -> dict:
    out = s.folder / "health.json"
    doc = tool_json("health.py", [*s.common(), "--baseline", *s.args.baseline, *s.with_rules()], out)
    if isinstance(doc, dict) and doc.get("not_read"):
        doc["not_read"] = [named(s, u) for u in doc["not_read"]]
    return doc


def run_evidence(s: Scan) -> dict:
    a = s.args
    argv = [*s.common(), *(["--assets", a.assets] if a.assets else []), *(["--users", a.users] if a.users else []),
            *(["--proved", a.proved] if a.proved else []), *s.with_rules(),
            *(["--witnessed", a.witnessed] if getattr(a, "witnessed", None) else [])]
    if "health" in s.found:
        argv += ["--health", str(s.folder / "health.json")]
    return {"doctor": {"rows": s.seen}, "adopt": tool_json("adopt.py", argv, s.folder / "adopt.json")}


def run_silence(s: Scan) -> dict:
    return s.quiet


def run_blindpath(s: Scan) -> dict:
    res = s.walked
    if "shadow" in s.found:                         # chosen together: the shadows are walked as rules beside the library's
        import blindpath
        res = {**res, "shadows": blindpath.deployed(res, s.walked_with_shadows)}
    return res


ACCOUNTS = {"crackable": "account"}                 # a crackable decoy is an account: a logon record names it the same way


def library_touches(s: Scan) -> dict[str, dict]:
    """Every touch of each of the library's decoys in the export, by decoy. One rule reads every decoy of its kind
    (the honey accounts, the honey files), and the honey-account rule reads the crackable account too, so a rule's
    alerts do not say which decoy was touched: the record does. A record two rules read is one touch."""
    import deceive
    import deceive_own
    import yaml

    def kind(d: dict) -> str:
        k = deceive_own.ALIASES.get(str(d.get("kind")), str(d.get("kind")))
        return ACCOUNTS.get(k, k)

    held = [d for d in deceive.load_inventory()["decoys"] if kind(d) in deceive_own.KINDS]
    records: dict[str, dict[int, dict]] = defaultdict(dict)
    for det in sorted({str(d.get("detection") or "") for d in held}):
        path = deceive_own.DETECTIONS / det / "rule.yml"
        if not path.is_file():
            continue
        family = kind(next(d for d in held if d.get("detection") == det))
        known = deceive_own.KINDS[family]
        names = {str(d[known["key"]]): d["id"] for d in held if kind(d) == family and d.get(known["key"])}
        for ev in deceive_own.reads(yaml.safe_load(path.read_text(encoding="utf-8")), s.events):
            name = deceive_own.named(str(ev.get(known["field"].split("|")[0]) or ""), list(names))
            if name:
                records[names[name]][id(ev)] = ev
    return {d["id"]: deceive_own.summed(list(records[d["id"]].values()), deceive_own.KINDS[kind(d)]["who"]) for d in held}


def run_deceive(s: Scan) -> dict:
    import blindpath
    decoys = tool_json("deceive.py", [])["decoys"]
    touches = library_touches(s)
    # a decoy's sensor is read as blindpath reads a tripwire's: live where its records are in the export, proven or not
    at: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for p in s.quiet["pairs"]:
        if p.get("host"):
            proven = p["verdict"] in ("attested", "fired")
            at[p["detection"]]["dark" if not proven and p["reason"] in blindpath.DARK else "armed"].append(p["host"])
            if not proven and p["reason"] not in blindpath.DARK:
                at[p["detection"]]["unproven"].append(p["host"])
    rows = []
    for d in decoys:
        det = str(d.get("detection") or "")
        mine, t = at.get(det) or {}, touches.get(d["id"])
        rows.append({"decoy": d["id"], "kind": d.get("kind"), "name": d.get("name"), "detection": det,
                     "state": "armed" if mine.get("armed") else "dark" if mine.get("dark") else "not in this export",
                     "armed_on": sorted(mine.get("armed") or []), "unproven_on": sorted(mine.get("unproven") or []),
                     "touched": t["touches"] if t else None, "canary_touches": t["canary"] if t else None,
                     "first": t["first"] if t else None, "last": t["last"] if t else None, "by": t["by"] if t else []})
    out: dict[str, Any] = {"decoys": rows}
    if s.mine:
        import adopt
        import deceive_own
        proofs = adopt.read_proofs(Path(s.args.proved)) if s.args.proved else []
        read = {d.id for d in s.own[0] if s.of_a_decoy(d)}
        out["yours"] = []
        for row in s.mine["kinds"]:
            seen = deceive_own.in_export(row["kind"], row["rule"], row["identities"], s.events, proofs)
            out["yours"].append({"kind": row["kind"], "identities": row["identities"], "library_rule": row["library_rule"],
                                 "detection": f"decoys.{row['kind']}" if f"decoys.{row['kind']}" in read else None,
                                 "proven": not row["problems"], "problems": row["problems"],
                                 "scanner_excepted": row["scanner_excepted"], **seen})
    if "blindpath" in s.found:
        res = s.walked
        stages = {t["stage"] for t in res["tripwires"] if t["state"] == "armed" and t["stage"]}
        unseen = [g for g in res["routes"] if g["verdict"] == "unseen"]
        out["routes"] = {"unseen": sum(g["count"] for g in unseen),
                         "past_a_decoy": sum(g["count"] for g in unseen if any(leg["stage"] in stages for leg in g["legs"]))}
        if out.get("yours"):
            # a decoy of yours stands where the library's decoy of its kind stands on the route
            standing = {k["library_rule"] for k in out["yours"] if k["state"] == "armed" and k["proven"]}
            there = {t["stage"] for t in res["tripwires"] if t["detection"] in standing and t["stage"]}
            out["routes"]["past_a_decoy_of_yours"] = sum(g["count"] for g in unseen if any(leg["stage"] in there for leg in g["legs"]))
    return out


def run_infer(s: Scan) -> dict:
    import infer
    return infer.assess(s.events, s.quiet, s.walked, extra=s.own[0])


RUN = {"certify": run_certify, "shadow": run_shadow, "health": run_health, "evidence": run_evidence, "silence": run_silence,
       "blindpath": run_blindpath, "deceive": run_deceive, "infer": run_infer}


# --------------------------------------------------------------------------- #
# What each answer says in a line, the few findings to read first, and the step it points to
# --------------------------------------------------------------------------- #
def rule_states(rules: list[dict]) -> Counter:
    states: Counter = Counter()
    for row in rules:
        states[rule_state(row)] += 1
    return states


def rule_state(row: dict) -> str:
    told = row.get("outside") or {}
    return ("refused" if row.get("refused") else "slips" if told.get("evasions") else "may slip" if told.get("plausible")
            else "held" if told.get("state") == "held" else "not tried")


def headline(name: str, r: dict) -> str:
    c = r.get("counts") or {}
    if name == "certify":
        lib = r.get("library") or []
        gaps, closed = sum(len(x["gaps"]) for x in lib), sum(len(x["closed"]) for x in lib)
        line = (f"{len(lib)} rules with a behaviour spec · {gaps} proven ways past them · {closed} closed by a shadow · "
                f"{sum(len(x['open']) for x in lib)} left open with the reason")
        if r.get("rules"):
            t = rule_states(r["rules"])
            line += (f" · your own: {len(r['rules'])} rules · {t['slips']} with a spelling that slips past · {t['may slip']} with "
                     f"one that may · {t['held']} held · {t['not tried']} not tried · {t['refused']} RASD cannot read")
        return line
    if name == "shadow":
        rows = r["shadows"]
        ours = sum(x["canary_hits"] for x in rows)
        raised = sum(x.get("promoted_hits", 0) for x in rows)
        line = (f"{len(rows)} shadow rules replayed on {count(r['records'], 'record')} · {count(sum(x['hits'] for x in rows), 'hit')}"
                + (f" ({raised} in a promoted part: raised as alerts)" if raised else "")
                + (f" · {ours} more on canary records" if ours else ""))
        mine = [x for x in r.get("own") or [] if "shadow" in x]
        if r.get("own") is not None:
            canary = sum(x["canary_hits"] for x in mine)
            line += (f" · your own: {count(len(mine), 'shadow')} for the spellings that slip past {count(len({x['detection'] for x in mine}), 'rule')}"
                     f" · {count(sum(x['hits'] for x in mine), 'hit')}" + (f" · {canary} more on canary records" if canary else ""))
        return line
    if name == "doctor":
        t = Counter(x["verdict"] for x in r["rows"])
        return f"{t.get('READY', 0)} ready · {t.get('DEGRADED', 0)} degraded · {t.get('QUIET', 0)} quiet · {t.get('BLIND', 0)} blind"
    if name == "adopt":
        return " · ".join(f"{n} {k}" for k, n in c.items())
    if name == "evidence":
        return f"{headline('doctor', r['doctor'])} in the logs · {headline('adopt', r['adopt'])}"
    if name == "silence":
        return (f"{c['attested']} attested · {c['fired']} fired · {c['unattested']} unattested of {c['pairs']} "
                f"detection-host pairs · {c['coverage']:.1%} of the watched time attested · {len(r.get('breaks') or [])} "
                "breaks in the record" + (f" · {c['canary_alerts']} alerts on a canary's own records, counted apart"
                                          if c.get("canary_alerts") else ""))
    if name == "blindpath":
        line = (f"{c['routes_unseen']} of {c['routes']} routes can be walked unseen · {c['unseen']} of {c['walked']} "
                f"steps unseen ({c['by_witness']} by a replayed event, {c['by_dark']} by a sensor the export does not hold)")
        if r.get("shadows"):
            d = r["shadows"]["counts"]
            line += f" · with the shadows deployed: {d['routes_unseen']} of {d['routes']} routes, {d['unseen']} of {d['walked']} steps"
        return line
    if name == "deceive":
        t = Counter(x["state"] for x in r["decoys"])
        touched = sum(1 for x in r["decoys"] if x["touched"])
        proved = sum(1 for x in r["decoys"] if x.get("canary_touches"))
        line = (f"{len(r['decoys'])} decoys · {t['armed']} armed · {t['dark']} dark · {t['not in this export']} not in this export"
                + (f" · {touched} touched" if any(x["touched"] is not None for x in r["decoys"]) else "")
                + (f" · {proved} seen to fire on a canary's touch" if proved else ""))
        if r.get("yours"):
            mine = [(k["state"], one) for k in r["yours"] for one in k["decoys"].values()]
            states = Counter(state for state, _one in mine)
            line += (f" · yours: {count(len(mine), 'decoy')} of {count(len(r['yours']), 'kind')} · "
                     + " · ".join(f"{n} {state}" for state, n in states.items())
                     + f" · {sum(1 for _state, one in mine if one['touches'])} touched")
            shown = sum(1 for _state, one in mine if one["canary"])
            line += f" · {shown} seen to fire on a canary's touch" if shown else ""
        return line
    if name == "infer":
        return (f"{count(c['alerts'], 'alert')} · {count(c['steps'], 'step')} implied before {'it' if c['alerts'] == 1 else 'them'} · "
                f"{c['seen']} seen · {c['unseen']} raised no alert")
    told = r.get("summary") or {}
    return " · ".join(f"{told.get(k, 0)} {k}" for k in ("healthy", "degraded", "blind", "unknown"))


def findings(name: str, r: dict, most: int = 5) -> list[str]:
    """The few lines of an answer worth reading first. The technique's own command prints all of them."""
    out: list[str] = []
    if name == "certify":
        for row in r.get("rules") or []:
            told = row.get("outside") or {}
            if row.get("refused"):
                out.append(f"cannot read {Path(row['id']).name}: {row['refused']}")
            elif told.get("evasions"):
                one = told["evasions"][0]
                out.append(f"{Path(row['id']).name}: {len(told['evasions'])} slip past, the first `{one['variant']}` "
                           f"{json.dumps(one['changed'], ensure_ascii=False)}")
        out += [f"{x['detection']}: `{gap}` has no shadow: {why}" for x in r.get("library") or [] for gap, why in x["open"].items()]
    elif name == "shadow":
        out = [f"{x['shadow']} fired {count(x['hits'], 'time')}"
               + (f" ({x['promoted_hits']} in its promoted part, an alert)" if x.get("promoted_hits") else "")
               + f", the first on {x['samples'][0]['host']}: {x['samples'][0]['record']}"
               for x in r["shadows"] if x["hits"]]
        out += [f"{x['shadow']} (a shadow of your own rule) fired {count(x['hits'], 'time')}, the first on {x['samples'][0]['host']}: "
                f"{x['samples'][0]['record']}" for x in r.get("own") or [] if x.get("hits")]
    elif name == "doctor":
        out = [f"{x['verdict']:<8} {x['detection']}: {(x['issues'] or ['no detail'])[0]}"
               for x in r["rows"] if x["verdict"] in ("BLIND", "DEGRADED")]
    elif name == "adopt":
        out = [f"{x['decision']:<11} {x['detection']}: {x['why']}"
               for x in r["detections"] if x["decision"] in ("fix first", "hold", "prove first")]
    elif name == "evidence":
        out = findings("adopt", r["adopt"], most)
    elif name == "silence":
        rows = sorted(r.get("breaks") or [], key=lambda b: -(b.get("seconds") or 0))
        out = [f"{b['host']} {'/'.join(b.get('channels') or [])}: {b['detail']}" for b in rows]
    elif name == "blindpath":
        out = [f"{x['what']} ({count(x['changes'], 'change')}, {count(x['routes_seen'], 'route')} seen after it)" for x in r.get("leverage") or []]
    elif name == "deceive":
        for x in r["decoys"]:
            if x["touched"]:
                when = x.get("first") if x.get("first") == x.get("last") else f"{x.get('first')} to {x.get('last')}"
                said = f" ({when}" + (f", by {', '.join(x['by'])}" if x.get("by") else "") + ")" if x.get("first") else ""
                out.append(f"{x['decoy']} was touched {count(x['touched'], 'time')}{said}: nothing legitimate touches a decoy")
        for k in r.get("yours") or []:
            for name, one in k["decoys"].items():
                if one["touches"]:
                    when = one["first"] if one["first"] == one["last"] else f"{one['first']} to {one['last']}"
                    out.append(f"your {k['kind']} decoy {name} was touched {count(one['touches'], 'time')} ({when}"
                               + (f", by {', '.join(one['by'])}" if one["by"] else "") + "): nothing legitimate touches a decoy")
            if k["problems"]:
                out.append(f"your {k['kind']} decoys: the rule did not hold its proof and was read nowhere: {k['problems'][0]}")
            elif k["state"] != "armed":
                out.append(f"your {k['kind']} decoys ({', '.join(k['identities'])}): {k['state']}" + (f": {k['why']}" if k["why"] else ""))
        out += [f"{x['decoy']}: {x['state']}" for x in r["decoys"] if x["state"] != "armed"]
    elif name == "infer":
        for a in r.get("alerts") or []:
            out += [f"{a['rule']} on {a['host']} at {a['time']}: `{step['title']}` raised no alert"
                    for step in a.get("before") or [] if not step.get("seen")]
    else:
        out = [f"{x['verdict']:<8} {x['detection']}: {x['findings'][0]['text'] if x.get('findings') else 'no detail'}"
               for x in r.get("detections") or [] if x["verdict"] in ("blind", "degraded")]
    return out[:most]


def after(name: str, r: dict, export: str) -> str:
    if name == "certify":
        t = rule_states(r.get("rules") or [])
        if t["slips"]:
            return f"next: rasd certify RULE.yml on each of the {t['slips']} rule(s) lists every spelling; widen the rule and run it again"
        if t["may slip"]:
            return (f"next: {t['may slip']} rule(s) have a spelling that may slip; rasd certify RULE.yml lists them to run "
                    "against the program each rule names")
        left = sum(len(x["open"]) for x in r.get("library") or [])
        if left:
            return f"next: {left} way(s) past a rule have no shadow; rasd shadow ops closers says what closes each"
        return "next: rasd shadow --check proves every shadow still closes its gap"
    if name == "shadow":
        if any(x["hits"] for x in r["shadows"]):
            return (f"next: read each hit: the command was shaped to pass its rule; rasd infer {export} places it among "
                    "the steps around it")
        return f"next: no known way past a rule was used here; rasd blindpath {export} walks the routes the rules hold"
    if name == "evidence":
        return techniques.after("adopt", r["adopt"], export)
    if name == "deceive":
        if any(x["touched"] for x in r["decoys"]) or any(one["touches"] for k in r.get("yours") or [] for one in k["decoys"].values()):
            return f"next: a decoy was touched; rasd infer {export} gives the steps that came before it"
        if any(k["state"] != "armed" for k in r.get("yours") or []):
            return ("next: touch each decoy of yours that is not armed once, on purpose, and scan the export that holds that hour: "
                    "a decoy whose record never arrives looks exactly like one nobody touched")
        if any(x["state"] != "armed" for x in r["decoys"]):
            return "next: prove each decoy that is not armed once: rasd canary (--rare for an audited file, --decoy URL for a service)"
        return "next: every decoy stands armed; rasd deceive --gaps lists the decoy classes not built yet"
    if name == "health":
        r = {"verdicts": [x["verdict"] for x in r.get("detections") or []]}
    return techniques.after(name, r, export)


def took(name: str, s: Scan) -> list[str]:
    """What this technique was handed by the ones chosen with it, in numbers of its own answer."""
    f, out = s.found, []
    if name == "shadow" and "certify" in f:
        lib = f["certify"]["library"]
        out.append(f"certify: {sum(len(x['gaps']) for x in lib)} proven ways past the rules; the "
                   f"{sum(len(x['closed']) for x in lib)} that a shadow closes are the rules replayed here")
    if name == "evidence" and "health" in f:
        rows = f["health"].get("detections") or []
        bad = sum(1 for x in rows if x["verdict"] in ("blind", "degraded"))
        out.append(f"health: Delivered read for {len(rows)} detections, {bad} of them not fed as they were")
    if name == "blindpath" and "silence" in f:
        out.append(f"silence: the sensors it judged are the ones walked; {f['blindpath']['counts']['by_dark']} steps are unseen "
                   "because their record is not in the export")
    if name == "blindpath" and "shadow" in f and f["blindpath"].get("shadows"):
        d = f["blindpath"]["shadows"]
        out.append(f"shadow: its {d['rules']} rules walked beside the library's catch {count(len(d['catch']), 'way')} past the rules; "
                   f"{d['counts']['routes_unseen']} of {d['counts']['routes']} routes can then be walked unseen")
    if name == "deceive":
        if "silence" in f:
            dim = sum(1 for x in f["deceive"]["decoys"] if x["unproven_on"])
            out.append(f"silence: a decoy stands armed where its sensor's records are in the export; for {dim} of them that sensor's quiet is not proven")
        if "routes" in f["deceive"]:
            r = f["deceive"]["routes"]
            out.append(f"blindpath: {r['past_a_decoy']} of the {r['unseen']} routes walked unseen pass a stage where a decoy stands armed"
                       + (f"; {r['past_a_decoy_of_yours']} pass one where a decoy of yours does" if "past_a_decoy_of_yours" in r else ""))
    if name == "infer":
        c = f["infer"]["counts"]
        if "silence" in f:
            out.append(f"silence: {c['with_break']} of the silent steps fall in a break of the record")
        if "blindpath" in f:
            out.append(f"blindpath: {c['with_way']} {'has' if c['with_way'] == 1 else 'have'} a proven way past the rules or a dark sensor; "
                       + ("1 is on a host nothing watches" if c["unwatched"] == 1 else f"{c['unwatched']} are on hosts nothing watches"))
        if "shadow" in f:
            ours = c.get("shadow_canary_hits", 0)
            out.append(f"shadow: {count(c['shadow_hits'], 'shadow hit')} beside those steps"
                       + (f" · {ours} more on a canary's own records, left out" if ours else ""))
    return out


# --------------------------------------------------------------------------- #
# One decision per detection
# --------------------------------------------------------------------------- #
def says(s: Scan) -> dict[str, dict[str, dict]]:
    """detection -> technique -> what that technique found about it, and the decision it asks for, if any."""
    import adopt
    f = s.found
    out: dict[str, dict[str, dict]] = defaultdict(dict)
    proofs = adopt.read_proofs(Path(s.args.proved)) if s.args.proved else []
    for row in s.seen:
        if row.get("yours"):                        # what the export alone shows of a rule of one's own: its telemetry
            base = adopt.decide_own(row, None, 20, proofs)
            ready = row["verdict"] == "READY" or base["seen"] == "witnessed"
            reads = "every field it reads is in the export" if ready else base["why"]
            out[row["detection"]][EXPORT] = {"says": reads, "decision": "deploy" if ready else base["decision"], "why": reads}
            continue
        base = adopt.decide(row, None, NEUTRAL, None, 20, proofs)
        reads = "every field it reads is in the export" if base["decision"] == "deploy" else base["why"]
        out[row["detection"]][EXPORT] = {"says": reads, "decision": base["decision"], "why": reads}
    if "evidence" in f:
        for r in f["evidence"]["adopt"]["detections"]:
            alerts = f"{r['alerts']} alert{'' if r['alerts'] == 1 else 's'}"
            told = f"seen {r['seen']}, {alerts}" + (", seen to fire on a record made for it" if r.get("witnessed") else "") if r.get("yours") \
                else f"seen {r['seen']}, library {r['library']}, {alerts}"
            out[r["detection"]]["evidence"] = {"says": told, "decision": r["decision"], "why": r["why"]}
    if "health" in f:
        for r in f["health"].get("detections") or []:
            one: dict[str, Any] = {"says": {"healthy": "fed as in the baseline", "unknown": "nothing to compare it with"}.get(r["verdict"], r["verdict"])}
            if r["verdict"] in ("blind", "degraded"):
                text = next((x.get("text", "") for x in r.get("findings") or []), "")
                one.update(decision="fix first", why=f"health reads it as {r['verdict']}" + (f": {text}" if text else ""))
            out[r["detection"]]["health"] = one
    if "silence" in f:
        pairs: dict[str, list[dict]] = defaultdict(list)
        for p in f["silence"]["pairs"]:
            pairs[p["detection"]].append(p)
        for det, d in f["silence"]["detections"].items():
            # a canary that fired the rule on a host has shown the rule fires there, whatever the quiet around it is worth
            shown = sum(1 for p in pairs[det] if p.get("canary_alerts") and p["verdict"] == "unattested")
            n, live = d["hosts"], d["attested"] + d["fired"] + shown
            if not n:
                out[det]["silence"] = {"says": "no host of the export sends what it reads"}
                continue
            one = {"says": f"quiet attested on {d['attested']} of {n} host{'' if n == 1 else 's'}"
                           + (f", fired on {d['fired']}" if d["fired"] else "") + (f", not evidence on {d['unattested']}" if d["unattested"] else "")
                           + (f", fired by its canary on {d['canary_fired']}" if d.get("canary_fired") else "")}
            if not live:
                reasons = Counter(p["reason"] for p in pairs[det] if p["verdict"] == "unattested")
                worst = pairs[det][0] if not reasons else next(p for p in pairs[det] if p["reason"] == reasons.most_common(1)[0][0])
                one.update(decision="fix first" if reasons.get("blind") else "prove first",
                           why=("its quiet is not evidence on its one host" if n == 1 else f"its quiet is evidence on none of its {n} hosts")
                           + f": {worst.get('why') or d['why']}")
            out[det]["silence"] = one
    if "certify" in f:
        for x in f["certify"]["library"]:
            g, c = len(x["gaps"]), len(x["closed"])
            out[x["detection"]]["certify"] = {"says": "no way past it is known" if not g else
                                              f"{g} proven way{'' if g == 1 else 's'} past it, {c} closed by a shadow"
                                              + (f", {len(x['open'])} left open" if x["open"] else "")}
        named = own_names(s)
        for row in f["certify"].get("rules") or []:
            ident = named.get(str(Path(row["id"]).resolve()))
            if ident is not None and ident in out:
                decision, why = certified(row)
                out[ident]["certify"] = {"says": rule_state(row), "decision": decision, "why": why}
    if "shadow" in f:
        rows: dict[str, list[dict]] = defaultdict(list)
        for x in f["shadow"]["shadows"]:
            rows[x["detection"]].append(x)
        for x in f["shadow"].get("own") or []:
            if "shadow" in x and x["detection"] in out:
                rows[x["detection"]].append(x)
        for det, mine in rows.items():
            fired = [x for x in mine if x["hits"]]
            out[det]["shadow"] = {"says": "; ".join(f"`{x['shadow'].split('.')[-1]}` fired {count(x['hits'], 'time')}"
                                            + (f" ({x['promoted_hits']} in its promoted part, an alert)" if x.get("promoted_hits") else "")
                                            + ": a way past it was used" for x in fired)
                                  if fired else f"its {len(mine)} shadow{'' if len(mine) == 1 else 's'} stayed quiet"}
    if "blindpath" in f:
        res = f["blindpath"]
        ways = {w["id"]: w for w in res["ways"]}
        past: dict[str, dict] = defaultdict(lambda: {"routes": 0, "ways": {}})
        dark: Counter = Counter()
        for g in res["routes"]:
            hit: set[str] = set()
            off: set[str] = set()
            for leg in g["legs"]:
                for u in leg.get("unseen") or []:
                    if u["by"] == "witness" and u.get("way") in ways:
                        w = ways[u["way"]]
                        hit.add(w["rule"])
                        past[w["rule"]]["ways"][w["id"]] = w["label"]
                    elif u["by"] != "witness":
                        off.update(res["steps"].get(u["step"], {}).get("observers") or [])
            for det in hit:
                past[det]["routes"] += g["count"]
            for det in off:
                dark[det] += g["count"]
        watchers = {det for step in res["steps"].values() for det in step["observers"]} | {t["detection"] for t in res["tripwires"]}
        closed = Counter(c["rule"] for c in (res.get("shadows") or {}).get("catch") or [])
        for det in watchers:
            if det in past:
                p = past[det]
                text = (f"walked past on {count(p['routes'], 'route')} by {count(len(p['ways']), 'way')}, the first: "
                        f"{next(iter(p['ways'].values()))}"
                        + (f"; its shadows, deployed, catch {count(closed[det], 'way')} past it" if closed.get(det) else ""))
            elif dark.get(det):
                text = f"the step it watches goes unseen on {count(dark[det], 'route')}: its record is not in the export from the host walked"
            else:
                text = "no route walks past it here"
            out[det]["blindpath"] = {"says": text}
        for c in (res.get("yours") or {}).get("catch") or []:
            for det in c["by"]:
                now = out[det].get("blindpath", {}).get("says", "")
                text = f"catches a way past {c['rule']} ({c['variant']})"
                out[det]["blindpath"] = {"says": text if not now or now == "no route walks past it here" else f"{now}; {text}"}
    if "deceive" in f:
        for x in f["deceive"]["decoys"]:
            text = f"decoy {x['state']}" + (f" on {', '.join(x['armed_on'])}" if x["armed_on"] else "")
            if x["unproven_on"]:
                text += " (its sensor's quiet is not proven there)"
            if x["touched"]:
                text += f", touched {count(x['touched'], 'time')}"
            now = out[x["detection"]].get("deceive")
            out[x["detection"]]["deceive"] = {"says": text if not now or text in now["says"] else f"{now['says']}; {text}"}
        for k in f["deceive"].get("yours") or []:
            if k["detection"]:
                touches = sum(one["touches"] for one in k["decoys"].values())
                shown = sum(1 for one in k["decoys"].values() if one["canary"])
                out[k["detection"]]["deceive"] = {"says": f"{count(len(k['identities']), 'decoy')} of yours, {k['state']}"
                                                          + (f", touched {count(touches, 'time')}" if touches else "")
                                                          + (f", {shown} seen to fire on a canary's touch" if shown else "")}
                wire = next((t for t in (f.get("blindpath") or {}).get("tripwires") or [] if t["detection"] == k["library_rule"]), None)
                if wire:                            # no step of the route is its own: it stands where the library's decoy of its kind does
                    out[k["detection"]]["blindpath"] = {"says": "a tripwire" + (f" at the {wire['stage']} stage" if wire["stage"] else "")
                                                                + f", as the library's decoy of its kind. It catches: {wire['catches']}"}
    if "infer" in f:
        made: Counter = Counter(a["rule"] for a in f["infer"].get("alerts") or [])
        missed: Counter = Counter()
        for a in f["infer"].get("alerts") or []:
            for step in a.get("before") or []:
                if not step.get("seen"):
                    for place in step.get("on") or []:
                        for w in [*place.get("ways", []), *place.get("dark", [])]:
                            missed[w["rule"]] += 1
        for det in set(made) | set(missed):
            parts = ([f"{made[det]} of its alerts read for the steps before them"] if made[det] else []) + \
                    ([f"named {count(missed[det], 'time')} at a step that raised nothing"] if missed[det] else [])
            out[det]["infer"] = {"says": "; ".join(parts)}
    return out


def own_of(s: Scan) -> tuple[list[Any], list[dict]]:
    """The rules given with --rules, read and not read; none when the scan was made without them."""
    return getattr(s, "own", None) or ([], [])


def own_names(s: Scan) -> dict[str, str]:
    """The file of each rule given that the engine reads -> the name the techniques call it by."""
    return {str(Path(d.file).resolve()): d.id for d in own_of(s)[0]}


def certified(row: dict) -> tuple[str, str]:
    """What certify's answer for a rule from outside asks for."""
    told = row.get("outside") or {}
    return {
        "refused": ("hold", f"RASD cannot read it: {row.get('refused')}"),
        "slips": ("fix first", f"{len(told.get('evasions') or [])} spelling(s) of its own firing event slip past it"),
        "may slip": ("prove first", f"{len(told.get('plausible') or [])} spelling(s) may slip past it: run each against the program it names"),
        "held": ("deploy", "every spelling RASD knows still fires it"),
        "not tried": ("deploy", "RASD knows no spelling that applies to it"),
    }[rule_state(row)]


def decisions(s: Scan, chosen: list[str]) -> list[dict]:
    rows = []
    yours = {d.id for d in own_of(s)[0]}
    for det, told in says(s).items():
        asked = [(name, one) for name, one in told.items() if one.get("decision")]
        if "evidence" in told:                                   # adopt already read the export, and health with it
            asked = [(n, one) for n, one in asked if n not in (EXPORT, "health") or ORDER.index(one["decision"]) > ORDER.index(told["evidence"]["decision"])]
        by, top = max(asked, key=lambda x: ORDER.index(x[1]["decision"]))
        rows.append({"detection": det, **({"yours": True} if det in yours else {}), "decision": top["decision"], "why": top["why"],
                     "decided_by": by, "says": {name: one["says"] for name, one in told.items() if name == EXPORT or name in chosen}})
    named = own_names(s)
    unread = {str(Path(u["file"]).resolve()): u["why"] for u in own_of(s)[1]}
    for row in (s.found.get("certify") or {}).get("rules") or []:
        where = str(Path(row["id"]).resolve())
        if where in named:
            continue                                # read by the engine: its decision is among the rows above
        decision, why = certified(row)
        rows.append({"detection": Path(row["id"]).name, "yours": True, "decision": decision,
                     "why": why + (f"; the export was not read through it: {unread[where]}" if where in unread else ""),
                     "decided_by": "certify", "says": {"certify": rule_state(row)}})
    rows.sort(key=lambda r: (ORDER.index(r["decision"]), bool(r.get("yours")), r["detection"]))
    return rows


def last_step(counts: dict[str, int], export: str) -> str:
    if counts["hold"]:
        return f"next: {counts['hold']} held: bring their source into the SIEM, then rasd scan {export} again"
    if counts["fix first"]:
        return f"next: {counts['fix first']} wait on a fix named in their row; then rasd scan {export} again"
    if counts["prove first"]:
        return f"next: {counts['prove first']} need their record seen written once: rasd canary plan --rare lists the harmless events that do it"
    return f"next: nothing stands against deploying; keep the watch with rasd health {export} --save-baseline baseline.json"


# --------------------------------------------------------------------------- #
def choose(args: argparse.Namespace) -> list[str]:
    asked = [t for t in TECHNIQUES if (not args.only or t in args.only) and t not in args.skip]
    if "health" in asked and not args.baseline:
        if args.only and "health" in args.only:
            raise ScanError("health compares with an earlier export: give it with --baseline")
        asked.remove("health")
    if not asked:
        raise ScanError("nothing left to run: --only and --skip removed every technique")
    if args.mine and "deceive" not in asked:
        raise ScanError("--mine gives decoys of your own to deceive: choose deceive with it")
    if args.witnessed and "evidence" not in asked:
        raise ScanError("--witnessed gives a run of your own to evidence: choose evidence with it")
    return asked


def assess(args: argparse.Namespace) -> dict:
    chosen = choose(args)
    export = " ".join(args.logs)
    done = []
    with tempfile.TemporaryDirectory() as tmp:
        s = Scan(args, Path(tmp))
        for name in chosen:
            if not args.quiet:
                print(f"{DIM}  {name} ...{RESET}", end="\r", flush=True)
            one: dict[str, Any] = {"technique": name}
            start = time.monotonic()
            try:
                s.found[name] = result = RUN[name](s)
            except (Exception, SystemExit) as err:            # one technique that cannot answer does not silence the others
                one["failed"] = (str(err).strip().splitlines() or [type(err).__name__])[-1]
            else:
                one.update(took=took(name, s), headline=headline(name, result), findings=findings(name, result),
                           next=after(name, result, export), result=result)
            one["seconds"] = round(time.monotonic() - start, 1)
            done.append(one)
        try:
            rows = decisions(s, chosen)
        except (Exception, SystemExit) as err:
            raise ScanError(f"the export could not be read through the rules: {(str(err).strip().splitlines() or ['no detail'])[-1]}") from err
        own = s.own
    counts = {d: sum(1 for r in rows if r["decision"] == d) for d in ORDER}
    ran = [one["technique"] for one in done if "failed" not in one]
    return {"rasd_scan": 2, "rasd": VERSION, "export": args.logs, "profile": args.profile, "assets": args.assets,
            "baseline": args.baseline, "rules": args.rules, **({"mine": args.mine} if args.mine else {}), "chosen": chosen,
            "rests_on": ran, "not_chosen": [t for t in TECHNIQUES if t not in chosen], "techniques": done, "decisions": rows,
            "counts": counts, "next": last_step(counts, export),
            "not_read": not_read(args, chosen, own[1] if args.rules or args.mine else None),
            **({"yours": {"rules": [d.id for d in own[0]], "counts": {d: sum(1 for r in rows if r.get("yours") and r["decision"] == d) for d in ORDER},
                          "not_read": own[1]}} if args.rules or args.mine else {})}


def not_read(args: argparse.Namespace, chosen: list[str], unread: list[dict] | None = None) -> list[str]:
    out = []
    if not args.baseline:
        out.append("health: one export cannot show whether a record keeps arriving; give an earlier export with --baseline")
    if args.mine:
        readers = [t for t in ("health", "evidence", "silence", "blindpath", "infer") if t in chosen]
        out.append("your own decoys: read by deceive; the rule of each kind is the library's with your identities, read as a rule of "
                   "yours by " + (", ".join(readers) or "no other technique chosen")
                   + ". Whether a decoy exists, and whether it fits its surroundings, is not read")
    elif "deceive" in chosen:
        out.append("deceive: no decoy of your own was given; --mine KIND:IDENTITY adds them. The library's decoys are read")
    if args.rules:
        beside = [t for t in ("certify", "shadow", "health", "evidence", "silence", "blindpath", "infer") if t in chosen]
        out.append("your own rules: read by " + (", ".join(beside) or "none of the techniques chosen"))
    if args.rules or args.mine:
        out += [f"{u['detection']} (yours): {u['why']}" for u in unread or []]
    if not args.rules and "certify" in chosen:
        out.append("certify: no rule of your own was given; --rules FILE_OR_FOLDER adds them. The library's gaps are read "
                   "from its behaviour specs; `rasd certify` proves them again")
    left = [t for t in TECHNIQUES if t not in chosen and (t != "health" or args.baseline)]
    if left:
        out.append(f"not chosen: {', '.join(left)}. The decisions do not rest on them")
    return out


def show(doc: dict) -> None:
    print(f"{BOLD}RASD scan{RESET} · {', '.join(Path(p).name for p in doc['export'])} · {', '.join(doc['chosen'])}\n")
    for one in doc["techniques"]:
        name = one["technique"]
        print(f"{BOLD}{name:<10}{RESET} {ASKS[name]}  {DIM}({one['seconds']} s){RESET}")
        if "failed" in one:
            print(f"  {RED}did not finish{RESET}: {one['failed']}\n  run it alone for the whole message: rasd {name} ...\n")
            continue
        for line in one["took"]:
            print(f"  {DIM}from {line}{RESET}")
        print(f"  {one['headline']}")
        for line in one["findings"]:
            print(f"  {DIM}- {line}{RESET}")
        print(f"  {GREEN}{one['next']}{RESET}\n")
    width = max((len(r["detection"]) + (8 if r.get("yours") else 0) for r in doc["decisions"]), default=20)
    print(f"{BOLD}decisions{RESET}  one for each detection, resting on the export" + "".join(f", {t}" for t in doc["rests_on"]))
    last = None
    for r in doc["decisions"]:
        if r["decision"] != last:
            last = r["decision"]
            print(f"  {last.upper()}  ({doc['counts'][last]})")
        by = "" if r["decided_by"] in (EXPORT, "evidence") else f"  {DIM}[{r['decided_by']}]{RESET}"
        print(f"    {(r['detection'] + (' (yours)' if r.get('yours') else '')):<{width}}  {r['why']}{by}")
    print("\n  " + " · ".join(f"{doc['counts'][d]} {d}" for d in ORDER))
    if doc.get("yours"):
        mine = doc["yours"]["counts"]
        print(f"  of them yours: {sum(mine.values())} (" + ", ".join(f"{n} {d}" for d, n in mine.items() if n) + ")")
    print(f"  {GREEN}{doc['next']}{RESET}\n")
    for line in doc["not_read"]:
        print(f"{YELLOW}not read{RESET}  {line}")
    print(f"{DIM}Each technique is its own command: rasd NAME prints everything it found (rasd techniques).{RESET}")


def cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(doc: dict) -> str:
    cols = [EXPORT, *doc["rests_on"]]
    out = ["# RASD scan", "", f"Export: {', '.join(f'`{Path(p).name}`' for p in doc['export'])}. RASD {doc['rasd']}. "
           f"Techniques chosen: {', '.join(doc['chosen'])}. One run, nothing left running.", "",
           "## Decisions", "",
           "One for each detection: the most cautious decision a chosen technique gives, and the technique that gave it. "
           "The other columns are what each technique found about the detection.", "",
           "| Detection | Decision | Why | Decided by | " + " | ".join(c.capitalize() for c in cols) + " |",
           "|---|---|---|---|" + "---|" * len(cols)]
    for r in doc["decisions"]:
        name = f"`{r['detection']}`" + (" (yours)" if r.get("yours") else "")
        out.append(f"| {name} | {r['decision']} | {cell(r['why'])} | {r['decided_by']} | "
                   + " | ".join(cell(r["says"].get(c, "")) for c in cols) + " |")
    out += ["", " · ".join(f"{doc['counts'][d]} {d}" for d in ORDER) + ".", "", doc["next"][0].upper() + doc["next"][1:], ""]
    for one in doc["techniques"]:
        name = one["technique"]
        out += [f"## {name}", "", f"**{ASKS[name]}**", ""]
        if "failed" in one:
            out += [f"Did not finish: {one['failed']}", ""]
            continue
        out += [f"Taken from {line}." for line in one["took"]] + ([""] if one["took"] else [])
        out += [one["headline"], ""]
        out += [f"- {line}" for line in one["findings"]]
        out += ["", one["next"][0].upper() + one["next"][1:], ""]
    if doc["not_read"]:
        out += ["## Not read", ""] + [f"- {line}" for line in doc["not_read"]] + [""]
    return "\n".join(out)


def names(value: str | None) -> list[str]:
    asked = [FORMER.get(x, x) for x in (x.strip().lower() for x in (value or "").split(",")) if x]
    unknown = [x for x in asked if x not in TECHNIQUES]
    if unknown:
        raise ScanError(f"no technique named {', '.join(unknown)}: {', '.join(TECHNIQUES)}")
    return asked


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="*", help="JSONL exports")
    ap.add_argument("--profile")
    ap.add_argument("--assets")
    ap.add_argument("--users")
    ap.add_argument("--baseline", nargs="+", default=[], metavar="PATH")
    ap.add_argument("--rules", nargs="+", default=[], metavar="PATH")
    ap.add_argument("--mine", nargs="+", default=[], metavar="KIND:IDENTITY")
    ap.add_argument("--scanner", nargs="+", default=[], metavar="IP")
    ap.add_argument("--proved")
    ap.add_argument("--witnessed")
    ap.add_argument("--from", dest="start", metavar="TIME")
    ap.add_argument("--to", dest="end", metavar="TIME")
    ap.add_argument("--only")
    ap.add_argument("--skip")
    ap.add_argument("--out")
    ap.add_argument("--json")
    ap.add_argument("--sample", action="store_true")
    ap.add_argument("--quiet", action="store_true", help="no progress line")
    args = ap.parse_args()
    if args.sample:
        args.logs = [str(SAMPLE / "lab-day.jsonl")]
        args.assets, args.users = str(SAMPLE / "assets.csv"), str(SAMPLE / "users.csv")
    if not args.logs:
        ap.error("give an export (JSON lines), or --sample")
    if args.scanner and not args.mine:
        ap.error("--scanner belongs to decoys of your own: give it with --mine")
    if args.witnessed and not (args.rules or args.mine):
        ap.error("--witnessed is a run of your own, read for rules of your own: give them with --rules")
    try:
        missing = [p for p in [*args.logs, *args.baseline, args.assets, args.users, args.proved, args.witnessed] if p and not Path(p).is_file()]
        missing += [p for p in args.rules if not Path(p).exists()]
        if missing:
            raise ScanError(f"no such file: {', '.join(missing)}")
        if not any(line.strip() for p in args.logs for line in Path(p).read_text(encoding="utf-8", errors="replace").splitlines()):
            raise ScanError("the export holds no record")
        args.only, args.skip = names(args.only), names(args.skip)
        doc = assess(args)
    except ScanError as e:
        print(f"rasd scan: {e}", file=sys.stderr)
        return 2
    show(doc)
    if args.out:
        write_output(args.out, report(doc))
        print(f"[+] report: {args.out}")
    if args.json:
        write_output(args.json, json.dumps(doc, indent=1, ensure_ascii=False, default=str) + "\n")
        print(f"[+] JSON: {args.json}")
    return 1 if any("failed" in one for one in doc["techniques"]) else 0


if __name__ == "__main__":
    sys.exit(main())

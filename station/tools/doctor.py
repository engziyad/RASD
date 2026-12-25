#!/usr/bin/env python3
"""
doctor.py - will these detections actually work on YOUR telemetry?

A rule can be perfect and still detect nothing: the log source is not collected,
a field is named differently by your pipeline, the command line is truncated, or
the event ID the rule needs is filtered out at the collector. `doctor` checks a
sample export of your own logs against every detection's contract and tells you,
before deployment, which detections are READY, DEGRADED, QUIET or BLIND, and why. Correlation
detections are checked through their base rule, with the fields they group and count.

Checks per detection
  * log source present        events routed to the rule's logsource exist
  * event IDs present         the EventIDs the rule selects on appear in the sample
  * field coverage            every required field is present and non-empty (%), counted over
                              the events the field matters for: when a selection pairs the field
                              with EventIDs, only those events (SubStatus is a 4625 field, not a
                              4771 one). A host that writes process starts into Sysmon's log and into
                              the Security log (4688) is judged on Sysmon's: the other log's copy is a
                              second witness, and it never had the fields it lacks
  * field naming              missing fields that exist under another common name
                              (ECS, CIM, 4688 names ...) -> exact mapping to add
  * truncation                CommandLine values piling up at a fixed maximum length
  * as delivered              records the rule matches as the host logged them and misses as the
                              export holds them: Sysmon writes each percent sign of a command line
                              twice, and a field a SIEM reads out of the event XML by a pattern keeps
                              its XML entities (&amp; for &). Each rule is run on both readings
                              (tools/sensor.py); a closing line says what the export holds

Telemetry profiles (profiles/) translate an export's own field names - Elastic ECS,
Splunk CIM, Sentinel ASIM, Defender advanced hunting - into the rules' names first:
--profile <name>, or --profile auto to use the best fit. Without --profile the export is
read as-is, and doctor says when a profile would fit it better.

Usage
  rasd doctor my-export.jsonl
  rasd doctor samples/doctor/ecs-export.jsonl --profile auto
  rasd doctor samples/doctor/ecs-export.jsonl --profile elastic-ecs --json doctor.json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DIM, GREEN, RED, RESET, YELLOW, load_detections, load_jsonl, write_output
from convert import logsource_key
import profiles
import sensor
import techniques
from replay import HOST_FIELDS, first, route
from sigma_engine import SigmaError, compile_rule

ALIASES = {
    "CommandLine": ["process.command_line", "command_line", "cmdline", "CommandLine_", "ProcessCommandLine", "process_command_line"],
    "Image": ["process.executable", "NewProcessName", "process_path", "FolderPath", "ImagePath_", "exe"],
    "ParentImage": ["process.parent.executable", "ParentProcessName", "parent_process_path", "InitiatingProcessFolderPath"],
    "OriginalFileName": ["process.pe.original_file_name", "original_file_name", "ProcessVersionInfoOriginalFileName"],
    "User": ["user.name", "SubjectUserName", "AccountName", "user"],
    "TargetImage": ["winlog.event_data.TargetImage", "target_process_path"],
    "SourceImage": ["winlog.event_data.SourceImage", "source_process_path"],
    "GrantedAccess": ["winlog.event_data.GrantedAccess", "granted_access"],
    "TargetObject": ["registry.path", "RegistryKey", "registry_path"],
    "Details": ["registry.data.strings", "RegistryValueData", "registry_value_data"],
    "EventID": ["event.code", "EventCode", "event_id", "winlog.event_id"],
    "ServiceName": ["service.name", "winlog.event_data.ServiceName", "Service_Name"],
    "ImagePath": ["service.executable", "winlog.event_data.ImagePath", "Service_File_Name"],
    "Provider_Name": ["winlog.provider_name", "SourceName", "Source"],
    "TicketEncryptionType": ["winlog.event_data.TicketEncryptionType", "Ticket_Encryption_Type"],
    "IpAddress": ["source.ip", "Client_Address", "winlog.event_data.IpAddress"],
    "Status": ["winlog.event_data.Status", "Failure_Code"],
}
TRUNCATION_LENGTHS = (255, 256, 512, 1000, 1024, 2048, 4000, 4096, 8191, 8192, 32767)


def flatten(ev: dict, prefix: str = "") -> dict:
    out = {}
    for k, v in ev.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(flatten(v, key + "."))
        else:
            out[key] = v
    return out


# The field that names what kind of record this is. A Windows log numbers its events; a decoy's own log numbers
# them as logtype, and writes kinds no rule reads (its services starting, with no client address) beside the
# ones a rule does. A field is judged over the kinds its rule reads, whatever the log calls them.
KIND_FIELD = {"opencanary/honeypot": "logtype"}


def kind_field(source: str | None) -> str:
    return KIND_FIELD.get(str(source), "EventID")


def kind_of(flat: dict, field: str = "EventID") -> str:
    """The kind of a flattened record, by the field its log names kinds with."""
    return str(flat.get("EventID", flat.get("event.code", ""))) if field == "EventID" else str(flat.get(field, ""))


def rule_event_ids(rule: dict, field: str = "EventID") -> set[str]:
    ids = set()
    def walk(sel):
        if isinstance(sel, dict):
            for k, v in sel.items():
                if k.split("|")[0] == field:
                    ids.update(str(x) for x in (v if isinstance(v, list) else [v]))
        elif isinstance(sel, list):
            for s in sel:
                walk(s)
    for name, sel in (rule.get("detection") or {}).items():
        if name != "condition" and not name.startswith("filter"):      # every positive selection
            walk(sel)
    return ids


def field_event_ids(rule: dict, field: str = "EventID") -> dict[str, set[str]]:
    """field -> the kinds of the positive selections that read it together with the kind (EventID, or `field`)."""
    out: dict[str, set[str]] = defaultdict(set)

    def walk(sel):
        if isinstance(sel, dict):
            ids = {str(x) for k, v in sel.items() if k.split("|")[0] == field
                   for x in (v if isinstance(v, list) else [v])}
            for k in sel:
                if ids and k.split("|")[0] != field:
                    out[k.split("|")[0]] |= ids
        elif isinstance(sel, list):
            for item in sel:
                walk(item)
    for name, sel in (rule.get("detection") or {}).items():
        if name != "condition" and not name.startswith("filter"):
            walk(sel)
    return out


def rule_kinds(rule: dict) -> tuple[str, set[str]]:
    """The field its log names kinds with, and the kinds the rule's positive selections read."""
    field = kind_field(logsource_key(rule))
    return field, rule_event_ids(rule, field)


def present(v) -> bool:
    return v not in (None, "", "-", [])


def carried(v) -> bool:
    """The record holds the field, even if only to say there is nothing to put in it.

    Sysmon writes OriginalFileName as "-" for a binary with no version resource, and Windows writes IpAddress
    as "-" for a logon that came from the host itself. Either dash is the sensor's answer, delivered whole; it
    is not a field the pipeline lost, and counting it as one marks a healthy source as degraded.
    """
    return v not in (None, "", [])


# The Windows log each source is written through. A sample can hold thousands of records of that log and
# none of the kind a rule reads, because the kind exists only when the thing it records happens: a cleared
# log, a new service, a decoy file opened. That is QUIET, not BLIND: the pipe is seen delivering, and listening
# cannot tell "nothing happened" from "the sensor does not record it". Only making it happen once can.
CARRIER = {"process_creation": "sysmon", "process_access": "sysmon", "registry_set": "sysmon", "file_event": "sysmon",
           "windows/security": "security", "windows/system": "system"}
# What a live host writes all day. Its absence from a log that is otherwise arriving is not quiet: it is off.
ROUTINE_SOURCES = {"process_creation"}
ROUTINE_IDS = {"4624"}
VERDICTS = ["READY", "DEGRADED", "QUIET", "BLIND"]
PROVE = "make it happen once on a test host (the detection's own test step) and look for the record"
OWN_LOSS = {"branch": "the rule still fires without it; the ways of firing that read it are blind",
            "exclusion": "only an exclusion reads it: the exclusion never applies, and the rule alerts on what it was written to leave out"}


def log_of(ev: dict) -> str | None:
    ch = str(ev.get("Channel") or ev.get("channel") or "").lower()
    if "sysmon" in ch and "linux" not in ch:
        return "sysmon"
    return "security" if ch.endswith("security") else "system" if ch.endswith("system") else None


def first_hand(raws: list[dict], flat: list[dict], log: str | None) -> list[dict]:
    """The records a rule is judged on, when a host writes the same thing into two logs.

    A process start is in Sysmon's log and, where process creation is audited, in the Security log too (4688),
    which holds no OriginalFileName. From a host that sends both, the Security copy is a second witness: a field
    it never had is not a field the pipeline lost. A host that sends only that copy is judged on it."""
    if log is None:
        return flat
    logs = [log_of(raw) for raw in raws]
    hosts = [first(raw, HOST_FIELDS).split(".")[0].lower() for raw in raws]
    both = {h for h, kept in zip(hosts, logs, strict=True) if kept == log}
    own = [f for f, h, kept in zip(flat, hosts, logs, strict=True) if kept == log or h not in both]
    return own or flat


def delivered(events: list[dict]) -> list[tuple[dict, dict, dict]]:
    """The records an export holds otherwise than the host logged them (tools/sensor.py): each as held, as logged,
    and what differs."""
    out = []
    for ev in events:
        back, undone = sensor.logged(ev)
        if undone:
            out.append((ev, back, undone))
    return out


def delivery_loss(rule: dict, changed: list[tuple[dict, dict, dict]]) -> dict | None:
    """The records a rule matches as the host logged them and misses as the export holds them: how many, and what
    stands between. None when there is none, or when the engine cannot read the rule."""
    if not changed:
        return None
    import ownrules                                     # imported here: ownrules is loaded only when a rule is read
    try:
        match = compile_rule(rule)
        reads = set(ownrules.read_fields(rule))
        lost, entities, percent = 0, set(), False
        for held, back, undone in changed:
            if match(held) or not match(back):
                continue
            lost += 1
            coded = [k for k in undone.get("entities") or [] if k in reads] or list(undone.get("entities") or [])
            signs = sensor.PERCENT in undone
            # name what this rule trips over: where two things differ, undo one alone and see whether it is enough
            if signs and coded and match({**held, "CommandLine": sensor.received(held)}):
                percent = True
            elif signs and coded and match({**held, **{k: sensor.decoded(held[k]) for k in coded}}):
                entities.update(coded)
            else:
                percent = percent or signs
                entities.update(coded)
    except (SigmaError, KeyError, TypeError, ValueError):
        return None
    if not lost:
        return None
    return {"records": lost, "entities": sorted(entities), "percent": percent}


def delivery_lines(loss: dict) -> tuple[str, list[str]]:
    what = []
    fixes = []
    if loss["percent"]:
        what.append("Sysmon wrote each percent sign of the command line twice")
        fixes.append("let the rule's pattern take the sign once or twice (%%? in a regular expression): Sysmon writes it twice, "
                     "Security 4688 once")
    if loss["entities"]:
        what.append(f"{', '.join(loss['entities'])} hold{'s' if len(loss['entities']) == 1 else ''} XML entities (&amp; for &)")
        fixes.append(f"decode the XML entities of {', '.join(loss['entities'])} where the SIEM reads the field out of the event XML")
    return (f"{loss['records']} record(s) of the sample are the rule's as the host logged them and are missed as the export holds "
            f"them: {'; '.join(what)}"), fixes


def diagnose(events: list[dict], dets, profile: str | None = None) -> list[dict]:
    """profile: the name of the telemetry profile the events were normalised with (for messages)."""
    covers = None
    if profile and profile != profiles.NATIVE:
        covers = set((profiles.load(profile) or {}).get("covers") or [])
    flat = [flatten(e) for e in events]
    by_source = defaultdict(list)
    held = defaultdict(list)
    logs = Counter(log for log in (log_of(e) for e in events) if log)
    for raw, f in zip(events, flat, strict=True):
        src = route(raw) or route({k.split(".")[-1]: v for k, v in f.items()})
        if src:
            by_source[src].append(f)
            held[src].append(raw)
    changed: dict[str, list] = {}
    results = []
    for d in dets:
        src = logsource_key(d.rule)
        evs = by_source.get(src, [])
        dc = d.contract.get("data_contract", {})
        required = dc.get("required_fields", [])
        issues, fixes, coverage = [], [], {}
        verdict = "READY"
        if not evs:
            native = {"linux/process_creation": "Sysmon for Linux events", "webserver": "web server access logs"}.get(
                src, "native Windows / Sysmon events")
            log = CARRIER.get(src)
            if (log and logs[log] and src not in ROUTINE_SOURCES and not rule_event_ids(d.rule) & ROUTINE_IDS
                    and not (covers is not None and src not in covers)):
                results.append({"detection": d.id, "logsource": src, "events": 0, "verdict": "QUIET", "coverage": {},
                                "lacks": {"logsource": src, "event_ids": sorted(rule_event_ids(d.rule))},
                                "issues": [f"no '{src}' record among {logs[log]} events of the {log.capitalize()} log: "
                                           "nothing of the kind happened in the sample, or the sensor does not record it"],
                                "fixes": [PROVE]})
                continue
            why = (f"the {profile} profile has no record for log source '{src}' - collect the {native} for this rule"
                   if covers is not None and src not in covers else f"no events for log source '{src}' in the sample")
            results.append({"detection": d.id, "logsource": src, "events": 0, "verdict": "BLIND",
                            "lacks": {"logsource": src, "event_ids": sorted(rule_event_ids(d.rule))},
                            "issues": [why], "fixes": [], "coverage": {}})
            continue
        evs = first_hand(held[src], evs, CARRIER.get(src))
        kind, wanted_ids = rule_kinds(d.rule)
        if wanted_ids:
            seen_ids = {kind_of(f, kind) for f in evs}
            missing_ids = wanted_ids - seen_ids
            if missing_ids == wanted_ids:
                named = ", ".join(sorted(missing_ids))
                if wanted_ids & ROUTINE_IDS and kind == "EventID":
                    verdict = "BLIND"
                    issues.append(f"EventID {named} never appears in the sample")
                else:
                    why = (f"EventID {named} never appears among {len(evs)} events of its log: nothing of the kind happened "
                           "in the sample, or it is not audited") if kind == "EventID" else \
                          (f"none of the {len(wanted_ids)} kinds of record it reads ({kind}) is among {len(evs)} records of its "
                           "log: nothing of the kind happened in the sample")
                    results.append({"detection": d.id, "logsource": src, "events": len(evs), "verdict": "QUIET", "coverage": {},
                                    "lacks": {"logsource": src, "event_ids": sorted(missing_ids) if kind == "EventID" else []},
                                    "issues": [why], "fixes": [PROVE]})
                    continue
        scopes = field_event_ids(d.rule, kind)
        derived = dc.get("read_from") == "rule"
        for field in required:
            if field == kind and wanted_ids:
                continue                                  # the kind itself: read above, record by record
            ids = scopes.get(field) or wanted_ids
            pool = [f for f in evs if kind_of(f, kind) in ids] if ids else evs
            if not pool:
                continue                                  # none of its events in the sample: reported above
            missing = [f for f in pool if not carried(f.get(field))]
            unfilled = len(pool) >= 20 and all(f.get(field) == "-" for f in pool)
            pct = round(100 * (len(pool) - len(missing)) / len(pool), 1)
            coverage[field] = pct
            alias = None
            if missing:
                alias = max(ALIASES.get(field, []), key=lambda a: sum(1 for f in missing if present(f.get(a))), default=None)
                if alias and sum(1 for f in missing if present(f.get(alias))) < 0.5 * len(missing):
                    alias = None
            risk = str((dc.get("telemetry_risk") or {}).get(f"missing_{field.lower()}", "critical")).lower()
            if derived and risk != "critical":
                # a rule from outside, and a field it can fire without: only its absence from every record is a finding
                if pct == 0:
                    issues.append((f"field '{field}' missing, but '{alias}' exists" if alias else f"field '{field}' missing") + " - " + OWN_LOSS[risk])
                    if verdict != "BLIND":
                        verdict = "DEGRADED"
                    if alias:
                        fixes.append(f"add '{field}: [{alias}]' for {src} to a profile in profiles/ and pass --profile")
                continue
            if pct == 0:
                issues.append(f"field '{field}' missing, but '{alias}' exists" if alias else f"required field '{field}' missing")
                if risk != "critical" and not alias:
                    # the contract says the rule keeps working without it, on its other branches
                    issues[-1] += f" - the contract rates this {risk}: the branches that read it are blind"
                    if verdict != "BLIND":
                        verdict = "DEGRADED"
                else:
                    verdict = "BLIND"
            elif pct < 95:
                if verdict != "BLIND":
                    verdict = "DEGRADED"
                issues.append(f"'{field}' empty in {100 - pct:.0f}% of events"
                              + (f" (those events carry it as '{alias}')" if alias else ""))
            elif unfilled:
                if verdict != "BLIND":
                    verdict = "DEGRADED"
                issues.append(f"'{field}' is '-' in every one of {len(pool)} events: the sensor writes it and never fills it")
            if alias:
                fixes.append(f"add '{field}: [{alias}]' for {src} to a profile in profiles/ and pass --profile")
        cmds = [c for c in (f.get("CommandLine") for f in evs) if isinstance(c, str)]
        if cmds:
            lengths = Counter(len(c) for c in cmds)
            for L in TRUNCATION_LENGTHS:
                if lengths.get(L, 0) >= max(3, 0.02 * len(cmds)):
                    if verdict == "READY":
                        verdict = "DEGRADED"
                    issues.append(f"{lengths[L]} command lines are exactly {L} chars - likely truncated at the collector")
        if src not in changed:
            changed[src] = delivered(held[src])
        loss = delivery_loss(d.rule, changed[src])
        if loss:
            if verdict == "READY":
                verdict = "DEGRADED"
            line, how = delivery_lines(loss)
            issues.append(line)
            fixes.extend(how)
        results.append({"detection": d.id, "logsource": src, "events": len(evs), "verdict": verdict,
                        "issues": issues, "fixes": fixes, "coverage": coverage, **({"delivery": loss} if loss else {})})
    yours = {d.id for d in dets if getattr(d, "yours", False)}
    for row in results:
        if row["detection"] in yours:
            row["yours"] = True
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--filter")
    ap.add_argument("--json")
    ap.add_argument("--profile", help="telemetry profile from profiles/ (or 'auto') the export is written in")
    ap.add_argument("--rules", nargs="+", default=[], metavar="PATH",
                    help="Sigma rules of your own, files or folders: judged beside the library's, each by the fields it reads")
    args = ap.parse_args()
    import ownrules
    try:
        own, unread = ownrules.load(args.rules) if args.rules else ([], [])
    except ownrules.OwnRulesError as e:
        print(f"  {RED}✗{RESET} {e}")
        return 2
    raw = [e for p in args.logs for e in load_jsonl(Path(p))]
    events, used = profiles.apply(raw, args.profile)
    from types import SimpleNamespace
    from correlation_engine import load_correlations         # imported here: correlation_engine imports replay
    corrs = [SimpleNamespace(id=c.id, rule=c.base, contract=c.contract) for c in load_correlations(args.filter)]
    res = diagnose(events, [*load_detections(args.filter), *corrs, *own], used)
    colour = {"READY": GREEN, "DEGRADED": YELLOW, "QUIET": DIM, "BLIND": RED}
    print(f"{BOLD}Telemetry readiness for {len(events)} sample events · profile {used}{RESET}\n")
    for r in res:
        name = r["detection"] + (" (yours)" if r.get("yours") else "")
        print(f"  {colour[r['verdict']]}{r['verdict']:<9}{RESET} {name:<48} {DIM}{r['events']} events · {r['logsource']}{RESET}")
        for i in r["issues"]:
            print(f"            {DIM}- {i}{RESET}")
        for f in r["fixes"]:
            print(f"            {GREEN}+ fix: {f}{RESET}")
    for u in unread:
        print(f"  {DIM}NOT READ  {u['detection'] + ' (yours)':<48} {u['why']}{RESET}")
    changed = delivered(events)
    if changed:
        coded = Counter(k for _held, _back, undone in changed for k in undone.get("entities") or [])
        doubled = sum(1 for _held, _back, undone in changed if sensor.PERCENT in undone)
        parts = ([f"{sum(coded.values())} field value(s) hold XML entities ({', '.join(f'{k} {n}' for k, n in coded.most_common(4))}"
                  f"{', ...' if len(coded) > 4 else ''})"] if coded else []) \
            + ([f"{doubled} Sysmon command line(s) hold each percent sign twice"] if doubled else [])
        hit = sum(1 for r in res if r.get("delivery"))
        print(f"\n  {DIM}as delivered: {'; '.join(parts)}. "
              + (f"{hit} rule(s) above miss records because of it" if hit else "No rule above misses a record because of it") + f"{RESET}")
    tally = Counter(r["verdict"] for r in res)
    print(f"\n{BOLD}{tally.get('READY', 0)} ready · {tally.get('DEGRADED', 0)} degraded · {tally.get('QUIET', 0)} quiet · {tally.get('BLIND', 0)} blind{RESET}"
          + (f" · {sum(1 for r in res if r.get('yours'))} of them yours" if own else "")
          + (f" · {len(unread)} of yours not read" if unread else ""))
    if not args.profile:
        best, scores = profiles.detect(raw)
        if best != profiles.NATIVE and scores[best] > scores[profiles.NATIVE]:
            print(f"\n{YELLOW}This export looks like {best}: {profiles.fit_text(best, scores, len(raw))}.{RESET}")
            print(f"  rasd doctor {' '.join(args.logs)} --profile {best}")
    if args.json:
        write_output(args.json, json.dumps(res, indent=2) + "\n")
    print(techniques.after("doctor", {"rows": res}, " ".join([*args.logs, *(["--rules", *args.rules] if args.rules else [])])))
    return 0


if __name__ == "__main__":
    sys.exit(main())

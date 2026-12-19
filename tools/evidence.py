#!/usr/bin/env python3
"""
evidence.py - turn a real lab run into committed, verifiable detection evidence.

Synthetic samples prove the rule logic. Only a real run proves the whole loop: the
technique runs, Windows writes the event, the collector exports it, the parser keeps the
fields, the rule fires, the SIEM raises the alert, the analyst has the artifacts, and the
host is clean afterwards. evidence.py joins the pieces of a lab run:

  emulation-results.json   from red/Invoke-RasdEmulation.ps1 or red/run_red.py
                           (each step: expected detections, host, UTC window, cleanup
                           status, collected artifacts with SHA-256)
  lab-export.jsonl         from red/Export-LabTelemetry.ps1 on the same VM
                           (plus the domain controller's export for Kerberos)
  siem-alerts.csv|jsonl    optional: the alerts your SIEM raised in the same window
                           (a Splunk or Sentinel export; see --siem-alerts)

For every executed step it replays the exported events through each detection the step
is expected to trigger, inside the step's time window plus a grace period. An event counts
only when it is bound to the run: logged on the emulation host (or, for a network event a
DC logged, with the host's own IP or name as the client; or on the lab target a remote step
named with -Target, when it carries the step's token; or, for a record that names no host at
all, such as an API server's audit log, when it carries the step's token) and - where the test
declares a `bind` token - carrying this run's marker. Then it writes
detect/detections/<id>/evidence.md ONLY when the rule really fired. The file's front
matter carries everything the Operational Score is computed from:

  Lab evidence        35  the rule fired on telemetry exported from the lab
  SIEM result         25  the SIEM raised a matching alert in the window
  Detection latency   15  step start -> SIEM alert (<=60 s: 15, <=5 min: 10, <=15 min: 5)
  DFIR evidence       15  the runner collected and hashed the test's artifacts
  Cleanup             10  the cleanup script verified the host is clean

plus the SHA-256 of every input file, so anyone holding the raw exports can verify it.
A detection whose step ran but did not fire is reported as MISSED and the command fails -
a miss is never written down as evidence.

Correlation detections (a step's `correlations`) are evaluated the same way over the base
rule's events bound to the run - inside the step window, logged on the emulation host or
naming it as the client - and fire only when those events alone reach the correlation's
threshold. Their evidence goes to detect/correlations/<id>/evidence.md, with the alerting
window, group and count; latency runs to the event that reached the threshold.

--run reads the whole lab run at once: the zip Invoke-RasdLabRun.ps1 packed (checked against
the .sha256 beside it) or its folder, plus the exports made after it (the DC export, the SIEM
alert export). It finds emulation-results.json, checks every file against the run's manifest
and every collected artifact against the hash the runner recorded, takes JSON lines exports as
telemetry and alert exports as SIEM alerts, and refuses anything that does not add up. Two more
files can stand beside a run whose lab had a live SIEM (red/lab/splunk_lab.py writes them):
siem.json, the SIEM's own description, which goes into each evidence.md that carries an alert,
and siem-searches.json, what the SIEM answered to every saved search, which is kept with the
run and compared with its hash but never read as evidence.
--strict, for tamper-evident evidence, accepts only inputs anchored by a hash recorded when they
were written: the zip's .sha256, a manifest listing every file of the run, and a .sha256 beside
every export (see discover()).

A run whose every file may be public - machines that existed for the run, accounts that mean
nothing - can be kept in the repository: --keep NAME copies what --run read into
purple/lab_runs/NAME and records how it was read. From then on the evidence made from it is not
a statement to be trusted but a result to be recomputed:

  --check     reads every kept run again and fails unless each evidence.md that cites one is,
              byte for byte, what this command writes from it today, with today's rules. A rule
              edited until it no longer fires on its lab run loses its evidence in the same
              build. Evidence whose run is not kept is listed, and left alone.
  --refresh   rewrites the evidence of every kept run (after a rule's title or fields changed)
  --page      writes purple/lab_runs/README.md: the kept runs, their files and what they carry

A run you made yourself, with your own steps and not RASD's tests, is read with --steps (tools/ownrun.py): each
step's records, every rule that fired on them (the library's, its shadows, your own with --rules), what you
expected and what the SIEM raised. It writes a report of yours and nothing into the library.

Usage
  rasd evidence --steps my-run.yml --logs export.jsonl --rules my-rules/ --out my-run.md
  rasd evidence --run lab-20261012-101500.zip dc-export.jsonl siem-alerts.csv
  rasd evidence --run lab-20261012-101500.zip dc-export.jsonl siem-alerts.csv --strict
  rasd evidence --run red/results/lab-20261012-101500 --dry-run
  rasd evidence --results emulation-results.json --logs lab-export.jsonl
  rasd evidence --results emulation-results.json --logs lab-export.jsonl dc-export.jsonl --siem-alerts siem-alerts.csv
  rasd evidence --results r.json --logs ws.jsonl --dry-run
  rasd evidence --run lab-windows.zip --strict --keep hosted-1234 --note "where the run was made"
  rasd evidence --check
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (BOLD, DIM, GREEN, PURPLE, RED, RESET, ROOT, YELLOW, carries_token, expand_token, load_detections,
                    load_jsonl, write_output)
from common import read_text as common_read_text
from correlation_engine import (CorrelationError, evaluate as evaluate_correlation, group_label, iso,
                         load_correlations, value_reader)
from convert import logsource_key
import profiles
from replay import HOST_FIELDS, USER_FIELDS, first, is_network, parse_time, route
from sigma_engine import SigmaError, compile_rule
from validate import rule_fields

FORMAT_VERSION = 1
EARLY_SECONDS = 5                 # clock skew allowance before a step starts
DEFAULT_GRACE, DEFAULT_SIEM_GRACE = 120, 900      # seconds after a step: for its events, and for the SIEM's alert
SIEM_TIME = ("_time", "TimeGenerated", "time", "timestamp", "StartTime", "trigger_time", "@timestamp")
SIEM_NAME = ("search_name", "savedsearch_name", "ss_name", "AlertName", "alert_name", "rule", "rule_name",
             "title", "name", "DisplayName")
SIEM_HOST = ("host", "alert_host", "dest", "Computer", "CompromisedEntity", "hostname", "DeviceName")
SERVER_LOGGED = ("windows/security", "webserver")   # log sources a server writes for the client that acted
SIEM_EVENT_SPAN = ("first_event", "last_event")    # time range of the events the alert summarised (RASD Splunk app)
OPERATIONAL_WEIGHTS = {"Lab evidence": 35, "SIEM result": 25, "Detection latency": 15, "DFIR evidence": 15,
                       "Cleanup": 10}


MANIFEST = "lab-run-manifest.json"     # written by red/lab/Invoke-RasdLabRun.ps1 next to the results


def verify_manifest(path: Path | None, inputs: list[Path]) -> tuple[dict | None, list[str]]:
    """Every input the lab run's manifest lists must still have the SHA-256 recorded at the
    end of the run: a results file from one run and an export from another, or an edited
    export, is refused before anything is written."""
    if path is None or not path.exists():
        return None, []
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    recorded = {re.split(r"[\\/]", str(f.get("path", "")))[-1].lower(): str(f.get("sha256", "")).lower()
                for f in doc.get("files") or [] if isinstance(f, dict)}
    errors, verified = [], []
    for p in inputs:
        want = recorded.get(p.name.lower())
        if want is None:
            continue
        if want != sha256(p):
            errors.append(f"{p.name}: SHA-256 differs from the one {path.name} recorded for this run")
        else:
            verified.append(p.name)
    return {"file": path.name, "sha256": sha256(path), "verified": verified}, errors


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_results(path: Path) -> list[dict]:
    data = json.loads(common_read_text(path))                 # Windows PowerShell may add a BOM or write UTF-16
    return data if isinstance(data, list) else [data]


def load_siem(path: Path) -> list[dict]:
    """A Splunk / Sentinel alert export: CSV with a header row, JSON lines, or a JSON array."""
    text = common_read_text(path)
    if path.suffix.lower() == ".csv":
        return list(csv.DictReader(text.splitlines()))
    stripped = text.lstrip()
    if stripped.startswith("["):
        return json.loads(stripped)
    return load_jsonl(path)


def short(host: str) -> str:
    return str(host or "").split(".")[0].lower()


def step_time(step: dict, key: str) -> datetime | None:
    return parse_time({"TimeCreated": step.get(key)}) if step.get(key) else None


_STEP_DETECTIONS: dict[tuple[str, str], list[str]] | None = None


def step_detections_today(test: str | None, step: str | None) -> list[str]:
    """The detections an offensive test's step names today (red/<platform>/<test>/test.yml), or none."""
    global _STEP_DETECTIONS
    if _STEP_DETECTIONS is None:
        import red
        _STEP_DETECTIONS = {(str(t.get("id")), str(s.get("id"))): list(s.get("detections") or [])
                            for t in red.load_tests() for s in t.get("steps") or [] if isinstance(s, dict)}
    return list(_STEP_DETECTIONS.get((str(test), str(step)), [])) if test and step else []


def expected_detections(step: dict, dets) -> list:
    wanted = step.get("detections") or []
    if isinstance(wanted, str):
        wanted = [wanted]
    if not wanted:
        # a step the run recorded with no detection (a campaign stage that was a gap then) is read with what its
        # offensive test's step names today, when it names one
        wanted = step_detections_today(step.get("test"), step.get("step"))
    if wanted:
        return [d for d in dets if d.id in wanted]
    return [d for d in dets if d.technique == step.get("technique")]   # results without a detections list


CLIENT_FIELDS = ("IpAddress", "ClientAddress", "SourceAddress", "SourceNetworkAddress", "c-ip", "src_host")
WORKSTATION_FIELDS = ("WorkstationName", "Workstation")


def norm_ip(value) -> str:
    text = str(value or "").strip().lower()
    text = text[7:] if text.startswith("::ffff:") else text
    return "" if text in ("", "-") else text.split("%")[0]


def host_names(step: dict) -> set[str]:
    """The emulation host's names: DNS host name and NetBIOS name (cut at 15 characters,
    which is what Workstation fields and many forwarders use)."""
    return {short(n) for n in (step.get("host"), step.get("host_netbios")) if n}


def target_names(step: dict) -> set[str]:
    """Lab hosts a remote step acted on (-Target, recorded by the runner as `targets`)."""
    return {short(n) for n in step.get("targets") or [] if n}


def on_host(ev: dict, step: dict) -> tuple[bool, str]:
    """The event was logged on the emulation host, or it is a network event (4769, 4624 ...)
    logged by a DC or target whose client address or workstation IS the emulation host.
    Anything else - including a Kerberos ticket another machine requested in the same
    minute - is not evidence of this run."""
    names = host_names(step)
    logged_on = first(ev, HOST_FIELDS)
    if not names or short(logged_on) in names:
        return True, ""
    if not is_network(ev):
        return False, ""
    where = f"logged on {logged_on}" if logged_on != "-" else "logged by the server"   # a web access log names no host
    client = norm_ip(first(ev, CLIENT_FIELDS))
    if client and client in {norm_ip(i) for i in step.get("host_ips") or []}:
        return True, f"{where}; client address {client} is the emulation host"
    ws = first(ev, WORKSTATION_FIELDS)
    if ws != "-" and short(ws) in names:
        return True, f"{where}; workstation {ws} is the emulation host"
    return False, ""


def expected_correlations(step: dict, corrs) -> list:
    """Only the correlations the step names: a single-ticket Kerberoasting step must not be
    expected to raise a volume correlation of the same technique."""
    wanted = step.get("correlations") or []
    if isinstance(wanted, str):
        wanted = [wanted]
    return [c for c in corrs if c.id in wanted]


def is_host(value, step: dict) -> bool:
    """A group value names the emulation host: one of its addresses, or one of its names."""
    return bool(value) and (norm_ip(value) in {norm_ip(i) for i in step.get("host_ips") or []}
                            or short(value) in host_names(step))


def from_host(ev: dict, step: dict) -> bool:
    """The activity came FROM the emulation host: a network event (4625, 4771 ...) whose client is
    the host, or a local event logged on it. Unlike on_host, a network event logged on the host
    about another client - someone spraying AT the host - does not count."""
    client, ws = norm_ip(first(ev, CLIENT_FIELDS)), first(ev, WORKSTATION_FIELDS)
    if is_network(ev) and (client or ws != "-"):
        return is_host(client, step) or (ws != "-" and is_host(ws, step))
    names = host_names(step)
    return not names or short(first(ev, HOST_FIELDS)) in names


def own(t: datetime, start: datetime) -> bool:
    """The event is not from before the step began. Steps of one run are seconds apart, and the
    allowance for two clocks (EARLY_SECONDS) reaches back into the step before: an event from there
    is this step's only when the step has none of its own. A log that keeps whole seconds (a web
    access log) writes 46 for what happened at 46.9, so its events are held against the second the
    step began in."""
    return t >= (start if t.microsecond else start.replace(microsecond=0))


def correlation_hits(corr, step: dict, events: list[dict], grace: int) -> tuple[list[dict], list[dict]]:
    """The correlation's alerts that belong to this run, and the base events each one counted.

    A correlation grouped by the client (an address or workstation field) binds through its own
    group: every client value of the alert's group must name the emulation host, so a spray from
    another client - even one aimed AT the emulation host, which logs the failures - never counts.
    Any other correlation (no group-by, or grouped by the target) counts only events whose
    activity came from the host (from_host), and then alerts as usual."""
    start, end = step_time(step, "utc_start"), step_time(step, "utc_end")
    if not start:
        return [], []
    lo, hi = start - timedelta(seconds=EARLY_SECONDS), (end or start) + timedelta(seconds=grace)
    try:
        base, p = compile_rule(corr.base), corr.params
    except (SigmaError, CorrelationError):
        return [], []
    src = logsource_key(corr.base)
    window = [ev for ev in events if (t := parse_time(ev)) and lo <= t <= hi and route(ev) == src and base(ev)]
    clients = [g for g in p.group_by if g in CLIENT_FIELDS + WORKSTATION_FIELDS]
    if not clients:
        window = [ev for ev in window if from_host(ev, step)]

    def alerts(counted: list[dict]) -> list[dict]:
        fired = [a for a in evaluate_correlation(corr, counted, base_fn=base)
                 if all(is_host(a["group"][g], step) for g in clients)]
        return sorted(fired, key=lambda a: a["crossed_at"])

    # what the step before did counts towards this step's threshold only when the step's own events do not reach it
    mine = [ev for ev in window if (t := parse_time(ev)) and own(t, start)]
    fired = alerts(mine)
    return (mine, fired) if fired else (window, alerts(window))


def counted_events(corr, alert: dict, events: list[dict]) -> list[dict]:
    """The events an alert counted: its window and group, read the way the engine reads them."""
    p = corr.params
    read = value_reader(p)
    lo = alert["window_start"]
    hi = lo + timedelta(seconds=p.timespan)
    group = tuple(alert["group"].values())
    return [ev for ev in events if (t := parse_time(ev)) and lo <= t < hi
            and tuple(read(ev, g) for g in p.group_by) == group and (not p.counted or read(ev, p.counted))]


def other_events(alert: dict, step: dict, event_grace: int) -> bool:
    """The alert says which events it summarised (first_event to last_event, RASD Splunk app) and none
    of them is this step's: they ended before it began, or began after the time its own telemetry is
    read to. However long the SIEM then took to raise it, that is another run's alert."""
    start, end = step_time(step, "utc_start"), step_time(step, "utc_end")
    span = [siem_time(alert.get(f)) if alert.get(f) not in (None, "") else None for f in SIEM_EVENT_SPAN]
    if not (start and span[0] and span[1]):
        return False
    return span[1] < start - timedelta(seconds=EARLY_SECONDS) or span[0] > (end or start) + timedelta(seconds=event_grace)


def find_correlation_alerts(corr, step: dict, alerts: list[dict], grace: int,
                            event_grace: int = DEFAULT_GRACE) -> list[tuple[datetime, dict]]:
    """SIEM alerts of the correlation inside the window whose group is the emulation host
    (the RASD Splunk app writes the client address as alert_host)."""
    start, end = step_time(step, "utc_start"), step_time(step, "utc_end")
    if not start:
        return []
    lo, hi = start - timedelta(seconds=EARLY_SECONDS), (end or start) + timedelta(seconds=grace)
    keys = [k.lower() for k in (corr.id, corr.title, str(corr.rule.get("id", ""))) if k]
    ips = {norm_ip(i) for i in step.get("host_ips") or []}
    out = []
    for a in alerts:
        name = first(a, SIEM_NAME).lower()
        if name == "-" or not any(k in name for k in keys):
            continue
        t = siem_time(next((a[f] for f in SIEM_TIME if a.get(f)), None))
        if not t or not lo <= t <= hi:
            continue
        host = first(a, SIEM_HOST)
        if host != "-" and (ips or host_names(step)) and not is_host(host, step):
            continue                    # another client's spray in the same window
        if other_events(a, step, event_grace):
            continue
        out.append((t, a))
    return sorted(out, key=lambda x: x[0])


def run_token(det, step: dict) -> str | None:
    """The step's bind template for this detection, if the test declares one."""
    return (step.get("bind") or {}).get(det.id)


def find_hits(det, step: dict, events: list[dict], grace: int) -> list[tuple[datetime, dict, str]]:
    start, end = step_time(step, "utc_start"), step_time(step, "utc_end")
    if not start:
        return []
    lo, hi = start - timedelta(seconds=EARLY_SECONDS), (end or start) + timedelta(seconds=grace)
    src = logsource_key(det.rule)
    token = run_token(det, step)
    try:
        rule_matches = compile_rule(det.rule)                 # same verdicts as matches(), read once
    except SigmaError:
        return []
    hits = []
    for ev in events:
        t = parse_time(ev)
        if not t or not lo <= t <= hi or route(ev) != src:
            continue
        same, note = on_host(ev, step)
        if not same and token and first(ev, HOST_FIELDS) == "-" and carries_token(ev, token, step.get("marker", "")):
            # a control-plane record (an API server's audit log, a cloud's activity log) names no host: it is the
            # run's only through the token the run gave the objects it made
            same, note = True, "a control-plane record that names no host"
        if not same and token and short(first(ev, HOST_FIELDS)) in target_names(step):
            # a remote step (WinRM): the target logs what the session started. Only with a token,
            # so an unrelated process on the target in the same minute is not this run's evidence
            same, note = True, f"logged on {first(ev, HOST_FIELDS)}, the step's lab target"
        if not same:
            continue
        if not rule_matches(ev):
            continue
        if token and not carries_token(ev, token, step.get("marker", "")):
            continue                                      # fired, but on something this run did not create
        if token:
            note = "; ".join(x for x in (note, f"carries this run's token {expand_token(token, step.get('marker', ''))}") if x)
        hits.append((t, ev, note))
    hits.sort(key=lambda h: h[0])
    return [h for h in hits if own(h[0], start)] or hits


def find_alerts(det, step: dict, alerts: list[dict], grace: int, event_grace: int = DEFAULT_GRACE) -> list[tuple[datetime, dict]]:
    """SIEM alerts whose name carries the detection id, title or rule UUID, inside the window."""
    start, end = step_time(step, "utc_start"), step_time(step, "utc_end")
    if not start:
        return []
    lo, hi = start - timedelta(seconds=EARLY_SECONDS), (end or start) + timedelta(seconds=grace)
    keys = [k.lower() for k in (det.id, det.title, str(det.rule.get("id", ""))) if k]
    out = []
    for a in alerts:
        name = first(a, SIEM_NAME).lower()
        if name == "-" or not any(k in name for k in keys):
            continue
        t = siem_time(next((a[f] for f in SIEM_TIME if a.get(f)), None))
        if not t or not lo <= t <= hi:
            continue
        host = first(a, SIEM_HOST)
        # the record is logged by a server for the client that is the emulation host: a 4769 alert names the DC, a
        # decoy beacon's alert the web server (found on the lab's live SIEM, 19 Dec 2026); the record itself was bound
        # to the step by the client's address
        server_logged = logsource_key(det.rule) in SERVER_LOGGED
        if host != "-" and host_names(step) and not server_logged and short(host) not in host_names(step) | target_names(step):
            continue
        if other_events(a, step, event_grace):
            continue
        out.append((t, a))
    return sorted(out, key=lambda x: x[0])


def siem_time(raw) -> datetime | None:
    """ISO 8601 (with or without a colon in the offset) or epoch seconds, as naive UTC."""
    if raw is None:
        return None
    text = str(raw).strip()
    try:
        return datetime.fromtimestamp(float(text), timezone.utc).replace(tzinfo=None)
    except ValueError:
        pass
    m = re.match(r"^(.*[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)([+-]\d{2})(\d{2})$", text)
    if m:
        text = f"{m.group(1)}{m.group(2)}:{m.group(3)}"
    return parse_time({"TimeCreated": text})


def latency_points(seconds: float | None) -> int:
    if seconds is None:
        return 0
    return 15 if seconds <= 60 else 10 if seconds <= 300 else 5 if seconds <= 900 else 0


def lab_file_name(path: object) -> str:
    """The file name of a path the lab machine recorded, whichever machine reads it. A Windows lab's
    path read on Linux has no separator the reader knows, and taken whole it would put the lab
    machine's folders into the evidence."""
    parts = [p for p in re.split(r"[\\/]", str(path or "")) if p]
    return parts[-1] if parts else ""


def operational_score(front: dict) -> dict[str, int]:
    """Operational Score from an evidence.md front matter (see module docstring)."""
    fired = front.get("result") == "fired" and int(front.get("matched_events") or 0) >= 1
    siem = front.get("siem") or {}
    arts = [a for a in front.get("artifacts") or [] if isinstance(a, dict) and len(str(a.get("sha256", ""))) == 64]
    return {
        "Lab evidence": 35 if fired else 0,
        "SIEM result": 25 if fired and int(siem.get("alerts") or 0) >= 1 else 0,
        "Detection latency": latency_points(siem.get("latency_seconds")) if fired else 0,
        "DFIR evidence": 15 if fired and arts else 0,
        "Cleanup": 10 if fired and front.get("cleanup") == "verified" else 0,
    }


def run_inputs(front: dict, run: dict | None) -> None:
    if run:
        front["inputs"]["run"] = {"file": run["file"], "sha256": run["sha256"],
                                  "sha256_file": run.get("sha256_file", "absent")}
        if run.get("verification"):
            front["inputs"]["verification"] = run["verification"]


def run_command(run: dict | None, profile: str) -> list[str]:
    if not run:
        return []
    return [f"rasd evidence --run {' '.join([run['file'], *run.get('beside', [])])}"
            + (f" --profile {profile}" if profile != profiles.NATIVE else "")
            + (" --strict" if run.get("verification") == "strict" else "") + " --dry-run"]


def render(det, step: dict, hits, alerts, files: dict[str, str], results_name: str, results_sha: str,
           siem_files: dict[str, str], profile: str = profiles.NATIVE, manifest: dict | None = None,
           run: dict | None = None, platform: dict | None = None) -> str:
    t0, ev, note = hits[0]
    start = step_time(step, "utc_start")
    if start is None:
        raise ValueError("an executed step always has utc_start")
    latency = max(0.0, (t0 - start).total_seconds())
    keep = sorted(rule_fields(det.rule["detection"]) | {"EventID", "Channel", "Provider_Name"})
    excerpt = {k: ev[k] for k in ev if k in keep or k in HOST_FIELDS or k in ("UtcTime", "TimeCreated", "User")}
    artifacts = [{"file": lab_file_name(a.get("path")), "sha256": str(a.get("sha256", "")).lower()}
                 for a in step.get("artifacts") or [] if isinstance(a, dict)]
    front = {
        "rasd_evidence": FORMAT_VERSION,
        "detection": det.id,
        "technique": det.technique,
        "result": "fired",
        "run_utc": start.isoformat() + "Z",
        "host": step.get("host", ""),
        "test": step.get("test", ""),
        "step": step.get("step", ""),
        "marker": step.get("marker", ""),
        "bound_by": ("run token" if run_token(det, step) else "host and time window") + (
            "; client address" if note and "client address" in note else ""),
        "latency_seconds": round(latency, 3),
        "matched_events": len(hits),
        "cleanup": step.get("cleanup", "not-run"),
        "artifacts": artifacts,
        "siem": None,
        "inputs": {"results": {"file": results_name, "sha256": results_sha},
                   "telemetry": [{"file": n, "sha256": h} for n, h in files.items()],
                   "profile": profile},
    }
    if manifest:
        front["inputs"]["manifest"] = manifest
    run_inputs(front, run)
    if alerts:
        a_time, a = alerts[0]
        front["siem"] = {"alerts": len(alerts), "first_alert_utc": a_time.isoformat() + "Z",
                         "alert_name": first(a, SIEM_NAME),
                         "latency_seconds": round(max(0.0, (a_time - start).total_seconds()), 3),
                         # event logged -> alert: forwarding, indexing and the wait for the scheduled search
                         "pipeline_seconds": round(max(0.0, (a_time - t0).total_seconds()), 3)}
        if platform:
            front["siem"]["platform"] = platform_line(platform)
        front["inputs"]["siem"] = [{"file": n, "sha256": h} for n, h in siem_files.items()]
    score = operational_score(front)
    front["operational_score"] = sum(score.values())
    lines = ["---", yaml.safe_dump(front, sort_keys=False, allow_unicode=True).rstrip(), "---", "",
             f"# Lab evidence · {det.title}", "",
             "| | |", "|---|---|",
             f"| Emulation step | {step.get('name', '-')} |",
             f"| Host · user | {step.get('host', '-')} · {step.get('user', '-')} |",
             f"| Step window (UTC) | {step.get('utc_start', '-')} → {step.get('utc_end', '-')} |",
             f"| First matching event (UTC) | {t0.isoformat()} |",
             f"| Matching events | {len(hits)} |",
             "| SIEM alert | " + (f"{front['siem']['alert_name']} at {front['siem']['first_alert_utc']}"
                                   if alerts else "not provided") + " |",
             *([f"| SIEM | {front['siem']['platform']} |"] if alerts and platform else []),
             f"| Telemetry latency | {latency:.1f} s - step start → the event is logged "
             + ("by its source, which names no host |" if first(hits[0][1], HOST_FIELDS) == "-" else "on the host |"),
             "| SIEM alert latency | " + (f"{front['siem']['latency_seconds']:.0f} s - step start → the SIEM alert "
                                           "(scored)" if alerts else "-") + " |",
             "| SIEM pipeline delay | " + (f"{front['siem']['pipeline_seconds']:.0f} s - event → alert: forwarding, "
                                            "indexing and the wait for the scheduled search" if alerts else "-") + " |",
             f"| DFIR artifacts | {len(artifacts)} collected and hashed |",
             f"| Cleanup | {front['cleanup']} |",
             f"| Alert user | {first(ev, USER_FIELDS)} |"]
    if note:
        lines.append(f"| Note | {note} |")
    lines += ["", "## Operational Score", "",
              "| Area | Points |", "|---|---:|"]
    lines += [f"| {k} | {v} / {OPERATIONAL_WEIGHTS[k]} |" for k, v in score.items()]
    lines += [f"| **Total** | **{front['operational_score']} / 100** |", "",
              "## Matching event (fields the rule reads)", "", "```json",
              json.dumps(excerpt, indent=2, ensure_ascii=False), "```", "",
              "## Verify", "",
              "Hash the raw files and compare them with `inputs` above, then re-run:", "",
              "```bash", *run_command(run, profile),
              f"rasd evidence --results {results_name} --logs {' '.join(files)}"
              + (f" --siem-alerts {' '.join(siem_files)}" if siem_files else "")
              + (f" --profile {profile}" if profile != profiles.NATIVE else "") + " --dry-run",
              f"rasd explain {det.id} --event '{json.dumps(excerpt, ensure_ascii=False)}'",
              "```", "",
              "<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>", ""]
    return "\n".join(lines)


def render_correlation(corr, step: dict, bound: list[dict], alert: dict, siem_alerts, files: dict[str, str],
                       results_name: str, results_sha: str, siem_files: dict[str, str], profile: str = profiles.NATIVE,
                       manifest: dict | None = None, run: dict | None = None, platform: dict | None = None) -> str:
    p = corr.params
    start = step_time(step, "utc_start")
    if start is None:
        raise ValueError("an executed step always has utc_start")
    crossed = alert["crossed_at"]
    latency = max(0.0, (crossed - start).total_seconds())
    artifacts = [{"file": lab_file_name(a.get("path")), "sha256": str(a.get("sha256", "")).lower()}
                 for a in step.get("artifacts") or [] if isinstance(a, dict)]
    front = {
        "rasd_evidence": FORMAT_VERSION,
        "detection": corr.id,
        "technique": corr.technique,
        "result": "fired",
        "run_utc": start.isoformat() + "Z",
        "host": step.get("host", ""),
        "test": step.get("test", ""),
        "step": step.get("step", ""),
        "marker": step.get("marker", ""),
        "bound_by": "host and time window; client address",
        "latency_seconds": round(latency, 3),
        "matched_events": alert["event_count"],
        "correlation": {"condition": p.describe(), "window_start": iso(alert["window_start"]),
                        "group": alert["group"], p.metric: alert["metric"], "event_count": alert["event_count"],
                        "first_event": iso(alert["first_event"]), "last_event": iso(alert["last_event"]),
                        "threshold_reached": iso(crossed), "values": alert["values"]},
        "cleanup": step.get("cleanup", "not-run"),
        "artifacts": artifacts,
        "siem": None,
        "inputs": {"results": {"file": results_name, "sha256": results_sha},
                   "telemetry": [{"file": n, "sha256": h} for n, h in files.items()],
                   "profile": profile},
    }
    if manifest:
        front["inputs"]["manifest"] = manifest
    run_inputs(front, run)
    if siem_alerts:
        a_time, a = siem_alerts[0]
        front["siem"] = {"alerts": len(siem_alerts), "first_alert_utc": a_time.isoformat() + "Z",
                         "alert_name": first(a, SIEM_NAME),
                         "latency_seconds": round(max(0.0, (a_time - start).total_seconds()), 3),
                         # threshold reached -> alert: forwarding, indexing and the wait for the window to close
                         "pipeline_seconds": round(max(0.0, (a_time - crossed).total_seconds()), 3)}
        if platform:
            front["siem"]["platform"] = platform_line(platform)
        front["inputs"]["siem"] = [{"file": n, "sha256": h} for n, h in siem_files.items()]
    score = operational_score(front)
    front["operational_score"] = sum(score.values())
    keep = sorted(set(p.reads()) | {"EventID", "Status", "SubStatus", "TimeCreated", "Computer"})
    counted = counted_events(corr, alert, bound)
    excerpt = [{k: ev[k] for k in ev if k in keep} for ev in counted[:10]]
    what = f"{alert['metric']} distinct {p.field}" if p.counted else f"{alert['metric']} events"
    lines = ["---", yaml.safe_dump(front, sort_keys=False, allow_unicode=True).rstrip(), "---", "",
             f"# Lab evidence · {corr.title}", "",
             "| | |", "|---|---|",
             f"| Emulation step | {step.get('name', '-')} |",
             f"| Host · user | {step.get('host', '-')} · {step.get('user', '-')} |",
             f"| Step window (UTC) | {step.get('utc_start', '-')} → {step.get('utc_end', '-')} |",
             f"| Correlation | {p.describe()} |",
             f"| Alert | {what} from {group_label(alert)} in the window from {iso(alert['window_start'])} |",
             f"| Events counted | {alert['event_count']} ({iso(alert['first_event'])} → {iso(alert['last_event'])}) |",
             f"| Threshold reached (UTC) | {iso(crossed)} |",
             "| SIEM alert | " + (f"{front['siem']['alert_name']} at {front['siem']['first_alert_utc']}"
                                   if siem_alerts else "not provided") + " |",
             *([f"| SIEM | {front['siem']['platform']} |"] if siem_alerts and platform else []),
             f"| Telemetry latency | {latency:.1f} s - step start → the event that reached the threshold |",
             "| SIEM alert latency | " + (f"{front['siem']['latency_seconds']:.0f} s - step start → the SIEM alert "
                                           "(scored)" if siem_alerts else "-") + " |",
             "| SIEM pipeline delay | " + (f"{front['siem']['pipeline_seconds']:.0f} s - threshold reached → alert: "
                                            "forwarding, indexing and the wait for the window to close" if siem_alerts
                                            else "-") + " |",
             f"| DFIR artifacts | {len(artifacts)} collected and hashed |",
             f"| Cleanup | {front['cleanup']} |",
             "", "## Operational Score", "", "| Area | Points |", "|---|---:|"]
    lines += [f"| {k} | {v} / {OPERATIONAL_WEIGHTS[k]} |" for k, v in score.items()]
    lines += [f"| **Total** | **{front['operational_score']} / 100** |", "",
              f"## Events counted (first {len(excerpt)} of {len(counted)}, fields the correlation reads)", "", "```json",
              json.dumps(excerpt, indent=2, ensure_ascii=False), "```", "",
              "## Verify", "",
              "Hash the raw files and compare them with `inputs` above, then re-run:", "",
              "```bash", *run_command(run, profile),
              f"rasd evidence --results {results_name} --logs {' '.join(files)}"
              + (f" --siem-alerts {' '.join(siem_files)}" if siem_files else "")
              + (f" --profile {profile}" if profile != profiles.NATIVE else "") + " --dry-run",
              f"rasd correlate --filter {corr.id} --logs {' '.join(files)}",
              "```", "",
              "<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# --run: a lab run's zip or folder, read as one run
# --------------------------------------------------------------------------- #
RESULTS_FILE = "emulation-results.json"
READINESS_FILE = "lab-readiness.json"
SIEM_SEARCHES_FILE = "siem-searches.json"     # red/lab/splunk_lab.py searches: what the lab SIEM said of every saved search
MAX_RUN_BYTES = 4 << 30               # uncompressed size accepted from one lab-run zip
EVENT_KEYS = {"EventID", "EventCode", "event_id", "Channel", "Image", "TargetImage", "TargetObject", "ImagePath",
              "CommandLine", "UtcTime", "cs-uri-stem", "sc-status"}


class RunError(Exception):
    """The inputs cannot be read as one lab run: nothing is evaluated."""


@dataclass
class LabRun:
    results: Path
    logs: list[Path] = field(default_factory=list)
    siem: list[Path] = field(default_factory=list)
    manifest: dict | None = None          # as evidence.md records it: file, sha256, verified inputs
    archive: dict | None = None           # the zip: file, sha256, and the files given beside it
    lines: list[tuple[str, str, str]] = field(default_factory=list)
    strict: bool = False                  # --strict: every input anchored by a hash recorded when it was written


def unpack(zip_path: Path, dest: Path) -> list[Path]:
    """Extract a lab-run zip without trusting it: every member stays inside dest (no absolute
    path, drive letter or '..'), Windows backslash separators are honoured, a name may appear
    only once, and the total uncompressed size is capped."""
    out: list[Path] = []
    try:
        with zipfile.ZipFile(zip_path) as zf:
            members = [m for m in zf.infolist() if not m.filename.replace("\\", "/").endswith("/")]
            if sum(m.file_size for m in members) > MAX_RUN_BYTES:
                raise RunError(f"{zip_path.name}: more than {MAX_RUN_BYTES >> 30} GiB uncompressed")
            seen: set[str] = set()
            for m in members:
                name = m.filename.replace("\\", "/")
                parts = [p for p in name.split("/") if p not in ("", ".")]
                if name.startswith("/") or not parts or ".." in parts or re.match(r"^[A-Za-z]:", parts[0]):
                    raise RunError(f"{zip_path.name}: member {m.filename!r} points outside the run folder")
                key = "/".join(parts).lower()
                if key in seen:
                    raise RunError(f"{zip_path.name}: {m.filename!r} appears twice in the zip")
                seen.add(key)
                target = dest.joinpath(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(m) as src, open(target, "wb") as fh:
                    shutil.copyfileobj(src, fh)
                out.append(target)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, OSError) as e:
        raise RunError(f"{zip_path.name}: not a readable zip ({e})") from e
    return out


def read_text(path: Path) -> str:
    """common.read_text, refusing the run instead of exiting."""
    try:
        return common_read_text(path)
    except SystemExit as e:
        raise RunError(str(e)) from e


def read_json(path: Path):
    try:
        return json.loads(read_text(path))
    except ValueError as e:
        raise RunError(f"{path.name}: not valid JSON ({e})") from e


def zip_digest(zip_path: Path) -> tuple[str, bool]:
    """A file's SHA-256 and whether the sha256sum line written beside it (<file>.sha256, as the lab
    run writes for its zip and Export-LabTelemetry.ps1 for an export) was there to compare; a line
    that differs refuses the file."""
    digest = sha256(zip_path)
    side = zip_path.with_name(zip_path.name + ".sha256")
    if not side.exists():
        return digest, False
    words = read_text(side).split()
    if not words or words[0].lower() != digest:
        raise RunError(f"{zip_path.name}: SHA-256 {digest} differs from {side.name} "
                       f"({words[0] if words else 'empty'}) - not the file that was hashed when it was written")
    return digest, True


def first_record(path: Path) -> dict | None:
    """The first row of an export: a CSV header, a JSON line, or the first item of a JSON array."""
    try:
        text = read_text(path)
    except (RunError, OSError):
        return None
    try:
        suffix = path.suffix.lower()
        if suffix == ".csv":
            return dict.fromkeys(h.strip() for h in next(csv.reader(text.splitlines()), []))
        if suffix == ".jsonl":
            line = next((x for x in text.splitlines() if x.strip()), None)
            rec = json.loads(line) if line else {}
            return rec if isinstance(rec, dict) else None
        if suffix == ".json":
            doc = json.loads(text)
            return doc[0] if isinstance(doc, list) and doc and isinstance(doc[0], dict) else None
    except ValueError:
        return None
    return None


def siem_platform(path: Path) -> dict | None:
    """The lab SIEM's own description of itself (red/lab/splunk_lab.py about writes it): product,
    version and the apps installed. None for any other file."""
    if path.suffix.lower() != ".json":
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    named = isinstance(doc, dict) and all(isinstance(doc.get(k), str) and doc[k] for k in ("product", "version"))
    return doc if named and isinstance(doc.get("apps"), dict) else None


def siem_searches(path: Path) -> tuple[int, int, int, int] | None:
    """The record red/lab/splunk_lab.py searches leaves: how many saved searches of the RASD app ran to
    the end on the lab's SIEM, of how many, and the same for the health watchdogs among them."""
    if path.name.lower() != SIEM_SEARCHES_FILE:
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    rows = [r for r in doc.get("searches") or [] if isinstance(r, dict) and r.get("name")] if isinstance(doc, dict) else []
    if not rows:
        return None
    health = [r for r in rows if str(r["name"]).startswith("RASD Health")]
    return (sum(1 for r in rows if r.get("ok")), len(rows), sum(1 for r in health if r.get("ok")), len(health))


def platform_line(doc: dict) -> str:
    """One line for the evidence file: which SIEM raised the alert, and what read its fields."""
    addons = [str(a) for a in doc.get("vendor_addons") or []] if isinstance(doc.get("vendor_addons"), list) else []
    out = f"{doc['product']} {doc['version']}"
    if doc.get("build"):
        out += f" (build {doc['build']})"
    if doc.get("licence"):
        out += f", {doc['licence']} licence"
    if doc["apps"]:
        out += "; apps: " + ", ".join(f"{k} {v}".strip() for k, v in sorted(doc["apps"].items()))
    out += "; vendor add-ons: " + (", ".join(sorted(addons)) or "none")
    return re.sub(r"[\r\n|]+", " ", out).strip()


def export_kind(path: Path) -> str | None:
    """'siem' for an alert export (an alert name and time, no event fields), 'telemetry' for
    any other JSON lines export, None for anything else."""
    rec = first_record(path)
    if rec is None:
        return None
    keys = set(rec)
    if keys & set(SIEM_NAME) and keys & set(SIEM_TIME) and not keys & EVENT_KEYS:
        return "siem"
    return "telemetry" if path.suffix.lower() == ".jsonl" else None


def _rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix().lower()


def artifact_key(path: str, test_dirs: set[str]) -> str:
    """A recorded artifact path (absolute, on the lab machine) as a path inside the run folder:
    from the test's own folder down."""
    parts = [p for p in re.split(r"[\\/]", path) if p]
    starts = [i for i, p in enumerate(parts) if p.lower() in test_dirs]
    return "/".join(parts[starts[-1]:] if starts else parts[-2:]).lower()


def discover(paths: list[Path], workdir: Path, strict: bool = False) -> LabRun:
    """Read a lab run from its zip (extracted into workdir) or folder, plus exports made beside it.

    Refused: a zip that differs from the .sha256 beside it, a zip member that leaves the run
    folder or appears twice, more or fewer than one emulation-results.json, a file the manifest
    lists that is missing or hashes differently, a file in a zip that the manifest does not list,
    a collected artifact that differs from the hash the runner recorded, two exports with one
    name, and a run without telemetry. JSON lines exports are telemetry; CSV or JSON alert
    exports are SIEM alerts.

    strict (tamper-evident evidence) also refuses: a zip without its .sha256, a run without a
    manifest, a manifest that does not list the results file, any file in the run folder the
    manifest does not list (a folder run as much as a zip), an artifact the runner recorded that
    is not in the run, and an export given beside the run without a matching <file>.sha256."""
    found: list[Path] = []
    archive: dict | None = None
    packed: list[Path] = []
    beside: list[Path] = []
    lines: list[tuple[str, str, str]] = []
    for p in (x.resolve() for x in paths):
        if not p.exists():
            raise RunError(f"{p}: not found")
        if p.is_file() and p.suffix.lower() == ".zip":
            if archive:
                raise RunError("one lab-run zip at a time; give the DC and SIEM exports beside it as files")
            digest, compared = zip_digest(p)
            if strict and not compared:
                raise RunError(f"--strict: no {p.name}.sha256 beside the zip (Invoke-RasdLabRun.ps1 writes it next to the zip)")
            packed = unpack(p, workdir.resolve() / "run")
            found += packed
            archive = {"file": p.name, "sha256": digest, "sha256_file": "matched" if compared else "absent", "beside": []}
            lines.append(("zip", p.name, f"SHA-256 matches {p.name}.sha256" if compared else
                          f"no {p.name}.sha256 beside it: the zip itself is not compared"))
        elif p.is_dir():
            found += sorted(f for f in p.rglob("*") if f.is_file())
        else:
            found.append(p)
            beside.append(p)
    found = list(dict.fromkeys(found))
    results = [f for f in found if f.name.lower() == RESULTS_FILE]
    if not results:
        raise RunError(f"no {RESULTS_FILE} in {', '.join(p.name for p in paths)}")
    if len(results) > 1:
        raise RunError(f"{len(results)} files named {RESULTS_FILE} ({', '.join(str(r) for r in results)}): "
                       "give one run at a time")
    run = LabRun(results=results[0], lines=lines, strict=strict)
    run_dir = run.results.parent
    doc = read_json(run.results)
    steps = doc if isinstance(doc, list) else [doc]
    if not all(isinstance(s, dict) for s in steps):
        raise RunError(f"{RESULTS_FILE}: expected the runner's list of steps")
    test_dirs = {str(s.get("test", "")).lower() for s in steps if s.get("test")}
    in_run = {_rel(f, run_dir): f for f in found if run_dir in f.parents}

    # every file the manifest lists is in the run and hashes the same; a zip holds nothing else
    manifest_path = run_dir / MANIFEST
    listed: dict[str, str] = {}
    if manifest_path.exists():
        doc = read_json(manifest_path)
        entries = doc.get("files") if isinstance(doc, dict) else None
        if not isinstance(entries, list):
            raise RunError(f"{MANIFEST}: expected an object with a files list")
        listed = {str(f.get("path", "")).replace("\\", "/").lower(): str(f.get("sha256", "")).lower()
                  for f in entries if isinstance(f, dict) and f.get("path")}
        if not listed:
            raise RunError(f"{MANIFEST} lists no files, so it cannot vouch for the run")
        for rel, want in listed.items():
            entry = in_run.get(rel)
            if entry is None:
                raise RunError(f"{rel}: listed in {MANIFEST} but missing from the run")
            if sha256(entry) != want:
                raise RunError(f"{rel}: SHA-256 differs from the one {MANIFEST} recorded for this run")
        extra = [f for f in packed if f != manifest_path and (run_dir not in f.parents or _rel(f, run_dir) not in listed)]
        if extra:
            raise RunError(f"{archive['file'] if archive else 'the zip'} holds files its {MANIFEST} does not list: "
                           + ", ".join(f.name for f in extra))
        if strict:
            if _rel(run.results, run_dir) not in listed:
                raise RunError(f"--strict: {MANIFEST} does not list {RESULTS_FILE}")
            unlisted = [f for f in found if run_dir in f.parents and f not in beside and f != manifest_path
                        and f.suffix.lower() != ".sha256" and _rel(f, run_dir) not in listed]
            if unlisted:
                raise RunError(f"--strict: files in the run folder that {MANIFEST} does not list: "
                               + ", ".join(sorted(f.name for f in unlisted)[:8]))
        lines.append(("manifest", MANIFEST, f"all {len(listed)} listed files present and unchanged"))
    elif strict:
        raise RunError(f"--strict: the run has no {MANIFEST}, so nothing vouches for its files "
                       "(Invoke-RasdLabRun.ps1 writes one; run_red.py does not)")
    else:
        lines.append(("manifest", "none", "this run has no manifest (Invoke-RasdLabRun.ps1 writes one; "
                                          "run_red.py does not)"))

    # collected artifacts: the per-test folders, checked against the hashes the runner recorded
    recorded = {artifact_key(str(a["path"]), test_dirs): str(a.get("sha256", "")).lower()
                for s in steps for a in s.get("artifacts") or [] if isinstance(a, dict) and a.get("path")}
    artifacts = [f for rel, f in in_run.items() if "/" in rel and rel.split("/")[0] in test_dirs]
    for rel, want in recorded.items():
        entry = in_run.get(rel)
        if entry is not None and sha256(entry) != want:
            raise RunError(f"artifact {rel}: SHA-256 differs from the one {RESULTS_FILE} recorded")
    absent = [rel for rel in recorded if rel not in in_run]
    if strict and absent:
        raise RunError(f"--strict: artifacts the runner recorded are not in the run: {', '.join(absent[:5])}")
    if recorded:
        lines.append(("artifacts", f"{len(recorded) - len(absent)} of {len(recorded)}",
                      "present ones match the hashes in " + RESULTS_FILE
                      + (f"; not in the run: {', '.join(absent[:5])}" + (f" and {len(absent) - 5} more" if len(absent) > 5 else "")
                         + " (evidence.md keeps the recorded hashes)" if absent else "")))

    def origin(f: Path) -> str:
        if f in beside or run_dir not in f.parents:
            return "beside the run"
        if not listed:
            return "in the run folder"
        return "in the manifest" if _rel(f, run_dir) in listed else "added to the run folder, not in the manifest"

    lines.append(("results", run.results.name, origin(run.results)))
    records: list[Path] = []           # kept with the run and compared with their .sha256, never read as evidence
    for f in found:
        if f == run.results or f in artifacts or f == manifest_path or f.suffix.lower() == ".sha256":
            continue
        if f.name.lower() == READINESS_FILE:
            try:
                rows = read_json(f)
            except RunError:
                rows = []
            rows = rows if isinstance(rows, list) else [rows]
            counts = {r: sum(1 for x in rows if isinstance(x, dict) and x.get("result") == r) for r in ("PASS", "WARN", "FAIL")}
            failed = [str(x.get("check")) for x in rows if isinstance(x, dict) and x.get("result") == "FAIL"]
            lines.append(("readiness", f.name, " · ".join(f"{n} {r}" for r, n in counts.items())
                          + (f" (FAIL: {', '.join(failed)})" if failed else "")))
            continue
        about = siem_platform(f)
        if about:
            run.siem.append(f)
            lines.append(("SIEM", f.name, platform_line(about)))
            continue
        ran = siem_searches(f)
        if ran:
            records.append(f)
            lines.append(("SIEM searches", f.name, f"{ran[0]} of {ran[1]} saved searches ran to the end on the lab's SIEM "
                          "(a record kept with the run, not an input of the evidence)"))
            continue
        kind = export_kind(f) if f.suffix.lower() in (".jsonl", ".json", ".csv") else None
        if kind == "telemetry":
            run.logs.append(f)
            lines.append(("telemetry", f.name, origin(f)))
        elif kind == "siem":
            run.siem.append(f)
            lines.append(("SIEM alerts", f.name, origin(f)))
        else:
            lines.append(("ignored", f.name, "not a results file, a JSON lines export or an alert export"))
    if not run.logs:
        raise RunError("no telemetry export (*.jsonl) in the run")
    for f in beside:
        if f not in run.logs and f not in run.siem and f not in records:
            continue
        _digest, compared = zip_digest(f)
        if strict and not compared:
            raise RunError(f"--strict: {f.name} was given beside the run without {f.name}.sha256 "
                           f"(Export-LabTelemetry.ps1 writes one; for an alert export: sha256sum {f.name} > {f.name}.sha256)")
        lines.append(("hash", f.name, f"SHA-256 matches {f.name}.sha256" if compared else f"no {f.name}.sha256 beside it"))
    names = [f.name.lower() for f in [*run.logs, *run.siem]]
    if len(names) != len(set(names)):
        raise RunError("two exports share a file name; rename one so evidence.md can tell them apart")
    if listed:
        verified = [f.name for f in [run.results, *run.logs] if run_dir in f.parents and _rel(f, run_dir) in listed]
        run.manifest = {"file": MANIFEST, "sha256": sha256(manifest_path), "verified": verified}
    if archive:
        archive["beside"] = [f.name for f in beside]
        archive["verification"] = "strict" if strict else "standard"
        run.archive = archive
    elif strict:                       # a folder run: the mode is recorded the same way
        run.archive = {"file": run_dir.name, "sha256": run.manifest["sha256"] if run.manifest else "",
                       "sha256_file": "manifest", "beside": [f.name for f in beside], "verification": "strict"}
    return run


def print_run(run: LabRun) -> None:
    print(f"{BOLD}Lab run{RESET}")
    for kind, name, note in run.lines:
        print(f"  {kind:<12} {name:<34} {DIM}{note}{RESET}")
    print()


def evaluate(results_path: Path, log_paths: list[Path], siem_paths: list[Path], *, grace: int, siem_grace: int,
             dry_run: bool, profile_name: str | None, manifest: dict | None, run: dict | None = None,
             collect: dict[str, str] | None = None) -> int:
    """collect: when given, the evidence of every detection that fired is put there (detection id ->
    the text of its evidence.md) and nothing is written."""
    steps = load_results(results_path)
    events, files = [], {}
    for p in log_paths:
        events += load_jsonl(p)
        files[p.name] = sha256(p)
    events, profile = profiles.apply(events, profile_name)
    alerts, siem_files, platform = [], {}, None
    for p in siem_paths:
        about = siem_platform(p)
        if about:
            platform = about
        else:
            alerts += load_siem(p)
        siem_files[p.name] = sha256(p)
    dets = load_detections()
    corrs = load_correlations()

    print(f"{BOLD}Lab evidence · {len(steps)} step(s) · {len(events)} exported event(s) · profile {profile}"
          + (f" · {len(alerts)} SIEM alert(s)" if siem_paths else "") + f"{RESET}")
    if manifest:
        print(f"{DIM}manifest {manifest['file']}: {', '.join(manifest['verified']) or 'no listed input'} verified{RESET}")
    print()
    best: dict[str, tuple] = {}
    best_corr: dict[str, tuple] = {}
    expected: dict[str, list[str]] = {}
    for step in steps:
        label = f"[{step.get('technique', '?')}] {step.get('name', '')}"
        if step.get("status") != "executed":
            print(f"  {DIM}skipped  {label} ({step.get('status')}: {step.get('reason') or step.get('error') or '-'}){RESET}")
            continue
        for det in expected_detections(step, dets):
            expected.setdefault(det.id, []).append(label)
            hits = find_hits(det, step, events, grace)
            if hits and (det.id not in best or hits[0][0] < best[det.id][2][0][0]):
                best[det.id] = (det, step, hits, find_alerts(det, step, alerts, siem_grace, grace))
        for corr in expected_correlations(step, corrs):
            expected.setdefault(corr.id, []).append(label)
            bound, fired = correlation_hits(corr, step, events, grace)
            if fired and (corr.id not in best_corr or fired[0]["crossed_at"] < best_corr[corr.id][3]["crossed_at"]):
                # a correlation alert comes after its window closes: up to two windows plus the schedule lag
                corr_grace = max(siem_grace, 2 * corr.params.timespan + 600)
                best_corr[corr.id] = (corr, step, bound, fired[0],
                                      find_correlation_alerts(corr, step, alerts, corr_grace, grace))

    missed = sorted(set(expected) - set(best) - set(best_corr))
    for det_id in sorted(expected):
        if det_id in best_corr:
            corr, step, bound, alert, al = best_corr[det_id]
            latency = (alert["crossed_at"] - step_time(step, "utc_start")).total_seconds()
            siem = f", SIEM alert after {(al[0][0] - step_time(step, 'utc_start')).total_seconds():.0f}s" if al else ""
            print(f"  {GREEN}FIRED{RESET}   {det_id:<48} {alert['metric']} from {group_label(alert)} "
                  f"({alert['event_count']} events), threshold after {max(0, latency):.1f}s{siem}"
                  f" · cleanup {step.get('cleanup', 'not-run')}")
        elif det_id in best:
            det, step, hits, al = best[det_id]
            latency = (hits[0][0] - step_time(step, "utc_start")).total_seconds()
            siem = f", SIEM alert after {(al[0][0] - step_time(step, 'utc_start')).total_seconds():.0f}s" if al else ""
            print(f"  {GREEN}FIRED{RESET}   {det_id:<48} {len(hits)} event(s), {max(0, latency):.1f}s{siem}"
                  f" · cleanup {step.get('cleanup', 'not-run')}")
        else:
            print(f"  {RED}MISSED{RESET}  {det_id:<48} {DIM}expected from: {'; '.join(expected[det_id])}{RESET}")

    if collect is not None or not dry_run:
        bodies: dict[str, tuple[Path, str]] = {}
        for det, step, hits, al in best.values():
            bodies[det.id] = (det.folder, render(det, step, hits, al, files, results_path.name, sha256(results_path),
                                                 siem_files, profile, manifest, run, platform))
        for corr, step, bound, alert, al in best_corr.values():
            bodies[corr.id] = (corr.folder, render_correlation(corr, step, bound, alert, al, files, results_path.name,
                                                               sha256(results_path), siem_files, profile, manifest, run, platform))
        if collect is not None:
            collect.update({det_id: body for det_id, (_folder, body) in bodies.items()})
        else:
            for folder, body in bodies.values():
                (folder / "evidence.md").write_text(body, encoding="utf-8", newline="\n")
            if bodies:
                print(f"\n{GREEN}[+] wrote evidence.md for {len(bodies)} detection(s){RESET}")

    if missed:
        print(f"\n{YELLOW}{len(missed)} detection(s) did not fire on their own emulation step.{RESET}")
        print("  Check in order: the event was logged (audit policy / Sysmon config); it was exported")
        print("  from every machine that logs it (the DC for Kerberos) with -Since covering the run; the")
        print("  results come from the current runner (host_ips recorded); the event carries the run's")
        print("  marker where the test binds one; and its fields arrived intact:")
        packed = [p.name for p in log_paths if run and p.name not in run.get("beside", [])]
        print(f"  rasd doctor {' '.join(p.name for p in log_paths)}"
              + (f"   ({', '.join(packed)}: inside {run['file']})" if run and packed else ""))
        return 1
    return 0


STORE = PURPLE / "lab_runs"            # lab runs whose every file may be public, kept so their evidence is recomputed
STORE_FORMAT = 1
RUN_FILE = "run.yml"
STORE_PAGE = "README.md"
WITNESS_PAGE = "WITNESSES.md"         # which kept runs fire each detection today: one lab, or two independent ones
KEEP_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


@dataclass
class Part:
    """One call of `rasd evidence --run` that was kept: the paths it read, and how."""
    run: str
    name: str
    paths: list[Path]
    strict: bool = False
    options: dict = field(default_factory=dict)        # grace, siem_grace, profile: only when not the defaults

    @property
    def label(self) -> str:
        return f"{self.run}/{self.name}"


def keep(name: str, paths: list[Path], *, strict: bool, note: str | None, options: dict, store: Path = STORE) -> Path:
    """Copy the paths a --run call read (with the .sha256 beside each file) into the store, and record
    in the run's run.yml how to read them again. A part kept twice replaces the first copy."""
    if not KEEP_NAME.fullmatch(name):
        raise RunError(f"--keep {name}: a name of lower-case letters, digits, dots, dashes and underscores")
    first_path = paths[0]
    part = first_path.name[:-4] if first_path.suffix.lower() == ".zip" else first_path.name
    if not KEEP_NAME.fullmatch(part):
        # the store reads back only names of this shape: a part kept under another name was written and then unread
        raise RunError(f"--keep: the part takes its name from {first_path.name}; give the run a name of lower-case "
                       "letters, digits, dots, dashes and underscores")
    folder = store / name
    dest = folder / part
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    kept: list[str] = []
    for p in paths:
        if (dest / p.name).exists():
            raise RunError(f"--keep: two inputs are named {p.name}")
        if p.is_dir():
            shutil.copytree(p, dest / p.name)
        else:
            shutil.copyfile(p, dest / p.name)
            beside = p.with_name(p.name + ".sha256")
            if beside.is_file():
                shutil.copyfile(beside, dest / beside.name)
        kept.append(p.name)
    path = folder / RUN_FILE
    doc = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}) if path.exists() else {}
    entry: dict = {"name": part, "run": kept}
    if strict:
        entry["strict"] = True
    entry.update({k: v for k, v in options.items() if v is not None})
    parts = [p for p in doc.get("parts") or [] if isinstance(p, dict) and p.get("name") != part] + [entry]
    out = {"rasd_lab_run": STORE_FORMAT, "note": note or doc.get("note") or "",
           "parts": sorted(parts, key=lambda p: str(p["name"]))}
    path.write_text(yaml.safe_dump(out, sort_keys=False, allow_unicode=True, width=1000), encoding="utf-8", newline="\n")
    return dest


def kept_parts(store: Path = STORE) -> tuple[list[Part], dict[str, str], list[str]]:
    """Every kept part, the note of each run, and what is wrong with the store's own records."""
    parts: list[Part] = []
    notes: dict[str, str] = {}
    problems: list[str] = []
    for folder in sorted(p for p in store.iterdir() if p.is_dir()) if store.is_dir() else []:
        path = folder / RUN_FILE
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None
        except yaml.YAMLError as e:
            problems.append(f"{folder.name}/{RUN_FILE}: not valid YAML ({e})")
            continue
        if not isinstance(doc, dict) or doc.get("rasd_lab_run") != STORE_FORMAT or not isinstance(doc.get("parts"), list):
            problems.append(f"{folder.name}: no {RUN_FILE} written by `rasd evidence --keep` (rasd_lab_run: {STORE_FORMAT}, parts)")
            continue
        notes[folder.name] = str(doc.get("note") or "")
        recorded = set()
        for entry in doc["parts"]:
            ok = (isinstance(entry, dict) and KEEP_NAME.fullmatch(str(entry.get("name", "")))
                  and isinstance(entry.get("run"), list) and entry["run"]
                  and all(isinstance(r, str) and r and Path(r).name == r for r in entry["run"]))
            if not ok:
                problems.append(f"{folder.name}/{RUN_FILE}: a part needs a name and the file names it was read from")
                continue
            recorded.add(entry["name"])
            options = {k: entry[k] for k in ("grace", "siem_grace", "profile") if k in entry}
            parts.append(Part(folder.name, entry["name"], [folder / entry["name"] / r for r in entry["run"]],
                              bool(entry.get("strict")), options))
        for extra in sorted(p.name for p in folder.iterdir() if p.is_dir() and p.name not in recorded):
            problems.append(f"{folder.name}/{extra}: a folder {RUN_FILE} does not record")
    return parts, notes, problems


def results_digest(part: Part) -> str | None:
    """SHA-256 of the part's emulation-results.json, which every evidence.md made from it records."""
    for p in part.paths:
        if p.is_file() and p.suffix.lower() == ".zip":
            try:
                with zipfile.ZipFile(p) as z:
                    names = [n for n in z.namelist() if n.replace("\\", "/").split("/")[-1].lower() == RESULTS_FILE]
                    return hashlib.sha256(z.read(names[0])).hexdigest() if len(names) == 1 else None
            except (OSError, zipfile.BadZipFile):
                return None
        if p.is_dir():
            found = [f for f in p.rglob("*") if f.is_file() and f.name.lower() == RESULTS_FILE]
            return sha256(found[0]) if len(found) == 1 else None
    return None


def part_results(part: Part) -> list[dict]:
    """The step records of the part's emulation-results.json: what the lab ran, skipped or could not run, and why."""
    for p in part.paths:
        try:
            if p.is_file() and p.suffix.lower() == ".zip":
                with zipfile.ZipFile(p) as z:
                    names = [n for n in z.namelist() if n.replace("\\", "/").split("/")[-1].lower() == RESULTS_FILE]
                    if len(names) != 1:
                        return []
                    doc = json.loads(z.read(names[0]).decode("utf-8-sig"))
                    return [r for r in (doc if isinstance(doc, list) else [doc]) if isinstance(r, dict)]
            if p.is_dir():
                found = [f for f in p.rglob("*") if f.is_file() and f.name.lower() == RESULTS_FILE]
                return [r for r in load_results(found[0]) if isinstance(r, dict)] if len(found) == 1 else []
        except (OSError, ValueError, zipfile.BadZipFile):
            return []
    return []


def derive(part: Part) -> dict[str, str]:
    """What `rasd evidence` writes from a kept part today: detection id -> the text of its evidence.md.
    Raises RunError when the part can no longer be read as the run it was."""
    missing = [p.name for p in part.paths if not p.exists()]
    if missing:
        raise RunError(f"missing from the store: {', '.join(missing)}")
    bodies: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="rasd-run-") as tmp, contextlib.redirect_stdout(io.StringIO()):
        run = discover(part.paths, Path(tmp), strict=part.strict)
        evaluate(run.results, run.logs, run.siem, grace=int(part.options.get("grace", DEFAULT_GRACE)),
                 siem_grace=int(part.options.get("siem_grace", DEFAULT_SIEM_GRACE)), dry_run=True,
                 profile_name=part.options.get("profile"), manifest=run.manifest, run=run.archive, collect=bodies)
    return bodies


def front_of(text: str) -> dict:
    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        return {}
    try:
        front = yaml.safe_load(text[4:text.index("\n---\n", 4)])
    except yaml.YAMLError:
        return {}
    return front if isinstance(front, dict) else {}


def library() -> list[tuple[str, Path]]:
    """Every detection and correlation of the library: id and folder."""
    return [(d.id, d.folder) for d in load_detections()] + [(c.id, c.folder) for c in load_correlations()]


@dataclass
class Standing:
    """Where the library's evidence stands against the kept runs."""
    current: dict[str, str] = field(default_factory=dict)        # detection -> the part its evidence is re-derived from
    stale: dict[str, tuple[str, str]] = field(default_factory=dict)   # detection -> (part, what `rasd evidence` writes today)
    absent: set[str] = field(default_factory=set)                # the stale ones that have no evidence.md at all
    broken: dict[str, str] = field(default_factory=dict)         # detection -> the part it cites and no longer fires on
    unkept: list[str] = field(default_factory=list)              # detections whose run is not in the store
    unused: list[str] = field(default_factory=list)              # parts no evidence comes from
    problems: list[str] = field(default_factory=list)
    fired_by: dict[str, list[str]] = field(default_factory=dict)  # detection -> the kept runs (labs) that fire it today


def standing(store: Path = STORE, entries: list[tuple[str, Path]] | None = None) -> Standing:
    parts, _notes, problems = kept_parts(store)
    out = Standing(problems=problems)
    derived: dict[str, list[tuple[str, str, str]]] = {}          # detection -> [(step start, part, text)]
    by_results: dict[str, str] = {}
    firing: set[str] = set()                                     # parts that fire at least one detection: witnesses
    for part in parts:
        try:
            bodies = derive(part)
        except (RunError, CorrelationError, SigmaError, OSError, ValueError) as e:
            out.problems.append(f"{part.label}: {e}")
            continue
        digest = results_digest(part)
        if digest:
            by_results[digest] = part.label
        if bodies:
            firing.add(part.label)
        for det_id, body in bodies.items():
            derived.setdefault(det_id, []).append((str(front_of(body).get("run_utc") or ""), part.label, body))
            if part.run not in out.fired_by.setdefault(det_id, []):
                out.fired_by[det_id] = sorted([*out.fired_by[det_id], part.run])
    used: set[str] = set()
    for det_id, folder in entries if entries is not None else library():
        path = folder / "evidence.md"
        options = sorted(derived.get(det_id, []))
        written = path.read_text(encoding="utf-8") if path.exists() else None
        if options:
            # the latest run whose SIEM raised the alert stands, else the latest run: a later run with no SIEM beside
            # it (the lab SIEM refused searches from 12 Dec 2026) is a witness, never a step back from a live alert
            alerted = [o for o in options if ((front_of(o[2]).get("siem") or {}).get("alerts") or 0) > 0]
            _start, label, newest = (alerted or options)[-1]
            used.add(label)
            if newest == written:
                out.current[det_id] = label
            else:
                out.stale[det_id] = (label, newest)
                if written is None:
                    out.absent.add(det_id)
            continue
        if written is None:
            continue
        cited = by_results.get(str(((front_of(written).get("inputs") or {}).get("results") or {}).get("sha256") or ""))
        if cited:
            out.broken[det_id] = cited
        else:
            out.unkept.append(det_id)
    out.unused = [p.label for p in parts if p.label not in used and p.label not in firing
                  and not any(x.startswith(p.label + ":") for x in out.problems)]
    return out


def check(store: Path = STORE, entries: list[tuple[str, Path]] | None = None) -> int:
    st = standing(store, entries)
    where = store.relative_to(ROOT).as_posix() if store.is_relative_to(ROOT) else str(store)
    print(f"{BOLD}Lab evidence · re-derived from the runs kept in {where}{RESET}")
    per_part: dict[str, int] = {}
    for label in st.current.values():
        per_part[label] = per_part.get(label, 0) + 1
    for label, n in sorted(per_part.items()):
        print(f"  {GREEN}✓{RESET} {label:<44} {n} evidence file(s), byte for byte")
    for det_id, (label, _text) in sorted(st.stale.items()):
        what = "fires on the kept run and has no evidence.md" if det_id in st.absent else "evidence.md is not what the kept run gives today"
        print(f"  {RED}✗{RESET} {det_id}: {what} ({label}) - run: rasd evidence --refresh")
    for det_id, label in sorted(st.broken.items()):
        print(f"  {RED}✗{RESET} {det_id}: cites {label}, and the rule no longer fires on that run - "
              "the evidence no longer holds: fix the rule, or delete evidence.md")
    for label in st.unused:
        print(f"  {RED}✗{RESET} {label}: kept, and fires no detection today - run: rasd evidence --prune")
    for problem in st.problems:
        print(f"  {RED}✗{RESET} {problem}")
    if st.unkept:
        print(f"  {DIM}- {len(st.unkept)} evidence file(s) cite a run that is not kept here, and are taken as written: "
              f"{', '.join(st.unkept)}{RESET}")
    failed = bool(st.stale or st.broken or st.unused or st.problems)
    if page(store, entries) != (common_read_text(store / STORE_PAGE) if (store / STORE_PAGE).exists() else None):
        print(f"  {RED}✗{RESET} {where}/{STORE_PAGE} is out of date - run: rasd evidence --page")
        failed = True
    if st.fired_by or (store / WITNESS_PAGE).exists():
        if witness_page(st, store, entries) != (common_read_text(store / WITNESS_PAGE) if (store / WITNESS_PAGE).exists() else None):
            print(f"  {RED}✗{RESET} {where}/{WITNESS_PAGE} is out of date - run: rasd evidence --refresh")
            failed = True
        else:
            two = sum(1 for runs in st.fired_by.values() if len(runs) >= 2)
            print(f"  {GREEN}✓{RESET} {two} of {len(st.fired_by)} detection(s) fire in two independent kept labs ({WITNESS_PAGE})")
    if failed:
        return 1
    if st.current:
        print(f"{GREEN}✓{RESET} {len(st.current)} evidence file(s) are what `rasd evidence` writes today from "
              f"{len(per_part)} kept part(s)")
    else:
        print(f"{DIM}no lab run is kept in the repository: nothing to re-derive{RESET}")
    return 0


def refresh(store: Path = STORE, entries: list[tuple[str, Path]] | None = None) -> int:
    st = standing(store, entries)
    folders = dict(entries if entries is not None else library())
    for det_id, (label, text) in sorted(st.stale.items()):
        (folders[det_id] / "evidence.md").write_text(text, encoding="utf-8", newline="\n")
        print(f"  {GREEN}{'written' if det_id in st.absent else 'rewritten'}{RESET} {det_id} from {label}")
    if not st.stale:
        print(f"{DIM}every evidence.md that comes from a kept run is already what the run gives today{RESET}")
    write_output(store / STORE_PAGE, page(store, entries))
    if st.fired_by:
        write_output(store / WITNESS_PAGE, witness_page(st, store, entries))
    return check(store, entries)


def witness_page(st: Standing, store: Path = STORE, entries: list[tuple[str, Path]] | None = None) -> str:
    """purple/lab_runs/WITNESSES.md: for every detection, the kept runs whose telemetry fires it today. A run is one
    lab, made on its own machines; a detection two runs fire was reproduced by a second lab, not only recorded once."""
    _parts, notes, _problems = kept_parts(store)
    runs = sorted(notes)
    folders = dict(entries if entries is not None else library())
    rows = sorted(st.fired_by.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    two = [d for d, r in rows if len(r) >= 2]
    lines = ["<!-- Generated by tools/evidence.py --refresh - do not edit by hand. -->", "",
             "# Independent witnesses", "",
             f"A detection is reproduced when a second lab, built on other machines, fires it again from its own "
             f"telemetry. This page is what `rasd evidence --check` finds today in the {len(runs)} run(s) kept in this "
             f"folder: each one is read again on every build, so a detection loses a witness here in the same build "
             f"its rule stops firing on that run.", "",
             f"**{len(two)} of {len(rows)} detection(s) fire in two independent labs.** The rest fire in one; "
             "their evidence is a single recording.", "",
             "| Detection | " + " | ".join(f"`{r}`" for r in runs) + " | Labs |",
             "|---|" + "---|" * len(runs) + "---:|"]
    for det_id, fired in rows:
        link = (f"[{det_id}]({Path(os.path.relpath(folders[det_id] / 'evidence.md', store)).as_posix()})"
                if det_id in folders else f"`{det_id}`")
        lines.append(f"| {link} | " + " | ".join("fires" if r in fired else "-" for r in runs) + f" | {len(fired)} |")
    lines += ["", "The labs, as each run's `run.yml` describes them:", ""]
    lines += [f"- `{r}`: {md_note(notes[r])}" for r in runs if notes.get(r)]
    lines += ["", "<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>", ""]
    return "\n".join(lines)


def prune(store: Path = STORE, entries: list[tuple[str, Path]] | None = None) -> int:
    """Remove every kept part that fires no detection today: it carries no evidence and witnesses nothing. A part a
    later run superseded still fires what it fired, and stays as that detection's second witness (WITNESSES.md).
    A part that cannot be read is a problem to look at, and is never removed here."""
    st = standing(store, entries)
    for label in st.unused:
        run, name = label.split("/", 1)
        folder = store / run
        path = folder / RUN_FILE
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        doc["parts"] = [p for p in doc.get("parts") or [] if not (isinstance(p, dict) and p.get("name") == name)]
        if doc["parts"]:
            shutil.rmtree(folder / name)
            path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=1000), encoding="utf-8", newline="\n")
        else:
            shutil.rmtree(folder)
        print(f"  {GREEN}removed{RESET} {label}: it fires no detection today")
    if not st.unused:
        print(f"{DIM}every kept part fires at least one detection: nothing to remove{RESET}")
    if store.is_dir():
        write_output(store / STORE_PAGE, page(store, entries))
        after = standing(store, entries)
        if after.fired_by or (store / WITNESS_PAGE).exists():
            write_output(store / WITNESS_PAGE, witness_page(after, store, entries))
    return 0


def _size(n: int) -> str:
    return f"{n} B" if n < 1024 else f"{n / 1024:.0f} KB" if n < 1024 * 1024 else f"{n / (1024 * 1024):.1f} MB"


def page(store: Path = STORE, entries: list[tuple[str, Path]] | None = None) -> str:
    """purple/lab_runs/README.md: the kept runs, their files, the evidence each carries. Built from the
    store's records and the evidence files' own front matter: no run is evaluated here."""
    parts, notes, _problems = kept_parts(store)
    fronts = {det_id: (folder, front_of((folder / "evidence.md").read_text(encoding="utf-8")))
              for det_id, folder in (entries if entries is not None else library()) if (folder / "evidence.md").exists()}
    carried: dict[str, list[str]] = {}
    digests = {part.label: results_digest(part) for part in parts}
    known = [det_id for det_id, _folder in (entries if entries is not None else library())]
    kept_ids: set[str] = set()
    for det_id, (_folder, front) in fronts.items():
        cited = str(((front.get("inputs") or {}).get("results") or {}).get("sha256") or "")
        for label, digest in digests.items():
            if digest and digest == cited:
                carried.setdefault(label, []).append(det_id)
                kept_ids.add(det_id)
    lines = ["<!-- Generated by tools/evidence.py --page - do not edit by hand. -->", "",
             "# Lab runs kept in the repository", "",
             "The raw files of the lab runs behind the committed evidence, as the lab wrote them: the runner's results, "
             "the artifacts it collected and the exported telemetry. `rasd evidence --check`, a step of `rasd ci`, reads "
             "them again on every build and fails unless each `evidence.md` that cites one is, byte for byte, what "
             "`rasd evidence` writes from it today, with today's rules. A rule edited until it no longer fires on its "
             "lab run loses its evidence in the same build.", "",
             f"Which detections more than one kept lab fires: [{WITNESS_PAGE}]({WITNESS_PAGE}).", "",
             "A run is kept only when everything in it may be public: machines that existed for the run, accounts that "
             "mean nothing. A run made on your own lab VMs stays with you ([Privacy](../../red/lab/README.md)); its "
             "evidence is then taken as written, and listed at the end of this page.", ""]
    if not parts:
        lines += ["No lab run is kept yet.", ""]
    for run in sorted({p.run for p in parts}):
        lines += [f"## {run}", ""]
        if notes.get(run):
            lines += [md_note(notes[run]), ""]
        lines += ["| Part | Read as | Files | Size | Evidence it carries | Live SIEM |", "|---|---|---:|---:|---|---|"]
        commands = []
        for part in [p for p in parts if p.run == run]:
            folder = store / part.run / part.name
            files = [f for f in folder.rglob("*") if f.is_file()] if folder.is_dir() else []
            ids = sorted(carried.get(part.label, []))
            links = ", ".join(f"[{i}]({Path(os.path.relpath(fronts[i][0] / 'evidence.md', store)).as_posix()})"
                              for i in ids) or "-"
            lines.append(f"| `{part.name}` | {'strict' if part.strict else 'standard'} | {len(files)} | "
                         f"{_size(sum(f.stat().st_size for f in files))} | {len(ids)}: {links} | "
                         f"{siem_cell(part, sum(1 for i in ids if fronts[i][1].get('siem')), ids, known)} |")
            rel = "purple/lab_runs" if store == STORE else store.name
            commands.append("rasd evidence --run " + " ".join(f"{rel}/{part.run}/{part.name}/{p.name}" for p in part.paths)
                            + (" --strict" if part.strict else "") + " --dry-run")
        lines += ["", "Read it yourself, from the repository root:", "", "```bash", *commands, "```", ""]
    unkept = sorted(set(fronts) - kept_ids)
    lines += ["## Evidence whose run is not kept", ""]
    if unkept:
        lines += [f"{len(unkept)} evidence file(s) cite a run that stayed with its lab, and are taken as written: "
                  + ", ".join(f"`{i}`" for i in unkept) + ".", ""]
    else:
        lines += ["None: every `evidence.md` in the library comes from a run above." if fronts else
                  "No detection has lab evidence yet.", ""]
    lines += ["<sub>Generated by RASD · Continuous Detection Assurance Framework</sub>", ""]
    return "\n".join(lines)


def part_siem(part: Part) -> tuple[dict | None, tuple[int, int, int, int] | None]:
    """The SIEM that ran beside a kept part, and what it said of the saved searches: (None, None) without one."""
    about = next((doc for doc in (siem_platform(p) for p in part.paths if p.is_file()) if doc), None)
    ran = next((r for r in (siem_searches(p) for p in part.paths if p.is_file()) if r), None)
    return about, ran


def unasked_alerts(part: Part, asked: list[str], known: list[str]) -> dict[str, int]:
    """Alerts the SIEM raised beside a kept part for a detection that none of the part's evidence is of:
    detection -> how many. On a host where nobody ran that detection's attack, each of them is a false
    positive to explain or a rule to tune, and the record of it stays with the run."""
    out: dict[str, int] = {}
    longest_first = sorted(known, key=len, reverse=True)
    # a step of the part asked for its detections even when their evidence now cites a later kept run: a second run
    # with a SIEM (19 Dec 2026) moved three detections' evidence and the first run's own alerts read as unasked
    asked = list(asked) + [d for r in part_results(part) if r.get("status") == "executed"
                           for d in list(r.get("detections") or []) + list(r.get("correlations") or [])]
    for path in part.paths:
        if not path.is_file() or path.suffix.lower() not in (".csv", ".json", ".jsonl") or export_kind(path) != "siem":
            continue
        for alert in load_siem(path):
            name = first(alert, SIEM_NAME).lower()
            det = next((k for k in longest_first if k.lower() in name), None)
            if det and det not in asked:
                out[det] = out.get(det, 0) + 1
    return dict(sorted(out.items()))


def siem_cell(part: Part, alerted: int, asked: list[str], known: list[str]) -> str:
    about, ran = part_siem(part)
    if not about:
        return "-"
    out = f"{about['product']} {about['version']}: alert raised for {alerted} of {len(asked)}"
    extra = unasked_alerts(part, asked, known)
    if extra:
        out += "; alerts no step asked for: " + ", ".join(f"`{det}` ({n})" for det, n in extra.items())
    if ran:
        out += f"; {ran[0]}/{ran[1]} saved searches ran to the end"
    return out


def kept_summary(store: Path = STORE, entries: list[tuple[str, Path]] | None = None) -> dict:
    """The store in four numbers, for the pages that quote it: kept runs and parts, evidence files in the
    library, and how many of them cite a kept run (which --check then recomputes)."""
    parts, _notes, _problems = kept_parts(store)
    digests = {results_digest(part) for part in parts} - {None}
    fronts = [front_of((folder / "evidence.md").read_text(encoding="utf-8"))
              for _id, folder in (entries if entries is not None else library()) if (folder / "evidence.md").exists()]
    kept = sum(1 for front in fronts if ((front.get("inputs") or {}).get("results") or {}).get("sha256") in digests)
    return {"runs": len({part.run for part in parts}), "parts": len(parts), "evidence": len(fronts), "kept": kept}


def live_siem(store: Path = STORE, entries: list[tuple[str, Path]] | None = None) -> dict:
    """What the kept runs hold of a live SIEM, for the pages that quote it. Nothing is evaluated here: it is read
    from the files the SIEM left beside each kept part and from the front matter of the evidence that cites the part.

      runs, hosts      the kept runs with a SIEM in them, and how many lab hosts had one beside them
      platforms        which SIEM, as its own description names it ("Splunk Enterprise 10.4.5")
      apps, addons     the RASD apps it ran, and the vendor add-ons it had (none, in a lab that fetches none)
      evidence, alerted  evidence files that cite those parts, and how many of them carry an alert the SIEM raised
      unasked          detection -> alerts the SIEM raised for it on a host where no step of the run asked for it
      searches, health   per host: (ran to the end, of how many) saved searches, and the same for the watchdogs"""
    parts, _notes, _problems = kept_parts(store)
    fronts = [front_of((folder / "evidence.md").read_text(encoding="utf-8"))
              for _id, folder in (entries if entries is not None else library()) if (folder / "evidence.md").exists()]
    runs: list[str] = []
    platforms: set[str] = set()
    apps: set[str] = set()
    addons: set[str] = set()
    searches: list[tuple[int, int]] = []
    health: list[tuple[int, int]] = []
    hosts = cited = alerted = 0
    listed = entries if entries is not None else library()
    known = [det_id for det_id, _folder in listed]
    by_digest: dict[str, list[str]] = {}
    for det_id, folder in listed:
        if (folder / "evidence.md").exists():
            front = front_of((folder / "evidence.md").read_text(encoding="utf-8"))
            by_digest.setdefault(str(((front.get("inputs") or {}).get("results") or {}).get("sha256") or ""), []).append(det_id)
    unasked: dict[str, int] = {}
    for part in parts:
        about, ran = part_siem(part)
        if not about:
            continue
        for det, n in unasked_alerts(part, by_digest.get(results_digest(part) or "-", []), known).items():
            unasked[det] = unasked.get(det, 0) + n
        hosts += 1
        if part.run not in runs:
            runs.append(part.run)
        platforms.add(f"{about['product']} {about['version']}")
        apps.update(str(a) for a in about.get("apps") or {})
        addons.update(str(a) for a in about.get("vendor_addons") or [])
        digest = results_digest(part)
        mine = [f for f in fronts if digest and ((f.get("inputs") or {}).get("results") or {}).get("sha256") == digest]
        cited += len(mine)
        alerted += sum(1 for f in mine if int((f.get("siem") or {}).get("alerts") or 0) >= 1)
        if ran:
            searches.append(ran[:2])
            health.append(ran[2:])
    return {"runs": runs, "hosts": hosts, "platforms": sorted(platforms), "apps": sorted(apps), "addons": sorted(addons),
            "evidence": cited, "alerted": alerted, "unasked": dict(sorted(unasked.items())), "searches": searches, "health": health}


def siem_records(store: Path = STORE) -> dict[str, list[dict]]:
    """kept part -> what its SIEM said of every saved search (the rows of the record kept with the part)."""
    out: dict[str, list[dict]] = {}
    for part in kept_parts(store)[0]:
        for path in part.paths:
            if path.is_file() and siem_searches(path):
                doc = json.loads(path.read_text(encoding="utf-8-sig"))
                out[part.label] = [r for r in doc["searches"] if isinstance(r, dict) and r.get("name")]
    return out


def kept_digests(store: Path = STORE) -> set[str]:
    """The SHA-256 of the results file of every kept part: what an evidence file cites when its run is kept."""
    return {digest for part in kept_parts(store)[0] if (digest := results_digest(part))}


def md_note(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|").replace("<", "&lt;")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", nargs="+", metavar="PATH",
                    help="the lab run's zip or folder, plus exports made beside it (DC export, SIEM alert export)")
    ap.add_argument("--results", help="emulation-results.json from a RASD-Red runner")
    ap.add_argument("--logs", nargs="+", help="JSONL exports (Export-LabTelemetry.ps1)")
    ap.add_argument("--siem-alerts", nargs="*", default=[], help="alert exports from the SIEM (CSV or JSON)")
    ap.add_argument("--grace", type=int, default=DEFAULT_GRACE, help="seconds after a step for log delivery (default 120)")
    ap.add_argument("--siem-grace", type=int, default=DEFAULT_SIEM_GRACE,
                    help="seconds after a step for the SIEM's scheduled search to alert (default 900)")
    ap.add_argument("--dry-run", action="store_true", help="report only, do not write evidence.md")
    ap.add_argument("--profile", help="telemetry profile from profiles/ (or 'auto') the telemetry exports are written in")
    ap.add_argument("--manifest", help=f"the lab run's {MANIFEST} (default: next to --results, when present)")
    ap.add_argument("--strict", action="store_true",
                    help="with --run, for tamper-evident evidence: refuse a zip without its .sha256, a run without a complete "
                         "manifest, unlisted files in the run folder, missing artifacts, and exports without a .sha256")
    ap.add_argument("--keep", metavar="NAME",
                    help="with --run: also copy what was read into purple/lab_runs/NAME, so --check re-derives the evidence "
                         "from it on every build. Only for a run whose every file may be public")
    ap.add_argument("--note", help="with --keep: one line on where and how the run was made, shown on the store's page")
    ap.add_argument("--check", action="store_true",
                    help="fail unless every evidence.md that cites a kept run is what this command writes from it today (CI)")
    ap.add_argument("--refresh", action="store_true", help="rewrite the evidence of every kept run, then --check")
    ap.add_argument("--prune", action="store_true",
                    help="remove every kept part that fires no detection today (a part a later run superseded stays as a witness)")
    ap.add_argument("--page", action="store_true", help="write purple/lab_runs/README.md")
    ap.add_argument("--steps", metavar="FILE",
                    help="a run of your own: the steps you ran (host, start, command line or marker, what you expect), read "
                         "against --logs; nothing is written into the library (tools/ownrun.py)")
    ap.add_argument("--rules", nargs="+", default=[], metavar="PATH", help="with --steps: Sigma rules of your own, files or folders")
    ap.add_argument("--out", metavar="REPORT.md", help="with --steps: write the report")
    ap.add_argument("--json", metavar="FILE", help="with --steps: write the answer as JSON")
    args = ap.parse_args()
    if args.steps:
        if args.run or args.results or args.keep or args.check or args.refresh or args.prune or args.page:
            ap.error("--steps reads a run of your own with --logs: give it without --run, --results, --keep or the kept-run options")
        if not args.logs:
            ap.error("--steps: give the export of the logs with --logs")
        import ownrun
        try:
            doc = ownrun.run(args.steps, args.logs, rules=args.rules, siem_alerts=args.siem_alerts, profile=args.profile,
                             grace=args.grace, siem_grace=args.siem_grace)
        except ownrun.RunError as e:
            print(f"  {RED}✗{RESET} {e}")
            return 2
        ownrun.show(doc)
        if args.out:
            write_output(args.out, ownrun.report(doc, args.logs))
            print(f"[+] report: {args.out}")
        if args.json:
            write_output(args.json, json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
            print(f"[+] JSON: {args.json}")
        return 1 if doc["counts"]["not as expected"] or doc["counts"]["not judged"] else 0
    if args.rules or args.out or args.json:
        ap.error("--rules, --out and --json belong to a run of your own: give them with --steps")
    if args.check or args.refresh or args.prune or args.page:
        if args.run or args.results or args.logs or args.keep:
            ap.error("--check, --refresh, --prune and --page read the kept runs: give them alone")
        if args.prune:
            prune()
        if args.page:
            write_output(STORE / STORE_PAGE, page())
        if args.check or args.refresh:
            return refresh() if args.refresh else check()
        return 0
    if (args.keep or args.note) and not args.run:
        ap.error("--keep copies a lab run into the repository: give the run with --run")
    if args.keep and args.siem_alerts:
        ap.error("--keep: give the alert export with --run, so it is kept with the run it belongs to")
    if args.strict and not args.run:
        ap.error("--strict reads a lab run: give it with --run")
    if args.run and (args.results or args.logs or args.manifest):
        ap.error("--run finds the results, telemetry and manifest itself: give --run, or --results with --logs")
    if not args.run and not (args.results and args.logs):
        ap.error("give --run <lab-run zip or folder>, or --results with --logs")
    options = {"grace": args.grace, "siem_grace": args.siem_grace, "dry_run": args.dry_run, "profile_name": args.profile}

    if args.run:
        with tempfile.TemporaryDirectory(prefix="rasd-run-") as tmp:
            try:
                run = discover([Path(p) for p in args.run], Path(tmp), strict=args.strict)
            except RunError as e:
                print(f"  {RED}✗{RESET} {e}")
                print(f"\n{RED}The inputs do not add up to one lab run - nothing written.{RESET}")
                return 1
            print_run(run)
            code = evaluate(run.results, run.logs, [*run.siem, *map(Path, args.siem_alerts)],
                            manifest=run.manifest, run=run.archive, **options)
            if args.keep and not args.dry_run:
                kept_options = {"grace": args.grace if args.grace != DEFAULT_GRACE else None,
                                "siem_grace": args.siem_grace if args.siem_grace != DEFAULT_SIEM_GRACE else None,
                                "profile": args.profile}
                try:
                    dest = keep(args.keep, [Path(p).resolve() for p in args.run], strict=args.strict, note=args.note,
                                options=kept_options)
                except RunError as e:
                    print(f"  {RED}✗{RESET} {e}")
                    return 1
                write_output(STORE / STORE_PAGE, page())
                print(f"{GREEN}[+] kept the run in {dest.relative_to(ROOT).as_posix()}{RESET}")
            return code

    results_path = Path(args.results)
    manifest, manifest_errors = verify_manifest(Path(args.manifest) if args.manifest else results_path.parent / MANIFEST,
                                                [results_path, *map(Path, args.logs)])
    if manifest_errors:
        for err in manifest_errors:
            print(f"  {RED}✗{RESET} {err}")
        print(f"\n{RED}The inputs do not belong to the run the manifest describes - nothing written.{RESET}")
        return 1
    return evaluate(results_path, list(map(Path, args.logs)), list(map(Path, args.siem_alerts)), manifest=manifest,
                    **options)


if __name__ == "__main__":
    sys.exit(main())

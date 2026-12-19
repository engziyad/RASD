#!/usr/bin/env python3
"""
decoy_lifecycle.py - every decoy from planting to removal: `rasd deceive lifecycle`.

The inventory (deceive/decoys.yml) says what each decoy and carrier is and which detection reads it. A decoy also
has a life: it is planted, it is watched, and it is taken away. This command gives each one its three steps and
holds the per-run decoys of deceive/Invoke-RasdDecoyLifecycle.ps1 to the same rules:

  static decoys    planted once by deceive/Deploy-RasdDecoys.ps1 (accounts, honey files, documents, carriers),
                   the beacon web server (tools/lab/setup-beacon-web.sh) and the decoy host (OpenCanary), and
                   removed by the same tools
  per-run decoys   planted for one run under one run marker, named in a manifest with their hashes, each file
                   marked in an alternate data stream, removed by that marker alone:
                     canary_document     a decoy page with a beacon token of its own: T1039 reads every token
                                         under /assets/t/, so the request names the copy that was opened
                     web_token           a URL under the decoy web path in an operations note: T1595.003 reads
                                         the path and every name under it
                     credential_manager  a saved Windows credential naming svc_backup_adm
                     unattend_file       an unattended-install answer file naming adm_helpdesk_tier2
                     rdp_file            a remote desktop file for the reporting server naming svc_sqlreport
                   a decoy credential is a carrier: harvesting it is quiet, using it is the honey account's alert

  (default)          the plan: per decoy, carrier and per-run kind, how it is planted, watched and removed
  --check            every step exists: each kind has a way in and a way out, each watching detection exists
                     with its queries, every per-run kind is planted by the script and names a honey identity of
                     the inventory, and the script refuses without -LabConfirmed and the lab guard, names each
                     object in a manifest under the run marker and removes only what its marker and hash confirm
  --manifest FILE    what one run planted (the JSON -Action Create wrote); with --export, every touch of it in
                     your logs: the detection that fired, when, from where, and which planted object it names
  --json             the plan or the touches as JSON

Usage
  rasd deceive lifecycle
  rasd deceive lifecycle --check
  rasd deceive lifecycle --manifest rasd_1a2b3c4d.json --export splunk-export.jsonl --profile auto
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DETECTIONS, DIM, GREEN, RED, RESET, ROOT, load_detections, load_jsonl

INVENTORY = ROOT / "deceive" / "decoys.yml"
SCRIPT = ROOT / "deceive" / "Invoke-RasdDecoyLifecycle.ps1"
DEPLOY = ROOT / "deceive" / "Deploy-RasdDecoys.ps1"
MARKER = re.compile(r"^rasd_[0-9a-f]{8}$")

STATIC = {   # kind -> (plant, remove)
    "account": ("Deploy-RasdDecoys.ps1 -LabConfirmed -Accounts", "Deploy-RasdDecoys.ps1 -LabConfirmed -Remove -Accounts"),
    "spn": ("Deploy-RasdDecoys.ps1 -LabConfirmed -Accounts", "Deploy-RasdDecoys.ps1 -LabConfirmed -Remove -Accounts"),
    "crackable": ("Deploy-RasdDecoys.ps1 -LabConfirmed -Accounts -CrackableSecret ...",
                  "Deploy-RasdDecoys.ps1 -LabConfirmed -Remove -Accounts"),
    "file": ("Deploy-RasdDecoys.ps1 -LabConfirmed -Files -Shares", "Deploy-RasdDecoys.ps1 -LabConfirmed -Remove -Files"),
    "document_beacon": ("Deploy-RasdDecoys.ps1 -LabConfirmed -Documents", "Deploy-RasdDecoys.ps1 -LabConfirmed -Remove -Documents"),
    "web_path": ("tools/lab/setup-beacon-web.sh (beacon_web.py --decoy PATH)", "stop the beacon web server, or drop its --decoy"),
    "service": ("OpenCanary on the decoy host with deceive/opencanary/settings.json", "stop OpenCanary on the decoy host"),
    "gpo_script": ("Deploy-RasdDecoys.ps1 -LabConfirmed -Carriers (on a domain controller)",
                   "Deploy-RasdDecoys.ps1 -LabConfirmed -Remove -Carriers"),
    "config_file": ("Deploy-RasdDecoys.ps1 -LabConfirmed -Carriers", "Deploy-RasdDecoys.ps1 -LabConfirmed -Remove -Carriers"),
}
PER_RUN = {  # kind -> (-Kinds value, detection, what the detection matches on, the inventory identity it names)
    "canary_document": ("CanaryDocuments", "T1039_decoy_document_beacon", "token", None),
    "web_token": ("WebTokens", "T1595.003_decoy_web_path_request", "token", None),
    "credential_manager": ("Credentials", "T1078.002_honey_account_authentication", "account", "svc_backup_adm"),
    "unattend_file": ("Credentials", "T1078.002_honey_account_authentication", "account", "adm_helpdesk_tier2"),
    "rdp_file": ("Credentials", "T1558.003_honey_spn_ticket_request", "account", "svc_sqlreport"),
}
ACCOUNT_FIELDS = ("TargetUserName", "ServiceName", "TargetName")
GUARDS = {
    "-LabConfirmed is mandatory": r"\[Parameter\(Mandatory\)\]\s*\[switch\]\s*\$LabConfirmed",
    "refuses without -LabConfirmed": r"if \(-not \$LabConfirmed\) \{ throw",
    "runs the lab guard": r"Assert-RasdLab",
    "accepts only a run marker": r"\^rasd_\[0-9a-f\]\{8\}\$",
    "writes a manifest under the run marker": r"Join-Path \$StateDir \"\$Marker\.json\"",
    "marks each file in a stream": r"-Stream \$Stream -Value \$Marker",
    "removes a file only when its marker and hash match": r"\$mark -ne \$RunMarker -or \(Get-Sha256 \$o\.path\) -ne \$o\.sha256",
    "never overwrites": r"Refusing to overwrite",
}


class LifecycleError(Exception):
    pass


def inventory() -> dict:
    return yaml.safe_load(INVENTORY.read_text(encoding="utf-8")) or {}


def plan() -> list[dict]:
    doc = inventory()
    rows = []
    for d in doc.get("decoys") or []:
        plant, remove = STATIC.get(d["kind"], (None, None))
        rows.append({"id": d["id"], "kind": d["kind"], "life": "static", "plant": plant, "watch": d.get("detection"),
                     "telemetry": d.get("telemetry"), "remove": remove})
    for c in doc.get("carriers") or []:
        plant, remove = STATIC.get(c["kind"], (None, None))
        watch = sorted({x["detection"] for x in doc.get("decoys") or [] if x["id"] in (c.get("credentials_for") or [])})
        rows.append({"id": c["id"], "kind": c["kind"], "life": "per run" if c["kind"] in PER_RUN else "static",
                     "plant": plant, "watch": ", ".join(watch) or None,
                     "telemetry": "the decoy it names: " + ", ".join(c.get("credentials_for") or []), "remove": remove})
    for kind, (switch, det, on, account) in PER_RUN.items():
        if any(r["kind"] == kind for r in rows):
            r = next(r for r in rows if r["kind"] == kind)
        else:
            r = {"id": kind, "kind": kind, "life": "per run", "watch": det,
                 "telemetry": f"the {on} it carries" + (f" ({account})" if account else "")}
            rows.append(r)
        r["plant"] = f"Invoke-RasdDecoyLifecycle.ps1 -LabConfirmed -Action Create -Kinds {switch}"
        r["watch"] = det
        r["monitor"] = "Invoke-RasdDecoyLifecycle.ps1 -LabConfirmed -Action Monitor -RunMarker <marker>"
        r["remove"] = "Invoke-RasdDecoyLifecycle.ps1 -LabConfirmed -Action Cleanup -RunMarker <marker>"
    return rows


def check() -> list[str]:
    errors = []
    doc = inventory()
    identities = {str(d.get("name", "")).lower() for d in doc.get("decoys") or []}
    script = SCRIPT.read_text(encoding="utf-8") if SCRIPT.exists() else ""
    if not script:
        errors.append(f"{SCRIPT.relative_to(ROOT)} is missing")
    for name, pattern in GUARDS.items():
        if script and not re.search(pattern, script):
            errors.append(f"the lifecycle script no longer {name}")
    deploy = DEPLOY.read_text(encoding="utf-8")
    for row in plan():
        if not row.get("plant") or not row.get("remove"):
            errors.append(f"{row['id']}: kind {row['kind']} has no way to plant or remove it")
        for det in (row.get("watch") or "").split(", "):
            if not det:
                errors.append(f"{row['id']}: no detection watches it")
                continue
            if not (DETECTIONS / det / "rule.yml").exists():
                errors.append(f"{row['id']}: watched by {det}, which is not a detection")
            for q in (ROOT / "queries" / "spl" / f"{det}.spl", ROOT / "queries" / "kql" / f"{det}.kql"):
                if not q.exists():
                    errors.append(f"{row['id']}: {q.relative_to(ROOT)} is missing")
        for switch in re.findall(r"-(Accounts|Files|Shares|Carriers|Documents|Remove)\b", f"{row.get('plant')} {row.get('remove')}"):
            if "Deploy-RasdDecoys" in f"{row.get('plant')} {row.get('remove')}" and f"[switch] ${switch}" not in deploy:
                errors.append(f"{row['id']}: Deploy-RasdDecoys.ps1 has no -{switch}")
    for kind, (switch, _det, _on, account) in PER_RUN.items():
        if f"kind = '{kind}'" not in script:
            errors.append(f"per-run kind {kind} is not planted by the lifecycle script")
        if f"'{switch}'" not in script:
            errors.append(f"the lifecycle script has no -Kinds {switch}")
        if account and account.lower() not in identities:
            errors.append(f"per-run kind {kind} names {account}, which is no decoy of the inventory")
        if account and account not in script:
            errors.append(f"per-run kind {kind}: the script does not name {account}")
    return errors


def read_manifest(path: Path) -> dict:
    m = json.loads(path.read_text(encoding="utf-8-sig"))
    if not MARKER.match(str(m.get("marker", ""))):
        raise LifecycleError(f"{path}: the manifest names no run marker (rasd_ and 8 hex characters)")
    for o in m.get("objects") or []:
        if o.get("kind") not in PER_RUN:
            raise LifecycleError(f"{path}: an object of unknown kind {o.get('kind')!r}")
    return m


def _bare(name: Any) -> str:
    n = str(name or "").lower()
    n = n.split("\\")[-1]
    return n.split("@")[0]


def touches(manifest: dict, events: list[dict]) -> list[dict]:
    """Every event of the export that a watching detection fires on and that names a planted object."""
    from convert import logsource_key
    from replay import route
    from sigma_engine import _get_field, matches
    dets = {d.id: d for d in load_detections()}
    out = []
    objects = manifest.get("objects") or []
    for ev in events:
        for o in objects:
            det = dets.get(o.get("detection") or PER_RUN[o["kind"]][1])
            if det is None or route(ev) != logsource_key(det.rule):
                continue
            if PER_RUN[o["kind"]][2] == "token":
                uri = str(_get_field(ev, "cs-uri-stem") or "").lower()
                if not uri.startswith(str(o.get("token", "")).lower()):
                    continue
            else:
                account = _bare(o.get("account"))
                if not any(_bare(_get_field(ev, f)) == account for f in ACCOUNT_FIELDS):
                    continue
            if not matches(det.rule, ev):
                continue
            out.append({"object": o.get("path") or o.get("target") or o.get("token"), "kind": o["kind"], "detection": det.id,
                        "time": next((str(ev[k]) for k in ("_time", "TimeCreated", "UtcTime", "@timestamp", "timestamp", "date") if ev.get(k)), None),
                        "source": next((str(_get_field(ev, k)) for k in ("c-ip", "IpAddress", "src_host", "WorkstationName") if _get_field(ev, k)), None),
                        "host": _get_field(ev, "Computer") or _get_field(ev, "host")})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--export", nargs="+", type=Path)
    ap.add_argument("--profile")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if args.check:
        errors = check()
        for e in errors:
            print(f"{RED}[FAIL]{RESET} {e}")
        rows = plan()
        print(f"decoy lifecycle: {len(rows)} decoys, carriers and per-run kinds, "
              f"{sum(1 for r in rows if r['life'] == 'per run')} per run; " + ("every step present" if not errors else f"{len(errors)} problem(s)"))
        return 1 if errors else 0
    if args.manifest:
        try:
            m = read_manifest(args.manifest)
        except (LifecycleError, ValueError) as e:
            print(f"{RED}{e}{RESET}")
            return 2
        if not args.export:
            if args.json:
                print(json.dumps(m, indent=2))
                return 0
            print(f"{BOLD}run marker {m['marker']}{RESET} on {m.get('host')} since {m.get('created')}: {len(m.get('objects') or [])} object(s)")
            for o in m.get("objects") or []:
                print(f"  {o['kind']:<18} {o.get('path') or o.get('target')}  {DIM}{o.get('token') or o.get('account') or ''}{RESET}")
            return 0
        import profiles
        events, used = profiles.apply([ev for p in args.export for ev in load_jsonl(p)], args.profile)
        found = touches(m, events)
        if args.json:
            print(json.dumps({"marker": m["marker"], "profile": used, "events": len(events), "touches": found}, indent=2))
            return 0
        print(f"{BOLD}run marker {m['marker']}{RESET}: {len(found)} touch(es) of {len(m.get('objects') or [])} planted object(s) in {len(events)} event(s)")
        for t in found:
            print(f"  {t['time'] or '-':<26} {t['detection']:<42} {t['kind']:<18} {t['object']}  {DIM}from {t['source'] or '-'}{RESET}")
        untouched = [o for o in m.get("objects") or [] if not any(t["object"] in (o.get("path"), o.get("target"), o.get("token")) for t in found)]
        if untouched:
            print(f"{DIM}untouched: {len(untouched)}; the export may not reach their telemetry (rasd doctor reads that){RESET}")
        return 0
    rows = plan()
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print(f"{BOLD}Decoy lifecycle{RESET} · {len(rows)} decoys, carriers and per-run kinds\n")
    for r in rows:
        mark = f"{GREEN}per run{RESET}" if r["life"] == "per run" else f"{DIM}static{RESET}"
        print(f"  {r['id']:<34} {mark}  watched by {r['watch'] or '-'}")
        print(f"      {DIM}plant  {r['plant']}{RESET}")
        if r.get("monitor"):
            print(f"      {DIM}watch  {r['monitor']}{RESET}")
        print(f"      {DIM}remove {r['remove']}{RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

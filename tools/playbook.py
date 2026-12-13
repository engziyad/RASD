#!/usr/bin/env python3
"""
playbook.py - every DFIR playbook made operational, one section per detection it serves, computed from the record.

The narrative of each playbook in dfir/playbooks/ stays as it is written. Below it, between two markers, this
tool writes an operational section for every detection and correlation the playbook names:

  Evidence checklist   what the detection's contract requires, then each DFIR artifact its offensive test
                       collects, with where it lives and the command that collects it
  Expected timeline    from the detection's kept lab run (evidence.md): when the event was written, when the
                       SIEM alert came, how long the pipeline took; "no lab run kept" when there is none
  Commands             PowerShell (or Bash on Linux and web sources) for the host, jq and `rasd replay` for an
                       export, and the detection's own SPL and KQL as generated in queries/
  Escalation           L1 triage, L2 on the playbook's own "Escalate If" conditions, L3 on what makes an incident
                       of it: credential theft, a decoy touched, movement between hosts, a log cleared, or a second
                       detection on the same host
  DFIR readiness       0-100, computed from the five parts above (see READINESS); nothing is typed by hand
  Contract             the detection contract it is bound to, with the fields the rule needs

Usage
  rasd playbook                      # readiness of every detection's playbook
  rasd playbook show T1569.002       # the operational section of one detection
  rasd playbook --json
  rasd playbook --write              # write the sections into dfir/playbooks/*.md
  rasd playbook --check              # CI: every detection has a playbook and every section is current
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import BOLD, DETECTIONS, DFIR, DIM, GREEN, RED, RESET, ROOT, TECHNIQUE_TACTICS, YELLOW
from score import evidence_front

PLAYBOOKS = DFIR / "playbooks"
CORRELATIONS = ROOT / "detect" / "correlations"
START, END = "<!-- rasd:operational:start -->", "<!-- rasd:operational:end -->"
READINESS = {"checklist": 20, "timeline": 20, "siem timeline": 10, "queries": 20, "escalation": 15, "contract": 15}
L3_TACTICS = {"credential-access", "lateral-movement", "impact", "defense-impairment"}
SYSMON = {"process_creation": 1, "network_connection": 3, "image_load": 7, "process_access": 10, "file_event": 11,
          "registry_set": 13, "registry_event": 13, "dns_query": 22}


def front(path: Path) -> tuple[dict, str]:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        return {}, text
    end = text.index("\n---\n", 4)
    return yaml.safe_load(text[4:end]) or {}, text


def _section(text: str, title: str) -> list[str]:
    m = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z|{re.escape(START)})", text, re.M | re.S)
    if not m:
        return []
    return [re.sub(r"^(\d+\.|-)\s+", "", line).strip().rstrip(".") for line in m.group(1).splitlines()
            if re.match(r"^(\d+\.|-)\s", line)]


def _event_ids(node) -> list[int]:
    out: list[int] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k.split("|")[0] == "EventID":
                out += [int(x) for x in (v if isinstance(v, list) else [v]) if str(x).isdigit()]
            else:
                out += _event_ids(v)
    elif isinstance(node, list):
        for v in node:
            out += _event_ids(v)
    return sorted(set(out))


def load_items() -> dict[str, dict]:
    """Every detection and correlation: its folder, rule (or base rule), contract and kept evidence."""
    items = {}
    for folder in sorted(p for p in DETECTIONS.iterdir() if p.is_dir()):
        items[folder.name] = {"kind": "detection", "folder": folder,
                              "rule": yaml.safe_load((folder / "rule.yml").read_text(encoding="utf-8")),
                              "contract": yaml.safe_load((folder / "contract.yml").read_text(encoding="utf-8")) or {},
                              "evidence": evidence_front(folder)}
    for folder in sorted(p for p in CORRELATIONS.iterdir() if p.is_dir()):
        items[folder.name] = {"kind": "correlation", "folder": folder,
                              "rule": yaml.safe_load((folder / "base.yml").read_text(encoding="utf-8")),
                              "contract": yaml.safe_load((folder / "contract.yml").read_text(encoding="utf-8")) or {},
                              "evidence": evidence_front(folder)}
    return items


def load_red() -> dict[str, dict]:
    out = {}
    for path in sorted((ROOT / "red").glob("*/*/test.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        out[doc.get("id", path.parent.name)] = doc
    return out


def _queries(det_id: str, kind: str) -> dict[str, str]:
    sub = "correlations/" if kind == "correlation" else ""
    out = {}
    for lang, ext in (("spl", "spl"), ("kql", "kql")):
        p = ROOT / "queries" / lang / f"{sub}{det_id}.{ext}"
        if p.exists():
            out[lang] = p.read_text(encoding="utf-8").strip()
    return out


def _values(detection: dict, field: str) -> list[str]:
    """Every value the rule's selections give a field (any modifier), in order and once each."""
    out: list[str] = []
    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if str(k).split("|")[0] == field:
                    for x in v if isinstance(v, list) else [v]:
                        if isinstance(x, str) and x not in out:
                            out.append(x)
                else:
                    walk(v)
        elif isinstance(node, list):
            for x in node:
                walk(x)
    walk({k: v for k, v in detection.items() if k != "condition"})
    return out


def _host_commands(item: dict) -> tuple[str, list[str]]:
    ls = item["rule"].get("logsource") or {}
    ids = _event_ids(item["rule"].get("detection") or {})
    product, service, category = ls.get("product"), ls.get("service"), ls.get("category")
    if product == "windows":
        if service in ("security", "system"):
            log = service.capitalize()
        else:
            log = "Microsoft-Windows-Sysmon/Operational"
            ids = ids or ([SYSMON[category]] if category in SYSMON else [])
        idf = f"; Id={','.join(map(str, ids))}" if ids else ""
        return "powershell", [f"Get-WinEvent -FilterHashtable @{{LogName='{log}'{idf}; StartTime=(Get-Date).AddHours(-24)}} |",
                              "    Select-Object TimeCreated, Id, MachineName, @{n='Data';e={$_.Properties.Value -join ' | '}} |",
                              "    Export-Csv -NoTypeInformation \"$env:TEMP\\rasd-evidence-$env:COMPUTERNAME.csv\""]
    if product == "linux":
        eid = ids[0] if ids else SYSMON.get(category or "", 1)
        return "bash", ["sudo journalctl --since '-24h' -o short-iso | grep -a 'Microsoft-Windows-Sysmon' \\",
                        f"  | grep -a '<EventID>{eid}</EventID>' > \"/tmp/rasd-evidence-$(hostname).log\"",
                        "sudo sha256sum \"/tmp/rasd-evidence-$(hostname).log\""]
    if product == "azure" and service == "auditlogs":     # Microsoft Entra ID's audit log, read through Microsoft Graph
        acts = _values(item["rule"].get("detection") or {}, "properties.activityDisplayName") or ["<activity>"]
        names = ", ".join(json.dumps(a.lower().strip(), ensure_ascii=False) for a in acts)
        return "bash", ["url=\"https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?\\$filter=activityDateTime%20ge%20$(date -u -d '-24 hours' +%FT%TZ)\"",
                        "while [ -n \"$url\" ]; do page=$(az rest --method get --url \"$url\" -o json)",
                        "  echo \"$page\" | jq -c '.value[]'; url=$(echo \"$page\" | jq -r '.\"@odata.nextLink\" // empty'); done \\",
                        f"  | jq -s '[.[] | select((.activityDisplayName // \"\" | ascii_downcase) as $a | any([{names}][]; . as $p | $a | startswith($p)))]' > rasd-evidence-entra-audit.json",
                        "sha256sum rasd-evidence-entra-audit.json"]
    if product == "azure":          # a control-plane record: the cloud keeps it, collect it from there
        ops = _values(item["rule"].get("detection") or {}, "operationName") or ["<operation>"]
        names = ", ".join(f'"{o.lower()}"' for o in ops)       # the CLI writes the operation in camel case
        return "bash", ["az monitor activity-log list --offset 24h -o json \\",
                        f"  | jq '[.[] | select(.operationName.value | ascii_downcase | IN({names}))]' > rasd-evidence-activity.json",
                        "sha256sum rasd-evidence-activity.json"]
    if product == "aws":
        events = _values(item["rule"].get("detection") or {}, "eventName") or ["<event name>"]
        return "bash", [f"for name in {' '.join(events)}; do",
                        "  aws cloudtrail lookup-events --start-time \"$(date -u -d '-24 hours' +%FT%TZ)\" \\",
                        "    --lookup-attributes AttributeKey=EventName,AttributeValue=\"$name\" --output json",
                        "done > rasd-evidence-cloudtrail.json",
                        "sha256sum rasd-evidence-cloudtrail.json"]
    if product == "kubernetes":     # the API server's audit log: the control plane keeps it, one JSON record per line
        resources = _values(item["rule"].get("detection") or {}, "objectRef.resource") or ["<resource>"]
        sel = " or ".join(f'.objectRef.resource == "{r}"' for r in resources)
        return "bash", ["sudo cat /var/log/kubernetes/kube-apiserver-audit.log \\",
                        f"  | jq -c 'select(({sel}) and (.stageTimestamp >= (now - 86400 | todate)))' > rasd-evidence-k8s-audit.jsonl",
                        "sha256sum rasd-evidence-k8s-audit.jsonl"]
    src = " ".join(str(v) for v in ls.values())
    return "bash", [f"# {src}: copy the source's own log for the alert window, then hash it",
                    "sudo cp /var/log/<the source's access log> \"/tmp/rasd-evidence-$(hostname).log\"",
                    "sudo sha256sum \"/tmp/rasd-evidence-$(hostname).log\""]


def build_one(det_id: str, item: dict, pb: dict, pb_text: str, red: dict) -> dict:
    contract = item["contract"]
    dc = contract.get("data_contract") or {}
    checklist = [{"item": ev, "where": "SIEM / host log", "collect": "the query below"} for ev in dc.get("required_events") or []]
    for tid in pb.get("red_tests") or []:
        test = red.get(tid)
        if not test:
            continue
        steps = [s for s in test.get("steps") or [] if det_id in (s.get("detections") or []) + (s.get("correlations") or [])]
        if not steps:
            continue
        checklist += [{"item": a["artifact"], "where": a["location"], "collect": a["collect"]} for a in test.get("dfir_artifacts") or []]
    ev = item["evidence"] or {}
    siem = ev.get("siem") or {}
    timeline = []
    if ev:
        timeline = [f"T+0 s: the emulation step started on {ev.get('host')} ({ev.get('run_utc')}, test `{ev.get('test')}`)",
                    f"T+{ev.get('latency_seconds')} s: the matching event was written on the host ({ev.get('matched_events')} event(s))"]
        if siem.get("latency_seconds") is not None:
            timeline += [f"T+{siem['latency_seconds']} s: the SIEM raised `{siem.get('alert_name')}` "
                         f"(pipeline {siem.get('pipeline_seconds')} s: forwarding, indexing and the scheduled search)"]
        timeline += [f"cleanup: {ev.get('cleanup')}"]
    shell, host_cmd = _host_commands(item)
    ids = _event_ids(item["rule"].get("detection") or {})
    jq = (f"jq -c 'select(.EventID == {ids[0]})' export.jsonl" if len(ids) == 1 else
          f"jq -c 'select(.EventID as $e | [{', '.join(map(str, ids))}] | index($e))' export.jsonl" if ids else
          "jq -c '.' export.jsonl | head")
    queries = _queries(det_id, item["kind"])
    triage = _section(pb_text, "First 15 Minutes")
    l2 = _section(pb_text, "Escalate If")
    tech = det_id.split("_")[0]
    tactics = set(TECHNIQUE_TACTICS.get(tech, ())) | {t.split(".", 1)[1] for t in item["rule"].get("tags", [])
                                                      if t.startswith("attack.") and not re.match(r"attack\.t\d", t)}
    decoy = "decoy" in det_id or "honey" in det_id or "canary" in det_id
    l3 = ["A second detection on the same host or account within 24 hours (`rasd replay --case-dir` builds the storyline)"]
    if tactics & L3_TACTICS:
        l3.insert(0, f"Always on a confirmed alert: the technique is {', '.join(sorted(tactics & L3_TACTICS))}")
    if decoy:
        l3.insert(0, "Always: a decoy has no legitimate use, so a confirmed touch is an intruder until proven otherwise")
    level = (contract.get("detection_logic") or {}).get("severity") or item["rule"].get("level", "medium")
    parts = {"checklist": sum(1 for c in checklist if c["collect"] != "the query below") >= 2 or len(checklist) >= 3,
             "timeline": bool(ev), "siem timeline": siem.get("latency_seconds") is not None,
             "queries": len(queries) == 2, "escalation": bool(l2) and bool(triage),
             "contract": bool(dc.get("required_fields"))}
    score = sum(READINESS[k] for k, ok in parts.items() if ok) + (READINESS["queries"] // 2 if len(queries) == 1 else 0)
    missing = [k for k, ok in parts.items() if not ok]
    return {"detection": det_id, "kind": item["kind"], "playbook": pb["_name"], "severity": level, "checklist": checklist,
            "timeline": timeline, "shell": shell, "host_commands": host_cmd, "jq": jq, "queries": queries,
            "l1": triage, "l2": l2, "l3": l3, "readiness": score, "missing": missing,
            "contract": (item["folder"] / "contract.yml").relative_to(ROOT).as_posix(),
            "required_fields": list(dc.get("required_fields") or [])}


def build() -> tuple[list[dict], list[str], dict[Path, list[dict]]]:
    items, red = load_items(), load_red()
    out: list[dict] = []
    errs: list[str] = []
    by_pb: dict[Path, list[dict]] = {}
    served = set()
    for path in sorted(PLAYBOOKS.glob("*.md")):
        pb, text = front(path)
        if not pb:
            continue
        pb["_name"] = path.stem
        narrative = text.split(START)[0]
        for det_id in pb.get("detections") or []:
            if det_id not in items:
                errs.append(f"{path.name}: names {det_id}, which is no detection or correlation")
                continue
            served.add(det_id)
            rec = build_one(det_id, items[det_id], pb, narrative, red)
            out.append(rec)
            by_pb.setdefault(path, []).append(rec)
    errs += [f"{d}: no playbook in dfir/playbooks names it" for d in sorted(set(items) - served)]
    return out, errs, by_pb


def _rel(target: str, start: Path) -> str:
    import os
    return os.path.relpath(ROOT / target, start).replace(os.sep, "/")


PER_RUN_WATCHED = {"T1039_decoy_document_beacon", "T1595.003_decoy_web_path_request", "T1078.002_honey_account_authentication",
                   "T1558.003_honey_spn_ticket_request"}


def render_one(r: dict, start: Path) -> list[str]:
    lines = [f"### {r['detection']}", "",
             f"DFIR readiness **{r['readiness']}/100**" + (f" (missing: {', '.join(r['missing'])})" if r["missing"] else "")
             + f" · severity {r['severity']} · contract [`{Path(r['contract']).parent.name}/contract.yml`]({_rel(r['contract'], start)})"
             + (f", fields the rule needs: {', '.join(f'`{f}`' for f in r['required_fields'])}" if r["required_fields"] else ""),
             "", "**Evidence checklist**", ""]
    lines += [f"- [ ] {c['item']} · {c['where']} · collect: `{c['collect']}`" if c["collect"] != "the query below"
              else f"- [ ] {c['item']} · {c['where']} · collect: the queries below" for c in r["checklist"]] or ["- (none written down)"]
    lines += ["", "**Expected timeline** (the kept lab run)", ""]
    lines += [f"- {t}" for t in r["timeline"]] or ["- No lab run kept for this detection yet."]
    lines += ["", "**Commands**", "", f"```{r['shell']}", *r["host_commands"], "```", "", "```bash",
              f"{r['jq']}  # the alert's records in an export", f"rasd replay export.jsonl --filter {r['detection']}", "```"]
    for lang in ("spl", "kql"):
        if lang in r["queries"]:
            lines += ["", f"```{lang}", r["queries"][lang], "```"]
        else:
            lines += ["", f"No {lang.upper()} query is generated for this {r['kind']}."]
    lines += ["", "**Escalation**", "",
              "- **L1**: " + ("; ".join(r["l1"]) if r["l1"] else "the playbook's first steps") + ". Close only as its Closure Guidance says.",
              "- **L2** when: " + ("; ".join(r["l2"]) if r["l2"] else "(no condition written down)") + ".",
              "- **L3** when: " + "; ".join(r["l3"]) + ".",
              "- **A lab run?** A run marker (`rasd_` and 8 hex characters) in a command line, path, task, service, "
              "account or object name marks a sanctioned RASD run: close it only against the kept run that carries the "
              "same marker (`purple/lab_runs`)" + (", or the manifest of the per-run decoys it touched "
              "(`rasd deceive lifecycle --manifest`)" if r["detection"] in PER_RUN_WATCHED else "")
              + "; a marker that matches no kept run is escalated like any other alert, since anyone can type one.", ""]
    return lines


def render_block(recs: list[dict], start: Path) -> str:
    lines = [START, "", "## Operational section", "",
             "Generated by `rasd playbook --write` from each detection's contract, its offensive test, its kept lab run "
             "and its generated queries; do not edit by hand.", ""]
    for r in recs:
        lines += render_one(r, start)
    return "\n".join(lines) + END + "\n"


def updated(path: Path, recs: list[dict]) -> str:
    text = path.read_text(encoding="utf-8")
    head = text.split(START)[0].rstrip("\n") + "\n\n"
    return head + render_block(recs, path.parent)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", nargs="?", choices=["list", "show"], default="list")
    ap.add_argument("detection", nargs="?")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    recs, errs, by_pb = build()
    for e in errs:
        print(f"{RED}[FAIL]{RESET} {e}")
    if args.write or args.check:
        stale = 0
        for path, rs in by_pb.items():
            body = updated(path, rs)
            if path.read_text(encoding="utf-8") != body:
                if args.check:
                    stale += 1
                    print(f"{RED}[STALE]{RESET} {path.relative_to(ROOT).as_posix()} (run: rasd playbook --write)")
                else:
                    path.write_text(body, encoding="utf-8", newline="\n")
        print(f"{len(by_pb)} playbooks, {len(recs)} operational sections")
        return 1 if errs or stale else 0
    if args.action == "show":
        mine = [r for r in recs if args.detection and r["detection"].lower().startswith(args.detection.lower())]
        if not mine:
            print(f"no detection matches '{args.detection}'")
            return 2
        for r in mine:
            print(json.dumps(r, indent=2, ensure_ascii=False) if args.json else "\n".join(render_one(r, PLAYBOOKS)))
        return 0
    if args.json:
        print(json.dumps([{k: r[k] for k in ("detection", "playbook", "readiness", "missing")} for r in recs], indent=2))
        return 0
    best: dict[str, int] = {}
    for r in recs:
        best[r["detection"]] = max(best.get(r["detection"], 0), r["readiness"])
    for r in recs:
        col = GREEN if r["readiness"] >= 80 else YELLOW if r["readiness"] >= 60 else RED
        print(f"{col}{r['readiness']:>3}{RESET} {r['detection']:<46} {DIM}{r['playbook']}{RESET}"
              + (f"  missing: {', '.join(r['missing'])}" if r["missing"] else ""))
    print(f"\n{BOLD}{len(best)} detections and correlations, {len(recs)} playbook sections{RESET}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())

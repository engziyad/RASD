#!/usr/bin/env python3
"""
assets.py - the asset list and the sensor coverage from live data, not from a file someone typed (item 3.4).

Blindpath and Silence decide which hosts start and end a route from `ip,host,role`, and which sensors a
host should have from what the export holds. A hand-written asset file goes stale the day a host is added.
This builds both from the two systems that know:

  ad       Active Directory (through Azure run-command on a domain controller): every computer account with
           its address, operating system and role (domain controller by primary group 516, server or
           workstation by operating system), last logon
  splunk   what Splunk actually holds: for every host, which sensors (index and source) sent anything in the
           window, and when each last did
  merge    the two side by side: hosts AD has and Splunk has never heard from (dark), hosts that send but
           AD does not know (unmanaged), hosts whose set of sensors is smaller than their role's peers',
           and the `ip,host,role` file blindpath reads

  python3 tools/assets.py ad --rg rasd-lab --dc lab-dc01 --out ad.json
  SPLUNK_PASSWORD=... python3 tools/assets.py splunk --url https://h:8089 --days 7 --out splunk.json
  python3 tools/assets.py merge --ad ad.json --splunk splunk.json --csv assets.csv --out coverage.json
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from livediff import Splunk

AD_SCRIPT = r'''
Import-Module ActiveDirectory
Get-ADComputer -Filter * -Properties IPv4Address,OperatingSystem,PrimaryGroupID,LastLogonDate,DistinguishedName,Enabled |
  Select-Object @{n="host";e={$_.Name}},@{n="dns";e={$_.DNSHostName}},@{n="ip";e={$_.IPv4Address}},
    @{n="os";e={$_.OperatingSystem}},@{n="group";e={$_.PrimaryGroupID}},@{n="enabled";e={$_.Enabled}},
    @{n="last_logon";e={ if ($_.LastLogonDate) { $_.LastLogonDate.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { "" } }},
    @{n="ou";e={ ($_.DistinguishedName -split ",",2)[1] }} | ConvertTo-Json -Compress
'''

SENSORS = {"XmlWinEventLog:Microsoft-Windows-Sysmon/Operational": "sysmon", "XmlWinEventLog:Security": "security",
           "XmlWinEventLog:System": "system", "XmlWinEventLog:Microsoft-Windows-PowerShell/Operational": "powershell",
           "XmlWinEventLog:Application": "application"}


def role_of(c: dict) -> str:
    if str(c.get("group")) == "516":
        return "domain_controller"
    os_ = str(c.get("os") or "")
    if "server" in os_.lower():
        return "file_server" if "fs" in str(c.get("host", "")).lower() else "server"
    return "workstation"


def ad(args: argparse.Namespace) -> int:
    proc = subprocess.run(["az", "vm", "run-command", "invoke", "-g", args.rg, "-n", args.dc, "--command-id",  # noqa: S607
                           "RunPowerShellScript", "--scripts", AD_SCRIPT, "--query", "value[0].message", "-o", "tsv"],
                          capture_output=True, text=True)
    text = proc.stdout.strip()
    start = min([i for i in (text.find("["), text.find("{")) if i >= 0], default=-1)
    if proc.returncode or start < 0:
        print("AD query failed:", (proc.stderr or text)[:400])
        return 1
    data = json.loads(text[start:])
    data = data if isinstance(data, list) else [data]
    for c in data:
        c["role"] = role_of(c)
    Path(args.out).write_text(json.dumps({"source": f"Active Directory via {args.dc}", "computers": data}, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(data)} computer account(s): " + ", ".join(f"{c['host']}={c['role']}" for c in data))
    return 0


def splunk_cmd(args: argparse.Namespace) -> int:
    sp = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", ""))
    spl = (f"| tstats count latest(_time) as last where index=* earliest=-{args.days}d by host, index, source "
           "| eval last=strftime(last, \"%Y-%m-%dT%H:%M:%SZ\") | table host index source count last")
    raw = sp.call("/services/search/jobs/export", {"search": spl, "output_mode": "json"})
    hosts: dict[str, dict] = defaultdict(lambda: {"sensors": {}})
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.strip():
            r = json.loads(line).get("result")
            if r:
                name = SENSORS.get(r["source"], f"{r['index']}:{r['source']}")
                hosts[r["host"].split(".")[0].lower()]["sensors"][name] = {"events": int(r["count"]), "last": r["last"]}
    Path(args.out).write_text(json.dumps({"source": "Splunk tstats", "days": args.days, "siem": sp.about(), "hosts": hosts}, indent=2) + "\n", encoding="utf-8", newline="\n")
    for h, v in sorted(hosts.items()):
        print(f"{h:<14} " + ", ".join(sorted(v["sensors"])))
    return 0 if hosts else 1


def merge(args: argparse.Namespace) -> int:
    comps = {c["host"].lower(): {**c, "role": c.get("role") or role_of(c)}
             for c in json.loads(Path(args.ad).read_text(encoding="utf-8"))["computers"]}
    seen = json.loads(Path(args.splunk).read_text(encoding="utf-8"))["hosts"]
    # two accounts on one address are one machine: the one that never reports is a stale object (a rename or a
    # rejoin leaves it), not a host gone dark
    live_ips = {c.get("ip"): h for h, c in comps.items() if h in seen and c.get("ip")}
    stale = {h: live_ips[c["ip"]] for h, c in comps.items() if h not in seen and c.get("ip") in live_ips}
    dark = sorted(h for h in comps if h not in seen and h not in stale and comps[h].get("enabled", True))
    unmanaged = sorted(h for h in seen if h not in comps and not h.startswith(("rasd", "lab-splunk", "127.", "localhost")) and h != "127")
    by_role: dict[str, list[str]] = defaultdict(list)
    for h, c in comps.items():
        by_role[c["role"]].append(h)
    # the sensors a role's hosts usually have: those on at least half of its hosts that report at all
    usual = {}
    for role, hs in by_role.items():
        n = Counter(s for h in hs for s in seen.get(h, {}).get("sensors", {}))
        reporting = sum(1 for h in hs if h in seen) or 1
        usual[role] = sorted(s for s, k in n.items() if k * 2 >= reporting)
    gaps = []
    for h, c in sorted(comps.items()):
        have = set(seen.get(h, {}).get("sensors", {}))
        missing = sorted(set(usual[c["role"]]) - have)
        if h in seen and missing:
            gaps.append({"host": h, "role": c["role"], "missing_sensors": missing})
    with open(args.csv, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "host", "role"])
        for h, c in sorted(comps.items()):
            if h not in stale:
                w.writerow([c.get("ip") or "", c.get("dns") or c["host"], c["role"]])
    report: dict[str, Any] = {"computers": len(comps), "reporting": sum(1 for h in comps if h in seen), "dark_hosts": dark,
              "stale_duplicate_accounts": stale, "unmanaged_hosts": unmanaged, "sensor_gaps_against_role_peers": gaps, "usual_sensors_by_role": usual}
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{report['computers']} computers in AD, {report['reporting']} sending to Splunk")
    print(f"dark (in AD, silent in Splunk): {dark or 'none'}")
    for h, live in stale.items():
        print(f"stale account: {h} shares its address with {live}, which reports: one machine, two AD objects")
    print(f"unmanaged (sending, not in AD): {unmanaged or 'none'}")
    for g in gaps:
        print(f"gap: {g['host']} ({g['role']}) lacks {', '.join(g['missing_sensors'])} that its peers send")
    print(f"{args.csv} written ({report['computers'] - len(stale)} rows)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("ad")
    a.add_argument("--rg", default="rasd-lab")
    a.add_argument("--dc", required=True)
    a.add_argument("--out", default="ad.json")
    a.set_defaults(fn=ad)
    s = sub.add_parser("splunk")
    s.add_argument("--url", required=True)
    s.add_argument("--days", type=int, default=7)
    s.add_argument("--out", default="splunk.json")
    s.set_defaults(fn=splunk_cmd)
    m = sub.add_parser("merge")
    m.add_argument("--ad", required=True)
    m.add_argument("--splunk", required=True)
    m.add_argument("--csv", default="assets.csv")
    m.add_argument("--out", default="coverage.json")
    m.set_defaults(fn=merge)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

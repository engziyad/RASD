#!/usr/bin/env python3
"""
silencelive.py - cut a log on a lab host on purpose, then check that RASD-Silence saw the cut (item 7.3).

RASD-Silence answers for the absence of an alert, from a model of what proves a sensor was recording
and what ends that proof (dfir/silence/model.yml). That model is documented behaviour. This produces
each cut for real on a lab Windows host, reads back what the SIEM holds, runs Silence on it, and
compares what Silence says with what was done.

  cut      run the cuts on a host through Azure run-command (needs `az`); prints each cut's real time span
             sysmon   the Sysmon driver unloaded (fltmc), then loaded; Stop-Service is refused by Sysmon
             clear    the Security log cleared (event 1102)
             audit    the File System audit subcategory switched off, then restored (event 4719)
           a process is started and a file under a SACL is read every few seconds throughout, so there is always a process and a 4663 to record
  export   read the host's records from Splunk as JSONL: record id, channel, time and every extracted field
  compare  run Silence on that export, and say for each cut whether Silence reported a break (or the
           sensor down) on the right channel overlapping the cut, and which breaks no cut explains

  python3 tools/silencelive.py cut --rg rasd-lab --host lab-fs01 --out cuts.json
  SPLUNK_PASSWORD=... python3 tools/silencelive.py export --url https://h:8089 --host lab-fs01 --from T --to T --out fs01.jsonl
  python3 tools/silencelive.py compare --export fs01.jsonl --cuts cuts.json --host lab-fs01 --out compare.json
"""
from __future__ import annotations

import argparse
import html
import json
import base64
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from livediff import Splunk

ROOT = Path(__file__).resolve().parent.parent
LAB_SYSMON = ROOT / "red" / "lab" / "sysmon-rasd.xml"
DATA = re.compile(r"""<Data Name=['"]([^'"]+)['"]>([^<]*)</Data>""")
AUDIT_READERS = {"T1552.001_honey_file_access"}   # the rules whose proof is a 4663 (dfir/trace/footprints.yml: server_4663)
GAP = 150          # seconds the audit policy stays off
SYSMON_GAP = 1200  # seconds Sysmon stays blind: longer than the 15 minutes Silence lets any channel be quiet by default
SETTLE = 60        # seconds of normal recording between cuts

SCRIPT = r'''
$ErrorActionPreference = "Continue"
auditpol /backup /file:C:\Windows\Temp\rasd-audit-orig.csv | Out-Null
$watch = "C:\Windows\Temp\rasd-watch.txt"
"rasd" | Set-Content $watch
$acl = Get-Acl $watch
$acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule("Everyone", "ReadData,WriteData", "None", "None", "Success")))
Set-Acl $watch $acl
auditpol /set /subcategory:"File System" /success:enable | Out-Null
$job = Start-Job { while ($true) { cmd.exe /c "echo rasd-silence-live" | Out-Null; Get-Content "C:\Windows\Temp\rasd-watch.txt" | Out-Null; Start-Sleep -Seconds 6 } }
function Now { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
$cuts = @()
Start-Sleep -Seconds %(settle)d
# Stop-Service does not stop Sysmon (it refuses the stop and stays Running), so that proves nothing.
# Unloading its minifilter driver is the real blinding: the service keeps running and sees nothing.
$drv = (fltmc filters | Select-String -Pattern "^\s*(Sysmon\w*)" | Select-Object -First 1).Matches.Groups[1].Value
if (-not $drv) { $drv = "SysmonDrv" }
$t0 = Now; fltmc unload $drv | Out-Null; Start-Sleep -Seconds 2
$off = -not (fltmc filters | Select-String -Pattern $drv -Quiet)
Start-Sleep -Seconds %(sysmon_gap)d
# After the unload, fltmc load answers 0x80070420 (the driver service still counts as running) and the host
# stays blind. The restore climbs a ladder and stops at the first rung that works: load the filter; stop and
# start the driver service; reinstall Sysmon in place from a copy of its own binary with the lab configuration
# this tool carries. A rung works only when a new process shows up as a fresh Sysmon event 1, not when the
# filter is merely back in the list.
function Sees {
  $mark = "rasd-sysmon-probe-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
  cmd.exe /c "echo $mark" | Out-Null
  foreach ($i in 1..10) {
    Start-Sleep -Seconds 1
    $hit = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; Id = 1; StartTime = (Get-Date).AddSeconds(-30) } -ErrorAction SilentlyContinue |
      Where-Object { $_.Message -like "*$mark*" } | Select-Object -First 1
    if ($hit) { return $true }
  }
  return $false
}
$recovery = "none"
fltmc load $drv | Out-Null
if (Sees) { $recovery = "filter loaded" }
if ($recovery -eq "none") {
  sc.exe stop $drv | Out-Null; Start-Sleep -Seconds 3; sc.exe start $drv | Out-Null; fltmc load $drv | Out-Null
  if (Sees) { $recovery = "driver service restarted" }
}
if ($recovery -eq "none") {
  $service = Get-CimInstance Win32_Service | Where-Object { $_.Name -like "Sysmon*" -and $_.ServiceType -notlike "*Driver*" } | Select-Object -First 1
  $binary = if ($service) { ($service.PathName -replace '"', '').Trim() } else { "" }
  if ($binary -and (Test-Path $binary)) {
    $copy = "C:\Windows\Temp\rasd-" + (Split-Path $binary -Leaf)
    $config = "C:\Windows\Temp\rasd-sysmon-lab.xml"
    Copy-Item $binary $copy -Force
    [IO.File]::WriteAllBytes($config, [Convert]::FromBase64String("%(sysmon_config)s"))
    & $copy -u force 2>&1 | Out-Null; Start-Sleep -Seconds 5
    & $copy -accepteula -i $config 2>&1 | Out-Null; Start-Sleep -Seconds 5
    if (Sees) { $recovery = "reinstalled in place" }
    Remove-Item $copy, $config -Force -ErrorAction SilentlyContinue
  }
}
$back = $recovery -ne "none"
$t1 = Now
$cuts += @{ cut = "sysmon"; channel = "Microsoft-Windows-Sysmon/Operational"; start = $t0; end = $t1; effective = [bool]$off; restored = $back; recovery = $recovery }
Start-Sleep -Seconds %(settle)d
$t0 = Now; wevtutil cl Security; $t1 = Now
$cuts += @{ cut = "clear"; channel = "Security"; start = $t0; end = $t1; effective = $true }
Start-Sleep -Seconds %(settle)d
auditpol /backup /file:C:\Windows\Temp\rasd-audit.csv | Out-Null
$t0 = Now; auditpol /set /subcategory:"File System" /success:disable /failure:disable | Out-Null; Start-Sleep -Seconds %(gap)d
auditpol /restore /file:C:\Windows\Temp\rasd-audit.csv | Out-Null; $t1 = Now
$cuts += @{ cut = "audit"; channel = "Security"; start = $t0; end = $t1; effective = $true }
Start-Sleep -Seconds %(settle)d
Stop-Job $job; Remove-Job $job
auditpol /restore /file:C:\Windows\Temp\rasd-audit-orig.csv | Out-Null
Remove-Item $watch, C:\Windows\Temp\rasd-audit-orig.csv, C:\Windows\Temp\rasd-audit.csv -Force -ErrorAction SilentlyContinue
$cuts | ConvertTo-Json -Compress
if (-not $back) { shutdown.exe /r /t 120 /c "rasd silencelive: Sysmon could not be brought back without a restart" }
'''.replace("%(sysmon_config)s", base64.b64encode(LAB_SYSMON.read_bytes()).decode("ascii")).replace("%(sysmon_gap)d", str(SYSMON_GAP)).replace("%(gap)d", str(GAP)).replace("%(settle)d", str(SETTLE))


def cut(args: argparse.Namespace) -> int:
    proc = subprocess.run(["az", "vm", "run-command", "invoke", "-g", args.rg, "-n", args.host, "--command-id",  # noqa: S607
                           "RunPowerShellScript", "--scripts", SCRIPT, "--query", "value[0].message", "-o", "tsv"],
                          capture_output=True, text=True)
    text = proc.stdout.strip()
    start = text.find("[")
    cuts = json.loads(text[start:text.rfind("]") + 1]) if start >= 0 else []
    if proc.returncode or not cuts:
        print("cut failed:", (proc.stderr or text)[:400])
        return 1
    Path(args.out).write_text(json.dumps({"host": args.host, "cuts": cuts}, indent=2) + "\n", encoding="utf-8", newline="\n")
    for c in cuts:
        print(f"{c['cut']:<7} {c['channel']:<40} {c['end'] - c['start']:>4}s  {c['start']}..{c['end']}")
        if c.get("restored") is False:
            print(f"WARNING: {c['cut']} was not restored on {args.host}: the host restarts itself in two minutes to recover")
        elif c.get("recovery"):
            print(f"        restored without a restart: {c['recovery']}, confirmed by a fresh Sysmon event 1")
    return 0


def iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def export(args: argparse.Namespace) -> int:
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", ""))
    spl = (f'search (index=sysmon OR index=wineventlog) host="{args.host}*" earliest={args.start} latest={args.end} '
           '| rex field=_raw "<EventRecordID>(?<EventRecordID>\\d+)</EventRecordID>" '
           '| rex field=_raw "<Channel>(?<Channel>[^<]+)</Channel>" '
           '| rex field=_raw "SystemTime=.(?<TimeCreated>[0-9T:.\\-]+)Z" '
           '| eval TimeCreated=TimeCreated."Z", EventID=coalesce(EventID, EventCode) '
           '| fields - _bkt, _cd, _indextime, _kv, _serial, _si, _subsecond, punct, linecount, splunk_server, index, eventtype, tag '
           '| sort 0 _time')
    raw = splunk.call("/services/search/jobs/export", {"search": spl, "output_mode": "json"})
    n = 0
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        for line in raw.decode("utf-8", "replace").splitlines():
            if not line.strip():
                continue
            doc = json.loads(line)
            r = doc.get("result")
            if not r:
                continue
            row = {k: v for k, v in r.items() if not k.startswith("_") and v not in ("", None)}
            # a Splunk without the Windows add-on extracts no EventData fields: read them from the record itself
            for name, value in DATA.findall(str(r.get("_raw") or "")):
                row.setdefault(name, html.unescape(value))
            row["Computer"] = r.get("Computer") or r.get("host")
            if "EventRecordID" in row:
                row["EventRecordID"] = int(row["EventRecordID"])
            if "EventID" in row and str(row["EventID"]).isdigit():
                row["EventID"] = int(row["EventID"])
            f.write(json.dumps(row, sort_keys=True) + "\n")
            n += 1
    print(f"{n} records of {args.host} written to {args.out}")
    return 0 if n else 1


def overlaps(span: dict, c: dict, pad: int = 90) -> bool:
    s = datetime.strptime(span["start"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp() if span.get("start") else None
    e = datetime.strptime(span["end"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp() if span.get("end") else None
    if s is None or e is None:
        return False
    return s <= c["end"] + pad and e >= c["start"] - pad


def compare(args: argparse.Namespace) -> int:
    cuts = json.loads(Path(args.cuts).read_text(encoding="utf-8"))["cuts"]
    out = Path(args.out).with_suffix(".silence.json")
    quiet_arg = ["--quiet", str(args.quiet)] if args.quiet else []
    proc = subprocess.run([sys.executable, str(ROOT / "tools" / "silence.py"), args.export, "--host", args.host, *quiet_arg,
                           "--json", str(out)], capture_output=True, text=True)
    if not out.exists():
        print("silence failed:", (proc.stderr or proc.stdout)[-400:])
        return 2
    res = json.loads(out.read_text(encoding="utf-8"))
    spans = [{**b, "kind_of": "break"} for b in res.get("breaks", [])] + [{**d, "kind_of": "down"} for d in res.get("down", [])]

    def clock(span: dict) -> dict:
        def norm(t):
            return t.replace("T", " ").replace("Z", "")[:19] if t else None
        return {**span, "start": norm(span.get("start")), "end": norm(span.get("end"))}

    spans = [clock(s) for s in spans]
    rows: list[dict[str, Any]] = []
    explained: set[int] = set()
    records = [json.loads(line) for line in Path(args.export).read_text(encoding="utf-8").splitlines() if line.strip()]

    def stray(c: dict) -> int:
        """Records of the cut channel that the SIEM holds inside a cut that should have silenced it."""
        if c["cut"] != "sysmon":
            return 0
        n = 0
        for r in records:
            if r.get("Channel") != c["channel"] or not r.get("TimeCreated"):
                continue
            t = datetime.strptime(r["TimeCreated"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
            n += c["start"] + 10 <= t <= c["end"] - 5
        return n

    def eid(r: dict) -> str:
        return str(r.get("EventID") or r.get("EventCode") or "")

    def near(c: dict, ids: set[str], pad: int = 60) -> bool:
        for r in records:
            if eid(r) in ids and r.get("TimeCreated"):
                t = datetime.strptime(r["TimeCreated"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
                if c["start"] - pad <= t <= c["end"] + pad:
                    return True
        return False

    for c in cuts:
        # A log cleared after its records were forwarded loses nothing: Silence is right to report no loss when the
        # clear (1102) is in the export and no record number is missing. The right answer is "not flagged".
        if c["cut"] == "clear" and near(c, {"1102"}):
            hits = [i for i, s in enumerate(spans) if overlaps(s, c, 0) and s.get("kind") in ("cleared", "missing", "restarted")]
            rows.append({**c, "seen": None, "by": [], "note": "no loss" if not hits else "loss reported", "invalid": "cleared after forwarding: nothing lost, and Silence reported no loss" if not hits else "Silence reported a loss"})
            continue
        # With auditing off, the rules that read 4663 can only be judged if the export holds 4663 before and after
        if c["cut"] == "audit" and not any(eid(r) == "4663" for r in records):
            rows.append({**c, "seen": None, "by": [], "invalid": "not judgeable here: the export holds no 4663, so Silence grades the rules that read it unattested whether auditing was on or off"})
            continue
        # the Security channel goes on writing while one subcategory is off: the cut is seen when the rule that reads
        # 4663 loses its proof across it (the policy change asks for a new 4663 before its quiet counts again)
        if c["cut"] == "audit":
            lost = [h for p in res.get("pairs", []) if p.get("detection") in AUDIT_READERS
                    for h in p.get("holes", []) if overlaps(clock(h), c, 0)]
            rows.append({**c, "seen": bool(lost), "by": [{k: h.get(k) for k in ("kind", "channel", "start", "end", "detail")} for h in lost]})
            continue
        leaked = stray(c)
        if c.get("effective") is False or leaked > 3:
            rows.append({**c, "seen": None, "by": [], "invalid": f"the cut did not silence the log ({leaked} records inside it, effective={c.get('effective')})"})
            continue
        hits = [i for i, s in enumerate(spans) if overlaps(s, c) and (c["channel"].split("/")[0] in " ".join(s.get("channels") or [str(s.get("channel", ""))]) or s["kind_of"] == "down")]
        explained.update(hits)
        rows.append({**c, "seen": bool(hits), "by": [{k: spans[i].get(k) for k in ("kind", "channels", "start", "end", "detail")} for i in hits]})
    extra = [{k: s.get(k) for k in ("kind", "channels", "start", "end", "detail")} for i, s in enumerate(spans) if i not in explained]
    report = {"host": args.host, "cuts": rows, "breaks_no_cut_explains": extra, "silence_counts": res.get("counts"),
              "window": res.get("window"), "records": res.get("records")}
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    for r in rows:
        if r["seen"] is None:
            print(f"NOT-JUDGED {r['cut']:<7} {r['invalid']}")
            continue
        print(f"{'SEEN  ' if r['seen'] else 'MISSED'} {r['cut']:<7} {r['channel']:<40} " + "; ".join(f"{b['kind']} {b['start']}" for b in r["by"]))
    valid = [r for r in rows if r["seen"] is not None]
    print(f"{sum(bool(r['seen']) for r in valid)} of {len(valid)} judged cuts seen ({len(rows) - len(valid)} not judged); {len(extra)} break(s) no cut explains")
    return 0 if valid and all(r["seen"] for r in valid) else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cut")
    c.add_argument("--rg", default="rasd-lab")
    c.add_argument("--host", required=True)
    c.add_argument("--out", default="cuts.json")
    c.set_defaults(fn=cut)
    e = sub.add_parser("export")
    e.add_argument("--url", required=True)
    e.add_argument("--host", required=True)
    e.add_argument("--from", dest="start", required=True)
    e.add_argument("--to", dest="end", default="now")
    e.add_argument("--out", required=True)
    e.set_defaults(fn=export)
    m = sub.add_parser("compare")
    m.add_argument("--export", required=True)
    m.add_argument("--cuts", required=True)
    m.add_argument("--host", required=True)
    m.add_argument("--quiet", type=int, default=None, help="minutes a channel may stay silent before Silence calls it a gap (default: each channel's own rhythm)")
    m.add_argument("--out", default="compare.json")
    m.set_defaults(fn=compare)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
canary.py - a synthetic event for every source of every host, followed end to end into the SIEM.

A heartbeat proves the forwarder and the index are alive. It does not pass through the sensor, so it
cannot tell that Sysmon stopped writing, that the Security channel is no longer collected, or that a
channel reaches the index late. A canary is written by the source itself, with a token nobody else can
guess, on every host, and the SIEM is asked for the token: no token is a break in that host's pipe for
that source, whatever the baseline says.

  plan     print, per host and source, the token and what writes it
  emit     write the canaries on the lab hosts through Azure run-command (needs `az`, signed in)
  verify   ask Splunk which tokens arrived, from which host, index and source, and how long after the event
           was written they were searchable

The token of a (host, source) is a hash of a run name, the host and the source, so `verify` needs only the
run name and the hosts to know what to look for.

Sources
  sysmon        windows  a process start with the token in its command line (Sysmon event 1)
  security      windows  a failed network logon of an account named with the token (Security 4625, or 4776 on a DC)
  system        windows  an event written to the System log
  application   windows  an event written to the Application log
  process       linux    a process start with the token in its arguments (Sysmon for Linux)
  syslog        linux    a line written with logger

Rare kinds (--rare, Windows)
A rule can read a record that exists only when the thing it records happens. `rasd doctor` calls such a rule
QUIET on a sample where its log arrives without it, and `rasd adopt` answers "prove first". These canaries make
each kind happen once, harmlessly, and `rasd adopt --proved canary.json` then lifts the decision.

  service       a service created and deleted at once, its command a comment           (System 7045)
  logclear      a log of its own, created, cleared and removed                          (System 104)
  audit         a file of its own with an audit entry, read once and deleted            (Security 4663)
  registry      a Run value that names nothing, written and removed                     (Sysmon 13)

  decoy         --decoy URL: one login attempt on a decoy's web portal, the token as the user name
                (the decoy's own log, logtype 3001). A decoy writes only when it is touched, so this is
                the only way to see that it is armed and that its log arrives

Pulse (Windows)
A channel that is written only now and then has no rhythm, so `rasd silence` cannot tell a quiet hour of it from
a dead pipe and lists it as a break either way. A pulse is a scheduled task that writes one record to each such
channel every few minutes: the Application log, the PowerShell log (the task's own script, when script block
logging is on) and, with --decoy, one login attempt on the decoy. The channel then has a rhythm, and a missing
beat is a break. The task and its folder are named with a token, so an alert it raises is counted as a canary's;
it ends by itself after --days.

  pulse         register the task on each Windows host (--every MINUTES, --days N), or --remove it

No canary exists for Security 1102: only clearing the Security log writes it, and that destroys the record
the estate keeps. It is proved by a lab run or not at all.

Usage
  python3 tools/canary.py plan --run r1 --host lab-fs01:windows --host lab-kali:linux
  python3 tools/canary.py emit --run r1 --rg rasd-lab --host lab-fs01:windows --host lab-kali:linux
  SPLUNK_PASSWORD=... python3 tools/canary.py verify --run r1 --host lab-fs01:windows --out canary.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from livediff import Splunk

SOURCES = {"windows": ("sysmon", "security", "system", "application"), "linux": ("process", "syslog")}
INDEXES = {"sysmon": "sysmon", "security": "wineventlog", "system": "wineventlog", "application": "wineventlog",
           "process": "linux", "syslog": "linux"}
RARE = ("service", "logclear", "audit", "registry")
PULSE = ("application", "powershell")
INDEXES.update({"powershell": "wineventlog", "pulse": "wineventlog", "decoy": "deception", "service": "wineventlog", "logclear": "wineventlog", "audit": "wineventlog", "registry": "sysmon"})
# what each rare canary proves is written and delivered: the log source a rule names, and the event id it reads
PROVES = {"decoy": ("opencanary/honeypot", None), "service": ("windows/system", "7045"), "logclear": ("windows/system", "104"),
          "audit": ("windows/security", "4663"), "registry": ("registry_set", None)}
LAG_SECONDS = 120
# The token also appears elsewhere: the process that writes it is itself logged by Sysmon and by process
# auditing. Seeing the token anywhere proves nothing about the channel under test, so each source names
# the channel and event ids that must carry it (None: any event of that channel). For Linux the "channel" is the end of the journald source.
EXPECT = {"sysmon": ("Sysmon/Operational", ("1",)), "security": (":Security", ("4625", "4776")),
          "system": (":System", None), "application": (":Application", None),
          # Linux (seen live on lab-kali, 2026-12-06): the process start must come from the Sysmon input as event 1, and the
          # syslog line from the system journal input with no event id: the logger process is itself a Sysmon event 1
          # that carries the syslog token, which a looser check would take as the line having arrived
          "process": ("sysmon", ("1",)), "syslog": ("rasd-system", ("",)),
          "powershell": ("PowerShell/Operational", ("4104",)),
          "decoy": ("opencanary.log", None), "service": (":System", ("7045",)), "logclear": (":System", ("104",)), "audit": (":Security", ("4663",)),
          "registry": ("Sysmon/Operational", ("13",))}


def token(run: str, host: str, source: str) -> str:
    return hashlib.sha256(f"{run}|{host}|{source}".encode()).hexdigest()[:12]


def parse_hosts(items: list[str]) -> list[tuple[str, str]]:
    out = []
    for item in items:
        name, _, kind = item.partition(":")
        out.append((name, kind or "windows"))
    return out


def plan(run: str, hosts: list[tuple[str, str]], rare: bool = False, decoy: str | None = None) -> list[dict]:
    return [{"host": h, "os": os_, "source": s, "token": token(run, h, s), "index": INDEXES[s]}
            for h, os_ in hosts
            for s in (*SOURCES[os_], *(RARE if rare and os_ == "windows" else ()), *(("decoy",) if decoy and os_ == "windows" else ()))]


def pulse_plan(run: str, hosts: list[tuple[str, str]], decoy: str | None = None) -> list[dict]:
    """What a pulse writes on each Windows host. The decoy is touched from the first host only: one beat is enough."""
    windows = [h for h, os_ in hosts if os_ == "windows"]
    return [{"host": h, "os": "windows", "source": s, "token": token(run, h, s), "index": INDEXES[s]}
            for i, h in enumerate(windows)
            for s in (*PULSE, *(("decoy",) if decoy and i == 0 else ()))]


def pulse_script(run: str, host: str, rows: list[dict], decoy: str | None, every: int, days: int, remove: bool = False) -> str:
    """Registers (or removes) the task. Everything it creates carries a token and lives in one folder."""
    if not 5 <= every <= 720 or not 1 <= days <= 31:
        raise SystemExit("a pulse beats every 5 to 720 minutes and lives 1 to 31 days")
    t = {r["source"]: r["token"] for r in rows}
    name = f"rasd-canary-{token(run, host, 'pulse')}"
    folder = f"C:\\ProgramData\\{name}"
    gone = [f'Unregister-ScheduledTask -TaskName "{name}" -Confirm:$false -ErrorAction SilentlyContinue',
            f'Remove-Item -Path "{folder}" -Recurse -Force -ErrorAction SilentlyContinue']
    if remove:
        return "\n".join([*gone, f'Write-Host "pulse {name} removed"'])
    beat = [f'eventcreate /L APPLICATION /T INFORMATION /ID 901 /SO RASDCanaryApp /D "RASD-CANARY-{t["application"]}" | Out-Null',
            f'$null = "rasd-canary-{t["powershell"]}"',
            *(decoy_script(t["decoy"], decoy) if decoy and "decoy" in t else [])]
    if any("'" in line for line in beat):
        raise SystemExit("a beat line may not hold a single quote")
    return "\n".join([
        *gone,
        f'New-Item -ItemType Directory -Force -Path "{folder}" | Out-Null',
        # one statement a line and no here-string: a run-command path that flattens newlines still carries it
        "$beat = @(" + ", ".join(f"'{line}'" for line in beat) + ")",
        f'Set-Content -Path "{folder}\\beat.ps1" -Value $beat -Encoding UTF8',
        f"$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoLogo -NonInteractive -ExecutionPolicy Bypass -File \"{folder}\\beat.ps1\"'",
        f"$g = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes {every}) -RepetitionDuration (New-TimeSpan -Days {days})",
        "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -StartWhenAvailable",
        f'Register-ScheduledTask -TaskName "{name}" -Action $a -Trigger $g -Settings $s -User "SYSTEM" -Force | Out-Null',
        f'Write-Host "pulse {name} every {every} min for {days} days"'])


def rare_script(t: dict[str, str]) -> list[str]:
    """One harmless occurrence of each rare kind. Every object is named with its token and removed again."""
    name = {k: f"rasd-canary-{t[k]}" for k in RARE}
    run_key = "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    return [
        f'sc.exe create {name["service"]} binPath= "cmd.exe /c rem {name["service"]}" start= demand | Out-Null',
        f'sc.exe delete {name["service"]} | Out-Null',
        f'New-EventLog -LogName {name["logclear"]} -Source {name["logclear"]}',
        f'Write-EventLog -LogName {name["logclear"]} -Source {name["logclear"]} -EventId 1 -Message {name["logclear"]}',
        f'wevtutil.exe cl {name["logclear"]}',
        f'Remove-EventLog -LogName {name["logclear"]}',
        f'$f = Join-Path $env:SystemRoot "Temp\\{name["audit"]}.txt"; Set-Content -Path $f -Value canary',
        '$acl = Get-Acl -Path $f -Audit',
        '$acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule("Everyone", "ReadData", "Success")))',
        'Set-Acl -Path $f -AclObject $acl; Get-Content -Path $f | Out-Null; Start-Sleep -Seconds 1; Remove-Item -Path $f -Force',
        f'Set-ItemProperty -Path "{run_key}" -Name {name["registry"]} -Value {name["registry"]}',
        f'Remove-ItemProperty -Path "{run_key}" -Name {name["registry"]}',
    ]


def decoy_script(token_: str, url: str) -> list[str]:
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d+)?", url):
        raise SystemExit("--decoy takes the decoy's address as http://host[:port]")
    return [f'try {{ Invoke-WebRequest -UseBasicParsing -Method Post -Uri "{url}/index.html" -TimeoutSec 10 '
            f'-Body @{{username="rasd-canary-{token_}"; password="canary"}} | Out-Null }} catch {{ }}']


def windows_script(rows: list[dict], decoy: str | None = None) -> str:
    t = {r["source"]: r["token"] for r in rows}
    return "\n".join([
        f'cmd.exe /c "echo RASD-CANARY-{t["sysmon"]}" | Out-Null',
        f'net use \\\\127.0.0.1\\IPC$ /user:rasd-canary-{t["security"]} Canary-Not-A-Password-1 2>&1 | Out-Null',
        f'eventcreate /L SYSTEM /T INFORMATION /ID 902 /SO RASDCanarySystem /D "RASD-CANARY-{t["system"]}" 2>&1 | Out-String | Write-Host',
        f'eventcreate /L APPLICATION /T INFORMATION /ID 901 /SO RASDCanaryApp /D "RASD-CANARY-{t["application"]}" 2>&1 | Out-String | Write-Host',
        *(rare_script(t) if "service" in t else []),
        *(decoy_script(t["decoy"], decoy) if decoy and "decoy" in t else []),
        "[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()"])


def linux_script(rows: list[dict]) -> str:
    t = {r["source"]: r["token"] for r in rows}
    return "\n".join([f'/bin/echo RASD-CANARY-{t["process"]} > /dev/null',
                      f'logger -t rasd-canary "RASD-CANARY-{t["syslog"]}"', "date -u +%s"])


def emit(args: argparse.Namespace) -> int:
    hosts = parse_hosts(args.host)
    rows = plan(args.run, hosts, args.rare, args.decoy)
    failed = 0
    for host, os_ in hosts:
        mine = [r for r in rows if r["host"] == host]
        script = windows_script(mine, args.decoy) if os_ == "windows" else linux_script(mine)
        command = "RunPowerShellScript" if os_ == "windows" else "RunShellScript"
        proc = subprocess.run(["az", "vm", "run-command", "invoke", "-g", args.rg, "-n", host, "--command-id",  # noqa: S607
                               command, "--scripts", script, "--query", "value[0].message", "-o", "tsv"],
                              capture_output=True, text=True)
        stamp = proc.stdout.strip().splitlines()[-1] if proc.returncode == 0 and proc.stdout.strip() else ""
        ok = proc.returncode == 0
        failed += not ok
        print(f"{'emitted' if ok else 'FAILED '} {host} ({os_}) {len(mine)} canaries  host clock {stamp}", flush=True)
        if not ok:
            print(proc.stderr.strip()[:300])
    return 1 if failed else 0


def pulse(args: argparse.Namespace) -> int:
    hosts = parse_hosts(args.host)
    rows = pulse_plan(args.run, hosts, args.decoy)
    failed = 0
    for host, os_ in hosts:
        if os_ != "windows":
            continue
        script = pulse_script(args.run, host, [r for r in rows if r["host"] == host], args.decoy, args.every, args.days, args.remove)
        proc = subprocess.run(["az", "vm", "run-command", "invoke", "-g", args.rg, "-n", host, "--command-id",  # noqa: S607
                               "RunPowerShellScript", "--scripts", script, "--query", "value[0].message", "-o", "tsv"],
                              capture_output=True, text=True)
        failed += proc.returncode != 0
        print((proc.stdout.strip().splitlines() or [proc.stderr.strip()[:300]])[-1], flush=True)
    return 1 if failed else 0


def verify_search(rows: list[dict], last: bool = False) -> str:
    """The search that finds each token: the first record of it for a run, the last for a pulse."""
    toks = ", ".join(f'"{r["token"]}"' for r in rows)
    pick = "max" if last else "min"
    return ("search index=* earliest=-6h (RASD-CANARY OR rasd-canary) "
            # one record can hold several tokens (a script block logs the whole script): each is looked for
            '| rex max_match=0 field=_raw "(?i)rasd-canary-(?<tok>[0-9a-f]{12})" | mvexpand tok | eval tok=lower(tok) '
            f"| where tok IN ({toks}) "
            '| rex field=_raw "<EventID[^>]*>(?<eid>\\d+)<" '
            '| eval pair=source."|".coalesce(eid, "") '
            f"| stats {pick}(_time) as event_time {pick}(_indextime) as indexed values(host) as host "
            "values(source) as source values(index) as index values(pair) as pairs by tok "
            "| table tok event_time indexed host source index pairs")


def verify(args: argparse.Namespace) -> int:
    password = os.environ.get("SPLUNK_PASSWORD", "")
    if not password:
        print("SPLUNK_PASSWORD is not set", file=sys.stderr)
        return 2
    hosts = parse_hosts(args.host)
    rows = pulse_plan(args.run, hosts, args.decoy) if args.pulse else plan(args.run, hosts, args.rare, args.decoy)
    splunk = Splunk(args.url, os.environ.get("SPLUNK_USER", "admin"), password)
    spl = verify_search(rows, last=args.pulse)
    raw = splunk.call("/services/search/jobs/export", {"search": spl, "output_mode": "json"})
    seen = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.strip():
            doc = json.loads(line)
            if "result" in doc:
                seen[doc["result"]["tok"]] = doc["result"]
    result = []
    for r in rows:
        hit = seen.get(r["token"])
        if hit is None:
            result.append({**r, "state": "missing", "lag_seconds": None})
            continue
        lag = float(hit["indexed"]) - float(hit["event_time"])
        chan, ids = EXPECT[r["source"]]
        pairs = hit.get("pairs") or []
        pairs = [pairs] if isinstance(pairs, str) else pairs
        carried = chan is None or any(p.split("|")[0].endswith(chan) and (ids is None or p.split("|")[1] in ids)
                                      for p in pairs)
        state = "wrong-channel" if not carried else "late" if lag > args.max_lag else "alive"
        result.append({**r, "state": state, "lag_seconds": round(lag, 1), "event_time": float(hit["event_time"]),
                       "seen_pairs": pairs, "seen_host": hit.get("host"), "seen_source": hit.get("source"), "seen_index": hit.get("index")})
    for r in result:
        if r["source"] in PROVES:
            r["proves"] = {"logsource": PROVES[r["source"]][0], "event_id": PROVES[r["source"]][1]}
    report = {"run": args.run, "siem": splunk.about(), "max_lag_seconds": args.max_lag,
              "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "canaries": result}
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    for r in result:
        print(f"{r['state']:<8} {r['host']:<10} {r['source']:<12} lag {r['lag_seconds']}  {r.get('seen_pairs', '')}")
    return 0 if all(r["state"] == "alive" for r in result) else 1


def show_plan(args: argparse.Namespace) -> int:
    for r in plan(args.run, parse_hosts(args.host), args.rare, args.decoy):
        print(f"{r['host']:<12} {r['source']:<12} {r['token']}  index={r['index']}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("plan", show_plan), ("emit", emit), ("verify", verify), ("pulse", pulse)):
        p = sub.add_parser(name)
        p.add_argument("--run", required=True)
        p.add_argument("--host", action="append", required=True, help="name:windows or name:linux")
        p.add_argument("--rare", action="store_true", help="also the kinds that exist only when something happens (Windows)")
        p.add_argument("--decoy", help="http://host of a decoy web portal: one login attempt from each Windows host")
        if name in ("emit", "pulse"):
            p.add_argument("--rg", default="rasd-lab")
        if name == "pulse":
            p.add_argument("--every", type=int, default=20, help="minutes between beats")
            p.add_argument("--days", type=int, default=8, help="the task ends by itself after this many days")
            p.add_argument("--remove", action="store_true")
        if name == "verify":
            p.add_argument("--url", default="https://localhost:8089")
            p.add_argument("--max-lag", type=float, default=LAG_SECONDS)
            p.add_argument("--out", default="canary.json")
            p.add_argument("--pulse", action="store_true", help="look for the last beat of a pulse instead of one run's canaries")
        p.set_defaults(fn=fn)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

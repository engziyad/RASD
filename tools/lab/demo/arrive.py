#!/usr/bin/env python3
"""arrive.py - the station's inbox for a run a headless lab host sends back (lab only).

A campaign runs on a Windows lab server that has no screen. When it ends, the host zips its run
folder (emulation-results.json, its telemetry export, the collected artifacts) and PUTs the zip to
the recording station on the lab network. This keeps that inbox and lets a scene wait, on camera,
for the run to arrive:

  arrive.py serve --inbox /var/lib/rasd-demo/inbox --bind 192.168.57.5 --port 8765
  arrive.py wait  --inbox /var/lib/rasd-demo/inbox --into ~/case/run --timeout 900

`serve` accepts only PUT /<name>.zip from private addresses, writes the zip and its SHA-256 beside it,
and answers 201 with that hash; nothing else is served or read. `wait` blocks until a zip newer than
its own start arrives, checks the hash, unpacks it into --into and prints what the run says of each
step: its status, its host, its marker, and the detections it was meant to raise.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import ipaddress
import json
import re
import sys
import time
import zipfile
from pathlib import Path

NAME = re.compile(r"^/([A-Za-z0-9][A-Za-z0-9._-]{0,80})\.zip$")
LIMIT = 256 << 20


def handler_for(inbox: Path) -> type[http.server.BaseHTTPRequestHandler]:
    class Inbox(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            sys.stderr.write(f"{time.strftime('%H:%M:%SZ', time.gmtime())} {self.client_address[0]} {fmt % args}\n")

        def refuse(self, code: int, why: str) -> None:
            self.send_response(code)
            self.end_headers()
            self.wfile.write(why.encode() + b"\n")

        def do_PUT(self) -> None:
            if not ipaddress.ip_address(self.client_address[0]).is_private:
                return self.refuse(403, "lab addresses only")
            m = NAME.match(self.path)
            if not m:
                return self.refuse(400, "PUT /<name>.zip")
            size = int(self.headers.get("Content-Length") or 0)
            if not 0 < size <= LIMIT:
                return self.refuse(413, "empty or too large")
            data = self.rfile.read(size)
            digest = hashlib.sha256(data).hexdigest()
            target = inbox / f"{m.group(1)}.zip"
            part = target.with_suffix(".part")
            part.write_bytes(data)
            part.replace(target)
            target.with_suffix(".zip.sha256").write_text(f"{digest}  {target.name}\n", encoding="utf-8")
            self.send_response(201)
            self.end_headers()
            self.wfile.write(f"{digest}\n".encode())
            return None

    return Inbox


def serve(inbox: Path, bind: str, port: int) -> int:
    inbox.mkdir(parents=True, exist_ok=True)
    httpd = http.server.ThreadingHTTPServer((bind, port), handler_for(inbox))
    print(f"inbox {inbox} on {bind}:{port}", flush=True)
    httpd.serve_forever()
    return 0


def summary(run: Path) -> list[str]:
    results = next(iter(sorted(run.rglob("emulation-results.json"))), None)
    if results is None:
        return ["the run holds no emulation-results.json"]
    steps = json.loads(results.read_text(encoding="utf-8-sig"))
    lines = []
    for s in steps:
        dets = ", ".join([*(s.get("detections") or []), *(s.get("correlations") or [])]) or "- (a gap: no rule reads it)"
        lines.append(f"{s.get('status', '?'):<9} {s.get('host', '?'):<6} {s.get('technique', ''):<10} "
                     f"{s.get('test', '?'):<28} cleanup {s.get('cleanup') or '-':<9} -> {dets}")
    markers = sorted({str(s.get("marker")) for s in steps if s.get("marker")})
    lines.append(f"{len(steps)} step(s), run marker {', '.join(markers) or '-'}")
    return lines


def unpack(zpath: Path, into: Path) -> str | None:
    """Unpack a run zip written on Windows (backslash separators) as the folders it names; refuse any
    member that would land outside the run folder."""
    into.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            name = info.filename.replace("\\", "/")
            parts = Path(name).parts
            if name.startswith("/") or ".." in parts or (parts and ":" in parts[0]):
                return f"refuses a member outside the run folder: {info.filename}"
            if name.endswith("/"):
                (into / name).mkdir(parents=True, exist_ok=True)
                continue
            target = into / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(info))
    return None


def wait(inbox: Path, into: Path, timeout: float) -> int:
    start = time.time()
    span = f"{int(timeout // 60)} min" if timeout >= 120 else f"{int(timeout)} s"
    print(f"waiting for the run from the lab server (up to {span}) ...", flush=True)
    while time.time() - start < timeout:
        fresh = sorted((p for p in inbox.glob("*.zip") if p.stat().st_mtime >= start), key=lambda p: p.stat().st_mtime)
        if fresh:
            zpath = fresh[-1]
            want = zpath.with_suffix(".zip.sha256").read_text(encoding="utf-8").split()[0]
            got = hashlib.sha256(zpath.read_bytes()).hexdigest()
            if got != want:
                print(f"{zpath.name}: SHA-256 {got} is not the {want} it arrived with")
                return 1
            problem = unpack(zpath, into)
            if problem:
                print(f"{zpath.name}: {problem}")
                return 1
            print(f"arrived {time.strftime('%H:%M:%SZ', time.gmtime(zpath.stat().st_mtime))}  {zpath.name}  sha256 {got[:16]}...")
            for line in summary(into):
                print("  " + line)
            return 0
        time.sleep(2)
    print("no run arrived in time")
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--inbox", required=True)
    s.add_argument("--bind", required=True, help="the station's lab address")
    s.add_argument("--port", type=int, default=8765)
    w = sub.add_parser("wait")
    w.add_argument("--inbox", required=True)
    w.add_argument("--into", required=True)
    w.add_argument("--timeout", type=float, default=900)
    args = ap.parse_args(argv)
    if args.cmd == "serve":
        if not ipaddress.ip_address(args.bind).is_private:
            raise SystemExit("the inbox listens on a lab address only")
        return serve(Path(args.inbox), args.bind, args.port)
    return wait(Path(args.inbox), Path(args.into).expanduser(), args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())

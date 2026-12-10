#!/usr/bin/env python3
"""
beacon_web.py - the lab web server a decoy document calls home to (decoy class document_beacon), which also
publishes the decoy web paths (decoy class web_path).

Serves a 1x1 PNG for every path under /assets/t/ (the per-document beacon tokens), a plain page for /, and 404
for anything else, and writes every request in the Apache combined log format, which Splunk's access_combined
sourcetype reads (clientip, method, uri_path, status, useragent). The log is what the detections read; the
server itself decides nothing.

With --decoy PATH (once for each path) it lists the path in /robots.txt as one crawlers are asked to stay out
of, and answers 401 to a request for it or for a name under it. It routes such a request the way Apache httpd
and nginx are documented to: escapes decoded once, runs of slashes merged, self-references dropped and parent
references resolved, so a decoy path asked for under another spelling gets the same 401. The log line keeps the
request as it was sent either way.

  python3 beacon_web.py --bind 192.168.56.130 --port 80 --log /var/log/rasd-web/access.log --decoy /api/v1/backup

Lab use only. Standard library.
"""
from __future__ import annotations

import argparse
import base64
import http.server
import time
import urllib.parse
from pathlib import Path

PIXEL = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYGBgAAAABQABpfZFQAAAAABJRU5ErkJggg==")
INDEX = b"<!doctype html><title>Intranet</title><p>Intranet portal. Sign in from the corporate network.</p>\n"
PREFIX = "/assets/t/"
ROBOTS = "/robots.txt"


def routed(raw: str) -> str:
    """The path a request is routed by: escapes decoded once, empty segments and self-references dropped, parent
    references resolved."""
    kept: list[str] = []
    for part in urllib.parse.unquote(raw).split("/"):
        if part == "..":
            kept = kept[:-1]
        elif part not in ("", "."):
            kept.append(part)
    return "/" + "/".join(kept)


def handler_for(log: Path, decoys: tuple[str, ...] = ()) -> type[http.server.BaseHTTPRequestHandler]:
    robots = ("User-agent: *\n" + "".join(f"Disallow: {d}\n" for d in decoys)).encode()

    class Beacon(http.server.BaseHTTPRequestHandler):
        server_version = "Apache"
        sys_version = ""

        def _answer(self, body: bool) -> None:
            path = self.path.split("?", 1)[0]
            route = routed(path).lower()
            challenge = False
            if path.startswith(PREFIX) and len(path) > len(PREFIX):
                code, kind, data = 200, "image/png", PIXEL
            elif path == "/":
                code, kind, data = 200, "text/html; charset=utf-8", INDEX
            elif decoys and path == ROBOTS:
                code, kind, data = 200, "text/plain", robots
            elif any(route == d.lower() or route.startswith(d.lower().rstrip("/") + "/") for d in decoys):
                code, kind, data, challenge = 401, "text/plain", b"unauthorized\n", True
            else:
                code, kind, data = 404, "text/plain", b"not found\n"
            self._size = len(data) if body else 0
            self.send_response(code)
            if challenge:
                self.send_header("WWW-Authenticate", 'Bearer realm="intranet"')
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if body:
                self.wfile.write(data)

        def do_GET(self) -> None:
            self._answer(True)

        def do_HEAD(self) -> None:
            self._answer(False)

        def do_POST(self) -> None:
            self._answer(True)

        def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
            stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())
            agent = (self.headers.get("User-Agent") or "-").replace('"', "'")
            referer = (self.headers.get("Referer") or "-").replace('"', "'")
            line = (f'{self.client_address[0]} - - [{stamp}] "{self.requestline}" {code} '
                    f'{getattr(self, "_size", 0)} "{referer}" "{agent}"\n')
            with log.open("a", encoding="utf-8") as f:
                f.write(line)

        def log_message(self, format: str, *args: object) -> None:
            return

    return Beacon


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bind", default="0.0.0.0")  # noqa: S104
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--log", default="/var/log/rasd-web/access.log")
    ap.add_argument("--decoy", action="append", default=[], metavar="PATH",
                    help="a decoy web path (deceive/decoys.yml): listed in /robots.txt and answered with 401; give it once for each path")
    args = ap.parse_args()
    if any(not d.startswith("/") or d == "/" for d in args.decoy):
        ap.error("--decoy: a path starts with / and names at least one segment")
    log = Path(args.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    http.server.ThreadingHTTPServer((args.bind, args.port), handler_for(log, tuple(args.decoy))).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

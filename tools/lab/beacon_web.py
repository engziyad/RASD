#!/usr/bin/env python3
"""
beacon_web.py - the lab web server a decoy document calls home to (decoy class document_beacon).

Serves a 1x1 PNG for every path under /assets/t/ (the per-document beacon tokens), a plain page for /, and 404
for anything else, and writes every request in the Apache combined log format, which Splunk's access_combined
sourcetype reads (clientip, method, uri_path, status, useragent). The log is what the detection reads; the server
itself decides nothing.

  python3 beacon_web.py --bind 192.168.56.130 --port 80 --log /var/log/rasd-web/access.log

Lab use only. Standard library.
"""
from __future__ import annotations

import argparse
import base64
import http.server
import time
from pathlib import Path

PIXEL = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYGBgAAAABQABpfZFQAAAAABJRU5ErkJggg==")
INDEX = b"<!doctype html><title>Intranet</title><p>Intranet portal. Sign in from the corporate network.</p>\n"
PREFIX = "/assets/t/"


def handler_for(log: Path) -> type[http.server.BaseHTTPRequestHandler]:
    class Beacon(http.server.BaseHTTPRequestHandler):
        server_version = "Apache"
        sys_version = ""

        def _answer(self, body: bool) -> None:
            path = self.path.split("?", 1)[0]
            if path.startswith(PREFIX) and len(path) > len(PREFIX):
                code, kind, data = 200, "image/png", PIXEL
            elif path == "/":
                code, kind, data = 200, "text/html; charset=utf-8", INDEX
            else:
                code, kind, data = 404, "text/plain", b"not found\n"
            self._size = len(data) if body else 0
            self.send_response(code)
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
    args = ap.parse_args()
    log = Path(args.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    http.server.ThreadingHTTPServer((args.bind, args.port), handler_for(log)).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

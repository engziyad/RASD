#!/usr/bin/env python3
"""
RASD-Red · decoy web path probe (ATT&CK T1595.003, with the robots.txt reading of T1594).

Does what someone mapping a web server does first: reads /robots.txt and requests every path the file tells
crawlers to stay out of. A path that is a decoy (deceive/decoys.yml) answers 401 or 403 and its request is what
the decoy web path rule reads. Read-only GET requests, one for the file and one for each path it names.
Lab targets only (see rasd_web.py).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rasd_web

MOST = 20          # a robots.txt can be long; a probe of a lab server needs no more than this many paths


def disallowed(text: str) -> list[str]:
    """The paths of the Disallow lines, in order and once each: no wildcard, no bare slash."""
    out: list[str] = []
    for line in text.splitlines():
        name, sep, value = line.split("#", 1)[0].partition(":")
        path = value.strip()
        if sep and name.strip().lower() == "disallow" and path.startswith("/") and path != "/" and "*" not in path and "$" not in path \
                and path not in out:
            out.append(path)
    return out


def main() -> int:
    ap = rasd_web.base_parser(__doc__)
    args = ap.parse_args()
    target = rasd_web.check_args(args)
    client = rasd_web.Client(target, args.marker)
    status, _h, body = client.request("GET", "/robots.txt", headers={"Accept": "text/plain"})
    if status != 200:
        print(f"  REVIEW   GET /robots.txt: HTTP {status}, nothing to follow")
        return rasd_web.report("decoy_web_path_probe", args.marker, [{"check": "GET /robots.txt", "result": "REVIEW",
                                                                       "detail": f"HTTP {status}: the server publishes no robots.txt"}], client)
    paths = disallowed(body.decode("utf-8", errors="replace"))
    findings = [{"check": "GET /robots.txt", "result": "PASS", "detail": f"HTTP 200: {len(paths)} path(s) crawlers are asked to stay out of"}]
    for path in paths[:MOST]:
        status, _h, _b = client.request("GET", path)
        if status in (401, 403):
            result, detail = "PASS", f"HTTP {status}: refused, and the request is in the server's log"
        elif status == 0:
            result, detail = "ERROR", "no response"
        elif 200 <= status < 300:
            result, detail = "FINDING", f"HTTP {status}: a path robots.txt hides is served without a credential"
        else:
            result, detail = "REVIEW", f"HTTP {status}"
        findings.append({"check": f"GET {path}", "result": result, "detail": detail})
    return rasd_web.report("decoy_web_path_probe", args.marker, findings, client)


if __name__ == "__main__":
    rasd_web.run(main)

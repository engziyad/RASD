#!/usr/bin/env python3
"""parts.py - cut the deliverables into parts small enough for a link that drops, and put them back.

A finished film is tens of megabytes; the laptop link the lab is reached through drops on long
uploads. Each file is cut into numbered parts of at most --size bytes, and one MANIFEST.json records
every part and every whole file with its size and SHA-256, so the receiving side can prove it holds
exactly what the station wrote before anything is shown or published.

  parts.py split RASD-film-full.mp4 RASD-film-executive.mp4 --size 8M --out out/parts
  parts.py verify out/parts                  # every part present, every hash as written
  parts.py join out/parts --out delivered/   # rebuild each file, check part and whole hashes
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

MANIFEST = "MANIFEST.json"
CHUNK = 1 << 20


def size_of(text: str) -> int:
    units = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}
    text = text.strip().upper()
    if text[-1:] in units:
        return int(float(text[:-1]) * units[text[-1]])
    return int(text)


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def split(files: list[Path], size: int, out: Path) -> dict[str, Any]:
    if size < CHUNK:
        raise SystemExit("a part must hold at least 1M")
    out.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {"part_size": size, "files": []}
    for src in files:
        whole = hashlib.sha256()
        parts = []
        with src.open("rb") as f:
            n = 0
            while True:
                data = f.read(size)
                if not data:
                    break
                whole.update(data)
                name = f"{src.name}.part{n:03d}"
                (out / name).write_bytes(data)
                parts.append({"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
                n += 1
        manifest["files"].append({"name": src.name, "size": src.stat().st_size, "sha256": whole.hexdigest(), "parts": parts})
    (out / MANIFEST).write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return manifest


def verify(folder: Path) -> list[str]:
    manifest = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
    problems = []
    for entry in manifest["files"]:
        for part in entry["parts"]:
            p = folder / part["name"]
            if not p.exists():
                problems.append(f"{part['name']}: missing")
            elif p.stat().st_size != part["size"]:
                problems.append(f"{part['name']}: {p.stat().st_size} bytes, the manifest says {part['size']}")
            elif sha256_of(p) != part["sha256"]:
                problems.append(f"{part['name']}: SHA-256 differs from the manifest")
        if sum(p["size"] for p in entry["parts"]) != entry["size"]:
            problems.append(f"{entry['name']}: its parts do not add up to {entry['size']} bytes")
    return problems


def join(folder: Path, out: Path) -> list[str]:
    problems = verify(folder)
    if problems:
        return problems
    manifest = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)
    for entry in manifest["files"]:
        target = out / entry["name"]
        whole = hashlib.sha256()
        with target.open("wb") as w:
            for part in entry["parts"]:
                data = (folder / part["name"]).read_bytes()
                whole.update(data)
                w.write(data)
        if whole.hexdigest() != entry["sha256"]:
            problems.append(f"{entry['name']}: rebuilt file's SHA-256 differs from the manifest")
            target.unlink()
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("split")
    s.add_argument("files", nargs="+")
    s.add_argument("--size", default="8M")
    s.add_argument("--out", required=True)
    v = sub.add_parser("verify")
    v.add_argument("folder")
    j = sub.add_parser("join")
    j.add_argument("folder")
    j.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "split":
        manifest = split([Path(f) for f in args.files], size_of(args.size), Path(args.out))
        for e in manifest["files"]:
            print(f"{e['name']}: {e['size']} bytes in {len(e['parts'])} part(s), sha256 {e['sha256']}")
        return 0
    problems = verify(Path(args.folder)) if args.cmd == "verify" else join(Path(args.folder), Path(args.out))
    for p in problems:
        print(f"FAIL {p}", file=sys.stderr)
    if not problems:
        print("every part and every file matches the manifest")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())

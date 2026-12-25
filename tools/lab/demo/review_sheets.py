#!/usr/bin/env python3
"""review_sheets.py - one frame for every caption of a finished film, to be looked at before it is delivered (lab only).

  review_sheets.py FILM.mp4 OUT [--columns 3] [--rows 3] [--width 800] [--quality 45]

Reads FILM.timestamp_index.md, the captions and pages desk_edit.py wrote with the film, and takes the frame shown
just before each of them gives way to the next: the moment its result is on screen. Writes one PNG each into OUT
(NN-MMSS.png, whole size), the same frames as WebP sheets small enough to be read over a slow link, and shots.tsv,
which names the time, the caption and the sheet of each. A sheet replaces nobody's eyes; it is what they look at.
"""
from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

ROW = re.compile(r"^\| (\d+):(\d\d) \| (.*) \|$")


def shots(index: Path, length: float) -> list[tuple[float, str]]:
    """(the second to look at, the caption) for every line of the index."""
    rows = [(int(m[1]) * 60 + int(m[2]), m[3]) for m in map(ROW.match, index.read_text(encoding="utf-8").splitlines()) if m]
    out = []
    for k, (t, text) in enumerate(rows):
        end = rows[k + 1][0] if k + 1 < len(rows) else length
        if end - t >= 1:                                 # a caption that gives way at once has no frame of its own
            out.append((max(t + 0.5, end - 1.6), text))  # before the fade of a page, after a command's answer
    return out


def run(*cmd: object) -> str:
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, text=True).stdout


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("film", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--columns", type=int, default=3)
    ap.add_argument("--rows", type=int, default=3)
    ap.add_argument("--width", type=int, default=800)
    ap.add_argument("--quality", type=int, default=45)
    args = ap.parse_args()
    length = float(run("ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", args.film).strip())
    args.out.mkdir(parents=True, exist_ok=True)
    for old in args.out.glob("*"):
        if old.suffix in (".png", ".webp", ".tsv"):
            old.unlink()
    per = args.columns * args.rows
    listed, frames = [], []
    for n, (t, text) in enumerate(shots(args.film.with_suffix(".timestamp_index.md"), length)):
        png = args.out / f"{n:02d}-{int(t // 60):02d}{int(t % 60):02d}.png"
        run("ffmpeg", "-y", "-loglevel", "error", "-ss", f"{t:.2f}", "-i", args.film, "-frames:v", "1", png)
        frames.append(png)
        listed.append(f"{n:02d}\t{int(t // 60):02d}:{int(t % 60):02d}\tsheet-{n // per:02d}\t{text}")
    for k in range(0, len(frames), per):
        part = frames[k:k + per]
        inputs = [x for p in part for x in ("-i", p)]
        scaled = ";".join(f"[{i}:v]scale={args.width}:-2:flags=lanczos,pad=iw+6:ih+6:3:3:color=0x283040[s{i}]" for i in range(len(part)))
        blank = [f"color=c=0x0A0C10:s={args.width + 6}x{args.width * 9 // 16 + 6}:d=1[s{i}]" for i in range(len(part), per)]
        grid = "".join(f"[s{i}]" for i in range(per))
        where = "|".join(f"{(args.width + 6) * (i % args.columns)}_{(args.width * 9 // 16 + 6) * (i // args.columns)}" for i in range(per))
        run("ffmpeg", "-y", "-loglevel", "error", *inputs, "-filter_complex", ";".join([scaled, *blank, f"{grid}xstack=inputs={per}:layout={where}[o]"]),
            "-map", "[o]", "-frames:v", "1", "-c:v", "libwebp", "-quality", args.quality, "-compression_level", "6", args.out / f"sheet-{k // per:02d}.webp")
    (args.out / "shots.tsv").write_text("\n".join(listed) + "\n", encoding="utf-8")
    print(f"{len(frames)} frames, {(len(frames) + per - 1) // per} sheets in {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

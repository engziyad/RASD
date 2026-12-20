#!/usr/bin/env python3
"""Find how this host's xterm places sixel images, the way the signature recording needs them.

The knight's ride draws every frame at the cursor. xterm draws a sixel image either at the cursor or
pinned to the top-left of its window (sixel display mode), and xterm builds disagree on which value of
the sixelScrolling resource means which. This opens a private X display, starts xterm under each
candidate setting, moves the cursor down and right, draws a red square, grabs the screen and reports
where the square landed, then names the setting that drew it at the cursor.

    sixelprobe.py
    sixelprobe.py --check rec/signature.mp4     follow the knight through a recorded signature

The check samples the video, finds the knight by his chestnut and red (colours the banner never uses) and
prints where he stands in each sample, so a recording can be judged without looking at it.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DISPLAY, W, H = ":97", 1280, 720
X0, Y0 = 40, 40
DOWN, RIGHT, SIDE = 8, 30, 60
FONT = os.environ.get("STAGE_FONT", "JetBrains Mono")
SIZE = os.environ.get("STAGE_FONT_SIZE", "16")
SQUARE = f'\033Pq"1;1;{SIDE};{SIDE}#1;2;100;0;0' + f"#1!{SIDE}~-" * (SIDE // 6) + "\033\\"
CANDIDATES = [
    ("sixelScrolling: true", "true", ""),
    ("sixelScrolling: false", "false", ""),
    ("sixelScrolling: true, then CSI ?80l", "true", "\033[?80l"),
    ("sixelScrolling: true, then CSI ?80h", "true", "\033[?80h"),
]
HOT = bytes(1 if v > 200 else 0 for v in range(256))
LOW = bytes(1 if v < 60 else 0 for v in range(256))
WARM = bytes(1 if v > 110 else 0 for v in range(256))


def red_box(raw: bytes) -> tuple[int, int, int, int] | None:
    xs, ys = [], []
    for y in range(H):
        row = raw[y * W * 3:(y + 1) * W * 3]
        hit = (int.from_bytes(row[0::3].translate(HOT), "big") & int.from_bytes(row[1::3].translate(LOW), "big")
               & int.from_bytes(row[2::3].translate(LOW), "big"))
        if hit:
            line = hit.to_bytes(W, "big")
            xs += [line.find(1), line.rfind(1)]
            ys.append(y)
    return (min(xs), min(ys), max(xs), max(ys)) if ys else None


def probe(scrolling: str, prefix: str, work: Path) -> tuple[int, int, int, int] | None:
    script = work / "draw.py"
    script.write_text("import sys, time\n"
                      f"sys.stdout.write({chr(10) * DOWN!r} + {chr(27) + '[' + str(RIGHT) + 'C'!r} + {prefix!r} + {SQUARE!r})\n"
                      "sys.stdout.flush()\ntime.sleep(6)\n")
    env = {**os.environ, "DISPLAY": DISPLAY}
    term = subprocess.Popen(["xterm", "-geometry", f"80x24+{X0}+{Y0}", "-fa", FONT, "-fs", SIZE, "-ti", "vt340",
                             "-xrm", "XTerm*directColor: true", "-xrm", f"XTerm*sixelScrolling: {scrolling}",
                             "-e", sys.executable, str(script)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(2.5)
        raw = subprocess.run(["ffmpeg", "-loglevel", "error", "-f", "x11grab", "-video_size", f"{W}x{H}",
                              "-i", f"{DISPLAY}.0", "-frames:v", "1", "-f", "rawvideo", "-pix_fmt", "rgb24", "-"],
                             capture_output=True, env=env, check=True).stdout
    finally:
        term.kill()
        term.wait()
    return red_box(raw)


def knight_box(raw: bytes, w: int, h: int) -> tuple[int, int, int, int, int] | None:
    """Bounding box and pixel count of the knight's chestnut and red in one rgb24 frame."""
    xs, ys, count = [], [], 0
    for y in range(h):
        row = raw[y * w * 3:(y + 1) * w * 3]
        if 1 not in row[0::3].translate(WARM):
            continue
        hit = [x for x in range(w) if (r := row[3 * x]) > 110 and (g := row[3 * x + 1]) < 0.62 * r
               and row[3 * x + 2] < g]
        if hit:
            xs += [hit[0], hit[-1]]
            ys.append(y)
            count += len(hit)
    return (min(xs), min(ys), max(xs), max(ys), count) if count > 200 else None


def check(video: str, w: int = 1920, h: int = 1080, step: float = 0.5) -> int:
    length = float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0",
                                   video], capture_output=True, text=True, check=True).stdout)
    seen = []
    t = 0.0
    while t < length:
        raw = subprocess.run(["ffmpeg", "-loglevel", "error", "-ss", f"{t:.2f}", "-i", video, "-frames:v", "1",
                              "-f", "rawvideo", "-pix_fmt", "rgb24", "-"], capture_output=True, check=True).stdout
        box = knight_box(raw, w, h) if len(raw) == w * h * 3 else None
        print(f"t={t:5.1f}s  " + (f"knight x={box[0]}-{box[2]} y={box[1]}-{box[3]} px={box[4]}" if box else "no knight"))
        if box:
            seen.append((t, box))
        t += step
    if not seen:
        print("VERDICT: the knight never appears")
        return 1
    lefts = [b[0] for _, b in seen]
    moved = lefts[-1] - lefts[0]
    print(f"VERDICT: knight seen in {len(seen)} samples; travelled {moved}px left to right; "
          f"final box x={seen[-1][1][0]}-{seen[-1][1][2]} y={seen[-1][1][1]}-{seen[-1][1][3]}")
    return 0


def at_cursor() -> str | None:
    """The sixelScrolling value ("true" or "false") with which this host's xterm draws at the cursor.
    xterm 372 (the lab station) and xterm 390 answer the opposite way, so it is measured, not assumed."""
    xvfb = subprocess.Popen(["Xvfb", DISPLAY, "-screen", "0", f"{W}x{H}x24", "-nolisten", "tcp"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.0)
        with tempfile.TemporaryDirectory() as tmp:
            for _label, scrolling, prefix in CANDIDATES[:2]:
                box = probe(scrolling, prefix, Path(tmp))
                if box and box[1] - Y0 > 3 * 20 and box[0] - X0 > 10 * 8:
                    return scrolling
    finally:
        xvfb.kill()
        xvfb.wait()
    return None


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        return check(sys.argv[2])
    xvfb = subprocess.Popen(["Xvfb", DISPLAY, "-screen", "0", f"{W}x{H}x24", "-nolisten", "tcp"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    good = []
    try:
        time.sleep(1.0)
        with tempfile.TemporaryDirectory() as tmp:
            for label, scrolling, prefix in CANDIDATES:
                box = probe(scrolling, prefix, Path(tmp))
                if box is None:
                    print(f"{label:38s} -> no image drawn")
                    continue
                dx, dy = box[0] - X0, box[1] - Y0
                where = "AT CURSOR" if dy > 3 * 20 and dx > 10 * 8 else "TOP-LEFT"
                print(f"{label:38s} -> square at x={box[0]} y={box[1]} ({dx:+d},{dy:+d} from window)  {where}")
                if where == "AT CURSOR":
                    good.append(label)
    finally:
        xvfb.kill()
        xvfb.wait()
    print("xterm:", subprocess.run(["xterm", "-v"], capture_output=True, text=True).stdout.strip())
    print("VERDICT:", good[0] if good else "none drew at the cursor")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())

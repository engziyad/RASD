#!/usr/bin/env python3
"""Build the executive (6-7 min) versions of the recorded scenes.

For each scene it compresses only the long command-execution waits: the typing, the first
few seconds of execution, the results and the captions all stay at 1x and stay readable, while
the dead stretch where a command is still running is sped up and stamped with a FAST-FORWARD Nx
badge so the time compression is explicit. The captions are re-timed onto the shorter clip and the
same act cards are reused, so edit.py assembles the executive cut exactly like the full one.

    exec_cut.py --rec rec/ --script filmscript.json --fast-rec fast/ --fast-script fast.json
"""
from __future__ import annotations

import argparse
import glob
import json
import subprocess
from pathlib import Path

from build_filmscript import pace

W, H, FPS = 1920, 1080, 60
LEAD = 4.5        # seconds kept at 1x after a command is entered (keeps its caption readable)
TAIL = 1.5        # seconds kept at 1x before a command finishes (keeps the result land)
MIN_WAIT = 7.0    # only a wait longer than this is compressed
TARGET = 4.0      # a compressed wait is sped up to about this many seconds...
MAX_SPEED = 10.0  # ...but never faster than this, so streamed output stays followable


def find_font() -> str:
    for p in ("/usr/share/fonts/opentype/inter/Inter-SemiBold.otf",
              "/usr/share/fonts/truetype/inter/Inter-SemiBold.ttf",
              "/usr/share/fonts/opentype/inter/Inter-Bold.otf"):
        if Path(p).exists():
            return p
    for pat in ("/usr/share/fonts/**/Inter*SemiBold*", "/usr/share/fonts/**/Inter*Bold*",
                "/usr/share/fonts/**/Inter*", "/usr/share/fonts/**/DejaVuSans-Bold.ttf",
                "/usr/share/fonts/**/DejaVuSans.ttf"):
        hits = sorted(glob.glob(pat, recursive=True))
        if hits:
            return hits[0]
    return "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"


FONT = find_font()


def probe_duration(path: Path) -> float:
    out = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
        capture_output=True, text=True, check=True).stdout.strip()
    return float(out)


def start_time(e: dict):
    for k in ("enter", "typed", "t", "started"):
        v = e.get(k)
        if isinstance(v, (int, float)):
            return v
    return None


def done_time(e: dict):
    for k in ("done", "finished", "t"):
        v = e.get(k)
        if isinstance(v, (int, float)):
            return v
    return None


def segments(scene_dur: float, cmds: list[tuple[float, float]]):
    """Ordered (start, end, speed) pieces covering [0, scene_dur]."""
    pieces: list[tuple[float, float, float]] = []
    cursor = 0.0
    for enter, done in cmds:
        ws, we = enter + LEAD, done - TAIL
        if (done - enter) > MIN_WAIT and (we - ws) > 2.0 and ws >= cursor:
            if ws > cursor:
                pieces.append((cursor, ws, 1.0))
            speed = min(MAX_SPEED, max(2.0, (we - ws) / TARGET))
            pieces.append((ws, we, speed))
            cursor = we
    if cursor < scene_dur:
        pieces.append((cursor, scene_dur, 1.0))
    return [(round(a, 3), round(b, 3), round(s, 3)) for a, b, s in pieces if b - a > 0.05]


def remap(t: float, segs: list[tuple[float, float, float]]) -> float:
    """Original time -> time on the compressed clip."""
    new = 0.0
    for a, b, s in segs:
        if t <= a:
            break
        new += (min(t, b) - a) / s
        if t <= b:
            break
    return round(new, 3)


def render(src: Path, segs: list[tuple[float, float, float]], out: Path):
    parts, tags = [], []
    for i, (a, b, s) in enumerate(segs):
        chain = f"[0:v]trim=start={a}:end={b},setpts=(PTS-STARTPTS)/{s},fps={FPS},scale={W}:{H},setsar=1"
        if s > 1.01:
            badge = f"FAST-FORWARD  {round(s)}x"
            chain += (f",drawtext=fontfile={FONT}:text='{badge}':x=w-tw-44:y=44:fontsize=34:"
                      f"fontcolor=0xEAEEF4:box=1:boxcolor=0x12161D@0.86:boxborderw=16")
        chain += f"[v{i}]"
        parts.append(chain)
        tags.append(f"[v{i}]")
    graph = ";".join(parts) + ";" + "".join(tags) + f"concat=n={len(segs)}:v=1:a=0[outv]"
    subprocess.run(
        ["ffmpeg", "-y", "-loglevel", "error", "-i", str(src), "-filter_complex", graph,
         "-map", "[outv]", "-r", str(FPS), "-c:v", "libx264", "-crf", "18", "-preset", "veryfast",
         "-pix_fmt", "yuv420p", str(out)], check=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rec", required=True)
    ap.add_argument("--script", required=True)
    ap.add_argument("--fast-rec")
    ap.add_argument("--fast-script")
    ap.add_argument("--analyze", action="store_true",
                    help="print the per-scene wait profile and projected durations; render nothing")
    args = ap.parse_args()
    rec = Path(args.rec)
    full_script = json.loads(Path(args.script).read_text())

    if args.analyze:
        total_full = total_fast = 0.0
        for item in full_script:
            if "card" in item:
                continue
            scene = item["scene"]
            src = rec / f"{scene}.mp4"
            tl_path = rec / f"{scene}.timeline.json"
            if not src.exists() or not tl_path.exists():
                print(f"{scene}: MISSING ({src.exists()=}, {tl_path.exists()=})")
                continue
            tl = json.loads(tl_path.read_text())
            cmds = sorted((start_time(e), done_time(e)) for e in tl
                          if e.get("event") == "cmd" and start_time(e) is not None and done_time(e) is not None)
            sd = probe_duration(src)
            segs = segments(sd, [(a, b) for a, b in cmds if b > a])
            nd = sum((b - a) / s for a, b, s in segs)
            waits = [(round(b - a, 1), round(s, 1)) for a, b, s in segs if s > 1.01]
            caps = item.get("captions", [])
            span = f"caps[0]={caps[0]['at']}->{caps[0]['until']}" if caps else "no-caps"
            print(f"{scene:14s} {sd:6.1f}s -> {nd:6.1f}s  waits(sec@x)={waits}  {span}")
            total_full += sd
            total_fast += nd
        print(f"{'TOTAL scenes':14s} {total_full:6.1f}s -> {total_fast:6.1f}s  (cards add ~28s)")
        print(f"projected executive total ~= {total_fast + 28:.0f}s = {(total_fast + 28) / 60:.1f} min")
        return 0

    fast = Path(args.fast_rec)
    fast.mkdir(parents=True, exist_ok=True)

    new_script: list[dict] = []
    for item in full_script:
        if "card" in item:
            new_script.append(item)
            continue
        scene = item["scene"]
        src = rec / f"{scene}.mp4"
        tl_path = rec / f"{scene}.timeline.json"
        if not src.exists() or not tl_path.exists():
            new_script.append(item)
            continue
        tl = json.loads(tl_path.read_text())
        cmds = sorted(
            (start_time(e), done_time(e)) for e in tl
            if e.get("event") == "cmd" and start_time(e) is not None and done_time(e) is not None)
        scene_dur = probe_duration(src)
        segs = segments(scene_dur, [(a, b) for a, b in cmds if b > a])
        out = fast / f"{scene}.mp4"
        render(src, segs, out)
        new_dur = probe_duration(out)
        caps = []
        for c in item.get("captions", []):
            caps.append({**c, "at": remap(c["at"], segs), "until": min(remap(c["until"], segs), round(new_dur - 0.1, 3))})
        caps, hold = pace(caps, new_dur)
        fast_item: dict = {"scene": scene, "captions": caps}
        if hold:
            fast_item["hold"] = hold
        new_script.append(fast_item)
        print(f"{scene}: {scene_dur:.1f}s -> {new_dur:.1f}s  ({len(segs)} segments)")

    Path(args.fast_script).write_text(json.dumps(new_script, indent=1) + "\n")
    print(f"{args.fast_script}: {sum('scene' in s for s in new_script)} scenes, "
          f"{sum('card' in s for s in new_script)} cards")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

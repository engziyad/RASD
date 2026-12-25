#!/usr/bin/env python3
"""desk_edit.py - cut a desktop film: the recorded acts, their captions in a band of their own below the
desktop, and the pages before and after them (lab only).

  desk_edit.py --film films/2026-12-20/film.json --rec REC --out FILM.mp4 [--fast]

film.json lists the film in order:
  {"clip": PATH}                       a recording played as it is (RASD's signature)
  {"board": "about.json", "seconds": 12}   a page of rows rendered by brand.py board
  {"act": "a1-plant"}                  a desktop recording, REC/<act>.mp4 with REC/<act>.timeline.json
  {"card": "closing", "seconds": 6}    a brand card

A desktop recording keeps its full picture: it is placed at the top of the frame and the captions
(the cues of its timeline) are drawn in the band under it, so nothing is laid over the desktop. With
--fast, every stretch where the desktop only waits (a command running, a search re-run, a pause of the
script) longer than LONG seconds plays faster, its first and last seconds kept at real speed, and the
band shows FAST-FORWARD with the factor for as long as it lasts. Writes FILM.timestamp_index.md.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

W, H, FPS = 1920, 1080, 30
DESK_H = 944
BAND_H = H - DESK_H
HERE = Path(__file__).resolve().parent
BRAND = [sys.executable, str(HERE / "brand.py")]
VENC = ["-c:v", "libx264", "-preset", "medium", "-crf", "18", "-pix_fmt", "yuv420p", "-r", str(FPS), "-an"]
FONT = subprocess.run(["fc-match", "-f", "%{file}", "Inter:bold"], capture_output=True, text=True).stdout or "Inter"
LONG, KEEP, MAX_SPEED = 10.0, 3.0, 120.0
WAITS = {"wait", "wait_file", "wait_page", "run"}
TYPED = {"type", "url", "run", "focus", "click", "js", "key"}
TYPING = 1.0
WAIT_FOR = 6.0


def run(cmd: list) -> str:
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if p.returncode:
        raise SystemExit(f"failed: {' '.join(str(c) for c in cmd)}\n{p.stderr[-1500:]}")
    return p.stdout


def duration(path: Path) -> float:
    return float(run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", path]).strip())


def still(png: Path, secs: float, out: Path) -> Path:
    fade = min(0.5, secs / 4)
    vf = f"format=yuv420p,fade=t=in:st=0:d={fade}:color=0x0A0C10,fade=t=out:st={secs - fade}:d={fade}:color=0x0A0C10"
    run(["ffmpeg", "-y", "-loglevel", "error", "-loop", "1", "-framerate", FPS, "-i", png, "-vf", vf, "-t", secs,
         *VENC, out])
    return out


def board(item: dict, base: Path, tmp: Path, idx: int) -> Path:
    png = tmp / f"board{idx:02d}.png"
    run([*BRAND, "board", "--rows", base / item["board"], "--out", png])
    return still(png, float(item.get("seconds", 10)), tmp / f"seg{idx:02d}.mp4")


def ledger(item: dict, base: Path, tmp: Path, idx: int) -> Path:
    png = tmp / f"ledger{idx:02d}.png"
    run([*BRAND, "ledger", "--rows", base / item["ledger"], "--out", png])
    return still(png, float(item.get("seconds", 20)), tmp / f"seg{idx:02d}.mp4")


def picture(item: dict, tmp: Path, idx: int) -> Path:
    """A still of a screen, held in the desktop's place with its caption in the band."""
    band = tmp / f"pband{idx:02d}.png"
    run([*BRAND, "band", "--label", item["label"], "--text", item["text"], "--side", item.get("side", "def"),
         *(["--status", item["status"]] if item.get("status") else []), "--out", band])
    png = tmp / f"picture{idx:02d}.png"
    run(["ffmpeg", "-y", "-loglevel", "error", "-i", item["picture"], "-i", band, "-filter_complex",
         f"[0:v]scale={W}:{DESK_H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:({DESK_H}-ih)/2:color=0x0A0C10[p];"
         f"[p][1:v]overlay=0:{DESK_H}", "-frames:v", "1", png])
    return still(png, float(item.get("seconds", 8)), tmp / f"seg{idx:02d}.mp4")


def card(item: dict, tmp: Path, idx: int) -> Path:
    png = tmp / f"card{idx:02d}.png"
    args = [*BRAND, item["card"], "--out", png]
    for k in ("title", "subtitle", "kicker", "no", "summary", "side"):
        if k in item:
            args += [f"--{k}", str(item[k])]
    run(args)
    return still(png, float(item.get("seconds", 6)), tmp / f"seg{idx:02d}.mp4")


def clip(item: dict, tmp: Path, idx: int) -> Path:
    out = tmp / f"seg{idx:02d}.mp4"
    run(["ffmpeg", "-y", "-loglevel", "error", "-i", item["clip"], "-vf", f"scale={W}:{H},fps={FPS},format=yuv420p",
         *VENC, out])
    return out


def typed(steps: list[dict], end: float) -> list[tuple[float, float]]:
    """The stretches in which the hands work: a command or an address typed, a window brought forward.
    A run of such steps is one stretch; its result, which is what there is to read, is not in it."""
    out: list[tuple[float, float]] = []
    for i, e in enumerate(steps):
        if e["event"] not in TYPED or e.get("cut"):
            continue
        a = e["t"]
        b = e.get("enter", a) if e["event"] == "run" else steps[i + 1]["t"] if i + 1 < len(steps) else end
        if out and a - out[-1][1] < 0.6 and out[-1][1] <= a:
            out[-1] = (out[-1][0], b)
        else:
            out.append((a, b))
    return [(a, b) for a, b in out if b - a > 1.5]


def reading(text: str) -> float:
    """The seconds a line needs to be read and the screen above it looked at, once."""
    return max(4.0, len(text) / 15 + 1.5)


def readable(pieces: list[tuple[float, float, float]], cues: list[dict], end: float) -> list[tuple[float, float, float]]:
    """No caption gives way before it can be read: the time is given back by the waits above it, the last one first,
    because that is when its result is on screen. Nothing is ever slower than it was filmed."""
    marks = [0.0, *(c["t"] for c in cues[1:]), end]
    out: list[tuple[float, float, float]] = []
    for k, c in enumerate(cues):
        lo, hi = marks[k], marks[k + 1]
        mine = [(max(a, lo), min(b, hi), v) for a, b, v in pieces if min(b, hi) - max(a, lo) > 0]
        short = reading(c.get("text") or "") - sum((b - a) / v for a, b, v in mine if v)
        for i in range(len(mine) - 1, -1, -1):
            a, b, v = mine[i]
            if short <= 0 or v <= 1:
                continue
            gain = min(short, (b - a) - (b - a) / v)
            slower = round((b - a) / ((b - a) / v + gain), 2)
            mine[i] = (a, b, slower if slower >= 1.05 else 1.0)
            short -= gain
        out += mine
    return out or pieces


def stretches(tl: list[dict], end: float, fast: bool = True, pace: float = 1.0,
              cues: list[dict] | None = None) -> list[tuple[float, float, float]]:
    """(start, end, speed) pieces covering the act: the long waits faster, everything else at the
    film's pace, and no caption gone before it can be read. A step marked cut (the recorder checking
    its own work) is left out: speed 0."""
    steps = [e for e in tl if "step" in e]
    waits = []
    drops = []
    for i, e in enumerate(steps):
        if e.get("cut"):
            drops.append((e["t"], steps[i + 1]["t"] if i + 1 < len(steps) else end))
    for i, e in enumerate(steps):
        nxt = steps[i + 1]["t"] if i + 1 < len(steps) else end
        a = e.get("enter", e["t"]) if e["event"] == "run" else e["t"]
        b = e.get("done", nxt) if e["event"] == "run" else nxt
        if fast and e["event"] in WAITS and not e.get("cut") and b - a > LONG:       # a hidden wait is dropped, not sped up
            waits.append((a + KEEP, b - KEEP))
    hand = set(typed(steps, end)) if fast and TYPING > 1 else set()
    waits += list(hand)
    pieces: list[tuple[float, float, float]] = []
    cur = 0.0
    for a, b, drop in sorted([(a, b, False) for a, b in waits] + [(a, b, True) for a, b in drops]):
        if a > cur:
            pieces.append((cur, a, pace))
        hands = not drop and (a, b) in hand
        pieces.append((a, b, 0.0 if drop else TYPING if hands else round(min(MAX_SPEED, max(2.0, pace, (b - a) / WAIT_FOR)), 1)))
        cur = b
    if cur < end:
        pieces.append((cur, end, pace))
    cues = [e for e in tl if e.get("event") == "cue"] if cues is None else cues
    return readable(pieces, cues, end) if fast and cues else pieces


def captions(name: str, tl: list[dict], scenes: Path) -> list[dict]:
    """The captions of an act: at the moments the recording put them, in the words its scene file has today.
    A caption can be re-worded after the recording. A scene whose steps moved since then cannot be: it stops the cut."""
    cues = [dict(e) for e in tl if e.get("event") == "cue"]
    scene = scenes / f"{name}.json"
    if not scene.is_file():
        return cues
    steps = json.loads(scene.read_text(encoding="utf-8"))["steps"]
    for c in cues:
        now = steps[c["step"]] if c["step"] < len(steps) else {}
        if now.get("do") != "cue":
            raise SystemExit(f"{name}: step {c['step']} was a caption when it was recorded and is not one in {scene.name}: record it again")
        c.update({k: now.get(k) for k in ("label", "text", "side", "status")})
    return cues


def remap(t: float, pieces: list[tuple[float, float, float]]) -> float:
    out = 0.0
    for a, b, s in pieces:
        if not s:
            continue
        if t >= b:
            out += (b - a) / s
        elif t > a:
            return out + (t - a) / s
        else:
            break
    return out


def act(item: dict, rec: Path, tmp: Path, idx: int, fast: bool, index: list, offset: float,
        pace: float = 1.0, scenes: Path = HERE) -> Path:
    name = item["act"]
    src = rec / f"{name}.mp4"
    tl = json.loads((rec / f"{name}.timeline.json").read_text())
    end = duration(src)
    cues = captions(name, tl, scenes)
    pieces = stretches(tl, end, fast, pace, cues)
    if pieces != [(0.0, end, 1.0)]:
        parts = []
        for k, (a, b, s) in enumerate(pieces):
            if not s or b - a < 0.05:
                continue
            pp = tmp / f"p{idx:02d}_{k:03d}.mp4"
            run(["ffmpeg", "-y", "-loglevel", "error", "-ss", f"{a:.3f}", "-to", f"{b:.3f}", "-i", src,
                 "-vf", f"setpts=PTS/{s},fps={FPS}", *VENC, pp])
            parts.append(pp)
        lst = tmp / f"p{idx:02d}.txt"
        lst.write_text("".join(f"file '{p}'\n" for p in parts))
        body = tmp / f"body{idx:02d}.mp4"
        run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy", body])
    else:
        body = src
    new_end = remap(end, pieces)
    inputs: list = ["-i", body]
    chain = [f"[0:v]fps={FPS},pad={W}:{H}:0:0:color=0x0A0C10[v0]"]
    last = "v0"
    for k, c in enumerate(cues):
        a = remap(c["t"], pieces) if k else 0.0          # the strip says whose move it is from the first frame
        b = remap(cues[k + 1]["t"], pieces) if k + 1 < len(cues) else new_end
        png = tmp / f"band{idx:02d}_{k:02d}.png"
        args = [*BRAND, "band", "--label", c.get("label", ""), "--text", c.get("text", ""), "--out", png]
        if c.get("status"):
            args += ["--status", c["status"]]
        if c.get("side"):
            args += ["--side", c["side"]]
        run(args)
        inputs += ["-i", png]
        chain.append(f"[{last}][{k + 1}:v]overlay=0:{DESK_H}:enable='between(t,{a:.2f},{b:.2f})'[v{k + 1}]")
        last = f"v{k + 1}"
        index.append({"t": offset + a, "label": c.get("label"), "text": c.get("text"), "status": c.get("status")})
    for k, (a, b, s) in enumerate(pieces):
        if s > 1:
            ra, rb = remap(a, pieces), remap(b, pieces)
            word = "FAST-FORWARD" if s >= 2 else "SPEED"
            chain.append(f"[{last}]drawtext=fontfile={FONT}:text='{word}  {s:g}x':x=1540-tw:y={DESK_H + 34}:"
                         f"fontsize=24:fontcolor=0x4C9AFF:enable='between(t,{ra:.2f},{rb:.2f})'[f{k}]")
            last = f"f{k}"
    out = tmp / f"seg{idx:02d}.mp4"
    run(["ffmpeg", "-y", "-loglevel", "error", *inputs, "-filter_complex", ";".join(chain), "-map", f"[{last}]",
         *VENC, out])
    return out


def planned(film: dict, rec: Path, args: argparse.Namespace, pace: float) -> float:
    total = 0.0
    for item in film["items"]:
        if "act" in item:
            end = duration(rec / f"{item['act']}.mp4")
            tl = json.loads((rec / f"{item['act']}.timeline.json").read_text())
            total += remap(end, stretches(tl, end, args.fast, pace, captions(item["act"], tl, Path(args.film).parent)))
        else:
            total += duration(Path(item["clip"])) if "clip" in item else float(item.get("seconds", 6))
    return total


def pace_for(film: dict, rec: Path, args: argparse.Namespace) -> float:
    """The slowest pace, in steps of 0.05, at which the film fits --target; never above --max-pace."""
    pace = 1.0
    while pace < args.max_pace and planned(film, rec, args, pace) > args.target:
        pace = round(pace + 0.05, 2)
    return pace


def main() -> int:
    global LONG, KEEP, TYPING, WAIT_FOR
    ap = argparse.ArgumentParser()
    ap.add_argument("--film", required=True)
    ap.add_argument("--rec", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--fast", action="store_true")
    ap.add_argument("--long", type=float, default=LONG, help="only waits longer than this many seconds are sped up")
    ap.add_argument("--keep", type=float, default=KEEP, help="seconds at each end of a sped-up wait left as filmed")
    ap.add_argument("--pages", type=float, default=1.0, help="how long the pages stay, as a share of film.json's seconds")
    ap.add_argument("--target", type=float, help="seconds the film should last: everything that is not a wait is paced to fit")
    ap.add_argument("--max-pace", type=float, default=1.6)
    ap.add_argument("--typing", type=float, default=TYPING, help="how fast the typing plays")
    ap.add_argument("--wait-for", type=float, default=WAIT_FOR, help="about how many seconds a sped-up wait lasts")
    ap.add_argument("--plan", action="store_true", help="print the length the film would have, and stop")
    args = ap.parse_args()
    LONG, KEEP, TYPING, WAIT_FOR = args.long, args.keep, args.typing, args.wait_for
    film_path = Path(args.film)
    film = json.loads(film_path.read_text())
    rec, out = Path(args.rec), Path(args.out)
    for item in film["items"]:
        if "seconds" in item:                            # a shorter film shows a page for less, never for less than it takes to read
            words = " ".join(str(item[k]) for k in ("title", "subtitle", "summary") if k in item)
            item["seconds"] = round(max(float(item["seconds"]) * args.pages, min(float(item["seconds"]), reading(words) if "card" in item else 0)), 1)
    pace = pace_for(film, rec, args) if args.target else 1.0
    print(f"pace {pace:g}x, {planned(film, rec, args, pace):.0f}s", flush=True)
    if args.plan:
        return 0
    tmp = Path(tempfile.mkdtemp(prefix="deskfilm_"))
    segs: list[Path] = []
    index: list[dict] = []
    offset = 0.0
    for idx, item in enumerate(film["items"]):
        start = offset
        if "board" in item:
            seg = board(item, film_path.parent, tmp, idx)
            index.append({"t": start, "label": "page", "text": json.loads((film_path.parent / item["board"]).read_text()).get("title", "")})
        elif "ledger" in item:
            seg = ledger(item, film_path.parent, tmp, idx)
            index.append({"t": start, "label": "page", "text": json.loads((film_path.parent / item["ledger"]).read_text())["title"]})
        elif "picture" in item:
            seg = picture(item, tmp, idx)
            index.append({"t": start, "label": item["label"], "text": item["text"], "status": item.get("status")})
        elif "card" in item:
            seg = card(item, tmp, idx)
            index.append({"t": start, "label": "card", "text": item.get("title", item["card"])})
        elif "clip" in item:
            seg = clip(item, tmp, idx)
            index.append({"t": start, "label": "clip", "text": Path(item["clip"]).stem})
        else:
            seg = act(item, rec, tmp, idx, args.fast, index, start, pace, film_path.parent)
        segs.append(seg)
        offset += duration(seg)
        print(f"{idx:02d} {start:8.1f}s  {seg.name}", flush=True)
    lst = tmp / "film.txt"
    lst.write_text("".join(f"file '{s}'\n" for s in segs))
    out.parent.mkdir(parents=True, exist_ok=True)
    run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy",
         "-movflags", "+faststart", out])
    total = duration(out)
    md = [f"# {out.name}", "", f"Length {int(total // 60)}:{int(total % 60):02d}.", "", "| Time | On screen |", "|---|---|"]
    for e in index:
        chip = f" **{e['status']}**" if e.get("status") else ""
        md.append(f"| {int(e['t'] // 60):02d}:{int(e['t'] % 60):02d} | {e.get('label')}: {e.get('text')}{chip} |")
    out.with_suffix(".timestamp_index.md").write_text("\n".join(md) + "\n")
    print(f"final {out} {total:.1f}s")
    subprocess.run(["rm", "-rf", str(tmp)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

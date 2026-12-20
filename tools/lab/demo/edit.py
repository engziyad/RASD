#!/usr/bin/env python3
"""edit.py - assemble the final demonstration film from the recorded scenes and the brand overlays.

Reads a filmscript (JSON): an ordered list of items, each either a brand card held for a few seconds
or a recorded scene with lower-third captions composited over it at given windows. Every item is
encoded to one normalised segment (1920x1080, 60 fps, H.264, yuv420p, same settings), then the
segments are joined with the concat demuxer and copied - one render per segment, as the video-making
guidance asks. The signature plays once at the open; the closing card carries the @ZiyadSOC credit once.

  python3 edit.py --script filmscript.json --rec rec/ --out RASD-demonstration.mp4

filmscript item shapes:
  {"card":"title","title":..,"subtitle":..,"kicker":..,"seconds":5}
  {"card":"act","no":"II","title":..,"summary":..,"seconds":4}
  {"card":"closing","seconds":6}
  {"scene":"signature"}                                  # a recorded scene, no captions
  {"scene":"s2-triage","captions":[
      {"at":2.0,"until":12.0,"label":"Threat hunting","text":"RASD replays every rule over the window",
       "status":"PASS","note":"16 alerts, one storyline"}]}
  {"scene":"s3-assurance","trim":[1.0, 95.0]}            # optional [start,end] seconds of the scene
"""
from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

W, H, FPS = 1920, 1080, 60
BG = "0x0A0C10"
HERE = Path(__file__).resolve().parent
BRAND = [__import__("sys").executable, str(HERE / "brand.py")]
VENC = ["-c:v", "libx264", "-preset", "medium", "-crf", "18", "-pix_fmt", "yuv420p", "-r", str(FPS),
        "-x264-params", f"keyint={2*FPS}:min-keyint={FPS}", "-an"]


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode:
        raise SystemExit(f"failed: {' '.join(str(c) for c in cmd)}\n{p.stderr[-1500:]}")
    return p.stdout


def card_png(item, tmp: Path) -> Path:
    kind = item["card"]
    out = tmp / f"card_{kind}_{abs(hash(json.dumps(item, sort_keys=True))) & 0xFFFFFF:06x}.png"
    args = BRAND + [kind, "--out", str(out)]
    for k in ("title", "subtitle", "kicker", "no", "summary"):
        if k in item:
            args += [f"--{k}", str(item[k])]
    run(args)
    return out


def card_segment(item, tmp: Path, idx: int) -> Path:
    png = card_png(item, tmp)
    seg = tmp / f"seg{idx:02d}.mp4"
    secs = float(item.get("seconds", 5))
    fade = min(0.5, secs / 4)
    vf = f"format=yuv420p,loop=-1:1,trim=duration={secs},fade=t=in:st=0:d={fade}:color={BG[2:]},fade=t=out:st={secs-fade}:d={fade}:color={BG[2:]}"
    run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", str(png), "-vf", vf, *VENC,
         "-t", f"{secs}", str(seg)])
    return seg


def lower_png(cap, tmp: Path) -> Path:
    out = tmp / f"low_{abs(hash(json.dumps(cap, sort_keys=True))) & 0xFFFFFF:06x}.png"
    args = BRAND + ["lower", "--out", str(out), "--label", cap["label"], "--text", cap["text"]]
    if cap.get("status"):
        args += ["--status", cap["status"]]
    if cap.get("note"):
        args += ["--note", cap["note"]]
    run(args)
    return out


def scene_segment(item, rec: Path, tmp: Path, idx: int) -> Path:
    src = rec / f"{item['scene']}.mp4"
    if not src.exists():
        raise SystemExit(f"missing recording: {src}")
    seg = tmp / f"seg{idx:02d}.mp4"
    caps = item.get("captions", [])
    inputs = ["-i", str(src)]
    for cap in caps:
        inputs += ["-i", str(lower_png(cap, tmp))]
    trim = item.get("trim")
    base = f"[0:v]scale={W}:{H},setsar=1,fps={FPS}"
    if trim:
        base += f",trim=start={trim[0]}:end={trim[1]},setpts=PTS-STARTPTS"
    if item.get("hold"):
        base += f",tpad=stop_mode=clone:stop_duration={float(item['hold'])}"
    chains = [base + "[v0]"]
    last = "v0"
    for i, cap in enumerate(caps, start=1):
        at, until = float(cap["at"]), float(cap["until"])
        if trim:
            at, until = at - trim[0], until - trim[0]
        nxt = f"v{i}"
        chains.append(f"[{last}][{i}:v]overlay=0:0:enable='between(t,{at},{until})'[{nxt}]")
        last = nxt
    fc = ";".join(chains)
    run(["ffmpeg", "-y", "-loglevel", "error", *inputs, "-filter_complex", fc, "-map", f"[{last}]", *VENC, str(seg)])
    return seg


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--script", required=True)
    ap.add_argument("--rec", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    script = json.loads(Path(args.script).read_text())
    rec = Path(args.rec)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="rasdfilm_"))
    segs = []
    index = []
    offset = 0.0

    def tc(sec: float) -> str:
        return f"{int(sec // 60):02d}:{int(sec % 60):02d}"

    for idx, item in enumerate(script):
        seg = card_segment(item, tmp, idx) if "card" in item else scene_segment(item, rec, tmp, idx)
        dur = float(run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(seg)]).strip())
        name = item.get("card") or item.get("scene")
        print(f"seg {idx:02d}  {tc(offset)}  {dur:6.1f}s  {name}")
        kind = "card" if "card" in item else "scene"
        index.append({"segment": name, "kind": kind, "start": round(offset, 1), "tc": tc(offset),
                      "title": item.get("title") or item.get("scene") or (item.get("card", "").title() + " card")})
        trim0 = (item.get("trim") or [0])[0]
        for cap in item.get("captions", []):
            at = offset + float(cap["at"]) - trim0
            index.append({"segment": name, "kind": "capability", "start": round(at, 1), "tc": tc(at),
                          "label": cap.get("label"), "text": cap.get("text"), "status": cap.get("status")})
        segs.append(seg)
        offset += dur
    listing = tmp / "concat.txt"
    listing.write_text("".join(f"file '{s}'\n" for s in segs))
    run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing),
         "-c", "copy", "-movflags", "+faststart", args.out])
    total = run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", args.out]).strip()
    print(f"\nfinal {args.out}  {total}s")
    out = Path(args.out)
    Path(out.with_suffix(".timestamp_index.json")).write_text(json.dumps(index, indent=1) + "\n")
    md = ["# RASD demonstration — timestamp index", "",
          f"Final film: `{out.name}`, total {float(total) // 60:.0f}:{float(total) % 60:02.0f}.", "",
          "| Timecode | What is on screen |", "|---|---|"]
    for e in index:
        if e["kind"] == "capability":
            chip = f" — **{e['status']}**" if e.get("status") else ""
            md.append(f"| **{e['tc']}** | {e.get('label')}: {e.get('text')}{chip} |")
        elif e["kind"] == "card":
            md.append(f"| {e['tc']} | — card — {e.get('title')} |")
        else:
            md.append(f"| {e['tc']} | ▶ scene: {e.get('title')} |")
    Path(out.with_suffix(".timestamp_index.md")).write_text("\n".join(md) + "\n")
    print(f"index  {out.with_suffix('.timestamp_index.md')}")
    if not args.keep:
        subprocess.run(["rm", "-rf", str(tmp)])
    return 0


if __name__ == "__main__":
    main()

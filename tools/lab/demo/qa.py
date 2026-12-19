#!/usr/bin/env python3
"""qa.py - the quality gate a film passes before it is delivered.

Nothing leaves the station until every check below has run on the finished cuts and on the scenes
they were cut from. Each finding is either BLOCK (the film is not delivered) or REVIEW (a person
looks at the named frame before delivery):

  stills     a frame every --every seconds of each cut, and contact sheets of them with their
             timestamps, so every stretch of the film is looked at, not sampled by memory
  text       every scene transcript (the terminal's own text) and an OCR of every still are searched
             for what must never be on screen: signed URLs and SAS parameters, bearer and web tokens,
             private keys, cloud and code-host keys, password assignments, the owner's account and
             tenant names, public IP addresses, e-mail addresses outside the lab domain, and any
             script that is not English
  captions   every caption fits its strip, stays up long enough to be read, and is legible on a phone
             held sideways (sizes computed from the brand's own type sizes)
  alerts     the detections the SIEM scene shows are exactly the ones the kept run's SIEM export holds
  signature  the knight rides the track in the opening (sixelprobe.py --check)

  qa.py --rec rec/ --film out/RASD-film-full.mp4 --film out/RASD-film-executive.mp4 \\
        --script filmscript.json --siem-scene r2-siem --alerts run/siem-alerts.csv --out qa/

Exit 0 only when nothing blocks. qa.json and qa.md list every finding with its file and line or its
film and second.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
LAB_DOMAINS = ("lab.local",)
PHONE_WIDTH = 844          # a phone held sideways, in CSS pixels, showing the 1920-pixel frame
FRAME_WIDTH = 1920
TYPE_SIZES = {             # brand.py and stage.py type sizes in frame pixels
    "caption text": (36, 12.0),
    "caption label": (22, 9.0),
    "terminal text": (round(16 * 96 / 72), 9.0),   # stage.py: JetBrains Mono 16 pt at 96 dpi
}
CAPTION_LEFT = 60          # brand.py lower_third: text starts at x=60 ...
CAPTION_RIGHT = 1860       # ... and must end before the frame's right margin,
CHIP_LEFT = 1540           # or 20 px short of the status chip (x=1560) when the caption has one
CAPTION_CHARS = 100        # used only where Inter is not installed: about 15 px a character at 36 px
LABEL_CHARS = 60
FONT_FILES = {600: ("Inter-SemiBold.otf", "Inter-SemiBold.ttf"), 700: ("Inter-Bold.otf", "Inter-Bold.ttf")}
WORDS_PER_SECOND = 3.0

BLOCKING = [
    ("signed URL or SAS", re.compile(r"[?&](?:sig|se|sp|sv|skoid|sktid)=[A-Za-z0-9%+/=:-]{6,}")),
    ("web token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("code-host token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("cloud access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("storage account key", re.compile(r"(?i)AccountKey=[A-Za-z0-9+/=]{20,}")),
    ("password assignment", re.compile(r"(?i)\b(?:password|passwd|pwd|secret)\s*[=:]\s*['\"]?[^\s'\"$]{4,}")),
    ("tenant domain", re.compile(r"(?i)\b[a-z0-9-]+\.onmicrosoft\.com\b")),
    ("credential on a command line", re.compile(r"(?:\s-u|--user)\s+['\"]?[^\s'\":]+:(?!\$)[^\s'\"]{4,}")),
    ("credential in a URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:(?!\$)[^\s/@]{3,}@")),
    ("subscription path", re.compile(r"(?i)/subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")),
]
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")
NOT_ENGLISH = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufeff\u0400-\u04ff\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7af]")
DETECTION = re.compile(r"\bT\d{4}(?:\.\d{3})?_[a-z0-9_]+")


def finding(level: str, check: str, where: str, what: str) -> dict[str, str]:
    return {"level": level, "check": check, "where": where, "what": what}


def public_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if not isinstance(ip, ipaddress.IPv4Address):
        return False
    shared = ipaddress.ip_network("100.64.0.0/10")
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
                or ip.is_unspecified or ip in shared)


def scan_text(text: str, where: str, deny: list[str], ocr: bool = False) -> list[dict[str, str]]:
    """Everything in one text that must not be on screen. OCR text can misread, so a pattern seen only
    by OCR asks for a look (REVIEW) unless it is one no misreading produces by chance."""
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        at = f"{where}:{lineno}"
        for name, rx in BLOCKING:
            for m in rx.finditer(line):
                level = "REVIEW" if ocr and name in ("password assignment", "tenant domain") else "BLOCK"
                out.append(finding(level, "text", at, f"{name}: {m.group(0)[:48]}"))
        for word in deny:
            if word and word.lower() in line.lower():
                out.append(finding("BLOCK", "text", at, f"named on the deny list: {word}"))
        for m in IPV4.finditer(line):
            if public_ip(m.group(0)):
                out.append(finding("REVIEW" if ocr else "BLOCK", "text", at, f"public IP address {m.group(0)}"))
        for m in EMAIL.finditer(line):
            if not m.group(1).lower().endswith(LAB_DOMAINS):
                out.append(finding("REVIEW" if ocr else "BLOCK", "text", at, f"e-mail address {m.group(0)}"))
        if NOT_ENGLISH.search(line):
            out.append(finding("REVIEW" if ocr else "BLOCK", "text", at, "text in a script that is not English"))
    return out


def scan_transcripts(rec: Path, deny: list[str]) -> list[dict[str, str]]:
    out = []
    for path in sorted(rec.glob("*.transcript.txt")):
        out += scan_text(path.read_text(encoding="utf-8", errors="replace"), path.name, deny)
    return out


def run(cmd: list[str]) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def duration(video: Path) -> float:
    return float(run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(video)]).strip())


def stills(video: Path, every: float, out: Path) -> list[tuple[float, Path]]:
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-i", str(video), "-vf", f"fps=1/{every}",
                    str(out / "still-%04d.png")], check=True)
    frames = sorted(out.glob("still-*.png"))
    return [(round(i * every, 2), p) for i, p in enumerate(frames)]


def contact_sheets(frames: list[tuple[float, Path]], out: Path, stem: str, cols: int = 4, rows: int = 4) -> list[Path]:
    from PIL import Image, ImageDraw
    tw, th, pad, head = 480, 270, 8, 26
    sheets = []
    per = cols * rows
    for s in range(0, len(frames), per):
        chunk = frames[s:s + per]
        sheet = Image.new("RGB", (cols * (tw + pad) + pad, rows * (th + head + pad) + pad), (10, 12, 16))
        draw = ImageDraw.Draw(sheet)
        for k, (t, p) in enumerate(chunk):
            x = pad + (k % cols) * (tw + pad)
            y = pad + (k // cols) * (th + head + pad)
            draw.text((x, y + 4), f"{stem}  {int(t // 60):02d}:{t % 60:05.2f}", fill=(214, 220, 228))
            with Image.open(p) as im:
                sheet.paste(im.convert("RGB").resize((tw, th)), (x, y + head))
        path = out / f"{stem}-sheet-{s // per + 1:02d}.jpg"
        sheet.save(path, quality=88)
        sheets.append(path)
    return sheets


def ocr_frames(frames: list[tuple[float, Path]], stem: str, deny: list[str]) -> list[dict[str, str]]:
    if not shutil.which("tesseract"):
        return [finding("REVIEW", "text", stem, "tesseract is not installed: the stills were not read by OCR")]
    out = []
    for t, p in frames:
        text = subprocess.run(["tesseract", str(p), "-", "--psm", "11"], capture_output=True, text=True).stdout
        out += scan_text(text, f"{stem}@{t:.1f}s", deny, ocr=True)
    return out


def text_width(text: str, size: int, weight: int = 600, tracking: float = 0.0) -> float | None:
    """The width in frame pixels the brand's Inter draws this text at, or None without Inter here."""
    try:
        from PIL import ImageFont
    except ImportError:
        return None
    for root in ("/usr/share/fonts/opentype/inter", "/usr/share/fonts/truetype/inter"):
        for name in FONT_FILES[weight]:
            path = Path(root) / name
            if path.exists():
                font = ImageFont.truetype(str(path), size)
                return float(font.getlength(text)) + tracking * len(text)
    return None


def check_captions(script: list[dict[str, Any]]) -> tuple[list[dict[str, str]], dict[str, Any]]:
    out = []
    scale = PHONE_WIDTH / FRAME_WIDTH
    sizes = {k: round(px * scale, 1) for k, (px, _) in TYPE_SIZES.items()}
    for k, (px, least) in TYPE_SIZES.items():
        if px * scale < least:
            out.append(finding("BLOCK", "captions", "type", f"{k}: {px * scale:.1f} px on a phone, under {least}"))
    for item in script:
        for cap in item.get("captions", []):
            where = f"{item['scene']}@{cap['at']}s"
            text, label = cap.get("text", ""), cap.get("label", "")
            right = CHIP_LEFT if cap.get("status") else CAPTION_RIGHT
            width = text_width(text, 36)
            if width is not None and CAPTION_LEFT + width > right:
                out.append(finding("BLOCK", "captions", where, f"caption ends at x={CAPTION_LEFT + width:.0f}, past {right}"))
            elif width is None and len(text) > CAPTION_CHARS:
                out.append(finding("BLOCK", "captions", where, f"caption of {len(text)} characters overflows its strip ({CAPTION_CHARS})"))
            lwidth = text_width(label.upper(), 22, 700, tracking=5)
            if (lwidth is not None and CAPTION_LEFT + lwidth > CHIP_LEFT) or (lwidth is None and len(label) > LABEL_CHARS):
                out.append(finding("BLOCK", "captions", where, "label overflows its strip"))
            need = len((label + " " + text).split()) / WORDS_PER_SECOND + 1.0
            shown = float(cap["until"]) - float(cap["at"])
            if shown < need:
                out.append(finding("BLOCK", "captions", where, f"on screen {shown:.1f} s, reading it takes {need:.1f} s"))
            if NOT_ENGLISH.search(text + label):
                out.append(finding("BLOCK", "captions", where, "caption in a script that is not English"))
    return out, sizes


def check_alerts(rec: Path, scene: str, alerts_csv: Path) -> list[dict[str, str]]:
    transcript = rec / f"{scene}.transcript.txt"
    if not transcript.exists():
        return [finding("BLOCK", "alerts", scene, "the SIEM scene has no transcript")]
    shown = set(DETECTION.findall(transcript.read_text(encoding="utf-8", errors="replace")))
    with alerts_csv.open(encoding="utf-8", newline="") as f:
        kept = {m for row in csv.DictReader(f) for m in DETECTION.findall(row.get("ss_name", ""))}
    out = []
    for d in sorted(shown - kept):
        out.append(finding("BLOCK", "alerts", scene, f"{d} is shown but the kept SIEM export holds no such alert"))
    for d in sorted(kept - shown):
        out.append(finding("BLOCK", "alerts", scene, f"{d} is in the kept SIEM export but never shown"))
    if not shown:
        out.append(finding("BLOCK", "alerts", scene, "no detection appears in the SIEM scene"))
    return out


def check_signature(film: Path) -> list[dict[str, str]]:
    with tempfile.TemporaryDirectory() as tmp:
        head = Path(tmp) / "head.mp4"
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-i", str(film), "-t", "24", "-c", "copy", str(head)], check=True)
        text = subprocess.run([sys.executable, str(HERE / "sixelprobe.py"), "--check", str(head)],
                              capture_output=True, text=True).stdout
    xs = [int(m.group(1)) for m in re.finditer(r"knight x=(\d+)-\d+", text)]
    if len(xs) < 6 or max(xs) - min(xs) < 500:
        return [finding("BLOCK", "signature", film.name, f"the knight is seen in {len(xs)} sample(s) and travels "
                        f"{(max(xs) - min(xs)) if xs else 0} px: the opening ride is broken")]
    return []


def write_report(out: Path, result: dict[str, Any]) -> None:
    (out / "qa.json").write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = ["# Film quality gate", "", f"verdict: **{result['verdict']}**", "",
             "| check | blocking | review |", "|---|---|---|"]
    for check in ("text", "captions", "alerts", "signature", "stills"):
        f = [x for x in result["findings"] if x["check"] == check]
        lines.append(f"| {check} | {sum(x['level'] == 'BLOCK' for x in f)} | {sum(x['level'] == 'REVIEW' for x in f)} |")
    lines += ["", "Type sizes on a phone held sideways (px): " +
              ", ".join(f"{k} {v}" for k, v in result["phone_sizes"].items()), ""]
    lines += [f"- contact sheet: {s}" for s in result["sheets"]]
    lines += ["", "## Findings", ""] + [f"- {x['level']} {x['check']} {x['where']}: {x['what']}" for x in result["findings"]]
    (out / "qa.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rec", required=True, help="the recorded scenes (transcripts and timelines)")
    ap.add_argument("--film", action="append", default=[], help="a finished cut; repeat for each")
    ap.add_argument("--script", action="append", default=[], help="a filmscript the cuts were built from")
    ap.add_argument("--siem-scene", help="the scene that shows the SIEM's alerts")
    ap.add_argument("--alerts", help="the kept run's SIEM alert export (siem-alerts.csv)")
    ap.add_argument("--deny", help="a file of strings that must never be on screen, one per line")
    ap.add_argument("--every", type=float, default=2.0)
    ap.add_argument("--no-ocr", action="store_true")
    ap.add_argument("--no-signature", action="store_true")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rec = Path(args.rec)
    deny = []
    if args.deny:
        deny = [w.strip() for w in Path(args.deny).read_text(encoding="utf-8").splitlines() if w.strip() and not w.startswith("#")]

    findings = scan_transcripts(rec, deny)
    sizes: dict[str, Any] = {}
    for script in args.script:
        f, sizes = check_captions(json.loads(Path(script).read_text(encoding="utf-8")))
        findings += f
    if args.siem_scene and args.alerts:
        findings += check_alerts(rec, args.siem_scene, Path(args.alerts))
    sheets: list[str] = []
    for film in map(Path, args.film):
        frames = stills(film, args.every, out / f"{film.stem}-stills")
        expected = int(duration(film) // args.every) + 1
        if len(frames) + 1 < expected:
            findings.append(finding("BLOCK", "stills", film.name, f"{len(frames)} stills for {expected} expected"))
        sheets += [str(p) for p in contact_sheets(frames, out, film.stem)]
        if not args.no_ocr:
            findings += ocr_frames(frames, film.stem, deny)
        if not args.no_signature:
            findings += check_signature(film)
    verdict = "BLOCKED" if any(x["level"] == "BLOCK" for x in findings) else (
        "PASS WITH REVIEW" if findings else "PASS")
    result = {"verdict": verdict, "phone_sizes": sizes, "sheets": sheets, "findings": findings}
    write_report(out, result)
    print(f"{verdict}: {sum(x['level'] == 'BLOCK' for x in findings)} blocking, "
          f"{sum(x['level'] == 'REVIEW' for x in findings)} to review, {len(sheets)} contact sheet(s) -> {out / 'qa.md'}")
    return 1 if verdict == "BLOCKED" else 0


if __name__ == "__main__":
    raise SystemExit(main())

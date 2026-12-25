#!/usr/bin/env python3
"""brand.py - the demonstration's visual language: title cards and caption strips, in RASD's identity.

One coherent look across the film: deep black, charcoal panels, cool steel and teal accents, green for
a pass and red for an alert, white Inter type. No beige, faded orange or olive; monospace only inside
the real terminals of the recordings, never here. RASD's own artwork (the palm-and-swords banner and
the knight) is never redrawn here - it plays once, as RASD draws it, in the signature.

  python3 brand.py title   --out t.png --title "..." --subtitle "..." --kicker "..."
  python3 brand.py act      --out a.png --no "I" --title "The intrusion" --summary "..."
  python3 brand.py lower    --out l.png --label "DETECTION" --text "..." [--status PASS|ALERT|BLIND] [--note "..."]
  python3 brand.py closing  --out c.png
  python3 brand.py board    --out b.png --rows rows.json   a page of rows: what RASD is, its techniques, the
                                                          scenario, what each technique did
  python3 brand.py band     --out s.png --label "..." --text "..." [--status PASS] [--height 136]

Renders 1920x1080 PNGs with rsvg-convert. Lower-thirds are transparent above the bottom strip so they
overlay a scene; title, act and closing cards are full frames.
"""
from __future__ import annotations

import argparse
import functools
import html
import subprocess
from pathlib import Path

W, H = 1920, 1080
BG = "#0A0C10"
PANEL = "#12161D"
HAIR = "#283040"
INK = "#EAEEF4"
SUB = "#9AA6B6"
STEEL = "#4C9AFF"
TEAL = "#39C5CF"
GREEN = "#3DDC97"
RED = "#FF5C5C"
SLATE = "#6B7688"
F = "Inter"


def esc(t: str) -> str:
    return html.escape(str(t), quote=True)


@functools.lru_cache(maxsize=16)
def _font(weight: str) -> str | None:
    out = subprocess.run(["fc-match", "-f", "%{family}|%{file}", f"{F}:{weight}"], capture_output=True, text=True).stdout
    family, _, path = out.partition("|")
    return path if F in family and path else None


def text_px(text: str, size: float, weight: str = "semibold") -> float:
    """The width in pixels this text is drawn at: measured with the brand's own font, or, where the font or Pillow
    is not installed, taken as wide as Inter runs at its widest ordinary mix (0.56 of the size a character)."""
    try:
        from PIL import ImageFont
        path = _font(weight)
        if path:
            return float(ImageFont.truetype(path, 100).getlength(str(text))) * size / 100
    except ImportError:
        pass
    return 0.56 * size * len(str(text))


def fit(text: str, size: float, room: float, weight: str = "semibold", least: float = 0.8) -> float:
    """The size at which the text stays inside its room: its own, or smaller, never under `least` of it."""
    width = text_px(text, size, weight)
    return size if width <= room else round(max(size * least, size * room / width - 0.1), 1)


def side_mark(side: str, cx: float, cy: float, r: float = 34) -> str:
    """The two emblems that run through the film: a red sight for the simulated attack, a blue
    shield with a watching eye for RASD's defence. One of them sits in every caption strip."""
    s = r / 34
    if side == "atk":
        return f'''<g transform="translate({cx},{cy})" fill="none" stroke="{RED}" stroke-width="{5 * s}" stroke-linecap="square">
    <path d="M0 {-34 * s} L{34 * s} 0 L0 {34 * s} L{-34 * s} 0 Z"/>
    <path d="M0 {-46 * s}V{-22 * s}M0 {46 * s}V{22 * s}M{-46 * s} 0H{-22 * s}M{46 * s} 0H{22 * s}"/>
    <circle r="{6 * s}" fill="{RED}" stroke="none"/></g>'''
    return f'''<g transform="translate({cx},{cy})" fill="none" stroke="{STEEL}" stroke-width="{5 * s}" stroke-linejoin="round">
    <path d="M0 {-42 * s} L{34 * s} {-30 * s} V{2 * s} C{34 * s} {22 * s} {18 * s} {36 * s} 0 {44 * s} C{-18 * s} {36 * s} {-34 * s} {22 * s} {-34 * s} {2 * s} V{-30 * s} Z"/>
    <path d="M{-22 * s} 0 Q0 {-24 * s} {22 * s} 0 Q0 {24 * s} {-22 * s} 0 Z" stroke-width="{4 * s}"/>
    <circle r="{6.5 * s}" fill="{STEEL}" stroke="none"/></g>'''


def wordmark(x: float, y: float, scale: float = 1.0, tagline: bool = True) -> str:
    s = f'''
  <g transform="translate({x},{y})">
    <rect x="0" y="{-18 * scale}" width="{6 * scale}" height="{36 * scale}" fill="{STEEL}"/>
    <text x="{20 * scale}" y="{10 * scale}" font-family="{F}" font-weight="800"
          font-size="{40 * scale}" letter-spacing="{2 * scale}" fill="{INK}">RASD</text>'''
    if tagline:
        s += f'''
    <text x="{140 * scale}" y="{10 * scale}" font-family="{F}" font-weight="600"
          font-size="{15 * scale}" letter-spacing="{7 * scale}" fill="{SLATE}">THE SILENT GUARDIAN</text>'''
    return s + "\n  </g>"


def frame(inner: str, solid_bg: bool = True) -> str:
    bg = f'<rect width="{W}" height="{H}" fill="{BG}"/>' if solid_bg else ""
    grad = f'''
  <defs>
    <linearGradient id="vg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#0C0F15"/><stop offset="1" stop-color="#070a0e"/>
    </linearGradient>
    <linearGradient id="steelfade" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="{STEEL}"/><stop offset="1" stop-color="{STEEL}" stop-opacity="0"/>
    </linearGradient>
  </defs>'''
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">
{grad}
{f'<rect width="{W}" height="{H}" fill="url(#vg)"/>' if solid_bg else bg}
{inner}
</svg>'''


def title_card(title: str, subtitle: str, kicker: str) -> str:
    inner = f'''
  <rect x="0" y="0" width="{W}" height="4" fill="url(#steelfade)"/>
  {wordmark(260, 360, 1.4)}
  <text x="262" y="500" font-family="{F}" font-weight="600" font-size="22" letter-spacing="6"
        fill="{TEAL}">{esc(str(kicker).upper())}</text>
  <text x="260" y="580" font-family="{F}" font-weight="800" font-size="76" fill="{INK}">{esc(title)}</text>
  <text x="262" y="648" font-family="{F}" font-weight="400" font-size="30" fill="{SUB}">{esc(subtitle)}</text>
  <rect x="262" y="700" width="120" height="3" fill="{STEEL}"/>
'''
    return frame(inner)


def act_card(no: str, title: str, summary: str) -> str:
    inner = f'''
  {wordmark(260, 190, 0.85)}
  <text x="260" y="470" font-family="{F}" font-weight="800" font-size="30" letter-spacing="10"
        fill="{STEEL}">ACT {esc(str(no).upper())}</text>
  <text x="260" y="560" font-family="{F}" font-weight="800" font-size="66" fill="{INK}">{esc(title)}</text>
  <text x="262" y="624" font-family="{F}" font-weight="400" font-size="28" fill="{SUB}">{esc(summary)}</text>
  <rect x="262" y="676" width="90" height="3" fill="{TEAL}"/>
'''
    return frame(inner)


def lower_third(label: str, text: str, status: str | None, note: str | None) -> str:
    strip_y = 812
    chip = ""
    if status:
        color = {"PASS": GREEN, "ALERT": RED, "BLIND": SLATE}.get(status.upper(), STEEL)
        chip = f'''
  <rect x="1560" y="{strip_y + 44}" width="300" height="56" rx="6" fill="none" stroke="{color}" stroke-width="2"/>
  <circle cx="1592" cy="{strip_y + 72}" r="7" fill="{color}"/>
  <text x="1612" y="{strip_y + 80}" font-family="{F}" font-weight="700" font-size="26"
        letter-spacing="3" fill="{color}">{esc(str(status).upper())}</text>'''
    note_t = f'<text x="60" y="{strip_y + 150}" font-family="{F}" font-weight="400" font-size="24" fill="{SUB}">{esc(note)}</text>' if note else ""
    inner = f'''
  <rect x="0" y="{strip_y}" width="{W}" height="{H - strip_y}" fill="{PANEL}" fill-opacity="0.94"/>
  <rect x="0" y="{strip_y}" width="{W}" height="2" fill="{HAIR}"/>
  <rect x="0" y="{strip_y}" width="8" height="{H - strip_y}" fill="{STEEL}"/>
  <text x="60" y="{strip_y + 58}" font-family="{F}" font-weight="700" font-size="22" letter-spacing="5"
        fill="{TEAL}">{esc(str(label).upper())}</text>
  <text x="60" y="{strip_y + 108}" font-family="{F}" font-weight="600" font-size="36" fill="{INK}">{esc(text)}</text>
  {note_t}
  {chip}
'''
    return frame(inner, solid_bg=False)


def scene_card(no: str, title: str, summary: str, side: str, of: int = 12) -> str:
    """The calm page before a scene: whose move it is, what he wants, and where the story stands."""
    colour, who = (RED, "THE BLACK HAT") if side == "atk" else (STEEL, "THE WHITE HAT") if side == "def" else (TEAL, "BOTH")
    n = int(no)
    rail = "".join(f'<rect x="{260 + k * 118}" y="900" width="104" height="{6 if k + 1 == n else 3}" '
                   f'fill="{colour if k + 1 == n else SLATE if k + 1 < n else HAIR}"/>' for k in range(of))
    lines = "".join(f'<text x="262" y="{668 + i * 50}" font-family="{F}" font-weight="500" font-size="36" fill="{SUB}">{esc(ln)}</text>'
                    for i, ln in enumerate(wrap(summary, 72)))
    emblem = side_mark("atk", 298, 360) + side_mark("def", 392, 360) if side == "both" else side_mark(side, 298, 360)
    inner = f'''
  <rect x="0" y="0" width="14" height="{H}" fill="{colour}"/>
  {wordmark(260, 170, 0.75, tagline=False)}
  <text x="{W - 120}" y="620" text-anchor="end" font-family="{F}" font-weight="800" font-size="460" fill="#12161D">{n:02d}</text>
  {emblem}
  <text x="262" y="452" font-family="{F}" font-weight="800" font-size="28" letter-spacing="10" fill="{colour}">{who}</text>
  <text x="258" y="570" font-family="{F}" font-weight="800" font-size="88" fill="{INK}">{esc(title)}</text>
  {lines}
  {rail}
'''
    return frame(inner)


def ledger_card(spec: dict) -> str:
    """The sealed predictions beside what happened: one line a test, and the ones that differ marked. With a fourth
    column, the log each step was read in. Every column keeps one size of type, the one at which its longest cell fits."""
    rows = spec["rows"]
    n = len(rows)
    step = 60 if n <= 8 else 52
    y0 = 262
    read = len(spec["columns"]) == 4
    cols = (140, 588, 1028, 1468) if read else (140, 628, 1086)
    ends = [*cols[1:], 1840]
    head = "".join(f'<text x="{x}" y="212" font-family="{F}" font-weight="700" font-size="19" letter-spacing="3" fill="{SLATE}">{esc(h)}</text>'
                   for x, h in zip(cols, spec["columns"], strict=True))
    keys = ("name", "wrote", "happened", "read")[:len(cols)]
    base = 24 if n <= 8 else 22
    size = {k: min(fit(r[k], base, end - x - 24) for r in rows) for k, x, end in zip(keys, cols, ends, strict=True)}
    body = ""
    for k, r in enumerate(rows):
        y = y0 + k * step
        c = {"same": GREEN, "differs": RED, "note": TEAL}[r["tone"]]
        ident, _, what = str(r["name"]).partition("  ")
        ink = {"name": INK, "wrote": SUB, "happened": c, "read": TEAL if r.get("dark") else SUB}
        body += f'<rect x="112" y="{y - 23}" width="6" height="32" fill="{c}"/>'
        for key, x in zip(keys, cols, strict=True):
            text = f'<tspan fill="{SUB}" font-weight="500">{esc(ident)}</tspan><tspan dx="10">{esc(what)}</tspan>' if key == "name" and what else esc(r[key])
            body += f'''
  <text x="{x}" y="{y}" font-family="{F}" font-weight="{600 if key in ("name", "happened") else 500}" font-size="{size[key]}" fill="{ink[key]}">{text}</text>'''
        body += f'''
  <rect x="112" y="{y + 19}" width="1704" height="1" fill="{HAIR}"/>'''
    under = y0 + n * step
    foot = [spec["foot"]] if isinstance(spec.get("foot"), str) else list(spec.get("foot") or [])
    tail = "".join(f'<text x="138" y="{under + 116 + k * 38}" font-family="{F}" font-weight="500" font-size="{fit(ln, 26, 1690, "medium")}" fill="{SUB}">{esc(ln)}</text>'
                   for k, ln in enumerate(foot))
    inner = f'''
  <rect x="0" y="0" width="{W}" height="4" fill="url(#steelfade)"/>
  <text x="138" y="130" font-family="{F}" font-weight="800" font-size="54" fill="{INK}">{esc(spec["title"])}</text>
  {head}
  {body}
  <text x="138" y="{under + 66}" font-family="{F}" font-weight="700" font-size="34" fill="{INK}">{esc(spec["verdict"])}</text>
  {tail}
'''
    return frame(inner)


def closing_card() -> str:
    inner = f'''
  {wordmark(260, 430, 1.3)}
  <text x="262" y="560" font-family="{F}" font-weight="400" font-size="30" letter-spacing="2"
        fill="{SUB}">Foundation &#8594; Assurance &#8594; Decision</text>
  <text x="262" y="650" font-family="{F}" font-weight="700" font-size="26" letter-spacing="2"
        fill="{STEEL}">By @ZiyadSOC</text>
  <rect x="0" y="{H - 4}" width="{W}" height="4" fill="url(#steelfade)"/>
'''
    return frame(inner)


def wrap(text: str, width: int) -> list[str]:
    lines: list[str] = []
    cur = ""
    for word in str(text).split():
        if cur and len(cur) + 1 + len(word) > width:
            lines.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}".strip()
    if cur:
        lines.append(cur)
    return lines


def board_card(spec: dict) -> str:
    """A page of rows under a kicker and a title. Each row: a name in steel, its text in white, an
    optional result in green or red; long texts wrap, and the rows share the page's height."""
    rows = spec.get("rows", [])
    kicker, title, foot = spec.get("kicker", ""), spec.get("title", ""), spec.get("foot", "")
    top = 150 if title else 110
    head = ""
    if kicker:
        head += f'''<text x="140" y="{top - 52}" font-family="{F}" font-weight="700" font-size="22" letter-spacing="6"
        fill="{TEAL}">{esc(str(kicker).upper())}</text>'''
    if title:
        head += f'''<text x="138" y="{top + 8}" font-family="{F}" font-weight="800" font-size="54" fill="{INK}">{esc(title)}</text>'''
    name_w = int(spec.get("name_width", 360))
    chars = int(spec.get("chars", 70))
    size = int(spec.get("size", 28))
    line_h = int(size * 1.32)
    blocks = []
    for r in rows:
        lines = wrap(r.get("text", ""), chars)
        res = wrap(r.get("result", ""), chars) if r.get("result") else []
        blocks.append((r, lines, res, max(1, len(lines) + len(res)) * line_h + int(size * 0.9)))
    avail = (H - 120 - (70 if foot else 0)) - (top + 60)
    need = sum(b[3] for b in blocks)
    scale = min(1.0, avail / need) if need else 1.0
    y = top + 60 + int(size * scale)
    body = ""
    for r, lines, res, _hgt in blocks:
        fs = max(18, int(size * scale))
        lh = int(fs * 1.32)
        body += f'''<rect x="140" y="{y - fs + 2}" width="4" height="{fs}" fill="{STEEL}"/>
  <text x="160" y="{y}" font-family="{F}" font-weight="700" font-size="{fs}" fill="{STEEL}">{esc(r.get("name", ""))}</text>'''
        yy = y
        for ln in lines:
            body += f'''<text x="{160 + name_w}" y="{yy}" font-family="{F}" font-weight="500" font-size="{fs}" fill="{INK}">{esc(ln)}</text>'''
            yy += lh
        colour = {"pass": GREEN, "fail": RED, "open": SLATE, "found": TEAL}.get(str(r.get("tone", "pass")), GREEN)
        for ln in res:
            body += f'''<text x="{160 + name_w}" y="{yy}" font-family="{F}" font-weight="600" font-size="{fs}" fill="{colour}">{esc(ln)}</text>'''
            yy += lh
        y = yy + int(fs * 0.9)
    tail = ""
    if foot:
        tail = f'''<text x="140" y="{H - 90}" font-family="{F}" font-weight="400" font-size="26" fill="{SUB}">{esc(foot)}</text>'''
    inner = f'''
  <rect x="0" y="0" width="{W}" height="4" fill="url(#steelfade)"/>
  {wordmark(W - 420, 70, 0.6, tagline=False)}
  {head}
  {body}
  {tail}
'''
    return frame(inner)


def band(label: str, text: str, status: str | None, height: int = 136, side: str = "def") -> str:
    """The caption band under the desktop: a strip of its own, never laid over the recording.

    Every strip carries its side's emblem and name in a tinted zone on the left, so a viewer
    always knows whose move this is: red (the simulated attack) or RASD's blue (the defence).
    Red means the attacker and nothing else; a RASD detection that fires reads ALERT in blue."""
    accent = RED if side == "atk" else STEEL
    name1, name2 = ("ATTACK", "SIMULATION") if side == "atk" else ("RASD", "DEFENCE")
    zone = 300
    tx = zone + 36
    cy = height / 2
    chip = ""
    text_right = 1872
    if status:
        # Red is reserved for the attacker; a RASD detection reads in its own blue.
        color = {"PASS": GREEN, "ALERT": STEEL, "SEEN": STEEL, "BLIND": SLATE, "MISSED": RED, "BLOCKED": TEAL}.get(status.upper(), STEEL)
        text_right = 1536
        chip = f'''
  <rect x="1566" y="{cy - 28}" width="306" height="56" rx="8" fill="{color}"/>
  <text x="1719" y="{cy + 9}" text-anchor="middle" font-family="{F}" font-weight="800" font-size="26" letter-spacing="3"
        fill="{BG}">{esc(str(status).upper())}</text>'''
    size = fit(text, 33, text_right - tx)            # a long caption is drawn smaller, never under the chip and never cut
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{height}" viewBox="0 0 {W} {height}">
  <rect width="{W}" height="{height}" fill="{BG}"/>
  <rect x="0" y="0" width="{zone}" height="{height}" fill="{accent}" fill-opacity="0.13"/>
  <rect x="0" y="0" width="{W}" height="3" fill="{accent}"/>
  <rect x="0" y="0" width="7" height="{height}" fill="{accent}"/>
  {side_mark(side, 66, cy, 29)}
  <text x="120" y="{cy - 4}" font-family="{F}" font-weight="800" font-size="29" letter-spacing="1" fill="{accent}">{name1}</text>
  <text x="121" y="{cy + 26}" font-family="{F}" font-weight="600" font-size="18" letter-spacing="3" fill="{INK}">{name2}</text>
  <text x="{tx}" y="{cy - 14}" font-family="{F}" font-weight="700" font-size="21" letter-spacing="5"
        fill="{SUB}">{esc(str(label).upper())}</text>
  <text x="{tx}" y="{cy + 30}" font-family="{F}" font-weight="600" font-size="{size}" fill="{INK}">{esc(text)}</text>
  {chip}
</svg>'''


def render(svg: str, out: str, size: tuple[int, int] = (W, H)) -> None:
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rsvg-convert", "-w", str(size[0]), "-h", str(size[1]), "-o", out], input=svg.encode("utf-8"),
                   check=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="kind", required=True)
    t = sub.add_parser("title")
    t.add_argument("--title", required=True)
    t.add_argument("--subtitle", default="")
    t.add_argument("--kicker", default="")
    a = sub.add_parser("act")
    a.add_argument("--no", required=True)
    a.add_argument("--title", required=True)
    a.add_argument("--summary", default="")
    lo = sub.add_parser("lower")
    lo.add_argument("--label", required=True)
    lo.add_argument("--text", required=True)
    lo.add_argument("--status")
    lo.add_argument("--note")
    c = sub.add_parser("closing")
    b = sub.add_parser("board")
    b.add_argument("--rows", required=True, help="a JSON file: kicker, title, rows [{name, text, result, tone}], foot")
    sc = sub.add_parser("scene")
    sc.add_argument("--no", required=True)
    sc.add_argument("--title", required=True)
    sc.add_argument("--summary", default="")
    sc.add_argument("--side", default="def")
    lg = sub.add_parser("ledger")
    lg.add_argument("--rows", required=True, help="a JSON file: title, columns, rows [{name, wrote, happened, tone}], verdict, foot")
    bd = sub.add_parser("band")
    bd.add_argument("--label", required=True)
    bd.add_argument("--text", required=True)
    bd.add_argument("--status")
    bd.add_argument("--side", default="def")
    bd.add_argument("--height", type=int, default=136)
    for p in (t, a, lo, c, b, sc, lg, bd):
        p.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.kind == "title":
        svg = title_card(args.title, args.subtitle, args.kicker)
    elif args.kind == "act":
        svg = act_card(args.no, args.title, args.summary)
    elif args.kind == "scene":
        svg = scene_card(args.no, args.title, args.summary, args.side)
    elif args.kind == "ledger":
        import json
        svg = ledger_card(json.loads(Path(args.rows).read_text(encoding="utf-8")))
    elif args.kind == "lower":
        svg = lower_third(args.label, args.text, args.status, args.note)
    elif args.kind == "board":
        import json
        svg = board_card(json.loads(Path(args.rows).read_text(encoding="utf-8")))
    elif args.kind == "band":
        render(band(args.label, args.text, args.status, args.height, args.side), args.out, (W, args.height))
        print(args.out)
        return 0
    else:
        svg = closing_card()
    render(svg, args.out)
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

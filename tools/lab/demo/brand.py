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

Renders 1920x1080 PNGs with rsvg-convert. Lower-thirds are transparent above the bottom strip so they
overlay a scene; title, act and closing cards are full frames.
"""
from __future__ import annotations

import argparse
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
{('<rect width="%d" height="%d" fill="url(#vg)"/>' % (W, H)) if solid_bg else bg}
{inner}
</svg>'''


def title_card(title: str, subtitle: str, kicker: str) -> str:
    inner = f'''
  <rect x="0" y="0" width="{W}" height="4" fill="url(#steelfade)"/>
  {wordmark(260, 360, 1.4)}
  <text x="262" y="500" font-family="{F}" font-weight="600" font-size="22" letter-spacing="6"
        fill="{TEAL}">{esc(kicker).upper()}</text>
  <text x="260" y="580" font-family="{F}" font-weight="800" font-size="76" fill="{INK}">{esc(title)}</text>
  <text x="262" y="648" font-family="{F}" font-weight="400" font-size="30" fill="{SUB}">{esc(subtitle)}</text>
  <rect x="262" y="700" width="120" height="3" fill="{STEEL}"/>
'''
    return frame(inner)


def act_card(no: str, title: str, summary: str) -> str:
    inner = f'''
  {wordmark(260, 190, 0.85)}
  <text x="260" y="470" font-family="{F}" font-weight="800" font-size="30" letter-spacing="10"
        fill="{STEEL}">ACT {esc(no).upper()}</text>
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
        letter-spacing="3" fill="{color}">{esc(status).upper()}</text>'''
    note_t = f'<text x="60" y="{strip_y + 150}" font-family="{F}" font-weight="400" font-size="24" fill="{SUB}">{esc(note)}</text>' if note else ""
    inner = f'''
  <rect x="0" y="{strip_y}" width="{W}" height="{H - strip_y}" fill="{PANEL}" fill-opacity="0.94"/>
  <rect x="0" y="{strip_y}" width="{W}" height="2" fill="{HAIR}"/>
  <rect x="0" y="{strip_y}" width="8" height="{H - strip_y}" fill="{STEEL}"/>
  <text x="60" y="{strip_y + 58}" font-family="{F}" font-weight="700" font-size="22" letter-spacing="5"
        fill="{TEAL}">{esc(label).upper()}</text>
  <text x="60" y="{strip_y + 108}" font-family="{F}" font-weight="600" font-size="36" fill="{INK}">{esc(text)}</text>
  {note_t}
  {chip}
'''
    return frame(inner, solid_bg=False)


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


def render(svg: str, out: str) -> None:
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rsvg-convert", "-w", str(W), "-h", str(H), "-o", out], input=svg.encode("utf-8"), check=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="kind", required=True)
    t = sub.add_parser("title"); t.add_argument("--title", required=True); t.add_argument("--subtitle", default=""); t.add_argument("--kicker", default="")
    a = sub.add_parser("act"); a.add_argument("--no", required=True); a.add_argument("--title", required=True); a.add_argument("--summary", default="")
    lo = sub.add_parser("lower"); lo.add_argument("--label", required=True); lo.add_argument("--text", required=True); lo.add_argument("--status"); lo.add_argument("--note")
    sub.add_parser("closing")
    for p in (t, a, lo):
        p.add_argument("--out", required=True)
    for name, p in (("closing", None),):
        pass
    ap_closing = [p for p in sub.choices.values()][-1]
    ap_closing.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.kind == "title":
        svg = title_card(args.title, args.subtitle, args.kicker)
    elif args.kind == "act":
        svg = act_card(args.no, args.title, args.summary)
    elif args.kind == "lower":
        svg = lower_third(args.label, args.text, args.status, args.note)
    else:
        svg = closing_card()
    render(svg, args.out)
    print(args.out)
    return 0


if __name__ == "__main__":
    main()

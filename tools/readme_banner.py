#!/usr/bin/env python3
"""
readme_banner.py - the animated banner at the top of the README.

  python tools/readme_banner.py                  write docs/assets/banner.gif, banner.png and rider-sprites.png
  python tools/readme_banner.py --frames DIR     also keep every frame as a PNG, to look them over one by one

A rider waits on the edge of Tuwaiq, comes down the trail cut into the escarpment, growing as he nears,
and rides onto the sword that serves as the loading bar. The blade turns green behind him, the count
under it climbs, and at the end of the blade he reins in, the horse rears, he raises his sword and the
count gives way to RASD READY. The scene then clears and the ride begins again.

The picture is built from five layers, back to front: the background panel, the mountain with its trail,
the typography, the sword, and the horseman with the dust he raises. Where the rider is in each frame,
how large he is and how he holds himself come from tools/readme_ride.py; this file draws.

Every art pixel is drawn as a square of SCALE screen pixels with no smoothing. The rider is not one
picture enlarged: each frame is scaled down from a drawing at twice his full size and mapped back onto
the rider's own palette, so he keeps clean pixels at every size, and once he is near enough his head is
set pixel by pixel so the eyes above the end of the shemagh across his face still show.

It needs Pillow and nothing else. The rider's drawings are tools/knight/readme.png and readme.json,
baked from tools/knight/art by bake_readme.py; bake them again after changing the drawing or the ride.
"""
from __future__ import annotations

import argparse
import itertools
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parent))
from readme_ride import (ART_H, ART_W, BLADE_X0, BLADE_X1, BLADE_Y, FPS, PX_CM, REAR_DOWN, REAR_HOLD, REAR_UP, ROUTE,
                         SCALE, pose_key, timeline)
from common import VERSION

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "docs" / "assets"
KNIGHT = Path(__file__).resolve().parent / "knight"

RADIUS = 14

BG = "#0d0d12"
IVORY, GOLD, SAND, GRAY, SAGE = "#e4dccb", "#d7af87", "#af875f", "#8a8a8a", "#87af87"
READY_GREEN = "#9fd3a2"

NAME = [
    "█▀▀▄  ▄▀▀▄  ▄▀▀▀  █▀▀▄",
    "█  █  █  █  █     █  █",
    "█▄▄▀  █▀▀█  ▀▀▀▄  █  █",
    "█ ▀▄  █  █     █  █  █",
    "█  █  █  █  ▄▄▄▀  █▄▄▀",
]
QUADS = {"▘": "1000", "▝": "0100", "▖": "0010", "▗": "0001", "▀": "1100", "▄": "0011", "▌": "1010", "▐": "0101",
         "█": "1111", "▙": "1011", "▟": "0111", "▛": "1110", "▜": "1101", "▚": "1001", "▞": "0110"}
TAGLINE = "Continuous Detection Assurance Framework"
PILLARS = ("Foundation", "Assurance", "Decision")
CREDIT = "By: @ZiyadSOC"
WORDMARK = (254, 40)
CELL = (10, 20)
TEXT_CELL = 9.6
TEXT_TOP = 168
FONT_SIZE = 15
FONTS = ("DejaVuSansMono.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
         "/Library/Fonts/DejaVuSansMono.ttf", "C:/Windows/Fonts/DejaVuSansMono.ttf", "C:/Windows/Fonts/consola.ttf",
         "/System/Library/Fonts/Menlo.ttc")

LABEL_X, LABEL_Y = 468, 346
STEEL = ("#5a626d", "#363c45", "#2a2f36", "#1d2026")
GREEN = ("#9fd3a2", "#5a9a62", "#3f7a49", "#2c5434")
FILL_HEAD = "#d8f5d2"
HILT, HILT_LO, GRIP = "#c9a25e", "#8a6a34", "#3b2618"

ROCK = ("#261f1a", "#352c24", "#4a3d2f", "#5f4e3b", "#786349", "#937b5a", "#b0966f", "#d2b78e")
TRAIL, TRAIL_LO, TRAIL_EDGE = "#c4aa80", "#a08762", "#18130f"
SHRUB, SHRUB_LO = "#3f5a3a", "#2b3f29"
DUST = ("#d3b88f", "#b39770", "#8f7656")
OUTLINE = "#17110d"
HEAD_INK = {"R": "cloth", "D": "cloth_lo", "K": "agal", "W": "white", "S": "skin", "E": "eye"}
BAYER = ((0, 8, 2, 10), (12, 4, 14, 6), (3, 11, 1, 9), (15, 7, 13, 5))

PLATEAU_Y = 96
CLIFF_BASE = 146
PROFILE = [(150, 96), (151, 108), (150, 116), (153, 124), (160, 132), (172, 142), (186, 153), (198, 163), (208, 172),
           (214, 188), (220, 206), (226, 228), (232, 252), (239, 278), (246, 302), (252, 316)]
LEDGE = 206
TRAIL_ROUTE = ROUTE[1:]

FACE_FROM = 0.58
HEADS = [
    (0.9, (6, 4), ("...RRR...",
                   "..RRRRR..",
                   ".KKKKKKK.",
                   ".DRRRRSS.",
                   ".DRRRSES.",
                   ".DRRRRRRR",
                   ".DRRRRRR.",
                   "DDRRRRR..",
                   "DWDRRR...",
                   "WDDRR....")),
    (0.72, (4, 3), ("..RRR..",
                    ".KKKKK.",
                    "DRRRSS.",
                    "DRRSES.",
                    "DRRRRRR",
                    "DRRRRR.",
                    "DDRRR..",
                    "WDRR...")),
    (FACE_FROM, (4, 2), (".RRR..",
                         "KKKKK.",
                         "DRRSE.",
                         "DRRRRR",
                         "DRRRR.",
                         "WDRR..")),
]


def pixels(img: Image.Image) -> Any:
    """Direct access to an image's pixels."""
    access = img.load()
    if access is None:
        raise RuntimeError("the image holds no pixels")
    return access


def colours(img: Image.Image) -> list[tuple[int, tuple[int, int, int]]]:
    """How often each colour appears in an image."""
    return cast("list[tuple[int, tuple[int, int, int]]]", img.convert("RGB").getcolors(1 << 22) or [])


def hexrgb(h: str) -> tuple[int, int, int]:
    return int(h[1:3], 16), int(h[3:5], 16), int(h[5:7], 16)


def noise(x: int, y: int, seed: int = 0) -> float:
    """A repeatable value in [0, 1) for a pixel, so the mountain comes out the same on every run."""
    h = (x * 374761393 + y * 668265263 + seed * 2246822519) & 0xFFFFFFFF
    h = ((h ^ (h >> 13)) * 1274126177) & 0xFFFFFFFF
    return ((h ^ (h >> 16)) & 0xFFFF) / 65536.0


# --------------------------------------------------------------------------- #
# Layers.
# --------------------------------------------------------------------------- #
def background() -> Image.Image:
    w, h = ART_W * SCALE, ART_H * SCALE
    img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    ImageDraw.Draw(img).rounded_rectangle([0, 0, w - 1, h - 1], radius=RADIUS * SCALE, fill=hexrgb(BG) + (255,))
    return img


def profile_x(y: float) -> float:
    for (x0, y0), (x1, y1) in itertools.pairwise(PROFILE):
        if y0 <= y <= y1:
            return x0 + (x1 - x0) * ((y - y0) / ((y1 - y0) or 1))
    return PROFILE[-1][0]


def rock(x: int, y: int, v: float) -> tuple[int, int, int]:
    v = max(0.0, min(0.999, v))
    pos = v * (len(ROCK) - 1)
    k = int(pos)
    if (pos - k) * 16 > BAYER[y % 4][x % 4] + 0.5 and k + 1 < len(ROCK):
        k += 1
    return hexrgb(ROCK[k])


def mountain() -> Image.Image:
    """Tuwaiq: a flat top, a cliff of layered limestone under it with the road cut across its face, then the slope
    of fallen rock down to the plain, dark where it runs off the left edge."""
    top = [(0, PLATEAU_Y + 1), (24, PLATEAU_Y), (60, PLATEAU_Y - 1), (100, PLATEAU_Y), (128, PLATEAU_Y - 1), (146, PLATEAU_Y)]
    mask = Image.new("L", (ART_W, ART_H), 0)
    ImageDraw.Draw(mask).polygon(top + PROFILE + [(0, BLADE_Y)], fill=255)
    mk = pixels(mask)
    img = Image.new("RGBA", (ART_W, ART_H), (0, 0, 0, 0))
    px = pixels(img)
    bands: list[tuple[int, int, bool]] = []
    y, hard, n = PLATEAU_Y + 2, True, 0
    while y < CLIFF_BASE + 6:
        h = (8, 9, 11)[n % 3] if hard else (4, 6, 5)[n % 3]
        bands.append((y, h, hard))
        y += h
        hard = not hard
        n += 1
    for yy in range(PLATEAU_Y - 2, BLADE_Y + 1):
        for xx in range(260):
            if not mk[xx, yy]:
                continue
            edge = profile_x(yy) - xx
            base_line = CLIFF_BASE + 5 * math.sin(xx * 0.07 + 1.3) + 2.5 * math.sin(xx * 0.19)
            if yy <= PLATEAU_Y + 1:
                v = 0.97
            elif yy < base_line:
                v = 0.50 + 0.0012 * xx
                wy = yy + 1.2 * math.sin(xx * 0.06 + 6.28 * noise(0, yy // 6, 3))
                for b0, h, is_hard in bands:
                    if b0 <= wy < b0 + h:
                        rel = wy - b0
                        if is_hard:
                            v += 0.05
                            if rel < 1.0:
                                v += 0.13
                            elif rel > h - 1.4:
                                v -= 0.14
                            if noise(xx, 0, 7) < 0.2 and 1.2 < rel < h - 1.8:
                                v -= 0.12
                        else:
                            v -= 0.12
                        break
                if yy - PLATEAU_Y < 4:
                    v += 0.12
            else:
                d = yy - base_line
                v = 0.42 + 0.0009 * xx - 0.0013 * d
                v += 0.05 * (noise(xx // 9, yy // 7, 5) - 0.5) + 0.015 * math.sin(xx * 0.31 - yy * 0.52)
                if d < 3:
                    v -= 0.10
                if LEDGE - 1 <= yy <= LEDGE + 6 and xx > 60:
                    v += 0.11 if yy - LEDGE < 1 else (0.03 if yy - LEDGE < 5 else -0.11)
            if 0 <= edge < 1.5:
                v += 0.10
            if xx < 96:
                v -= 0.30 * (1 - xx / 96) ** 1.4
            px[xx, yy] = rock(xx, yy, v) + (255,)
    for i in range(30):
        bx = 70 + int(noise(i, 1, 11) * 172)
        by = 176 + int(noise(i, 2, 11) * 134)
        if mk[bx, by] and mk[bx + 2, by + 1] and profile_x(by) - bx > 4:
            for dx, dy, c in ((0, 0, ROCK[6]), (1, 0, ROCK[5]), (0, 1, ROCK[4]), (1, 1, ROCK[2]), (2, 1, ROCK[1])):
                px[bx + dx, by + dy] = hexrgb(c) + (255,)
    for sx, sy in ((118, 222), (184, 256), (96, 270), (206, 298), (150, 300)):
        if mk[sx, sy]:
            for dx, dy, c in ((0, 0, SHRUB), (1, 0, SHRUB), (-1, 1, SHRUB_LO), (0, 1, SHRUB), (1, 1, SHRUB), (2, 1, SHRUB_LO),
                              (0, 2, ROCK[0]), (1, 2, ROCK[0])):
                px[sx + dx, sy + dy] = hexrgb(c) + (255,)
    trail(img)
    return img


def trail(img: Image.Image) -> None:
    """The trail, narrow up on the summit and wider down where it comes near, with a dark lip under it."""
    out = pixels(img)
    marks: dict[tuple[int, int], str] = {}
    for (x0, y0), (x1, y1) in itertools.pairwise(TRAIL_ROUTE):
        n = int(max(abs(x1 - x0), abs(y1 - y0)) * 3) + 1
        for s in range(n + 1):
            x, y = x0 + (x1 - x0) * s / n, y0 + (y1 - y0) * s / n
            half = (1.2 + 3.4 * max(0.0, (y - 82) / 234)) / 2
            xx = round(x)
            for dy in range(-3, 6):
                yy = round(y) + dy
                off = yy + 0.5 - y
                if -half <= off <= half:
                    marks[(xx, yy)] = TRAIL if off < half - 0.9 else TRAIL_LO
                elif half < off <= half + 1.1 and marks.get((xx, yy)) not in (TRAIL, TRAIL_LO):
                    marks[(xx, yy)] = TRAIL_EDGE
    for (x, y), c in marks.items():
        if 0 <= x < ART_W and 0 <= y < ART_H and out[x, y][3]:
            out[x, y] = hexrgb(c) + (255,)


def font(size: int, path: str | None = None) -> ImageFont.FreeTypeFont:
    for cand in ((path,) if path else ()) + FONTS:
        try:
            return ImageFont.truetype(cand, size)
        except OSError:
            continue
    raise SystemExit("readme_banner.py needs a monospace TrueType font; pass one with --font")


def typography(fontpath: str | None = None) -> Image.Image:
    """RASD in its block letters, the version, the framework's name, its three layers and the credit."""
    img = Image.new("RGBA", (ART_W * SCALE, ART_H * SCALE), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    wx, wy = WORDMARK
    cw, ch = CELL
    for r, line in enumerate(NAME):
        for c, char in enumerate(line):
            bits = QUADS.get(char)
            if not bits:
                continue
            for q, (dx, dy) in enumerate(((0, 0), (1, 0), (0, 1), (1, 1))):
                if bits[q] == "1":
                    x = (wx + c * cw + dx * cw / 2) * SCALE
                    y = (wy + r * ch + dy * ch / 2) * SCALE
                    d.rectangle([round(x), round(y), round(x + cw / 2 * SCALE) - 1, round(y + ch / 2 * SCALE) - 1],
                                fill=hexrgb(IVORY) + (255,))
    f = font(FONT_SIZE * SCALE, fontpath)

    def text(col: float, base: float, s: str, colour: str) -> None:
        for i, char in enumerate(s):
            if char != " ":
                d.text(((wx + (col + i) * TEXT_CELL) * SCALE, base * SCALE), char, font=f, fill=hexrgb(colour) + (255,),
                       anchor="ls")

    text(len(NAME[0]) + 3, wy + 14.5, f"v{VERSION.rsplit('.', 1)[0]}", SAND)
    text(0, TEXT_TOP + 14.5, TAGLINE, IVORY)
    col = 0
    for i, name in enumerate(PILLARS):
        if i:
            text(col, TEXT_TOP + 34.5, " → ", SAND)
            col += 3
        text(col, TEXT_TOP + 34.5, name, GRAY)
        col += len(name)
    text(0, TEXT_TOP + 54.5, CREDIT, GRAY)
    return img


def sword(fill: float, show: float = 1.0) -> Image.Image:
    """The loading bar: a sword lying flat, its blade turning green from the tip as the rider goes."""
    img = Image.new("RGBA", (ART_W, ART_H), (0, 0, 0, 0))
    px = pixels(img)
    head = BLADE_X0 + fill * (BLADE_X1 - BLADE_X0)
    tip = 18
    for x in range(BLADE_X0, BLADE_X1):
        k = min(1.0, (x - BLADE_X0) / tip)
        top = BLADE_Y + round(4 * (1 - k) ** 1.6)
        bot = BLADE_Y + 5 - round(2 * (1 - k))
        for y in range(top, bot + 1):
            lit = x < head and BAYER[y % 4][x % 4] / 16.0 < show
            ramp = GREEN if lit else STEEL
            if lit and head - 1 <= x and fill < 1:
                c = FILL_HEAD
            elif y == top:
                c = ramp[0]
            elif y == bot:
                c = ramp[3]
            elif y == BLADE_Y + 3 and bot - top >= 4:
                c = ramp[2]
            else:
                c = ramp[1]
            px[x, y] = hexrgb(c) + (255,)
    d = ImageDraw.Draw(img)
    gx, gy = BLADE_X1, BLADE_Y
    d.rectangle([gx, gy - 8, gx + 3, gy + 13], fill=hexrgb(HILT))
    d.rectangle([gx + 1, gy - 10, gx + 2, gy - 9], fill=hexrgb(HILT))
    d.rectangle([gx + 1, gy + 14, gx + 2, gy + 15], fill=hexrgb(HILT))
    d.rectangle([gx + 3, gy - 7, gx + 3, gy + 12], fill=hexrgb(HILT_LO))
    d.rectangle([gx + 4, gy, gx + 33, gy + 5], fill=hexrgb(GRIP))
    for x in range(gx + 7, gx + 33, 6):
        d.rectangle([x, gy, x + 1, gy + 5], fill=hexrgb(HILT))
    d.rectangle([gx + 33, gy - 1, gx + 38, gy + 6], fill=hexrgb(HILT))
    d.rectangle([gx + 38, gy + 2, gx + 41, gy + 9], fill=hexrgb(HILT))
    d.rectangle([gx + 39, gy + 3, gx + 40, gy + 7], fill=hexrgb(HILT_LO))
    d.rectangle([gx + 36, gy + 9, gx + 39, gy + 10], fill=hexrgb(HILT))
    return img


# --------------------------------------------------------------------------- #
# The horseman.
# --------------------------------------------------------------------------- #
class Rider:
    """The baked drawings, keyed by pose, and the palette every frame is mapped back onto."""

    def __init__(self, folder: Path = KNIGHT):
        meta = json.loads((folder / "readme.json").read_text(encoding="utf-8"))
        sheet = Image.open(folder / "readme.png")
        self.palette_img = Image.new("P", (1, 1))
        self.palette_img.putpalette(sheet.getpalette() or [])
        self.sheet = sheet.convert("RGBA")
        self.tile = tuple(meta["tile"])
        self.columns = int(meta["columns"])
        self.px_cm = float(meta["px_cm"])
        self.anchor = tuple(meta["anchor"])
        self.keys = {k: i for i, k in enumerate(meta["poses"])}
        self.hooves = meta["hooves"]
        self.eyes = meta["eyes"]
        self.face = {k: hexrgb(v) for k, v in meta["face"].items()}
        self.cache: dict[tuple[int, float, int], tuple[Image.Image, tuple[int, int]]] = {}

    def index(self, p: dict[str, float]) -> int:
        key = pose_key(p)
        if key not in self.keys:
            raise SystemExit(f"no baked drawing for pose {key}; run tools/knight/art/bake_readme.py")
        return self.keys[key]

    def master(self, i: int) -> Image.Image:
        w, h = self.tile
        x, y = (i % self.columns) * w, (i // self.columns) * h
        return self.sheet.crop((x, y, x + w, y + h))

    def sprite(self, p: dict[str, float], size: float, facing: int) -> tuple[Image.Image, tuple[int, int]]:
        """The rider at `size`, facing right (1) or left (-1), with the pixel under him where he meets the ground.

        The drawing is shrunk by averaging, mapped back onto the rider's palette with no dithering, given a dark
        outline, and, once he is near enough for a face to show, his eye is set above the end of the shemagh drawn
        across his nose and mouth."""
        i = self.index(p)
        cache_key = (i, round(size, 3), facing)
        if cache_key in self.cache:
            return self.cache[cache_key]
        m = self.master(i)
        ax, ay = self.anchor
        ex, ey = self.eyes[i]
        if facing < 0:
            m = m.transpose(Image.Transpose.FLIP_LEFT_RIGHT)
            ax, ex = m.width - ax, m.width - ex
        f = size * PX_CM / self.px_cm
        tw, th = max(1, round(m.width * f)), max(1, round(m.height * f))
        small = m.convert("RGBa").resize((tw, th), Image.Resampling.BOX).convert("RGBA")
        alpha = small.getchannel("A").point(lambda a: 255 if a >= 112 else 0)
        rgb = small.convert("RGB").quantize(palette=self.palette_img, dither=Image.Dither.NONE).convert("RGB")
        head = next((h for h in HEADS if size >= h[0]), None)
        if head:
            self.head(rgb, alpha, head, int(ex * f), int(ey * f), facing)
        out = Image.new("RGBA", (tw + 2, th + 2), (0, 0, 0, 0))
        solid = Image.new("L", out.size, 0)
        solid.paste(alpha, (1, 1))
        ring = Image.new("L", out.size, 0)
        for dx, dy in ((-1, 0), (1, 0), (0, -1), (0, 1)):
            ring.paste(alpha, (1 + dx, 1 + dy), alpha)
        out.paste(Image.new("RGBA", out.size, hexrgb(OUTLINE) + (255,)), (0, 0), ring)
        body = Image.new("RGBA", out.size, (0, 0, 0, 0))
        body.paste(rgb.convert("RGBA"), (1, 1))
        out.paste(body, (0, 0), solid)
        bbox = out.getbbox()
        anchor = (round(ax * f) + 1, round(ay * f) + 1)
        if bbox:
            out = out.crop(bbox)
            anchor = (anchor[0] - bbox[0], anchor[1] - bbox[1])
        self.cache[cache_key] = (out, anchor)
        return out, anchor

    def head(self, rgb: Image.Image, alpha: Image.Image, head: tuple, ex: int, ey: int, facing: int) -> None:
        """Draw his head pixel by pixel over the shrunk drawing: the black agal round the shemagh, the end of it across
        his nose and mouth, and his eyes above it, which no shrinking keeps at this size. Pixels of his sleeve or his
        sword that cross the head are left as they are."""
        _, (cx, cy), rows = head
        pix, solid = pixels(rgb), pixels(alpha)
        sleeve = [self.face[k] for k in ("thobe", "thobe_lo", "gold")]
        sword = sleeve + [self.face[k] for k in ("blade", "blade_lo")]
        band = next(y for y, row in enumerate(rows) if "K" in row)

        def near(colour: tuple[int, int, int], others: list[tuple[int, int, int]], limit: int) -> bool:
            return min(sum((a - b) ** 2 for a, b in zip(colour, k, strict=True)) for k in others) < limit

        width = len(rows[0])
        for y, row in enumerate(rows):
            for x in range(-2, width + 2):
                code = row[x] if 0 <= x < width else "."
                qx, qy = ex + (x - cx) * facing, ey + (y - cy)
                if not (0 <= qx < rgb.width and 0 <= qy < rgb.height):
                    continue
                if code == ".":
                    if solid[qx, qy] and (x < cx or y <= band) and near(pix[qx, qy], [self.face["white"]], 1600):
                        pix[qx, qy] = self.face["cloth"]
                    continue
                if solid[qx, qy] and near(pix[qx, qy], sword if x >= cx and y > band else sleeve, 900):
                    continue
                pix[qx, qy] = self.face[HEAD_INK[code]]
                solid[qx, qy] = 255

    def hoof(self, p: dict[str, float], leg: str, size: float, facing: int) -> tuple[float, float, float]:
        """Where one hoof is, relative to the rider's ground point, in art pixels, and whether it is down."""
        hx, hy, ground = self.hooves[self.index(p)][leg]
        ax, ay = self.anchor
        f = size * PX_CM / self.px_cm
        return (hx - ax) * f * facing, (hy - ay) * f, ground


def dissolve(img: Image.Image, amount: float, cell: int = 1) -> Image.Image:
    """Keep the share `amount` of the pixels, in an ordered pattern, so a layer can fade in and out on a fixed palette."""
    if amount >= 1:
        return img
    a = img.getchannel("A")
    keep = Image.new("L", img.size, 0)
    kp = pixels(keep)
    for y in range(img.height):
        for x in range(img.width):
            if BAYER[(y // cell) % 4][(x // cell) % 4] / 16.0 < amount:
                kp[x, y] = 255
    out = img.copy()
    out.putalpha(Image.composite(a, keep, keep))
    return out


@dataclass
class Puff:
    x: float
    y: float
    born: int
    size: float
    drift: float


def draw_dust(layer: Image.Image, puffs: list[Puff], now: int) -> None:
    px = pixels(layer)
    for p in puffs:
        age = now - p.born
        if not 0 <= age < 9:
            continue
        k = age / 9
        r = (1.2 + 3.2 * k) * p.size
        cx, cy = p.x + p.drift * age * p.size, p.y - 0.6 * age * p.size
        for yy in range(int(cy - r) - 1, int(cy + r) + 2):
            for xx in range(int(cx - r) - 1, int(cx + r) + 2):
                if not (0 <= xx < ART_W and 0 <= yy < ART_H):
                    continue
                dist = math.hypot(xx - cx, (yy - cy) * 1.4)
                if dist > r:
                    continue
                if BAYER[yy % 4][xx % 4] / 16.0 >= (1 - k) * 0.85 * (1 - dist / (r + 0.01)) + 0.05:
                    continue
                px[xx, yy] = hexrgb(DUST[min(2, int(dist / (r + 0.01) * 3))]) + (255,)


# --------------------------------------------------------------------------- #
# Putting it together.
# --------------------------------------------------------------------------- #
class Scene:
    def __init__(self, fontpath: str | None = None, rider: Rider | None = None):
        self.panel = background()
        self.hill = mountain()
        self.words = typography(fontpath)
        self.font = font(FONT_SIZE * SCALE, fontpath)
        self.rider = rider or Rider()
        self.frames = timeline()
        self.puffs: list[Puff] = []

    def exact_colours(self) -> set[tuple[int, int, int]]:
        """Every colour the pixel art itself uses, which the GIF must keep exactly."""
        named = [BG, IVORY, GOLD, SAND, GRAY, SAGE, READY_GREEN, TRAIL, TRAIL_LO, TRAIL_EDGE, SHRUB, SHRUB_LO, OUTLINE, HILT,
                 HILT_LO, GRIP, FILL_HEAD, *ROCK, *DUST, *STEEL, *GREEN]
        out = {hexrgb(c) for c in named}
        pal = self.rider.palette_img.getpalette() or []
        out |= {(pal[i], pal[i + 1], pal[i + 2]) for i in range(3, min(len(pal), 3 * 256), 3)}
        out |= set(self.rider.face.values())
        for _count, colour in colours(self.hill):
            out.add(colour)
        return out

    def render(self, n: int) -> Image.Image:
        f = self.frames[n]
        art = Image.new("RGBA", (ART_W, ART_H), (0, 0, 0, 0))
        art.alpha_composite(self.hill)
        art.alpha_composite(sword(f.fill, f.show if f.fill > 0 else 1.0))
        sprite, (ax, ay) = self.rider.sprite(f.pose, f.size, f.facing)
        if f.on_trail and n:
            prev = self.frames[n - 1]
            for leg in ("nh", "fh"):
                g0 = self.rider.hoof(prev.pose, leg, prev.size, prev.facing)[2]
                hx, hy, g1 = self.rider.hoof(f.pose, leg, f.size, f.facing)
                if g0 >= 0.5 > g1:
                    self.puffs.append(Puff(f.x + hx, f.y + hy - 0.5, n, f.size, -0.45 * f.facing))
        dust = Image.new("RGBA", (ART_W, ART_H), (0, 0, 0, 0))
        draw_dust(dust, self.puffs, n)
        art.alpha_composite(dust)
        art.alpha_composite(dissolve(sprite, f.show), (round(f.x) - ax, round(f.y) - ay))
        out = self.panel.copy()
        out.alpha_composite(art.resize((ART_W * SCALE, ART_H * SCALE), Image.Resampling.NEAREST))
        out.alpha_composite(self.words)
        label = Image.new("RGBA", out.size, (0, 0, 0, 0))
        colour = READY_GREEN if f.label.startswith("RASD") else GOLD
        ImageDraw.Draw(label).text((LABEL_X * SCALE, LABEL_Y * SCALE), f.label, font=self.font, fill=hexrgb(colour) + (255,),
                                   anchor="ms")
        out.alpha_composite(dissolve(label, f.label_show, SCALE))
        return out


def gif_palette(images: list[Image.Image], exact: set[tuple[int, int, int]]) -> Image.Image:
    """One palette for every frame, index 255 kept clear for the corners. The colours of the drawing itself (rock,
    sword, rider, text) keep their exact values; the soft edges of the text share the slots that are left."""
    used: dict[tuple[int, int, int], int] = {}
    for im in images:
        for count, colour in colours(im):
            used[colour] = used.get(colour, 0) + count
    fixed = [c for c in sorted(exact) if c in used]
    rest = {c: n for c, n in used.items() if c not in exact}
    slots = 255 - len(fixed)
    if len(rest) <= slots:
        chosen = fixed + list(rest)
    else:
        weights = [max(1, round(math.sqrt(n))) for n in rest.values()]
        strip = Image.new("RGB", (sum(weights), 1))
        strip.putdata([c for c, w in zip(rest, weights, strict=True) for _ in range(w)])
        pal = strip.quantize(colors=slots, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).getpalette() or []
        chosen = fixed + [(pal[i], pal[i + 1], pal[i + 2]) for i in range(0, slots * 3, 3)]
    flat = [v for c in chosen[:255] for v in c]
    flat += [0] * (255 * 3 - len(flat))
    holder = Image.new("P", (1, 1))
    holder.putpalette(flat + [255, 0, 255])
    return holder


def to_gif_frame(img: Image.Image, palette: Image.Image) -> Image.Image:
    p = img.convert("RGB").quantize(palette=palette, dither=Image.Dither.NONE)
    clear = img.getchannel("A").point(lambda a: 255 if a < 128 else 0)
    p.paste(255, (0, 0), clear)
    return p


def sprite_sheet(scene: Scene, path: Path) -> None:
    """Every drawing the ride uses, at full size and facing right, in the order they first appear."""
    seen: list[dict[str, float]] = []
    keys: set[str] = set()
    for f in scene.frames:
        k = pose_key(f.pose)
        if k not in keys:
            keys.add(k)
            seen.append(f.pose)
    cells = [scene.rider.sprite(p, 1.0, 1) for p in seen]
    cw = max(c[0].width for c in cells) + 4
    ch = max(c[0].height for c in cells) + 4
    cols = 12
    rows = -(-len(cells) // cols)
    sheet = Image.new("RGBA", (cols * cw, rows * ch), (0, 0, 0, 0))
    for i, (img, (ax, ay)) in enumerate(cells):
        x = (i % cols) * cw + cw // 2 - ax
        y = (i // cols) * ch + ch - 2 - ay
        sheet.alpha_composite(img, (x, y))
    sheet.resize((sheet.width * SCALE, sheet.height * SCALE), Image.Resampling.NEAREST).save(path, optimize=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="Draw the README's animated banner.")
    ap.add_argument("--out", default=str(ASSETS), help="folder for banner.gif, banner.png and rider-sprites.png")
    ap.add_argument("--frames", help="also write every frame as a PNG into this folder")
    ap.add_argument("--font", help="a monospace TrueType font for the text lines")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    scene = Scene(args.font)
    images = [scene.render(i) for i in range(len(scene.frames))]
    if args.frames:
        folder = Path(args.frames)
        folder.mkdir(parents=True, exist_ok=True)
        for i, im in enumerate(images):
            im.save(folder / f"{i:03d}.png")
    ready = next(i for i, f in enumerate(scene.frames) if "ready" in f.events)
    still = images[ready + round((REAR_UP + REAR_HOLD + REAR_DOWN + 0.3) * FPS)]
    still.save(out / "banner.png", optimize=True)
    palette = gif_palette(images, scene.exact_colours())
    gif = [to_gif_frame(im, palette) for im in images]
    gif[0].save(out / "banner.gif", save_all=True, append_images=gif[1:], duration=round(1000 / FPS), loop=0,
                transparency=255, disposal=1, optimize=False)
    sprite_sheet(scene, out / "rider-sprites.png")
    print(f"{len(images)} frames, {len(images) / FPS:.1f} s -> {out / 'banner.gif'}")


if __name__ == "__main__":
    main()

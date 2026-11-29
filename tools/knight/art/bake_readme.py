"""Bake the rider's drawings for the README banner into tools/knight/readme.png and readme.json.

The banner's timeline in tools/readme_ride.py says which pose the rider takes in every frame. Each
different pose is drawn once here: descent.py sets the skeleton, draw.py dresses it (the shemagh drawn
across his face, a beige thobe, a brown bisht over a dark green coat, a green saddle cloth), and the
picture is rendered at four times the size it is kept at, shrunk, and mapped onto one palette shared by
every drawing. The banner scales them down again to every size the rider takes on the way down.

    python tools/knight/art/bake_readme.py

Bake again after changing the drawing, the route or the timing. It needs Pillow, numpy, and
rsvg-convert or Chrome; the banner script that reads the result needs only Pillow.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
from PIL import Image

import bake
import descent
import draw
import rig

HERE = Path(__file__).resolve().parent
OUT = HERE.parent
sys.path.insert(0, str(HERE.parent.parent))
import readme_ride  # noqa: E402

DRESS = dict(rig.INK)
DRESS.update({"thobe": "#d9c8a2", "thobe_lo": "#a99672", "bisht": "#4d3120", "bisht_hi": "#7b563a", "bisht_fold": "#33200f",
              "coat": "#3a5a3c", "cloth": "#35573a", "cloth_lo": "#223b26"})
BOX = (-235.0, 445.0, 470.0, 455.0)
PX_CM = 2 * readme_ride.PX_CM
OVER = 4
COLOURS = 47
COLUMNS = 12


def poses():
    """Every different pose of the banner's timeline, in the order the ride first reaches it."""
    seen, out = set(), []
    for f in readme_ride.timeline():
        key = readme_ride.pose_key(f.pose)
        if key not in seen:
            seen.add(key)
            out.append(f.pose)
    return out


def skeleton(p):
    return descent.pose(p["phi"], g=p["g"], amp=p["amp"], r=p["r"], wind=p["wind"], lean=p["lean"], stage=p["stage"],
                        toss=p["toss"], paw=p["paw"], slope=p["slope"])


def render_all(svgs, size):
    w, h = size
    rsvg = shutil.which("rsvg-convert")
    if rsvg:
        out = []
        with tempfile.TemporaryDirectory() as tmp:
            for i, s in enumerate(svgs):
                src, dst = Path(tmp) / f"{i}.svg", Path(tmp) / f"{i}.png"
                src.write_text(s, encoding="utf-8")
                subprocess.run([rsvg, str(src), "-o", str(dst)], check=True)
                out.append(Image.open(dst).convert("RGBA"))
        return out
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        for start in range(0, len(svgs), bake.PER_PAGE):
            batch = svgs[start:start + bake.PER_PAGE]
            page = bake.render_page(batch, (w, h), 6, tmp)
            for i in range(len(batch)):
                out.append(page.crop(((i % 6) * w, (i // 6) * h, (i % 6 + 1) * w, (i // 6 + 1) * h)))
    return out


def main():
    ps = poses()
    w, h = round(BOX[2] * PX_CM), round(BOX[3] * PX_CM)
    svgs = []
    for i, p in enumerate(ps):
        svgs.append(draw.svg(skeleton(p), BOX, coat="chestnut", lod="pixel", uid=f"r{i}", size=(w * OVER, h * OVER),
                             veil=True, ink=DRESS))
    big = render_all(svgs, (w * OVER, h * OVER))
    frames = [im.convert("RGBa").resize((w, h), Image.Resampling.BOX).convert("RGBA") for im in big]

    arrays = [np.array(f) for f in frames]
    solid = np.concatenate([a[a[..., 3] >= 128][:, :3] for a in arrays])
    strip = Image.fromarray(solid.reshape(1, -1, 3).astype("uint8"), "RGB")
    pal = strip.quantize(colors=COLOURS, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
    colours = [0, 0, 0] + (pal.getpalette() or [])[:COLOURS * 3]
    holder = Image.new("P", (1, 1))
    holder.putpalette(colours + [0] * (768 - len(colours)))

    union = None
    for a in arrays:
        ys, xs = np.nonzero(a[..., 3] >= 128)
        box = (xs.min(), ys.min(), xs.max() + 1, ys.max() + 1)
        union = box if union is None else (min(union[0], box[0]), min(union[1], box[1]), max(union[2], box[2]), max(union[3], box[3]))
    x0, y0, x1, y1 = (int(v) for v in union)
    x0, y0 = max(0, x0 - 2), max(0, y0 - 2)
    x1, y1 = min(w, x1 + 2), min(h, y1 + 2)
    tw, th = x1 - x0, y1 - y0
    rows = -(-len(frames) // COLUMNS)
    sheet = Image.new("P", (COLUMNS * tw, rows * th), 0)
    sheet.putpalette(colours + [0] * (768 - len(colours)))
    for i, f in enumerate(frames):
        tile = f.crop((x0, y0, x1, y1))
        idx = tile.convert("RGB").quantize(palette=holder, dither=Image.Dither.NONE)
        data = np.array(idx)
        data[data == 0] = 1
        data[np.array(tile)[..., 3] < 128] = 0
        sheet.paste(Image.fromarray(data.astype("uint8"), "P"), ((i % COLUMNS) * tw, (i // COLUMNS) * th))
    sheet.save(OUT / "readme.png", transparency=0, optimize=True)

    def to_px(pt):
        return [round((pt[0] - BOX[0]) * PX_CM - x0, 2), round((BOX[1] - pt[1]) * PX_CM - y0, 2)]

    hooves, eyes = [], []
    for p in ps:
        sk = skeleton(p)
        legs = sk["legs"]
        hooves.append({leg: to_px((legs[leg]["end"][0], legs[leg]["end"][1] - 14.5)) + [round(legs[leg]["ground"], 3)]
                       for leg in ("nh", "fh", "nf", "ff")})
        eyes.append(to_px(draw.eye_point(sk)))
    meta = {"tile": [tw, th], "columns": COLUMNS, "px_cm": PX_CM, "anchor": to_px((descent.GROUND_X, 0.0)),
            "face": {"eye": "#140d0a", "skin": DRESS["skin"], "cloth": DRESS["red"], "cloth_lo": DRESS["red_lo"],
                     "agal": "#16110f", "white": DRESS["white"], "thobe": DRESS["thobe"], "thobe_lo": DRESS["thobe_lo"],
                     "blade": DRESS["blade"], "blade_lo": DRESS["blade_lo"], "gold": DRESS["gold"]},
            "poses": [readme_ride.pose_key(p) for p in ps], "hooves": hooves, "eyes": eyes}
    (OUT / "readme.json").write_text(json.dumps(meta, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"{len(ps)} drawings, tiles of {tw} by {th} -> {OUT / 'readme.png'}")


if __name__ == "__main__":
    main()

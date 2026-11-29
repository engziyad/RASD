# The knight on the loading track

After its banner, `rasd` draws a loading track. In a terminal that shows sixel graphics (Windows Terminal
1.22 or later, for one) a knight rides the track from left to right, a rifle slung on his back: the horse
rears and lands, breaks into a gallop, the rider draws his sword, waves it, levels it forward, and reins in
at the end. Any other terminal shows the track filling and nothing else.

The ride is 90 frames kept in `ride.png`, an indexed sprite sheet whose colour 0 is clear. `ride.json`
holds the frame size, the frame rate, and how far along the track each frame stands. `tools/banner.py`
reads both with the standard library and sends each frame as a sixel image.

The frames come from the three scripts in `art/`. `rig.py` is the skeleton and the timeline: it says where
every joint is at a given moment. `draw.py` turns such a pose into SVG. `bake.py` renders every frame in
headless Chrome, shrinks it to 140 by 120 pixels, maps all frames to one palette of 60 colours, and writes
`ride.png` and `ride.json`. To change the drawing, edit `rig.py` or `draw.py` and bake again:

```bash
python tools/knight/art/bake.py
```

`bake.py grey` bakes a grey horse, and `bake.py chestnut veil` draws an end of the shemagh across the
rider's nose and mouth.

Baking needs Chrome or Chromium, Pillow and numpy. Running RASD needs none of them. A test compares
`ride.json` with the timeline in `rig.py`, so frames baked from an older timeline fail the build.

`NO_RIDE=1` prints the finished track without the ride. `NO_BANNER=1` hides the banner and the track
with it.

## The rider of the README banner

The banner at the top of the README is an animated GIF, `docs/assets/banner.gif`. A rider waits on the rim of
Tuwaiq, comes down the escarpment along its layers of rock and the rough steps between them, growing as he nears,
crosses the fallen rock at its foot and rides onto the sword that serves as the loading bar: the blade turns green
behind him and the count under it climbs. At the end of the blade he reins in, the horse rears, he raises his sword
and the count gives way to RASD READY; then the scene clears and the ride begins again. `docs/assets/banner.png` is
the rear as a still picture, which is also the GIF's first frame, and `docs/assets/rider-sprites.png` holds every
drawing of the rider the ride uses, at full size.

He is the same horse and rider as in the terminal, dressed for the Najd of the past: the shemagh drawn across his
nose and mouth with his eyes showing above it, a beige thobe, a brown bisht over a dark green coat, and a green
saddle cloth. `art/descent.py` drives the skeleton from named quantities instead of the terminal ride's clock (the
stride, the canter or the gallop, the slope of the ground, the rear, the sword), so on the steps and the
slope below them the horse's body tips with the ground while its legs stay under it and its hooves land on the rock.

Three files make the banner:

- `tools/readme_ride.py` plans the ride: the way down from the rim to the tip of the blade, how large the rider is
  along it, his gait, and what he does in every frame. It needs only the standard library.
- `art/bake_readme.py` draws every pose the plan asks for once, at twice the rider's full size, into `readme.png`
  and `readme.json`. Like `bake.py` it needs Pillow and numpy, and rsvg-convert or Chrome.
- `tools/readme_banner.py` draws the scene in layers (the panel, the mountain and its way down, the typography,
  the sword, the horseman and his dust), scales the rider's drawings down to the size each frame asks for, and writes
  the GIF, the still and the sprite sheet. It needs Pillow and nothing else.

To change the colours, the mountain or the text, run the last one. To change the drawing or the ride, bake first:

```bash
python tools/knight/art/bake_readme.py
python tools/readme_banner.py
```

A test checks that every pose the ride asks for has been baked, and that the README shows the GIF.

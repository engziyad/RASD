"""
readme_ride.py - where the rider of the README banner is in every frame, and how he holds himself.

The banner (tools/readme_banner.py) draws the scene; this file only plans the ride, so it needs nothing
but the standard library. The rider waits on the rim of Tuwaiq, comes down the escarpment by its benches
and the rough steps that join them, crosses the fallen rock at its foot, quickens into a gallop where the
track meets the sword, rides the blade while it fills behind him, reins in at its end, rears and raises
his sword. timeline() returns one Frame for every frame of that: his position in art pixels, how large he
is, which way he faces, the pose of horse and rider, how far the blade is filled and what is written
under it.

The escarpment is three layers of rock, RIM, BENCH1 and BENCH2 the tops of them and FOOT where the fallen
rock begins. ROUTE runs from the rim along the benches and down STEPS to the tip of the blade, and
ROUTE_SIZES says how large he is at each of its points: position and size are read off the same line, so
he grows as he comes down and his hooves stay on the rock. He moves exactly one stride of his gait every
`cycle` frames, so his hooves never slide, and the slope of the ground under him goes into the pose, so
his body tips with it while his legs stay under him.

Every pose the timeline asks for has to be baked first (tools/knight/art/bake_readme.py), since the banner
only scales the baked drawings. A test checks that none is missing.
"""
from __future__ import annotations

import itertools
import math
from collections.abc import Sequence
from dataclasses import dataclass, field

FPS = 20
ART_W, ART_H = 760, 366
SCALE = 2
BLADE_X0, BLADE_X1, BLADE_Y = 246, 690, 316

RIM, BENCH1, BENCH2, FOOT = 226, 243, 260, 276
STEPS = (((182, RIM), (160, BENCH1)), ((116, BENCH1), (94, BENCH2)), ((150, BENCH2), (172, FOOT)))
ROUTE = [(186, RIM), STEPS[0][0], STEPS[0][1], STEPS[1][0], STEPS[1][1], (90, BENCH2 + 1), (96, BENCH2), STEPS[2][0],
         STEPS[2][1], (210, 298), (236, 311), (254, BLADE_Y)]
ROUTE_SIZES = [0.30, 0.30, 0.33, 0.38, 0.42, 0.42, 0.43, 0.50, 0.55, 0.74, 0.89, 1.0]
TRACK_FROM = 8
SLOPE_STEP, SLOPE_MAX = 7.0, 35.0

PX_CM = 0.237
STRIDE_CM = 329.0
CANTER = {"amp": 0.8, "lean": -6.0, "wind": 0.55, "cycle": 10.0}
GALLOP = {"amp": 1.0, "lean": 0.0, "wind": 0.9, "cycle": 12.0}
ARRIVE, IDLE, START = 0.3, 0.9, 0.6
QUICKEN = 0.72
DRAW_AT, DRAW = 0.14, 0.9
STOP = 0.6
REAR_UP, REAR_HOLD, REAR_DOWN = 0.35, 0.3, 0.45
VICTORY, LEAVE = 1.1, 0.4
RIDE_X0, RIDE_X1 = BLADE_X0 + 8, BLADE_X1 - 30

IDLE_TOSS = (0.0, 0.45, 0.85, 1.0, 0.7, 0.2, -0.25, -0.4, -0.2, 0.1, 0.3, 0.1)
IDLE_PAW = (0.0, 0.0, 0.0, 0.0, 0.0, 0.3, 0.8, 1.0, 0.7, 0.3, 0.0, 0.0)


def smooth(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return t * t * (3 - 2 * t)


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


# --------------------------------------------------------------------------- #
# The route: where the rider is, which way he faces, how large he is.
# --------------------------------------------------------------------------- #
class Route:
    def __init__(self, points: Sequence[tuple[float, float]], sizes: Sequence[float]):
        self.points = points
        self.sizes = sizes
        self.cum = [0.0]
        for (x0, y0), (x1, y1) in itertools.pairwise(points):
            self.cum.append(self.cum[-1] + math.hypot(x1 - x0, y1 - y0))
        self.length = self.cum[-1]

    def at(self, d: float) -> tuple[float, float, float, float]:
        """Position, direction (dx, dy) of the segment, at distance d along the route."""
        d = max(0.0, min(self.length, d))
        for i in range(len(self.points) - 1):
            if d <= self.cum[i + 1] or i == len(self.points) - 2:
                seg = self.cum[i + 1] - self.cum[i] or 1.0
                u = (d - self.cum[i]) / seg
                (x0, y0), (x1, y1) = self.points[i], self.points[i + 1]
                return x0 + (x1 - x0) * u, y0 + (y1 - y0) * u, (x1 - x0) / seg, (y1 - y0) / seg
        raise ValueError(d)

    def size(self, d: float) -> float:
        d = max(0.0, min(self.length, d))
        for i in range(len(self.points) - 1):
            if d <= self.cum[i + 1]:
                k = (d - self.cum[i]) / ((self.cum[i + 1] - self.cum[i]) or 1.0)
                return lerp(self.sizes[i], self.sizes[i + 1], k)
        return self.sizes[-1]


def stride_speed(size: float, amp: float, cycle: float) -> float:
    """Art pixels per frame for a stride of `cycle` frames, so the hooves do not slide."""
    return STRIDE_CM * amp * PX_CM * size / cycle


# --------------------------------------------------------------------------- #
# The timeline: one entry per frame.
# --------------------------------------------------------------------------- #
@dataclass
class Frame:
    x: float
    y: float
    size: float
    facing: int
    pose: dict[str, float]
    fill: float = 0.0
    label: str = "0%"
    show: float = 1.0
    label_show: float = 1.0
    on_trail: bool = True
    events: list[str] = field(default_factory=list)


def pose_key(p: dict[str, float]) -> str:
    return ";".join(f"{k}={p[k]:.3f}" for k in sorted(p))


def quant(v: float, step: float) -> float:
    return round(v / step) * step


def pose(phi: float = 0.0, g: float = 0.0, amp: float = 0.8, r: float = 0.0, wind: float = 0.15, lean: float = 0.0,
         stage: float = 0.0, toss: float = 0.0, paw: float = 0.0, slope: float = 0.0) -> dict[str, float]:
    return {"phi": round(phi % 1.0, 3), "g": round(g, 3), "amp": round(amp, 3), "r": round(r, 3), "wind": round(wind, 3),
            "lean": round(lean, 2), "stage": round(stage, 3), "toss": round(toss, 3), "paw": round(paw, 3),
            "slope": round(slope, 2)}


def ground_slope(dx: float, dy: float) -> float:
    """How steeply the trail falls in the direction he rides, in degrees, in steps the drawings were baked for."""
    return quant(min(SLOPE_MAX, max(0.0, math.degrees(math.atan2(dy, abs(dx) or 1e-6)))), SLOPE_STEP)


def gait(k: float) -> dict[str, float]:
    """The canter down the trail (k = 0) quickening into the gallop along the blade (k = 1), in three steps."""
    k = quant(k, 0.5)
    return {name: lerp(CANTER[name], GALLOP[name], k) for name in CANTER}


def phase(phi: float, cycle: float) -> float:
    return quant(phi * cycle, 1.0) / cycle


def timeline() -> list[Frame]:
    route = Route(ROUTE, ROUTE_SIZES)
    frames: list[Frame] = []
    n_arrive, n_idle, n_start = round(ARRIVE * FPS), round(IDLE * FPS), round(START * FPS)
    x0, y0, dx0, _ = route.at(0.0)
    s0 = route.size(0.0)
    face0 = 1 if dx0 >= 0 else -1
    for i in range(n_arrive + n_idle):
        j = (i // 2) % len(IDLE_TOSS)
        f = Frame(x0, y0, s0, face0, pose(phi=j / len(IDLE_TOSS), toss=IDLE_TOSS[j], paw=IDLE_PAW[j]))
        if i < n_arrive:
            f.show = f.label_show = (i + 1) / (n_arrive + 1)
        frames.append(f)

    d, phi = 0.0, 0.47
    for i in range(n_start):
        g = smooth((i + 1) / n_start)
        size = route.size(d)
        d += g * stride_speed(size, CANTER["amp"], CANTER["cycle"])
        phi += g / CANTER["cycle"]
        x, y, dx, dy = route.at(d)
        frames.append(Frame(x, y, route.size(d), 1 if dx >= 0 else -1,
                            pose(phi=quant(phi, 0.025), g=quant(g, 0.05), amp=CANTER["amp"], lean=CANTER["lean"] * g,
                                 wind=lerp(0.15, CANTER["wind"], g), slope=ground_slope(dx, dy))))
    slope = frames[-1].pose["slope"]
    while d < route.length:
        size = route.size(d)
        k = smooth((d / route.length - QUICKEN) / (1 - QUICKEN))
        step = gait(k)
        d = min(route.length, d + stride_speed(size, step["amp"], step["cycle"]))
        phi += 1.0 / step["cycle"]
        x, y, dx, dy = route.at(d)
        target = ground_slope(dx, dy)
        slope += max(-SLOPE_STEP, min(SLOPE_STEP, target - slope))
        frames.append(Frame(x, y, route.size(d), 1 if dx >= 0 else -1,
                            pose(phi=phase(phi, step["cycle"]), g=1.0, amp=step["amp"], lean=step["lean"], wind=step["wind"],
                                 slope=slope)))

    bx, by = float(RIDE_X0), float(BLADE_Y)
    span = RIDE_X1 - RIDE_X0
    gallop_v = stride_speed(1.0, GALLOP["amp"], GALLOP["cycle"])
    stop_len = gallop_v * STOP * FPS / 2
    t_blade, stage, draw_from = 0, 0.0, None
    while bx - RIDE_X0 + gallop_v < span - stop_len:
        bx += gallop_v
        phi += 1.0 / GALLOP["cycle"]
        slope = max(0.0, slope - SLOPE_STEP)
        p = (bx - RIDE_X0) / span
        if draw_from is None and p >= DRAW_AT:
            draw_from = t_blade
        if draw_from is not None:
            u = (t_blade - draw_from) / (DRAW * FPS)
            stage = 2.0 * smooth(u * 2) if u < 0.5 else 2.0 + 3.0 * smooth((u - 0.5) * 2)
        frames.append(Frame(bx, by, 1.0, 1,
                            pose(phi=phase(phi, GALLOP["cycle"]), g=1.0, amp=GALLOP["amp"], lean=GALLOP["lean"],
                                 wind=GALLOP["wind"], stage=quant(stage, 0.125), slope=slope),
                            fill=p, label=f"{round(p * 100)}%", on_trail=False))
        t_blade += 1
    n_stop = round(STOP * FPS)
    start_x = bx
    for i in range(n_stop):
        u = (i + 1) / n_stop
        bx = start_x + (RIDE_X1 - start_x) * (1 - (1 - u) ** 2)
        g = 1.0 - smooth(u)
        phi += g / GALLOP["cycle"]
        p = (bx - RIDE_X0) / span
        frames.append(Frame(bx, by, 1.0, 1,
                            pose(phi=quant(phi, 0.025), g=quant(g, 0.05), amp=GALLOP["amp"], lean=0.0,
                                 wind=quant(lerp(GALLOP["wind"], 0.3, u), 0.05), stage=5.0),
                            fill=p, label=f"{round(p * 100)}%", on_trail=False))
    up, hold, down = round(REAR_UP * FPS), round(REAR_HOLD * FPS), round(REAR_DOWN * FPS)
    for i in range(up + hold + down):
        if i < up:
            r = 0.62 * smooth((i + 1) / up)
        elif i < up + hold:
            r = 0.62
        else:
            r = 0.62 * (1 - smooth((i - up - hold + 1) / down))
        stage = 5.0 + 2.0 * smooth(min(1.0, (i + 1) / (up + 2)))
        frames.append(Frame(RIDE_X1, by, 1.0, 1,
                            pose(r=quant(r, 0.02), lean=quant(10.0 * r / 0.62, 0.5), wind=0.3, stage=quant(stage, 0.125)),
                            fill=1.0, label="RASD READY ✓", on_trail=False, events=["ready"] if i == 0 else []))
    for i in range(round(VICTORY * FPS)):
        toss = (0.0, 0.25, 0.4, 0.25)[(i // 6) % 4] if i < 24 else 0.0
        frames.append(Frame(RIDE_X1, by, 1.0, 1, pose(wind=0.25, stage=7.0, toss=toss), fill=1.0, label="RASD READY ✓",
                            on_trail=False))
    n_leave = round(LEAVE * FPS)
    last = frames[-1]
    for i in range(n_leave):
        a = 1 - (i + 1) / (n_leave + 1)
        frames.append(Frame(last.x, last.y, 1.0, 1, last.pose, fill=1.0, label="RASD READY ✓", show=a, label_show=a,
                            on_trail=False))
    return frames

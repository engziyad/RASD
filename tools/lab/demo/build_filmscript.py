#!/usr/bin/env python3
"""build_filmscript.py - turn the recorded scenes into a filmscript for edit.py.

Reads each scene's timeline.json (the real UTC and video time of every command and mark) and places a
lower-third caption over the window of each important command, with the text a film definition gives:
what the capability does, why it matters and what it proves. Brand cards (title, act, closing) are
inserted between the acts. The result is filmscript.json, which edit.py renders.

  python3 build_filmscript.py --film films/2026-12-19.json --rec rec/ --out filmscript.json

A film definition (films/<film>.json) holds the order of the scenes, the act cards placed before each
scene, and for each scene a list of [match, caption] pairs. Captions are matched to a command by a
substring of the command (or the mark text), so the timing always follows the real recording, never a
guess. A caption whose match no recorded step carries is reported, not placed.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
DEFAULT_FILM = HERE / "films" / "2026-12-06.json"


def load_film(path: Path) -> dict[str, Any]:
    film = json.loads(path.read_text(encoding="utf-8"))
    for key in ("film", "order", "captions"):
        if key not in film:
            raise SystemExit(f"{path}: film definition without '{key}'")
    unknown = set(film["captions"]) - set(film["order"])
    if unknown:
        raise SystemExit(f"{path}: captions for scenes not in the order: {', '.join(sorted(unknown))}")
    return film


def _ev_start(e: dict[str, Any]) -> float | None:
    # A scene timeline marks a command's video time as "enter" (and "done"/"finished"),
    # a mark/start/end as "t". Return whichever start time the event actually carries.
    for k in ("t", "enter", "typed", "started", "finished", "done"):
        v = e.get(k)
        if isinstance(v, (int, float)):
            return float(v)
    return None


WORDS_PER_SECOND = 3.0


def reading_time(cap: dict[str, Any]) -> float:
    """Seconds a caption needs on screen: its label and text at three words a second, plus one."""
    words = len(f"{cap.get('label', '')} {cap.get('text', '')}".split())
    return round(words / WORDS_PER_SECOND + 1.2, 1)


def pace(caps: list[dict[str, Any]], end: float) -> tuple[list[dict[str, Any]], float]:
    """Give every caption its reading time, in order, never two at once. A caption that would be cut
    short by the next one pushes it later; what runs past the scene's end becomes a hold, seconds the
    scene's last frame is kept on screen so the last caption can be read."""
    out: list[dict[str, Any]] = []
    free = 0.0
    for cap in sorted(caps, key=lambda c: float(c["at"])):
        at = max(float(cap["at"]), free)
        until = max(float(cap["until"]), at + reading_time(cap))
        out.append({**cap, "at": round(at, 1), "until": round(until, 1)})
        free = until + 0.1
    last = max((float(c["until"]) for c in out), default=0.0)
    hold = round(max(0.0, last + 0.3 - end), 1)
    return out, hold


def captioned(scene: str, rec: Path, specs: list[list[Any]]) -> tuple[dict[str, Any] | None, list[str]]:
    """The scene item with its captions, and the matches no recorded step carried."""
    tl_path = rec / f"{scene}.timeline.json"
    if not tl_path.exists():
        return None, []
    tl = json.loads(tl_path.read_text(encoding="utf-8"))
    events = [e for e in tl if e.get("event") in ("cmd", "mark") and _ev_start(e) is not None]
    end = next((float(e["t"]) for e in tl if e.get("event") == "end" and "t" in e), None)
    if end is None:
        last = _ev_start(events[-1]) if events else None
        end = (last + 6) if last is not None else 6.0
    caps: list[dict[str, Any]] = []
    missed: list[str] = []
    for match, cap in specs:
        hit = None
        for i, e in enumerate(events):
            text = f"{e.get('cmd', '')} {e.get('label', '')} {e.get('mark', '')}"
            if match.lower() in text.lower():
                hit = (i, e)
                break
        if not hit:
            missed.append(match)
            continue
        i, e = hit
        start = _ev_start(e) or 0.0
        at = max(0.0, start + (0.4 if e["event"] == "cmd" else 0.1))
        nxt = _ev_start(events[i + 1]) if i + 1 < len(events) else None
        until = (nxt - 0.2) if nxt is not None else end - 0.3
        if until - at < 2.2:
            until = min(end - 0.2, at + 4.0)
        caps.append({"at": round(at, 1), "until": round(until, 1), **cap})
    caps, hold = pace(caps, end)
    item: dict[str, Any] = {"scene": scene, "captions": caps}
    if hold:
        item["hold"] = hold
    return item, missed


def build(film: dict[str, Any], rec: Path) -> tuple[list[dict[str, Any]], list[str]]:
    title = film.get("title") or {"card": "title", "kicker": "Technical demonstration", "title": "The Silent Guardian",
                                  "subtitle": "Continuous Detection Assurance Framework — proven, not promoted", "seconds": 4.5}
    script: list[dict[str, Any]] = [title]
    problems: list[str] = []
    for scene in film["order"]:
        script.extend(film.get("cards", {}).get(scene, []))
        item, missed = captioned(scene, rec, film["captions"].get(scene, []))
        if item is None:
            problems.append(f"no timeline for {scene}: scene left out")
            continue
        problems += [f"{scene}: no recorded step carries '{m}': caption not placed" for m in missed]
        script.append(item)
    script.append(film.get("closing") or {"card": "closing", "seconds": 6})
    return script, problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--film", default=str(DEFAULT_FILM), help="film definition (films/<film>.json)")
    ap.add_argument("--rec", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--strict", action="store_true", help="fail when a scene or a caption could not be placed")
    args = ap.parse_args()
    film = load_film(Path(args.film))
    script, problems = build(film, Path(args.rec))
    Path(args.out).write_text(json.dumps(script, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    for p in problems:
        print(f"WARNING: {p}")
    scenes = [s for s in script if "scene" in s]
    n_caps = sum(len(s["captions"]) for s in scenes)
    print(f"{args.out}: film {film['film']}, {len(scenes)} scenes, {sum('card' in s for s in script)} cards, {n_caps} captions")
    return 1 if (args.strict and problems) else 0


if __name__ == "__main__":
    raise SystemExit(main())

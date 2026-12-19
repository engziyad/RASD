#!/usr/bin/env python3
"""stage.py - the recording station of RASD's live demonstration (lab only).

Everything on screen is a real terminal: an xterm on an X display (Xvfb), attached to tmux, whose
shells run the commands for real. ffmpeg records the display as it happens; nothing is drawn,
replayed or composed here. Each command is typed into the shell key by key, and the station waits
for that shell's own prompt to come back before it goes on, so the video shows the real time a
command took. Every shot leaves, beside its video:

  <shot>.timeline.json    UTC time and video time of every command: typed, started, finished
  <shot>.transcript.txt   the terminal's text after each command (tmux capture): the execution log

  stage.py up                       Xvfb :99 at 1920x1080, tmux sessions soc (this host) and kali (ssh)
  stage.py shot NAME SCENE.json     record one scene (scenes/*.json)
  stage.py signature NAME           RASD's banner and the knight's ride, drawn by RASD in a bare xterm
  stage.py still NAME               one PNG of the display as it is now, to check a frame
  stage.py check PATH               frame QA: size, palette and ink of a PNG or a video frame
  stage.py run SESSION 'command'    type one command in a session without recording (preparation)
  stage.py down

The prompt is recognised by the terminal title each shell sets when it is ready (READY:<n>), which
the analyst's bash (PROMPT_COMMAND) and Kali's zsh (precmd) are given by station-setup.sh and
kali-prep.sh. Lab use only: it drives a lab host's own display and the lab's attacker console.
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

DISPLAY = os.environ.get("STAGE_DISPLAY", ":99")
W, H = 1920, 1080
FPS = int(os.environ.get("STAGE_FPS", "60"))
CRF = os.environ.get("STAGE_CRF", "14")
OUT = Path(os.environ.get("STAGE_OUT", "/var/lib/rasd-demo/rec"))
HOME = Path.home()
FONT = os.environ.get("STAGE_FONT", "JetBrains Mono")
FONT_SIZE = os.environ.get("STAGE_FONT_SIZE", "16")
PAD = 22                                     # pixels between the text and the edge of the screen
BG = "#0A0C10"                               # deep blue-black
FG = "#D6DCE4"                               # cool light grey
KALI = os.environ.get("STAGE_KALI", "kali@192.168.56.128")
SOCKET = "demo"
CONF = HOME / ".tmux-demo.conf"
STATE = HOME / ".stage-state.json"

# xterm's 16 colours: high contrast on black, nothing beige, orange or olive. The 256-colour cube
# (which RASD's own output uses for its accents) is left as xterm defines it.
PALETTE = {
    0: BG, 8: "#4A5361", 1: "#FF5C5C", 9: "#FF7A7A", 2: "#3DDC97", 10: "#5FF2B0",
    3: "#F2D45C", 11: "#FFE27A", 4: "#4C9AFF", 12: "#7AB8FF", 5: "#B392F0", 13: "#CBB2FF",
    6: "#39C5CF", 14: "#6EE7F0", 7: "#C9D1D9", 15: "#F0F3F6",
}

TMUX_CONF = """\
set -g status off
set -g escape-time 0
set -g default-terminal "screen-256color"
set -g history-limit 200000
set -g allow-rename on
setw -g automatic-rename off
set -g set-titles off
set -g window-size latest
setw -g aggressive-resize on
set -g mouse off
"""


def sh(*cmd: str, check: bool = True, capture: bool = True, env: dict | None = None) -> str:
    proc = subprocess.run(list(cmd), capture_output=capture, text=True, env=env)
    if check and proc.returncode:
        raise SystemExit(f"failed: {' '.join(cmd)}\n{proc.stderr}")
    return proc.stdout if capture else ""


def xenv() -> dict:
    return {**os.environ, "DISPLAY": DISPLAY}


def tmux(*args: str, check: bool = True) -> str:
    return sh("tmux", "-L", SOCKET, "-f", str(CONF), *args, check=check)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def load_state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save_state(state: dict) -> None:
    STATE.write_text(json.dumps(state, indent=1))


# --------------------------------------------------------------------------- #
# the display, the terminal, the shells
# --------------------------------------------------------------------------- #
def display_up() -> None:
    sock = Path(f"/tmp/.X11-unix/X{DISPLAY.lstrip(':')}")
    if not sock.exists():
        subprocess.Popen(["Xvfb", DISPLAY, "-screen", "0", f"{W}x{H}x24", "-nolisten", "tcp", "-dpi", "96"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        for _ in range(50):
            if sock.exists():
                break
            time.sleep(0.1)
        time.sleep(0.5)
    sh("xsetroot", "-solid", BG, env=xenv())


def xterm_args(geometry: str, session: str | None, command: list[str] | None = None, extra: list[str] | None = None) -> list[str]:
    xrm = [f"XTerm*background: {BG}", f"XTerm*foreground: {FG}", "XTerm*cursorColor: #5AA9FF",
           "XTerm*internalBorder: 0", "XTerm*borderWidth: 0", "XTerm*scrollBar: false",
           "XTerm*termName: xterm-256color", "XTerm*locale: true", "XTerm*utf8: 1",
           "XTerm*cursorBlink: true", "XTerm*cursorOnTime: 530", "XTerm*cursorOffTime: 530",
           "XTerm*boldColors: false", "XTerm*colorBDMode: false"]
    xrm += [f"XTerm*color{i}: {c}" for i, c in PALETTE.items()]
    args = ["xterm", "-fa", FONT, "-fs", FONT_SIZE, "-geometry", geometry, "-T", "stage", *(extra or [])]
    for r in xrm:
        args += ["-xrm", r]
    return args + ["-e", *(command or ["tmux", "-L", SOCKET, "-f", str(CONF), "attach", "-t", str(session)])]


def window_of(pid: int) -> str:
    for _ in range(80):
        out = sh("xdotool", "search", "--pid", str(pid), check=False, env=xenv()).split()
        if out:
            return out[-1]
        time.sleep(0.1)
    raise SystemExit("the terminal window did not appear")


def geometry(win: str) -> tuple[int, int, int, int]:
    out = sh("xwininfo", "-id", win, env=xenv())
    def get(key: str) -> int:
        m = re.search(rf"{key}:\s+(-?\d+)", out)
        if not m:
            raise RuntimeError(f"xwininfo gave no '{key}' for window {win}")
        return int(m.group(1))
    return get("Absolute upper-left X"), get("Absolute upper-left Y"), get("Width"), get("Height")


def terminal_up(session: str) -> dict:
    """One xterm filling the screen: measure the character cell, then size it in whole cells and centre it."""
    probe = subprocess.Popen(xterm_args("80x24+0+0", session), env=xenv(), stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
    win = window_of(probe.pid)
    time.sleep(0.6)
    _, _, w, h = geometry(win)
    cw, chh = w / 80, h / 24
    probe.terminate()
    time.sleep(0.4)
    cols, rows = int((W - 2 * PAD) // cw), int((H - 2 * PAD) // chh)
    x, y = int((W - cols * cw) // 2), int((H - rows * chh) // 2)
    term = subprocess.Popen(xterm_args(f"{cols}x{rows}+{x}+{y}", session), env=xenv(),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    win = window_of(term.pid)
    time.sleep(0.5)
    sh("xdotool", "windowfocus", win, check=False, env=xenv())
    return {"pid": term.pid, "win": win, "cols": cols, "rows": rows, "cell": [round(cw, 2), round(chh, 2)], "at": [x, y]}


def sessions_up() -> None:
    """Local shells only, one per host. 'soc' is this host's shell (the station, or Kali when the
    attacker scene is recorded on Kali itself). A 'kali' SSH session is started only when STAGE_KALI
    names a reachable host, so a scene never blocks on cross-subnet SSH that does not route."""
    CONF.write_text(TMUX_CONF)
    have = tmux("list-sessions", "-F", "#{session_name}", check=False).split()
    case = HOME / "case"
    case.mkdir(exist_ok=True)
    rc = HOME / ".demo-bashrc"
    sessions = ["soc"]
    if "soc" not in have:
        args = ["new-session", "-d", "-s", "soc", "-c", str(case), "-x", "160", "-y", "45", "bash"]
        if rc.exists():
            args += ["--rcfile", str(rc)]
        tmux(*args, "-i")
    if os.environ.get("STAGE_KALI") and "kali" not in have:
        # a plain, non-interactive-plugin bash on the remote host, so typed characters are not
        # rewritten by a shell's autosuggestion/syntax plugins; its prompt emits the READY signal
        tmux("new-session", "-d", "-s", "kali", "-x", "160", "-y", "45",
             "ssh", "-tt", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10",
             "-o", "ServerAliveInterval=30", os.environ["STAGE_KALI"],
             "bash --rcfile ~/.demo-bashrc -i")
        sessions.append("kali")
    for s in sessions:
        wait_ready(s, after=-1, timeout=40)


def up() -> int:
    display_up()
    sessions_up()
    state = load_state()
    alive = state.get("term") and Path(f"/proc/{state['term']['pid']}").exists()
    if not alive:
        state["term"] = terminal_up("soc")
    save_state(state)
    print(json.dumps(state["term"]))
    return 0


def down() -> int:
    state = load_state()
    if state.get("term"):
        subprocess.run(["kill", str(state["term"]["pid"])], capture_output=True)
    tmux("kill-server", check=False)
    subprocess.run(["pkill", "-f", f"Xvfb {DISPLAY}"], capture_output=True)
    STATE.unlink(missing_ok=True)
    return 0


# --------------------------------------------------------------------------- #
# typing, and knowing when a command is done
# --------------------------------------------------------------------------- #
def title(session: str) -> str:
    return tmux("display-message", "-p", "-t", session, "#{pane_title}", check=False).strip()


def ready_count(session: str) -> int:
    m = re.fullmatch(r"READY:(\d+)", title(session))
    return int(m.group(1)) if m else -1


def wait_ready(session: str, after: int, timeout: float) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        n = ready_count(session)
        if n > after:
            return True
        time.sleep(0.15)
    return False


def type_text(session: str, text: str, speed: float = 1.0) -> None:
    rnd = random.Random(hash(text) & 0xFFFF)
    for i, ch in enumerate(text):
        tmux("send-keys", "-t", session, "-l", "--", ch)
        delay = rnd.uniform(0.032, 0.075)
        if ch == " " and rnd.random() < 0.25:
            delay += rnd.uniform(0.08, 0.22)
        if ch in "|;&" and i + 1 < len(text):
            delay += 0.12
        time.sleep(delay / speed)


def capture(session: str) -> str:
    return tmux("capture-pane", "-p", "-J", "-S", "-", "-E", "-", "-t", session, check=False)


def switch(session: str) -> None:
    client = tmux("list-clients", "-F", "#{client_name}", check=False).split()
    if client:
        tmux("switch-client", "-c", client[0], "-t", session)


def run(session: str, command: str, timeout: float = 600) -> int:
    """Type a command at speed (no recording): preparation only."""
    n = ready_count(session)
    tmux("send-keys", "-t", session, "-l", "--", command)
    tmux("send-keys", "-t", session, "Enter")
    ok = wait_ready(session, n, timeout)
    print("done" if ok else "timed out")
    return 0 if ok else 1


# --------------------------------------------------------------------------- #
# a browser page on the same display (RASD's HTML reports)
# --------------------------------------------------------------------------- #
def page(url: str, moves: list, timeline: list, t0: float, label: str) -> None:
    prof = Path("/tmp/stage-chrome")
    chrome = subprocess.Popen(
        ["google-chrome", "--no-first-run", "--no-default-browser-check", "--disable-infobars",
         "--disable-features=Translate,MediaRouter", "--password-store=basic", "--disable-gpu",
         f"--user-data-dir={prof}", "--force-device-scale-factor=1", "--hide-scrollbars",
         "--window-position=0,0", f"--window-size={W},{H}", "--kiosk", url],
        env=xenv(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    time.sleep(3.0)
    timeline.append({"event": "page", "label": label, "url": url, "utc": utc_now(), "t": round(time.time() - t0, 3)})
    sh("xdotool", "mousemove", str(W // 2), str(H // 2), check=False, env=xenv())
    for mv in moves:
        kind = mv[0]
        if kind == "hold":
            time.sleep(float(mv[1]))
        elif kind == "wheel":                         # ["wheel", ticks, seconds per tick]
            for _ in range(int(mv[1])):
                sh("xdotool", "click", "5", check=False, env=xenv())
                time.sleep(float(mv[2]) if len(mv) > 2 else 0.35)
        elif kind == "key":
            sh("xdotool", "key", mv[1], check=False, env=xenv())
            time.sleep(float(mv[2]) if len(mv) > 2 else 0.6)
    chrome.terminate()
    try:
        chrome.wait(timeout=5)
    except subprocess.TimeoutExpired:
        chrome.kill()
    time.sleep(0.6)


# --------------------------------------------------------------------------- #
# one shot
# --------------------------------------------------------------------------- #
def shot(name: str, scene_file: str) -> int:
    scene = json.loads(Path(scene_file).read_text(encoding="utf-8"))
    OUT.mkdir(parents=True, exist_ok=True)
    up()
    first = scene.get("session", "soc")
    switch(first)
    for prep in scene.get("prep", []):                   # hidden: before the camera rolls
        run(prep.get("session", first), prep["cmd"], prep.get("timeout", 600))
    for s in {first, *[st.get("session") for st in scene["steps"] if st.get("session")]}:
        tmux("send-keys", "-t", s, "C-l")
        tmux("clear-history", "-t", s)
    switch(first)
    time.sleep(1.0)

    video = OUT / f"{name}.mp4"
    part = OUT / f"{name}.part.mp4"
    involved = sorted({first, *[st["session"] for st in scene["steps"] if st.get("session")]})
    for s in involved:                                   # every byte each shell writes, for the execution log
        tmux("pipe-pane", "-t", s, f"cat >> {OUT / f'{name}.{s}.raw'}")
    ff = subprocess.Popen(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "x11grab", "-framerate", str(FPS), "-video_size", f"{W}x{H}",
         "-draw_mouse", "0", "-thread_queue_size", "1024", "-i", f"{DISPLAY}.0+0,0",
         "-c:v", "libx264", "-preset", "ultrafast", "-crf", CRF, "-pix_fmt", "yuv420p", "-g", str(2 * FPS),
         "-movflags", "+faststart", "-f", "mp4", str(part)],
        stdin=subprocess.PIPE, env=xenv())
    t0 = time.time()
    timeline: list[dict] = [{"event": "start", "utc": utc_now(), "t": 0.0, "fps": FPS, "size": [W, H]}]
    transcript: list[str] = []
    session = first
    time.sleep(float(scene.get("lead", 2.0)))
    try:
        for st in scene["steps"]:
            if "session" in st and st["session"] != session:
                session = st["session"]
                switch(session)
                timeline.append({"event": "session", "session": session, "utc": utc_now(), "t": round(time.time() - t0, 3)})
                time.sleep(float(st.get("settle", 1.2)))
            if "mark" in st:
                timeline.append({"event": "mark", "label": st["mark"], "utc": utc_now(), "t": round(time.time() - t0, 3)})
            if "keys" in st:
                tmux("send-keys", "-t", session, st["keys"])
                time.sleep(float(st.get("hold", 0.6)))
            if "wait" in st:
                time.sleep(float(st["wait"]))
            if "page" in st:
                page(st["page"], st.get("moves", []), timeline, t0, st.get("label", ""))
                switch(session)
            if "cmd" in st:
                n = ready_count(session)
                t_type = time.time()
                type_text(session, st["cmd"], float(st.get("speed", 1.0)))
                time.sleep(float(st.get("pause", 0.55)))
                t_enter = time.time()
                tmux("send-keys", "-t", session, "Enter")
                ok = wait_ready(session, n, float(st.get("timeout", 900)))
                t_done = time.time()
                screen = capture(session)
                timeline.append({"event": "cmd", "session": session, "cmd": st["cmd"], "label": st.get("label", ""),
                                 "typed": round(t_type - t0, 3), "enter": round(t_enter - t0, 3),
                                 "done": round(t_done - t0, 3), "utc_enter": datetime.fromtimestamp(t_enter, timezone.utc).isoformat(),
                                 "utc_done": datetime.fromtimestamp(t_done, timezone.utc).isoformat(),
                                 "seconds": round(t_done - t_enter, 2), "finished": ok})
                transcript.append(f"===== {session} · {datetime.fromtimestamp(t_enter, timezone.utc).isoformat()} · "
                                  f"{round(t_done - t_enter, 2)} s{'' if ok else ' · TIMED OUT'}\n$ {st['cmd']}\n")
                transcript.append(screen.rstrip() + "\n")
                time.sleep(float(st.get("hold", 3.0)))
                if st.get("clear"):
                    tmux("send-keys", "-t", session, "C-l")
                    time.sleep(0.5)
                if not ok and st.get("required", True):
                    timeline.append({"event": "abort", "utc": utc_now(), "t": round(time.time() - t0, 3)})
                    break
        time.sleep(float(scene.get("tail", 2.0)))
    finally:
        timeline.append({"event": "end", "utc": utc_now(), "t": round(time.time() - t0, 3)})
        for s in involved:
            tmux("pipe-pane", "-t", s, check=False)
        try:
            ff.communicate(b"q", timeout=30)
        except subprocess.TimeoutExpired:
            ff.kill()
    if ff.returncode == 0 and part.exists():
        part.replace(video)
    (OUT / f"{name}.timeline.json").write_text(json.dumps(timeline, indent=1) + "\n", encoding="utf-8")
    (OUT / f"{name}.transcript.txt").write_text("".join(transcript), encoding="utf-8")
    done = [e for e in timeline if e["event"] == "cmd"]
    late = [e["cmd"] for e in done if not e["finished"]]
    print(f"{name}: {timeline[-1]['t']:.1f} s recorded, {len(done)} commands, {len(late)} timed out"
          + (f" ({late})" if late else "") + f" -> {video if video.exists() else part}")
    return 0 if not late else 3


def xtitle(win: str) -> str:
    out = sh("xprop", "-id", win, "WM_NAME", check=False, env=xenv())
    m = re.search(r'"(.*)"', out)
    return m.group(1) if m else ""


def signature(name: str, command: str = "python3 tools/banner.py") -> int:
    """RASD's own signature, as RASD draws it: the banner and the knight riding the loading track.

    A bare xterm (tmux would not pass the sixel images the ride is drawn with), set up as a VT340 so it
    answers that it draws sixel, with 24-bit colour so the banner keeps its own colours. xterm 372 draws
    sixel at the cursor with sixelScrolling false and xterm 390 with true; the value is measured on the
    recording host once (sixelprobe.at_cursor) and kept in the station state, or given in
    STAGE_SIXEL_SCROLLING."""
    OUT.mkdir(parents=True, exist_ok=True)
    display_up()
    state = load_state()
    cell = state.get("term", {}).get("cell") or [12.8, 28.0]
    cols, rows = int((W - 2 * PAD) // cell[0]), int((H - 2 * PAD) // cell[1])
    x, y = int((W - cols * cell[0]) // 2), int((H - rows * cell[1]) // 2)
    env = {**xenv(), "COLORTERM": "truecolor"}
    scrolling = os.environ.get("STAGE_SIXEL_SCROLLING") or state.get("sixel_scrolling")
    if scrolling not in ("true", "false"):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import sixelprobe
        scrolling = sixelprobe.at_cursor()
        if scrolling is None:
            print("signature: this xterm draws no sixel at the cursor either way; the ride would be broken")
            return 1
        state["sixel_scrolling"] = scrolling
        save_state(state)
    term = subprocess.Popen(xterm_args(f"{cols}x{rows}+{x}+{y}", None,
                                       ["bash", "--rcfile", str(HOME / ".demo-bashrc"), "-i"],
                                       ["-ti", "vt340", "-xrm", "XTerm*directColor: true",
                                        "-xrm", f"XTerm*sixelScrolling: {scrolling}", "-xrm", "XTerm*maxGraphicSize: 1920x1080"]),
                            env=env, cwd=os.environ.get("STAGE_REPO", "/opt/rasd"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    win = window_of(term.pid)
    sh("xdotool", "windowraise", win, check=False, env=xenv())
    sh("xdotool", "windowfocus", win, check=False, env=xenv())
    for _ in range(100):
        if xtitle(win).startswith("READY:"):
            break
        time.sleep(0.1)
    sh("xdotool", "type", "--delay", "1", "clear\n", check=False, env=xenv())
    time.sleep(1.0)
    part, video = OUT / f"{name}.part.mp4", OUT / f"{name}.mp4"
    ff = subprocess.Popen(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "x11grab", "-framerate", str(FPS), "-video_size", f"{W}x{H}",
         "-draw_mouse", "0", "-thread_queue_size", "1024", "-i", f"{DISPLAY}.0+0,0",
         "-c:v", "libx264", "-preset", "ultrafast", "-crf", CRF, "-pix_fmt", "yuv420p", "-g", str(2 * FPS),
         "-movflags", "+faststart", "-f", "mp4", str(part)], stdin=subprocess.PIPE, env=xenv())
    t0 = time.time()
    timeline = [{"event": "start", "utc": utc_now(), "t": 0.0, "fps": FPS, "size": [W, H]}]
    time.sleep(1.5)
    before = xtitle(win)
    t_type = time.time()
    for ch in command:                                    # real key presses into the real terminal
        sh("xdotool", "type", "--delay", "0", ch, check=False, env=xenv())
        time.sleep(random.uniform(0.035, 0.08))
    time.sleep(0.5)
    t_enter = time.time()
    sh("xdotool", "key", "Return", check=False, env=xenv())
    end = time.time() + 60
    while time.time() < end and xtitle(win) == before:
        time.sleep(0.1)
    t_done = time.time()
    timeline.append({"event": "cmd", "session": "signature", "cmd": command, "typed": round(t_type - t0, 3),
                     "enter": round(t_enter - t0, 3), "done": round(t_done - t0, 3),
                     "utc_enter": datetime.fromtimestamp(t_enter, timezone.utc).isoformat(),
                     "seconds": round(t_done - t_enter, 2), "finished": t_done < end})
    time.sleep(3.0)
    timeline.append({"event": "end", "utc": utc_now(), "t": round(time.time() - t0, 3)})
    ff.communicate(b"q", timeout=30)
    if ff.returncode == 0:
        part.replace(video)
    (OUT / f"{name}.timeline.json").write_text(json.dumps(timeline, indent=1) + "\n", encoding="utf-8")
    term.terminate()
    print(f"{name}: {timeline[-1]['t']:.1f} s -> {video}")
    return 0


def check(path: str) -> int:
    """Frame QA: size, the few colours that cover it, and whether the station background and ink are
    present - an objective look at a still or a video frame, no screen needed (requirement 9)."""
    from PIL import Image
    import collections
    src = Path(path)
    if src.suffix.lower() in (".mp4", ".mkv", ".mov"):
        png = src.with_suffix(".frame.png")
        sh("ffmpeg", "-y", "-loglevel", "error", "-i", str(src), "-frames:v", "1", "-q:v", "2", str(png))
        src = png
    im = Image.open(src).convert("RGB")
    hexof = lambda c: "#{:02X}{:02X}{:02X}".format(*c)
    counts = collections.Counter(im.getdata())
    total = im.size[0] * im.size[1]
    want_bg = tuple(int(BG[i:i + 2], 16) for i in (1, 3, 5))
    near = lambda a, b: all(abs(x - y) <= 6 for x, y in zip(a, b, strict=False))
    bg = sum(n for c, n in counts.items() if near(c, want_bg))
    nonbg = total - bg
    print(f"size {im.size[0]}x{im.size[1]}  colours {len(counts)}")
    print(f"background {hexof(want_bg)}: {100 * bg / total:.1f}%   ink: {100 * nonbg / total:.1f}%")
    for c, n in counts.most_common(6):
        print(f"  {hexof(c)}  {100 * n / total:5.2f}%")
    ok = im.size == (W, H) and bg / total > 0.5 and nonbg > 2000
    print("FRAME OK" if ok else "FRAME CHECK FAILED")
    return 0 if ok else 1


def still(name: str) -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / f"{name}.png"
    sh("ffmpeg", "-y", "-loglevel", "error", "-f", "x11grab", "-video_size", f"{W}x{H}", "-i", f"{DISPLAY}.0+0,0",
       "-frames:v", "1", str(target), env=xenv())
    print(target)
    return 0


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "up":
        return up()
    if cmd == "down":
        return down()
    if cmd == "shot" and len(rest) == 2:
        return shot(rest[0], rest[1])
    if cmd == "signature" and rest:
        return signature(rest[0], *rest[1:2])
    if cmd == "check" and rest:
        return check(rest[0])
    if cmd == "still" and rest:
        return still(rest[0])
    if cmd == "run" and len(rest) == 2:
        up()
        return run(rest[0], rest[1])
    print(__doc__)
    return 2


if __name__ == "__main__":
    if not shutil.which("tmux"):
        raise SystemExit("tmux is needed (station-setup.sh)")
    sys.exit(main(sys.argv[1:]))

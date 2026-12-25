#!/usr/bin/env python3
"""desk.py - an analyst's desktop in the lab, filmed while it is used (lab only).

The film of a person at his computer: a real XFCE desktop on an X display of the recording station,
with a visible mouse that travels between real windows: terminals whose shells run the commands,
the attacker's console on lab-kali, the file server's own Windows desktop over Remote Desktop, and a
browser on the lab SIEM's web interface and RASD's pages. ffmpeg records the display as it happens.
Nothing on the desktop is drawn or composed; the captions of the film are added afterwards in a band
of their own below the desktop, so they never cover it.

  desk.py up                 the display, the desktop, the terminals and the browser
  desk.py play SCRIPT.json   perform a script of steps on the desktop while recording it
  desk.py probe [TEXT]       the visible controls of the browser's page, with their place on screen
  desk.py shot PATH          one still of the desktop (a check)
  desk.py down

A script is a list of steps, each a dict with one verb ("do"):
  cue        the caption for the band from now on: label, text, status
  mouse      move to x, y (or to a window's title bar with win), optionally click
  focus      click into a window found by its title (regular expression)
  run        type a command in a terminal session (analyst, kali) and wait for its prompt
  type       type text into whatever has the keyboard, key by key
  key        press keys (xdotool names), e.g. ctrl+l, Return, super+r
  click      click a browser element by CSS selector or by its visible text
  url        go to an address in the browser through its address bar
  wait_page  wait until the browser's page holds a text or a selector
  scroll     the mouse wheel at the pointer, n clicks up or down
  wait       pause, s seconds
  wait_file  wait for a file on the station to appear (a run arriving from a headless host)
  sh         start a program on the station the way its launcher would (a window opening)
  js         run an expression in the browser's page (to give the keyboard to a box the mouse clicked)
  secret     type a value read on the station (env file or container env) without recording it
  expect     wait until the SIEM holds what the step before it caused ({t0} = this recording's start);
             without it the chapter fails instead of going on, and the check is cut from the film
  rdp_shell  an elevated PowerShell on the file server that is proven to take what is typed: win names the
             Remote Desktop window; "sensor": false proves it by a file sent to the station's inbox and
             leaves the server's sensor and forwarder as they are (they are on otherwise, and turned on);
             "fresh": true opens a new one, for a server where none is open
  prep       a command on the station that sets the scene and is not part of the story
  one_tab    close every tab of the browser but the one it shows (left there by earlier runs)
  side       whose desk it is from now on, atk or def: the other side's windows are put away, its own are brought
             back, and the desk takes that side's background (cut from the film)
Every step lands in <name>.timeline.json with its video time; cues become the film's captions.
"""
from __future__ import annotations

import base64
import json
import math
import os
import random
import re
import shutil
import ssl
import subprocess
import sys
import time
import http.client
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DISPLAY = os.environ.get("DESK_DISPLAY", ":3")
W, H = 1920, int(os.environ.get("DESK_HEIGHT", "944"))
FPS = int(os.environ.get("DESK_FPS", "30"))
OUT = Path(os.environ.get("DESK_OUT", "/var/lib/rasd-demo/desk"))
HOME = Path.home()
SOCK = "desk"
SPLUNK_WEB = os.environ.get("DESK_SPLUNK", "http://127.0.0.1:8001")
KALI = os.environ.get("DESK_KALI", "kali@192.168.56.128")
STATE = HOME / ".desk-state.json"
SHELL_SIZE = os.environ.get("DESK_SHELL", "cols=150 lines=34")
# whose window is whose, in the order they are brought back; a window named by neither side is left as it is
SIDES = {"atk": ("kali - attacker", "FreeRDP"), "def": ("Google Chrome", "analyst@soc", "SOC console")}


def wall(side: str = "def") -> Path:
    return HOME / f".desk-wall-{side}.png"

BG, INK, STEEL, TEAL = "#0A0C10", "#E6EAF0", "#4C9AFF", "#39C5CF"

TMUX_CONF = """\
set -g status off
set -g escape-time 0
set -g default-terminal "screen-256color"
set -g history-limit 200000
set -g allow-rename on
setw -g automatic-rename off
set -g set-titles off
set -g mouse off
"""

BASHRC = r"""
[ -f ~/.bashrc ] && . ~/.bashrc
export PS1='\[\e[38;5;75m\]\u@\h\[\e[0m\]:\[\e[38;5;80m\]\w\[\e[0m\]\$ '
__desk_n=0
__desk_ready() { __desk_n=$((__desk_n+1)); printf '\033]2;READY:%s\033\\' "$__desk_n"; }
PROMPT_COMMAND=__desk_ready
"""

TERMINALRC = f"""[Configuration]
FontName=DejaVu Sans Mono 13
ColorForeground=#D6DCE4
ColorBackground={BG}
ColorCursor={STEEL}
ColorPalette=#0A0C10;#FF5C5C;#3DDC97;#7FB7C9;#4C9AFF;#B392F0;#39C5CF;#C9D1D9;#4A5361;#FF7A7A;#5FF2B0;#A9D8E4;#7AB8FF;#CBB2FF;#6EE7F0;#F0F3F6
MiscMenubarDefault=FALSE
MiscToolbarDefault=FALSE
ScrollingBar=TERMINAL_SCROLLBAR_NONE
MiscConfirmClose=FALSE
MiscCursorBlinks=TRUE
TitleMode=TERMINAL_TITLE_HIDE
MiscShowUnsafePasteDialog=FALSE
"""


def env() -> dict:
    e = dict(os.environ)
    e["DISPLAY"] = DISPLAY
    st = load_state()
    if st.get("dbus"):
        e["DBUS_SESSION_BUS_ADDRESS"] = st["dbus"]
    return e


def sh(*cmd: str, check: bool = True) -> str:
    p = subprocess.run(list(cmd), capture_output=True, text=True, env=env())
    if check and p.returncode:
        raise SystemExit(f"failed: {' '.join(cmd)}\n{p.stderr[-800:]}")
    return p.stdout


def bg(*cmd: str, log: str = "/dev/null") -> int:
    with open(log, "ab") as f:
        return subprocess.Popen(list(cmd), stdout=f, stderr=f, env=env(), start_new_session=True).pid


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def save_state(st: dict) -> None:
    STATE.write_text(json.dumps(st, indent=1))


def tmux(*args: str, check: bool = True) -> str:
    return sh("tmux", "-L", SOCK, "-f", str(HOME / ".desk-tmux.conf"), *args, check=check)


# --------------------------------------------------------------------------- #
# the desktop
# --------------------------------------------------------------------------- #
def window_theme() -> None:
    """The window manager's stock frames, in the desktop's own charcoal instead of its near white."""
    src, dst = Path("/usr/share/themes/Default/xfwm4"), HOME / ".themes/RASD/xfwm4"
    if not src.is_dir():
        return
    shutil.copytree(src, dst, dirs_exist_ok=True)
    colours = {"color_1": "#1B2029", "hilight_1": "#2A3140", "shadow_1": "#0C0F15", "mid_1": "#1B2029",
               "color_2": "#1B2029", "hilight_2": "#2A3140", "shadow_2": "#0C0F15", "mid_2": "#1B2029",
               "border_color": "#0C0F15", "text_color": "#C9D1DC"}
    rc = (src / "themerc").read_text(encoding="utf-8").rstrip()
    keep = [ln for ln in rc.splitlines() if ln.split("=")[0].split("_", 1)[-1] not in colours]
    keep += [f"{state}_{k}={v}" for state in ("active", "inactive") for k, v in colours.items()]
    (dst / "themerc").write_text("\n".join(keep) + "\n", encoding="utf-8")


def xfconf_seed() -> None:
    base = HOME / ".config/xfce4/xfconf/xfce-perchannel-xml"
    base.mkdir(parents=True, exist_ok=True)
    panel = Path("/etc/xdg/xfce4/panel/default.xml")
    if panel.exists() and not (base / "xfce4-panel.xml").exists():
        (base / "xfce4-panel.xml").write_text(panel.read_text())
    (base / "xsettings.xml").write_text("""<?xml version="1.0" encoding="UTF-8"?>
<channel name="xsettings" version="1.0">
  <property name="Net" type="empty">
    <property name="ThemeName" type="string" value="Adwaita-dark"/>
    <property name="IconThemeName" type="string" value="Adwaita"/>
  </property>
  <property name="Gtk" type="empty">
    <property name="FontName" type="string" value="DejaVu Sans 11"/>
    <property name="MonospaceFontName" type="string" value="DejaVu Sans Mono 13"/>
  </property>
  <property name="Xft" type="empty">
    <property name="Antialias" type="int" value="1"/>
    <property name="HintStyle" type="string" value="hintslight"/>
    <property name="RGBA" type="string" value="rgb"/>
  </property>
</channel>
""")
    (base / "xfwm4.xml").write_text("""<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfwm4" version="1.0">
  <property name="general" type="empty">
    <property name="theme" type="string" value="RASD"/>
    <property name="title_font" type="string" value="DejaVu Sans Bold 10"/>
    <property name="use_compositing" type="bool" value="false"/>
    <property name="workspace_count" type="int" value="1"/>
  </property>
</channel>
""")
    term = HOME / ".config/xfce4/terminal"
    term.mkdir(parents=True, exist_ok=True)
    (term / "terminalrc").write_text(TERMINALRC)
    (HOME / ".desk-tmux.conf").write_text(TMUX_CONF)
    (HOME / ".desk-bashrc").write_text(BASHRC)


def wallpaper() -> None:
    """The background of each desk: the same dark, with the mark and the name of the side that sits at it."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from brand import side_mark
    for side, name in (("def", "CORVANE FINANCIAL · SOC"), ("atk", "ATTACK SIMULATION")):
        svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}">
  <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#0C0F15"/><stop offset="1" stop-color="#06080B"/></linearGradient></defs>
  <rect width="{W}" height="{H}" fill="url(#g)"/>
  <g opacity="0.28">{side_mark(side, W - 380, H - 62, 26)}</g>
  <text x="{W - 334}" y="{H - 56}" font-family="Inter, DejaVu Sans" font-weight="600" font-size="15" letter-spacing="4"
        fill="#3A4356">{name}</text>
</svg>"""
        src = HOME / f".desk-wall-{side}.svg"
        src.write_text(svg)
        sh("rsvg-convert", "-o", str(wall(side)), str(src))


def set_wall(side: str) -> None:
    for prop in sh("xfconf-query", "-c", "xfce4-desktop", "-l", check=False).split():
        if prop.endswith("/last-image"):
            sh("xfconf-query", "-c", "xfce4-desktop", "-p", prop, "-s", str(wall(side)), check=False)


def take_side(side: str) -> None:
    """One side's desk: the other side's windows out of sight, its own back, its own background behind them."""
    listed = [ln.split(None, 3) for ln in sh("wmctrl", "-l", check=False).splitlines()]
    named = [(parts[0], parts[3]) for parts in listed if len(parts) == 4]
    other = "def" if side == "atk" else "atk"
    for wid, title in named:
        if any(w in title for w in SIDES[other]):
            sh("xdotool", "windowminimize", wid, check=False)
    set_wall(side)
    for own in SIDES[side]:
        for wid, title in named:
            if own in title:
                sh("wmctrl", "-i", "-a", wid, check=False)
                time.sleep(0.4)
    time.sleep(0.8)


def launchers() -> None:
    d = HOME / "Desktop"
    d.mkdir(exist_ok=True)
    for old in d.glob("*.desktop"):
        old.unlink()
    items = {
        "splunk": ("Splunk (lab SIEM)", f"google-chrome {SPLUNK_WEB}", "web-browser"),
        "terminal": ("Terminal", "xfce4-terminal", "utilities-terminal"),
        "rasd": ("RASD", f"xdg-open {HOME}/case", "folder"),
    }
    for name, (title, cmd, icon) in items.items():
        f = d / f"{name}.desktop"
        f.write_text(f"[Desktop Entry]\nType=Application\nName={title}\nExec={cmd}\nIcon={icon}\nTerminal=false\n")
        f.chmod(0o755)


def display_up(st: dict) -> None:
    if st.get("xvfb") and Path(f"/proc/{st['xvfb']}").exists():
        return
    st["xvfb"] = subprocess.Popen(["Xvfb", DISPLAY, "-screen", "0", f"{W}x{H}x24", "-nolisten", "tcp", "-ac"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  start_new_session=True).pid
    time.sleep(1.5)
    out = subprocess.run(["dbus-launch", "--sh-syntax"], capture_output=True, text=True,
                         env={**os.environ, "DISPLAY": DISPLAY}).stdout
    m = re.search(r"DBUS_SESSION_BUS_ADDRESS='([^']+)'", out)
    st["dbus"] = m.group(1) if m else ""
    save_state(st)


def desktop_up(st: dict) -> None:
    if st.get("xfwm4") and Path(f"/proc/{st['xfwm4']}").exists():
        return
    st["xfconfd"] = bg("/usr/lib/x86_64-linux-gnu/xfce4/xfconf/xfconfd")
    time.sleep(0.8)
    st["xfsettingsd"] = bg("xfsettingsd", "--replace")
    st["xfwm4"] = bg("xfwm4", "--replace")
    time.sleep(1.5)
    st["xfdesktop"] = bg("xfdesktop")
    time.sleep(3)
    for prop in sh("xfconf-query", "-c", "xfce4-desktop", "-l", check=False).split():
        if prop.endswith("/image-style"):
            sh("xfconf-query", "-c", "xfce4-desktop", "-p", prop, "-s", "5", check=False)
    for mon in ("screen", "0", "default"):
        p = f"/backdrop/screen0/monitor{mon}/workspace0/last-image"
        sh("xfconf-query", "-c", "xfce4-desktop", "-p", p, "-n", "-t", "string", "-s", str(wall()), check=False)
    sh("xfdesktop", "--reload", check=False)
    save_state(st)


def sessions_up() -> None:
    have = tmux("list-sessions", "-F", "#{session_name}", check=False).split()
    case = HOME / "case"
    case.mkdir(exist_ok=True)
    if "analyst" not in have:
        tmux("new-session", "-d", "-s", "analyst", "-c", str(case), "-x", "150", "-y", "40",
             "bash", "--rcfile", str(HOME / ".desk-bashrc"), "-i")
    if "kali" not in have:
        tmux("new-session", "-d", "-s", "kali", "-x", "130", "-y", "36",
             "ssh", "-tt", "-Y", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10",
             "-o", "ServerAliveInterval=30", "-o", "ForwardX11Timeout=596h", KALI,
             "bash --rcfile ~/.demo-bashrc -i")
    for s in ("analyst", "kali"):
        wait_ready(s, -1, 40)


def terminal(title: str, session: str, geom: str) -> int:
    return bg("xfce4-terminal", "--disable-server", f"--title={title}", f"--geometry={geom}",
              "-x", "tmux", "-L", SOCK, "-f", str(HOME / ".desk-tmux.conf"), "attach", "-t", session)


def up() -> int:
    st = load_state()
    window_theme()
    xfconf_seed()
    wallpaper()
    launchers()
    display_up(st)
    desktop_up(st)
    sh("xfconf-query", "-c", "xfce4-desktop", "-p", "/desktop-icons/style", "-n", "-t", "int", "-s", "0", check=False)
    set_wall("def")
    sessions_up()
    save_state(st)
    print(json.dumps({k: v for k, v in st.items() if k != "dbus"}))
    return 0


def down() -> int:
    st = load_state()
    tmux("kill-server", check=False)
    for k in ("chrome", "panel", "xfdesktop", "xfwm4", "xfsettingsd", "xfconfd", "xvfb"):
        if st.get(k):
            subprocess.run(["kill", str(st[k])], capture_output=True)
    subprocess.run(["pkill", "-f", "user-data-dir=" + str(HOME / ".desk-chrome")], capture_output=True)
    subprocess.run(["pkill", "-f", f"Xvfb {DISPLAY}"], capture_output=True)
    STATE.unlink(missing_ok=True)
    return 0


def chrome(url: str = "about:blank") -> int:
    prof = HOME / ".desk-chrome"
    return bg("google-chrome", f"--user-data-dir={prof}", "--no-first-run", "--no-default-browser-check",
              "--remote-debugging-port=9222", "--remote-allow-origins=*", "--disable-gpu", "--force-dark-mode",
              "--disable-features=Translate,ChromeWhatsNewUI", "--password-store=basic",
              "--disable-session-crashed-bubble", "--hide-crash-restore-bubble", "--start-maximized",
              f"--window-size={W},{H}", "--window-position=0,0", url, log=str(HOME / ".desk-chrome.log"))


# --------------------------------------------------------------------------- #
# the hands: mouse and keyboard
# --------------------------------------------------------------------------- #
RND = random.Random(1219)


def pointer() -> tuple[int, int]:
    out = sh("xdotool", "getmouselocation", "--shell")
    v = dict(line.split("=", 1) for line in out.split() if "=" in line)
    return int(v["X"]), int(v["Y"])


def move(x: float, y: float, speed: float = 1.0) -> None:
    x0, y0 = pointer()
    dist = math.hypot(x - x0, y - y0)
    if dist < 2:
        return
    dur = min(1.1, 0.25 + dist / 1900) / speed
    n = max(8, int(dur * 60))
    cx = (x0 + x) / 2 + RND.uniform(-0.12, 0.12) * dist
    cy = (y0 + y) / 2 + RND.uniform(-0.12, 0.12) * dist
    for i in range(1, n + 1):
        t = i / n
        e = t * t * (3 - 2 * t)
        bx = (1 - e) ** 2 * x0 + 2 * (1 - e) * e * cx + e * e * x
        by = (1 - e) ** 2 * y0 + 2 * (1 - e) * e * cy + e * e * y
        subprocess.run(["xdotool", "mousemove", str(int(bx)), str(int(by))], env=env())
        time.sleep(dur / n)


def click(button: int = 1, double: bool = False) -> None:
    time.sleep(RND.uniform(0.08, 0.18))
    sh("xdotool", "click", *(["--repeat", "2", "--delay", "120"] if double else []), str(button))
    time.sleep(RND.uniform(0.12, 0.25))


def keys(spec: str) -> None:
    for k in spec.split():
        sh("xdotool", "key", "--clearmodifiers", k)
        time.sleep(RND.uniform(0.09, 0.2))


def type_text(text: str, speed: float = 1.0) -> None:
    for i, ch in enumerate(text):
        if ch == "\n":
            sh("xdotool", "key", "Return")
        else:
            sh("xdotool", "type", "--delay", "0", "--", ch)
        d = RND.uniform(0.035, 0.09)
        if ch == " " and RND.random() < 0.22:
            d += RND.uniform(0.1, 0.3)
        if ch in "|;&=" and i + 1 < len(text):
            d += 0.1
        time.sleep(d / speed)


def window(pattern: str) -> dict | None:
    ids = sh("xdotool", "search", "--onlyvisible", "--name", pattern, check=False).split()
    if not ids:
        return None
    wid = ids[-1]
    out = sh("xdotool", "getwindowgeometry", "--shell", wid)
    v = dict(line.split("=", 1) for line in out.split() if "=" in line)
    return {"id": wid, "x": int(v["X"]), "y": int(v["Y"]), "w": int(v["WIDTH"]), "h": int(v["HEIGHT"])}


def focus(pattern: str, where: str = "title", timeout: float = 20) -> dict:
    end = time.time() + timeout
    win = None
    while time.time() < end and not win:
        win = window(pattern)
        if not win:
            time.sleep(0.4)
    if not win:
        raise SystemExit(f"no window titled like {pattern!r}")
    active = sh("xdotool", "getactivewindow", check=False).strip()
    if active != win["id"]:
        sh("xdotool", "windowactivate", "--sync", win["id"], check=False)
        time.sleep(0.35)
    if where == "title":
        tx, ty = win["x"] + win["w"] * RND.uniform(0.35, 0.6), max(4, win["y"] - 12)
    else:
        tx, ty = win["x"] + win["w"] * RND.uniform(0.4, 0.6), win["y"] + win["h"] * RND.uniform(0.45, 0.6)
    move(tx, ty)
    click()
    sh("xdotool", "windowactivate", "--sync", win["id"], check=False)
    time.sleep(0.6)
    return win


# --------------------------------------------------------------------------- #
# terminals: knowing when a command is done
# --------------------------------------------------------------------------- #
def ready_count(session: str) -> int:
    t = tmux("display-message", "-p", "-t", session, "#{pane_title}", check=False).strip()
    m = re.fullmatch(r"READY:(\d+)", t)
    return int(m.group(1)) if m else -1


def wait_ready(session: str, after: int, timeout: float) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if ready_count(session) > after:
            return True
        time.sleep(0.2)
    return False


def capture(session: str) -> str:
    return tmux("capture-pane", "-p", "-J", "-t", session, check=False)


# --------------------------------------------------------------------------- #
# the browser, read through its debugging port; the clicks are the mouse's
# --------------------------------------------------------------------------- #
class Page:
    def __init__(self) -> None:
        import websocket
        conn = http.client.HTTPConnection("127.0.0.1", 9222, timeout=5)
        conn.request("GET", "/json")
        tabs = [t for t in json.loads(conn.getresponse().read()) if t.get("type") == "page"]
        self.n = 0
        self.ws: Any = None
        for t in tabs:
            ws = websocket.create_connection(t["webSocketDebuggerUrl"], timeout=30)
            self.ws = ws
            if self.js("document.visibilityState === 'visible'"):
                return
            ws.close()
        self.ws = websocket.create_connection(tabs[0]["webSocketDebuggerUrl"], timeout=30)

        for _t in tabs:
            try:
                _w = websocket.create_connection(_t["webSocketDebuggerUrl"], timeout=10)
                _w.send(json.dumps({"id": 900, "method": "Emulation.setEmulatedMedia", "params": {"features": [{"name": "prefers-color-scheme", "value": "dark"}]}}))
                _w.recv()
                _w.close()
            except (OSError, websocket.WebSocketException) as e:
                print(f"  a tab kept its own colour scheme: {e}", file=sys.stderr)

    def js(self, expr: str):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": "Runtime.evaluate",
                                 "params": {"expression": expr, "returnByValue": True, "awaitPromise": True}}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.n:
                res = msg.get("result", {}).get("result", {})
                return res.get("value")


def page() -> Page:
    return Page()


def one_tab() -> int:
    """Close the browser's other tabs; the one on screen stays. Returns how many were closed."""
    shown = page().js("location.href")
    conn = http.client.HTTPConnection("127.0.0.1", 9222, timeout=5)
    conn.request("GET", "/json")
    tabs = [t for t in json.loads(conn.getresponse().read()) if t.get("type") == "page"]
    keep = next((t["id"] for t in tabs if t.get("url") == shown), tabs[0]["id"])
    others = [t["id"] for t in tabs if t["id"] != keep]
    for ident in others:
        c = http.client.HTTPConnection("127.0.0.1", 9222, timeout=5)
        c.request("GET", f"/json/close/{ident}")
        c.getresponse().read()
    return len(others)


FIND_JS = r"""
(function(sel, text, nth){
  const vis = e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
    return r.width > 2 && r.height > 2 && s.visibility !== 'hidden' && s.display !== 'none' && r.bottom > 0 && r.top < innerHeight; };
  let els = [];
  if (sel) els = Array.from(document.querySelectorAll(sel)).filter(vis);
  else els = Array.from(document.querySelectorAll('a,button,input,textarea,select,label,span,div,li,td,th,h1,h2,h3'))
      .filter(e => vis(e) && (e.innerText || e.value || '').trim() === text);
  if (text && sel) els = els.filter(e => (e.innerText || e.value || '').includes(text));
  const e = els[nth || 0]; if (!e) return null;
  e.scrollIntoView({block: 'nearest'});
  const r = e.getBoundingClientRect();
  return {x: r.x + r.width / 2, y: r.y + r.height / 2, w: r.width, h: r.height};
})(%s, %s, %d)
"""


OFFSET: dict[str, int] = {}


def zoom(p: Page) -> float:
    """How many screen pixels one pixel of the page takes: 1, or the browser's zoom."""
    return float(p.js("window.devicePixelRatio") or 1)


def calibrate(p: Page) -> tuple[int, int]:
    """Where the page's viewport sits on the screen, measured: the pointer is put on a known spot of
    the screen and the page is asked where the mouse event landed."""
    if OFFSET:
        return OFFSET["x"], OFFSET["y"]
    p.js("window.__deskm = null; window.addEventListener('mousemove', e => { window.__deskm = [e.clientX, e.clientY]; }, true); 1")
    win = window("Google Chrome")
    sx = (win["x"] + win["w"] // 2) if win else W // 2
    sy = (win["y"] + win["h"] // 2) if win else H // 2
    for dx in (0, 3, 0):
        subprocess.run(["xdotool", "mousemove", str(sx + dx), str(sy)], env=env())
        time.sleep(0.25)
    got = p.js("window.__deskm")
    if got:
        z = zoom(p)
        OFFSET.update(x=sx - int(got[0] * z), y=sy - int(got[1] * z))
    else:
        r = p.js("[window.screenX + (window.outerWidth - window.innerWidth) / 2, window.screenY + window.outerHeight - window.innerHeight]")
        OFFSET.update(x=int(r[0]), y=int(r[1]))
    return OFFSET["x"], OFFSET["y"]


def element(p: Page, sel: str | None, text: str | None, nth: int = 0, timeout: float = 30) -> tuple[int, int]:
    end = time.time() + timeout
    while time.time() < end:
        r = p.js(FIND_JS % (json.dumps(sel), json.dumps(text), nth))
        if r:
            ox, oy = calibrate(p)
            jx = RND.uniform(-0.2, 0.2) * min(r["w"], 160)
            jy = RND.uniform(-0.15, 0.15) * min(r["h"], 30)
            z = zoom(p)
            return int(ox + (r["x"] + jx) * z), int(oy + (r["y"] + jy) * z)
        time.sleep(0.5)
    raise SystemExit(f"no element {sel or ''} {text or ''} on the page")


PROBE_JS = r"""
Array.from(document.querySelectorAll('a,button,input,textarea,select,[role=button],[role=menuitem],[role=tab]'))
 .filter(e => { const r = e.getBoundingClientRect(); return r.width > 2 && r.height > 2 && r.top < innerHeight && r.bottom > 0; })
 .map(e => { const r = e.getBoundingClientRect();
   return [e.tagName.toLowerCase(), (e.id ? '#' + e.id : ''), (e.getAttribute('name') || ''), (e.getAttribute('data-test') || ''),
           (e.innerText || e.value || e.getAttribute('aria-label') || e.placeholder || '').trim().slice(0, 40),
           Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)].join(' | '); })
 .filter(s => !%s || s.toLowerCase().includes(%s.toLowerCase())).slice(0, 80).join('\n')
"""


def probe(text: str = "") -> int:
    p = page()
    print(p.js("location.href + ' | ' + document.title"))
    print(p.js(PROBE_JS % (json.dumps(text), json.dumps(text))))
    return 0


# --------------------------------------------------------------------------- #
# playing a script while recording
# --------------------------------------------------------------------------- #
def utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def secret_value(spec: str) -> str:
    kind, _, name = spec.partition(":")
    if kind == "splunk":
        c = subprocess.run(["docker", "ps", "--filter", "name=splunk", "--format", "{{.Names}}"],
                           capture_output=True, text=True).stdout.split()[0]
        return subprocess.run(["docker", "exec", c, "printenv", "SPLUNK_PASSWORD"],
                              capture_output=True, text=True).stdout.strip()
    if kind == "file":
        path, _, key = name.partition("#")
        for line in Path(path).read_text().splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1]
    raise SystemExit(f"no secret {kind}")


def splunk_rows(spl: str) -> list[dict]:
    """The rows one search returns now, read through the lab SIEM's REST port."""
    c = subprocess.run(["docker", "ps", "--filter", "name=splunk", "--format", "{{.Names}}"],
                       capture_output=True, text=True).stdout.split()[0]
    ip = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", c],
                        capture_output=True, text=True).stdout.strip()
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    body = urllib.parse.urlencode({"search": spl if spl.lstrip().startswith("|") else f"search {spl}",
                                   "output_mode": "json", "earliest_time": "-60m", "latest_time": "now"}).encode()
    auth = base64.b64encode(f"admin:{secret_value('splunk:')}".encode()).decode()
    req = urllib.request.Request(f"https://{ip}:8089/services/search/jobs/export", body, {"Authorization": f"Basic {auth}"})
    with urllib.request.urlopen(req, timeout=60, context=ctx) as r:  # noqa: S310
        docs = [json.loads(x) for x in r.read().decode("utf-8", "replace").splitlines() if x.strip()]
    return [d["result"] for d in docs if d.get("result") and not d.get("preview")]


def expect(spl: str, since: float, timeout: float, least: int = 1) -> int:
    """Wait until the SIEM itself holds what the step was meant to cause; {t0} is the time to count from."""
    end = time.time() + timeout
    n = 0
    while time.time() < end:
        try:
            n = len(splunk_rows(spl.replace("{t0}", f"{since:.0f}")))
        except (OSError, ValueError):
            n = 0
        if n >= least:
            return n
        time.sleep(3)
    raise SystemExit(f"the SIEM never showed it: {spl[:120]}")


INBOX = Path(os.environ.get("DESK_INBOX", "/var/lib/rasd-demo/inbox"))
INBOX_URL = os.environ.get("DESK_INBOX_URL", "http://192.168.57.5:8765")


def shell_answers(timeout: float = 60, win: str = "FreeRDP", sensor: bool = True) -> bool:
    mark = f"rasd-shell-{int(time.time())}"
    focus(win, "title")
    keys("Escape")
    if not sensor:                                  # the server is dark in the story: nothing here may light it
        type_text(f"cmd /c echo {mark} > $env:TEMP\\m.txt; curl.exe -s -o NUL -T $env:TEMP\\m.txt {INBOX_URL}/{mark}.zip; cls", 2.0)
        keys("Return")
        end = time.time() + timeout
        while time.time() < end and not (INBOX / f"{mark}.zip").exists():
            time.sleep(1)
        return (INBOX / f"{mark}.zip").exists()
    type_text("wevtutil sl Microsoft-Windows-Sysmon/Operational /e:true; Start-Service SplunkForwarder; "
              f"cmd /c echo {mark}; cls", 2.0)
    keys("Return")
    try:
        expect(f'index=sysmon host=FS01 EventCode=1 "{mark}"', time.time(), timeout)
        return True
    except SystemExit:
        return False


def rdp_shell(tries: int = 4, win: str = "FreeRDP", sensor: bool = True, fresh: bool = False) -> None:
    """An elevated PowerShell on the file server that is known to take what is typed: its own
    process record has to reach the SIEM before the chapter goes on (or, with the sensor off in
    the story, a file it sends has to reach the station). A fresh one is opened without asking
    whether one is there: what is typed at a bare desktop can open whatever it selects."""
    if not fresh and shell_answers(40, win, sensor):
        return
    for _ in range(tries):
        focus(win, "title")
        keys("Escape")
        keys("super+r")
        time.sleep(3)
        type_text("powershell", 1.4)
        keys("ctrl+shift+Return")
        time.sleep(10)
        type_text(f"mode con {SHELL_SIZE}; cls", 1.6)
        keys("Return")
        time.sleep(1.5)
        if shell_answers(60, win, sensor):
            return
    raise SystemExit("no PowerShell on the file server takes what is typed")


FAULT = re.compile(r"No module named|No such file|Traceback \(most|BrokenPipe|command not found|Permission denied"
                   r"|No route to host|unrecognized arguments|^usage: ", re.M)


def play(script_path: str, name: str | None = None) -> int:
    script = json.loads(Path(script_path).read_text())
    name = name or script.get("name") or Path(script_path).stem
    OUT.mkdir(parents=True, exist_ok=True)
    mp4, part = OUT / f"{name}.mp4", OUT / f"{name}.part.mp4"
    rec = subprocess.Popen(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "x11grab", "-framerate", str(FPS), "-video_size", f"{W}x{H}",
         "-draw_mouse", "1", "-thread_queue_size", "1024", "-i", f"{DISPLAY}.0+0,0",
         "-c:v", "libx264", "-preset", "veryfast", "-crf", "16", "-pix_fmt", "yuv420p", "-g", str(2 * FPS),
         "-movflags", "+faststart", str(part)], stdin=subprocess.PIPE, env=env())
    t0 = time.time()
    tl: list[dict] = [{"event": "start", "utc": utc(), "t": 0.0, "fps": FPS, "size": [W, H]}]
    transcript: list[str] = []
    p: Page | None = None
    ok = True
    time.sleep(float(script.get("lead", 1.5)))
    try:
        for i, st in enumerate(script["steps"]):
            try:
                p = step(st, i, t0, tl, transcript, p)
            except SystemExit as e:
                if not st.get("optional"):
                    ok = False
                    tl.append({"event": "failed", "step": i, "why": str(e)[:200], "t": round(time.time() - t0, 2)})
                    print(json.dumps(tl[-1]), flush=True)
                    break
                p = None
    finally:
        tl.append({"event": "end", "utc": utc(), "t": round(time.time() - t0, 2)})
        try:
            rec.communicate(b"q", timeout=60)
        except subprocess.TimeoutExpired:
            rec.kill()
        if part.exists():
            part.replace(mp4)
        (OUT / f"{name}.timeline.json").write_text(json.dumps(tl, indent=1) + "\n")
        (OUT / f"{name}.transcript.txt").write_text("\n".join(transcript) + "\n")
    ok = ok and all(e.get("ok", True) for e in tl)
    return 0 if ok else 1


def step(st: dict, i: int, t0: float, tl: list, transcript: list, p: Page | None) -> Page | None:
    do = st["do"]
    ev = {"event": do, "step": i, "utc": utc(), "t": round(time.time() - t0, 2)}
    if st.get("cut"):
        ev["cut"] = True
    if do == "cue":
        ev.update({k: st[k] for k in ("label", "text", "status", "side") if k in st})
    elif do == "mouse":
        if st.get("win"):
            w = window(st["win"])
            if w:
                move(w["x"] + w["w"] * st.get("fx", 0.5), w["y"] + w["h"] * st.get("fy", 0.5))
        else:
            move(st["x"], st["y"])
        if st.get("click"):
            click(double=st.get("double", False), button=st.get("button", 1))
    elif do == "focus":
        focus(st["win"], st.get("where", "title"), st.get("timeout", 20))
    elif do == "run":
        s = st["session"]
        if st.get("win"):
            focus(st["win"], "body")
        n = ready_count(s)
        type_text(st["cmd"], st.get("speed", 1.0))
        time.sleep(RND.uniform(0.35, 0.7))
        keys("Return")
        ev["cmd"] = st["cmd"]
        ev["enter"] = round(time.time() - t0, 2)
        done = wait_ready(s, n, st.get("timeout", 900))
        ev["done"] = round(time.time() - t0, 2)
        ev["ok"] = done
        seen = capture(s)
        transcript.append(f"===== {s} · {utc()}\n$ {st['cmd']}\n{seen}")
        at = seen.rfind("$ " + st["cmd"])
        out = seen[at + 2 + len(st["cmd"]):] if at >= 0 else seen
        if not done:
            raise SystemExit("the command did not end in time")
        fault = FAULT.search(out)
        if fault:
            raise SystemExit(f"the command failed on screen: {fault.group(0)}")
        if st.get("must") and not re.search(st["must"], out):
            raise SystemExit(f"the command did not print {st['must']!r}")
        time.sleep(st.get("hold", 2.0))
    elif do == "type":
        type_text(st["text"], st.get("speed", 1.0))
    elif do == "secret":
        for ch in secret_value(st["from"]):
            subprocess.run(["xdotool", "type", "--delay", "0", "--", ch], env=env())
            time.sleep(RND.uniform(0.03, 0.07))
    elif do == "key":
        keys(st["keys"])
    elif do == "js":
        p = p or page()
        ev["value"] = str(p.js(st["expr"]))[:200]
    elif do in ("click", "url", "wait_page"):
        p = p or page()
        if do == "click":
            x, y = element(p, st.get("sel"), st.get("text"), st.get("nth", 0), st.get("timeout", 30))
            move(x, y)
            click(double=st.get("double", False))
        elif do == "url":
            keys("ctrl+l")
            type_text(st["url"], 1.6)
            keys("Return")
        else:
            end = time.time() + st.get("timeout", 120)
            cond = (f"!!document.querySelector({json.dumps(st['sel'])})" if st.get("sel")
                    else f"document.body && document.body.innerText.includes({json.dumps(st['text'])})")
            last = time.time()
            while time.time() < end and not p.js(cond):
                if st.get("reload_key") and time.time() - last > st.get("every", 30):
                    keys(st["reload_key"])
                    last = time.time()
                if st.get("rerun") and time.time() - last > st.get("every", 30):
                    x, y = element(p, st["rerun"], None, timeout=10)
                    move(x, y)
                    click()
                    last = time.time()
                time.sleep(1)
            ev["found"] = bool(p.js(cond))
            if st.get("require") and not ev["found"]:
                raise SystemExit(f"the page never showed {st.get('text') or st.get('sel')!r}")
    elif do == "scroll":
        n = st.get("n", 3)
        for _ in range(abs(n)):
            sh("xdotool", "click", "5" if n > 0 else "4")
            time.sleep(RND.uniform(0.08, 0.16))
    elif do == "wait":
        time.sleep(st["s"])
    elif do == "wait_file":
        end = time.time() + st.get("timeout", 900)
        base = {f: f.stat().st_mtime for f in Path(st["dir"]).glob(st.get("glob", "*"))}
        while time.time() < end:
            now = {f: f.stat().st_mtime for f in Path(st["dir"]).glob(st.get("glob", "*"))}
            if any(f not in base or now[f] > base[f] for f in now):
                break
            time.sleep(1)
        else:
            raise SystemExit("nothing arrived in " + st["dir"])
    elif do == "expect":
        ev["cut"] = True
        ev["rows"] = expect(st["spl"], t0, st.get("timeout", 60), st.get("least", 1))
    elif do == "rdp_shell":
        ev["cut"] = True
        rdp_shell(win=st.get("win", "FreeRDP"), sensor=st.get("sensor", True), fresh=st.get("fresh", False))
    elif do == "one_tab":
        ev["cut"] = True
        ev["closed"] = one_tab()
        p = None
    elif do == "side":
        ev["cut"] = True
        ev["side"] = st["side"]
        take_side(st["side"])
    elif do == "prep":
        subprocess.run(["bash", "-lc", st["cmd"]], env=env(), capture_output=True, timeout=st.get("timeout", 120))
    elif do == "sh":
        pid = bg("bash", "-lc", st["cmd"])
        ev["pid"] = pid
        if st.get("wait_win"):
            end = time.time() + st.get("timeout", 30)
            while time.time() < end and not window(st["wait_win"]):
                time.sleep(0.4)
    if do == "click" or do == "url":
        p = None
    tl.append(ev)
    print(json.dumps(ev), flush=True)
    return p


def shot(path: str) -> int:
    sh("ffmpeg", "-y", "-loglevel", "error", "-f", "x11grab", "-video_size", f"{W}x{H}", "-draw_mouse", "1",
       "-i", f"{DISPLAY}.0+0,0", "-frames:v", "1", path)
    print(path)
    return 0


def main() -> int:
    cmd, rest = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else ("", [])
    if cmd == "up":
        return up()
    if cmd == "down":
        return down()
    if cmd == "chrome":
        st = load_state()
        st["chrome"] = chrome(*(rest[:1] or [SPLUNK_WEB]))
        save_state(st)
        return 0
    if cmd == "terminal" and len(rest) >= 3:
        terminal(rest[0], rest[1], rest[2])
        return 0
    if cmd == "play" and rest:
        return play(rest[0], rest[1] if len(rest) > 1 else None)
    if cmd == "probe":
        return probe(" ".join(rest))
    if cmd == "calibrate":
        print(calibrate(page()))
        return 0
    if cmd == "shot" and rest:
        return shot(rest[0])
    if cmd == "run" and len(rest) >= 2:
        n = ready_count(rest[0])
        tmux("send-keys", "-t", rest[0], "-l", "--", rest[1])
        tmux("send-keys", "-t", rest[0], "Enter")
        print("done" if wait_ready(rest[0], n, 900) else "timed out")
        return 0
    if cmd == "windows":
        print(sh("wmctrl", "-lG", check=False))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

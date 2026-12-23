"""qa_scan.py - read a finished film frame by frame and report anything that should not be on screen (lab only).

Samples the film every few seconds, reads each frame with Tesseract, and flags a frame whose text holds a
word that means something went wrong on camera: an error, a crash, a licence or activation popup, a command
Windows did not recognise, a Python traceback, a file not found. It is the eye the earlier films did not get:
it looks at the real pixels, not the logs. It prints only the flagged frames (time + the words it caught), and
a final count, so a clean film prints almost nothing.
"""

import re
import subprocess
import sys
from pathlib import Path

BAD = re.compile(r"(?i)\b(license|licence|activat\w+|not recognized|is not recognized|unrecognized|"
                 r"traceback|exception|cannot find|no such file|command not found|access is denied|"
                 r"not found|does not exist|failed to|syntaxerror|modulenotfound|unauthorized|"
                 r"couldn't|could not|refused|invalid|error code|0x[0-9a-f]{8})\b")
# words that are legitimately on screen in this film and must not trip the flag
OK = re.compile(r"(?i)(fired|blocked|no event|slips past|BLIND|blind|gap|quiet|silence|the sensor was|"
                r"not as expected|known gap|expected bypass)")

film = Path(sys.argv[1])
every = float(sys.argv[2]) if len(sys.argv) > 2 else 5.0
dur = float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", film],
                           capture_output=True, text=True).stdout.strip() or 0)
tmp = Path("/tmp/qa"); tmp.mkdir(exist_ok=True)
flagged = 0
t = 0.0
while t < dur:
    f = tmp / "f.png"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-ss", f"{t:.1f}", "-i", str(film),
                    "-frames:v", "1", "-vf", "crop=in_w:904:0:0", str(f)], check=False)
    txt = subprocess.run(["tesseract", str(f), "-", "--psm", "6"], capture_output=True, text=True).stdout
    hits = [m.group(0) for m in BAD.finditer(txt)]
    hits = [h for h in hits if not OK.search(" ".join(txt[max(0, txt.lower().find(h.lower()) - 40):
                                                             txt.lower().find(h.lower()) + 40].split()))]
    if hits:
        flagged += 1
        print(f"  {int(t // 60):02d}:{int(t % 60):02d}  {', '.join(sorted(set(hits)))}")
    t += every
print(f"scanned {int(dur)}s, {flagged} frame(s) flagged")

import html, os, subprocess, sys, urllib.parse, urllib.request, xml.etree.ElementTree as ET
BASE = os.environ["BASE"]; E = "/var/lib/rasd-export"; PACKS = E + "/packs"
SAS = dict(x.split("=", 1) for x in os.environ["SASES"].split())
def call(url, method="GET", data=None, headers={}):
    return urllib.request.urlopen(urllib.request.Request(url, data=data, method=method, headers=headers), timeout=1800)
n = 0
for c, s in SAS.items():
    mark = ""
    while True:
        t = ET.fromstring(call(f"{BASE}/{c}?restype=container&comp=list&marker={urllib.parse.quote(mark)}&{s}").read())
        for b in t.iter("Blob"):
            name = b.find("Name").text
            if name.startswith("export/"): continue
            p = os.path.normpath(os.path.join(E, "blobs", c, name))
            if not p.startswith(E + "/blobs/"): continue
            size = int(b.find("Properties/Content-Length").text)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if not (os.path.exists(p) and os.path.getsize(p) == size):
                with call(f"{BASE}/{c}/{urllib.parse.quote(name)}?{s}") as r, open(p, "wb") as f:
                    while chunk := r.read(1 << 20): f.write(chunk)
                assert os.path.getsize(p) == size, name
            n += 1
        mark = t.findtext("NextMarker") or ""
        if not mark: break
print("storage files", n, flush=True)
subprocess.run([sys.executable, E + "/pack.py", f"10-azure-storage={E}/blobs::storage"], check=True, stdout=subprocess.DEVNULL)
rows, total = [], 0
for f in sorted(os.listdir(PACKS)):
    p = os.path.join(PACKS, f); size = os.path.getsize(p); total += size
    with open(p, "rb") as h:
        r = call(f"{BASE}/ops/export/{f}?{SAS['ops']}", "PUT", h, {"x-ms-blob-type": "BlockBlob", "Content-Length": str(size), "x-ms-blob-content-type": "application/zip"})
    assert r.status == 201, f
    rows.append(f"{f}|{size}"); print("sent", f, flush=True)
links = "".join(f'<p><a href="{BASE}/ops/export/{a}?{html.escape(os.environ["READ"])}">{a}</a> ({int(b)/1048576:.0f} MB)</p>' for a, b in (r.split("|") for r in rows))
page = f'<!doctype html><meta name="viewport" content="width=device-width"><title>RASD files</title><body style="background:#0b0d10;color:#ddd;font:18px sans-serif;padding:16px"><style>a{{color:#4c9aff}}</style><h2>RASD files: {len(rows)} archives, {total/1073741824:.1f} GB</h2>{links}'.encode()
call(f"{BASE}/ops/export/index.html?{SAS['ops']}", "PUT", page, {"x-ms-blob-type": "BlockBlob", "x-ms-blob-content-type": "text/html; charset=utf-8"})
print("uploaded", len(rows), "archives", total, "bytes")

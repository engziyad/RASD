import fnmatch, os, re, sys, zipfile
MODE = os.environ.get('MODE', '')
OUT = "/var/lib/rasd-export/packs"; LIMIT = 350 * 1024 * 1024
SKIP = ["*.cred", "*.secret", "*.env", "id_rsa*", "id_ed25519*", "*.pem", "*.key", "*.pfx", "*.ccache", "*.keytab", "sliver*", "atomics.zip", "*.pyc"]
SKIPDIR = {".ssh", ".loot", ".sliver", ".sliver-client", "__pycache__", ".cache", ".mozilla", ".desk-chrome", ".gnupg", "node_modules"}
STORED = (".mp4", ".mkv", ".zip", ".tgz", ".gz", ".png", ".jpg", ".avif", ".webp", ".zst", ".webm")
def walk(root, label):
    if os.path.isfile(root):
        yield root, label; return
    for d, ds, fs in os.walk(root):
        ds[:] = sorted(x for x in ds if (MODE or x not in SKIPDIR) and not os.path.islink(os.path.join(d, x)))
        for f in sorted(fs):
            p = os.path.join(d, f)
            if os.path.islink(p) or not os.path.isfile(p): continue
            held = any(fnmatch.fnmatch(f.lower(), s) for s in SKIP) or bool(SKIPDIR & set(os.path.relpath(p, root).split(os.sep)))
            if MODE == "rest" and not held: continue
            if not MODE and held: skipped.append(p); continue
            yield p, os.path.join(label, os.path.relpath(p, root))
def pack(group, roots):
    n, size, z, made, count = 0, 0, None, [], 0
    for root, label in roots:
        if not os.path.exists(root): print("missing", root); continue
        for p, arc in walk(root, label):
            try: s = os.path.getsize(p)
            except OSError: continue
            if z is None or (size and size + s > LIMIT):
                if z: z.close()
                n += 1; size = 0; name = f"{group}-{n:02d}.zip"; made.append(name)
                z = zipfile.ZipFile(os.path.join(OUT, name), "w", zipfile.ZIP_DEFLATED, allowZip64=True, strict_timestamps=False)
            arc = re.sub(r'[:*?"<>|]', '_', arc)
            try: z.write(p, arc, zipfile.ZIP_STORED if p.lower().endswith(STORED) else zipfile.ZIP_DEFLATED); count += 1; size += s
            except OSError as e: failed.append(f"{p}: {e}")
    if z: z.close()
    for m in made:
        f = os.path.join(OUT, m); assert zipfile.ZipFile(f).testzip() is None, m
        print(m, os.path.getsize(f))
    print(group, "files", count, "packs", len(made), flush=True)
os.makedirs(OUT, exist_ok=True); skipped, failed = [], []
for spec in sys.argv[1:]:
    group, roots = spec.split("=", 1)
    for old in os.listdir(OUT):
        if old.startswith(group + "-") and old.endswith(".zip"): os.remove(os.path.join(OUT, old))
    pack(group, [tuple(r.split("::")) for r in roots.split(",")])
print("skipped", len(skipped)); print("\n".join(skipped[:30])); print("failed", len(failed)); print("\n".join(failed[:10]))

#!/usr/bin/env python3
"""
decoylab.py - RASD-DecoyLab: make decoys that look like the directory they sit in, prove they
cannot hurt it, and measure how fast they are touched.

`rasd deceive` keeps the inventory, the rules, the tests and the deployment scripts in step. DecoyLab
works on what the inventory cannot know by itself: what the real directory looks like.

  gen-password   a crackable decoy password, new for every deployment: a dictionary word and four
                 digits, drawn with the operating system's randomness, refused when it already
                 appears anywhere in the repository; it is printed once and kept nowhere
  estimate       how long the cracker needs for it, from the keyspace and a hash rate you state (a
                 model, labelled as one)
  measure        the same, measured: runs hashcat on a hash of the password when hashcat is installed
                 and says so when it is not; the timing belongs in the evidence of the lab that ran it
  names          decoy account names drawn from the shape of your real accounts (prefixes, separators,
                 digit suffixes, length), never a name that already exists
  realism        for each decoy, how many of the directory's regularities it keeps: name shape, prefix,
                 length, description length, password age, a past logon
  adversary      a hunter that knows only what an attacker can read from the directory and ranks every
                 account by how decoy-like it looks; a decoy near the top is a decoy that will be skipped
  rotate         the weekly rotation: a new name for every decoy account, drawn from the shape of the real
                 directory; --apply rewrites the inventory, rules, tests and scripts and re-proves them
  paths          the routes from what an attacker finds (honey files, SYSVOL scripts, config backups) to a decoy that
                 alerts, how many decoys something leads to, and which are found by enumeration alone
  chains         the breadcrumb graph of `credentials_for`: entry points, depth, loops and dead ends
  safety         the decoy accounts in a directory export hold no rights: no group, no delegation, no
                 admin count, enabled only when the inventory says so; and the deployment scripts never
                 grant any
  enrich         an alert event turned into what the analyst needs: which decoy, what it pretends to be,
                 what the attacker most likely does next and which decoys that leads to
  coverage       which attack stages (tactics) the decoys cover, which have none, and which of the
                 hosts in a plan hold a decoy at all
  touch          time to first touch per decoy and per intrusion, from an event timeline
  drafts         for each planned decoy class, the draft rule and tests that would give it a detection,
                 checked against the engine; a draft is not a detection and the class stays planned
                 until a lab run proves it

  --check        CI: the safety lint of the deployment scripts, the breadcrumb graph, the drafts, and the
                 password generator's guarantees

Metrics that need an intrusion (time to first touch on real traffic) or a real cracker (timing) are
reported as pending until a lab supplies them; nothing here estimates them silently.

Usage
  rasd decoylab chains
  rasd decoylab gen-password --estimate --rate 10e9
  rasd decoylab names --from accounts.csv --count 5 --seed 7
  rasd decoylab realism --from accounts.csv
  rasd decoylab adversary --from accounts.csv
  rasd decoylab safety --from ad-export.csv
  rasd decoylab touch --events alerts.jsonl --start 2026-12-01T10:00:00Z
  rasd decoylab --check
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import secrets
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import deceive
from common import BOLD, DIM, GREEN, RED, RESET, ROOT, YELLOW, load_detections
from sigma_engine import SigmaError, matches

DRAFTS = ROOT / "deceive" / "drafts.yml"
WORDS = ["summer", "winter", "spring", "autumn", "dragon", "tiger", "falcon", "eagle", "shadow", "silver", "golden", "purple", "orange", "yellow", "monkey", "rabbit", "turtle", "thunder", "rocket", "planet", "galaxy", "sunrise", "sunset", "harbor", "castle", "forest", "garden", "jungle", "desert", "ocean", "island", "mountain", "river", "valley", "bridge", "window", "yellow", "cheese", "coffee", "butter", "hammer", "pencil", "guitar", "piano", "violin", "soccer", "hockey", "tennis", "cricket", "london", "paris", "berlin", "madrid", "athens", "vienna", "dallas", "boston", "denver", "austin", "phoenix", "welcome", "password", "letmein", "monday", "friday", "sunday", "pepper", "ginger", "cookie", "banana", "cherry", "lemon", "orange", "diamond", "crystal", "pirate", "wizard", "knight", "ranger", "hunter", "walker", "runner", "dancer", "singer", "driver", "soldier", "master", "winner", "freedom", "liberty", "justice", "victory", "legend", "phoenix", "cobra", "viper", "panther", "jaguar", "wolf", "eagle", "hornet", "bullet"]
WORDS = sorted(set(WORDS))
DIGITS = 4
LURE_WORDS = ("temp pw", "temporary", "password", "do not remove", "do not delete", "legacy", "backup admin", "ticket")
PROTECTED = ("domain admins", "enterprise admins", "administrators", "schema admins", "account operators",
             "backup operators", "server operators", "print operators", "dnsadmins")
FORBIDDEN_IN_SCRIPTS = (
    r"Add-ADGroupMember", r"Add-LocalGroupMember", r"Add-ADPrincipalGroupMembership", r"net\s+group\b.*\/add",
    r"net\s+localgroup\b.*\/add", r"-TrustedForDelegation\s+\$true", r"-TrustedToAuthForDelegation\s+\$true",
    r"Set-ADAccountControl.*-DoesNotRequirePreAuth\s+\$true.*-PasswordNeverExpires",
)
RISKS = {"password": "weak by design", "rights": "none", "logon": "none"}


class LabError(Exception):
    pass


def md4(data: bytes) -> bytes:
    def lrot(x: int, n: int) -> int:
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d

        def f(x_, y_, z_): return (x_ & y_) | (~x_ & z_)
        def g(x_, y_, z_): return (x_ & y_) | (x_ & z_) | (y_ & z_)
        def h(x_, y_, z_): return x_ ^ y_ ^ z_

        for i, s in enumerate((3, 7, 11, 19) * 4):
            k = i
            a = lrot(a + f(b, c, d) + x[k], s)
            a, b, c, d = d, a, b, c
        for i, s in enumerate((3, 5, 9, 13) * 4):
            k = (i % 4) * 4 + i // 4
            a = lrot(a + g(b, c, d) + x[k] + 0x5A827999, s)
            a, b, c, d = d, a, b, c
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for i, s in enumerate((3, 9, 11, 15) * 4):
            a = lrot(a + h(b, c, d) + x[order[i]] + 0x6ED9EBA1, s)
            a, b, c, d = d, a, b, c
        a, b, c, d = (a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF, (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def ntlm(password: str) -> str:
    return md4(password.encode("utf-16-le")).hex()


def repo_text_files() -> list[Path]:
    skip = {".git", "__pycache__", "node_modules"}
    out = []
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.parts) & skip) and p.suffix.lower() in (".md", ".yml", ".yaml", ".json", ".ps1", ".py", ".txt", ".jsonl", ".csv", ".conf"):
            out.append(p)
    return out


def in_repository(password: str, files: list[Path] | None = None) -> bool:
    needle = password.lower()
    for p in files if files is not None else repo_text_files():
        try:
            if needle in p.read_text(encoding="utf-8", errors="ignore").lower():
                return True
        except OSError:
            continue
    return False


def keyspace(words: int = len(WORDS), digits: int = DIGITS) -> int:
    return words * 10 ** digits


def gen_password(rng=None, forbidden: list[Path] | None = None, attempts: int = 200) -> str:
    rng = rng or secrets.SystemRandom()
    files = forbidden if forbidden is not None else repo_text_files()
    for _ in range(attempts):
        word = rng.choice(WORDS)
        candidate = word.capitalize() + "".join(str(rng.randrange(10)) for _ in range(DIGITS))
        if not in_repository(candidate, files):
            return candidate
    raise LabError("no password found that the repository does not already contain")


def estimate(rate: float, words: int = len(WORDS), digits: int = DIGITS) -> dict:
    if rate <= 0:
        raise LabError("the hash rate must be positive")
    space = keyspace(words, digits)
    return {
        "model": True,
        "keyspace": space,
        "hash_rate_per_second": rate,
        "worst_seconds": space / rate,
        "expected_seconds": space / rate / 2,
        "note": "a model from the rate you state, not a measurement; `rasd decoylab measure` times a real cracker",
    }


def measure(password: str, mode: int = 1000, runner=None) -> dict:
    exe = shutil.which("hashcat")
    if exe is None and runner is None:
        return {"measured": False, "reason": "hashcat is not installed here; run this in the lab and keep the result with the run"}
    if mode != 1000:
        raise LabError("only NTLM (mode 1000) is built in; Kerberoast RC4 hashes need a ticket from a domain controller")
    with tempfile.TemporaryDirectory() as d:
        hashfile = Path(d) / "h.txt"
        hashfile.write_text(ntlm(password) + "\n", encoding="ascii", newline="\n")
        wl = Path(d) / "words.txt"
        wl.write_text("\n".join(w.capitalize() for w in WORDS) + "\n", encoding="utf-8", newline="\n")
        cmd = [exe or "hashcat", "-m", "1000", "-a", "6", str(hashfile), str(wl), "?d?d?d?d", "--potfile-disable",
               "--quiet", "--status", "--machine-readable", "-o", str(Path(d) / "out.txt")]
        started = datetime.now()
        proc = (runner or subprocess.run)(cmd, capture_output=True, text=True, timeout=3600)
        elapsed = (datetime.now() - started).total_seconds()
        cracked = (Path(d) / "out.txt").exists() and password in (Path(d) / "out.txt").read_text()
        return {"measured": True, "cracked": cracked, "seconds": round(elapsed, 3), "keyspace": keyspace(),
                "returncode": getattr(proc, "returncode", None)}


def shape(name: str) -> str:
    out = re.sub(r"[A-Za-z]+", lambda m: "a" if m.group().islower() else ("A" if m.group().isupper() else "Aa"), name)
    return re.sub(r"\d+", lambda m: "9" * len(m.group()), out)


def tokens_of(name: str) -> list[str]:
    return [t for t in re.split(r"[._\-]", name) if t]


def prefix_of(name: str) -> str:
    t = tokens_of(name)
    return re.sub(r"\d+$", "", t[0]).lower() if t else ""


def load_accounts(path: str | Path) -> list[dict]:
    p = Path(path)
    if p.suffix.lower() == ".json":
        rows = json.loads(p.read_text(encoding="utf-8"))
    elif p.suffix.lower() == ".csv":
        with p.open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
    else:
        rows = [{"name": line.strip()} for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    out = []
    for r in rows:
        name = str(r.get("name") or r.get("sAMAccountName") or "").strip()
        if not name:
            continue
        out.append({
            "name": name,
            "description": str(r.get("description") or r.get("Description") or ""),
            "pwd_age_days": num(r.get("pwd_age_days")),
            "logon_count": num(r.get("logon_count")),
            "member_of": split_list(r.get("member_of")),
            "token_groups": split_list(r.get("token_groups")),
            "admin_count": num(r.get("admin_count")),
            "delegation": truthy(r.get("trusted_for_delegation")),
            "enabled": r.get("enabled") is None or truthy(r.get("enabled")),
            "logon_hours": str(r.get("logon_hours") or ""),
            "never_expires": truthy(r.get("password_never_expires")),
        })
    return out


def num(v) -> float | None:
    try:
        return None if v in (None, "") else float(v)
    except (TypeError, ValueError):
        return None


def truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "y")


def split_list(v) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v]
    return [x.strip() for x in re.split(r"[;|]", str(v or "")) if x.strip()]


def profile(accounts: list[dict]) -> dict:
    names = [a["name"] for a in accounts]
    shapes = Counter(shape(n) for n in names)
    prefixes = Counter(prefix_of(n) for n in names)
    lengths = [len(n) for n in names]
    desc = [len(a["description"]) for a in accounts if a["description"]]
    ages = [a["pwd_age_days"] for a in accounts if a["pwd_age_days"] is not None]
    return {
        "n": len(names), "names": {n.lower() for n in names}, "shapes": shapes, "prefixes": prefixes,
        "length": (min(lengths), max(lengths)) if lengths else (0, 0),
        "desc": (min(desc), max(desc)) if desc else None,
        "ages": (min(ages), max(ages)) if ages else None,
        "logons_seen": any((a["logon_count"] or 0) > 0 for a in accounts),
    }


def generate_names(accounts: list[dict], count: int, seed: int | None = None, reserved: set[str] | None = None) -> list[str]:
    import random
    rng = random.Random(seed)  # noqa: S311 if seed is not None else random.SystemRandom()  # noqa: S311 - a seed makes the names reproducible; names are not secrets
    prof = profile(accounts)
    if prof["n"] < 5:
        raise LabError("at least 5 real account names are needed to learn a shape from")
    taken = set(prof["names"]) | {n.lower() for n in (reserved or set())}
    by_shape: dict[str, list[str]] = {}
    for a in accounts:
        by_shape.setdefault(shape(a["name"]), []).append(a["name"])
    shapes = [s for s, _ in prof["shapes"].most_common()]
    weights = [prof["shapes"][s] for s in shapes]
    out: list[str] = []
    guard = 0
    while len(out) < count:
        guard += 1
        if guard > 5000:
            raise LabError("could not draw enough unused names from this directory's shapes")
        s = rng.choices(shapes, weights=weights)[0]
        donors = by_shape[s]
        parts = [tokens_of(rng.choice(donors)) for _ in range(3)]
        sample = rng.choice(donors)
        pieces = re.split(r"([._\-])", sample)
        new = []
        slot = 0
        for piece in pieces:
            if piece in "._-" and piece:
                new.append(piece)
                continue
            letters = re.match(r"^([A-Za-z]*)(\d*)$", piece)
            if not letters:
                new.append(piece)
                continue
            word, digits = letters.groups()
            donor = parts[slot % 3]
            slot += 1
            if word:
                pool = [t for t in (re.sub(r"\d+$", "", x) for x in donor) if t]
                word = rng.choice(pool) if pool else word
                word = word.lower() if piece[:1].islower() or piece[:1].isdigit() else word
                word = word[:1].upper() + word[1:].lower() if sample.istitle() or piece[:1].isupper() else word
            if digits:
                digits = "".join(str(rng.randrange(10)) for _ in digits)
            new.append(word + digits)
        name = "".join(new)
        if name.lower() in taken or shape(name) != s:
            continue
        taken.add(name.lower())
        out.append(name)
    return out


SERVICE_WORDS = ("sqlagent", "reports", "scheduler", "etl", "monitor", "relay", "gateway", "sync", "archive", "indexer", "scanner",
                 "deploy", "build", "vault", "queue", "cache", "export", "intake", "billing", "payroll", "inventory", "mailgw",
                 "webapp", "batch", "audit", "collector", "proxy", "ldapsync", "patch", "tickets")


def rotation_week(when: datetime | None = None) -> str:
    y, w, _ = (when or datetime.now(timezone.utc)).isocalendar()
    return f"{y}-W{w:02d}"


def _sha(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.lower().encode("utf-8")).hexdigest()


def rotation_plan(doc: dict, real: list[dict], week: str, spent: set[str] | None = None) -> list[dict]:
    """A new name for every decoy account, for one week. The draw is seeded by the week and the old name, so
    running it twice in a week gives the same plan, and it never returns a name the directory holds, another
    decoy holds, or an earlier rotation used (`spent` holds their hashes: the ledger keeps no names)."""
    import hashlib
    spent = spent or set()
    held = {deceive.identity(d) for d in doc.get("decoys") or []}
    plan: list[dict] = []
    taken: set[str] = set()
    for old in sorted({deceive.identity(d) for d in doc.get("decoys") or [] if d.get("kind") in ("account", "spn", "crackable")}):
        seed = int(hashlib.sha256(f"{week}:{old}".encode()).hexdigest()[:12], 16)
        klass = re.match(r"^(svc|adm)([_\-.])", old.lower())
        import random
        rng = random.Random(seed)  # noqa: S311
        digits = sum(bool(re.search(r"\d$", a["name"])) for a in real) / max(len(real), 1)
        for extra in range(600):
            if klass and klass.group(1) == "svc":
                # a service account is named for what it runs, so the word comes from a vocabulary of services
                new = f"svc{klass.group(2)}{rng.choice(SERVICE_WORDS)}" + (f"{rng.randrange(1, 10):02d}" if rng.random() < digits else "")
            elif klass:
                # an administrator account is a person's name behind the prefix, as the directory's own admins are
                new = f"adm{klass.group(2)}" + generate_names([a for a in real if not re.match(r"^(svc|adm)[_\-.]", a["name"].lower())],
                                                              1, seed + extra, held | taken)[0]
            else:
                new = generate_names(real, 1, seed + extra, held | taken)[0]
            parts = [t for t in re.split(r"[._\-]", new.lower()) if t]
            same_class = new.lower().startswith(klass.group(0)) if klass else not re.match(r"^(svc|adm)[_\-.]", new.lower())
            # a name an adversary would shrug at: long enough, no repeated word, the same family as the one it replaces
            if (len(new) >= 6 and len(set(parts)) == len(parts) and same_class and _sha(new) not in spent
                    and new.lower() not in {a["name"].lower() for a in real} | {h.lower() for h in held | taken}):
                break
        else:
            raise LabError(f"no believable unused name for {old} this week")
        taken.add(new)
        crackable = any(d.get("kind") == "crackable" and deceive.identity(d) == old for d in doc.get("decoys") or [])
        plan.append({"week": week, "old": old, "new": new, "new_password": crackable})
    return plan


def read_ledger(path: Path | None) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()] if path and path.exists() else []


def rotate(real: list[dict], week: str, ledger: Path | None, apply: bool) -> tuple[list[dict], list[str]]:
    doc = deceive.load_inventory()
    rows = read_ledger(ledger)
    plan = rotation_plan(doc, real, week, {r["new_sha256"] for r in rows})
    if not apply:
        return plan, []
    if any(r.get("week") == week for r in rows):
        raise LabError(f"{week} was already rotated (see {ledger}); one rotation a week")
    for step in plan:
        deceive.rename(deceive.load_inventory(), step["old"], step["new"])
    errs = deceive.check(deceive.load_inventory())
    if ledger and not errs:
        with open(ledger, "a", encoding="utf-8", newline="\n") as f:
            for step in plan:
                f.write(json.dumps({"week": week, "old_sha256": _sha(step["old"]), "new_sha256": _sha(step["new"]),
                                    "new_password": step["new_password"]}, sort_keys=True) + "\n")
    return plan, errs


def realism(decoy_rows: list[dict], real: list[dict]) -> list[dict]:
    prof = profile(real)
    out = []
    for d in decoy_rows:
        checks = {}
        checks["name shape is one the directory uses"] = shape(d["name"]) in prof["shapes"]
        checks["prefix is one the directory uses"] = prefix_of(d["name"]) in prof["prefixes"]
        lo, hi = prof["length"]
        checks["name length within the directory's range"] = lo <= len(d["name"]) <= hi
        if prof["desc"] and d["description"]:
            checks["description length within the directory's range"] = prof["desc"][0] <= len(d["description"]) <= prof["desc"][1]
        if prof["ages"] and d["pwd_age_days"] is not None:
            checks["password age within the directory's range"] = prof["ages"][0] <= d["pwd_age_days"] <= prof["ages"][1]
        if prof["logons_seen"]:
            checks["has a past logon like its neighbours"] = (d["logon_count"] or 0) > 0
        score = round(100 * sum(checks.values()) / len(checks))
        out.append({"name": d["name"], "score": score, "failed": sorted(k for k, v in checks.items() if not v)})
    return out


def suspicion(account: dict, prof: dict) -> tuple[float, list[str]]:
    why: list[str] = []
    score = 0.0
    rarity = prof["shapes"].get(shape(account["name"]), 0) / max(1, prof["n"])
    if rarity < 0.02:
        score += 2.0
        why.append("name shape is rare")
    if prefix_of(account["name"]) not in prof["prefixes"] or prof["prefixes"][prefix_of(account["name"])] < 2:
        score += 1.5
        why.append("prefix appears once")
    text = account["description"].lower()
    hits = [w for w in LURE_WORDS if w in text]
    if hits:
        score += 1.5 * len(hits)
        why.append("description reads like bait: " + ", ".join(hits))
    if account["logon_count"] is not None and account["logon_count"] == 0:
        score += 2.5
        why.append("never logged on")
    if text and re.search(r"admin|backup|domain|privileged", text) and not account["member_of"]:
        score += 1.5
        why.append("sounds privileged yet holds no group")
    if prof["ages"] and account["pwd_age_days"] is not None and account["pwd_age_days"] > prof["ages"][1] * 0.95:
        score += 1.0
        why.append("password older than almost every account")
    if account["never_expires"]:
        score += 0.5
        why.append("password never expires")
    return score, why


def adversary(accounts: list[dict], decoys: set[str], top_fraction: float = 0.10) -> dict:
    prof = profile(accounts)
    ranked = sorted(((suspicion(a, prof), a["name"]) for a in accounts), key=lambda x: (-x[0][0], x[1]))
    cut = max(1, math.ceil(len(ranked) * top_fraction))
    rows = []
    for rank, ((score, why), name) in enumerate(ranked, 1):
        if name.lower() in decoys:
            rows.append({"name": name, "rank": rank, "of": len(ranked), "score": score, "tells": why, "exposed": rank <= cut})
    return {"top_fraction": top_fraction, "cut": cut, "decoys": rows, "exposed": [r["name"] for r in rows if r["exposed"]]}


def chain_graph(doc: dict) -> dict:
    decoys = {d["id"]: d for d in doc.get("decoys") or []}
    carriers = {c["id"]: c for c in doc.get("carriers") or []}
    nodes = {**decoys, **carriers}
    edges = {i: [t for t in (d.get("credentials_for") or []) if t in decoys] for i, d in nodes.items()}
    pointed = {t for ts in edges.values() for t in ts}
    entries = sorted(i for i in nodes if i not in pointed)
    problems = []
    for i, d in nodes.items():
        for t in d.get("credentials_for") or []:
            if t not in decoys:
                problems.append(f"{i}: credentials_for names {t}, which is not a decoy")

    state: dict[str, int] = {}
    depth: dict[str, int] = {}

    def visit(n: str, stack: list[str]) -> int:
        if state.get(n) == 2:
            return depth[n]
        if state.get(n) == 1:
            problems.append("loop: " + " -> ".join(stack[stack.index(n):] + [n]))
            return 0
        state[n] = 1
        best = 0
        for t in edges[n]:
            best = max(best, 1 + visit(t, stack + [t]))
        state[n] = 2
        depth[n] = best
        return best

    for n in nodes:
        visit(n, [n])
    leaves = sorted(i for i in decoys if not edges[i])
    return {"entries": entries, "leaves": leaves, "depth": depth, "edges": edges, "problems": problems,
            "carriers": sorted(carriers),
            "alerting": {i: bool(d.get("detection")) for i, d in decoys.items()}}


def paths(doc: dict) -> dict:
    """The routes an attacker can follow from what they find to a decoy that alerts: every simple route from a
    node nothing points to, and, per decoy, how it is reached. A decoy no file or carrier names is found by
    enumeration alone (a directory query, a scan), which is the route most hunters take last."""
    g = chain_graph(doc)
    decoys = {d["id"]: d for d in doc.get("decoys") or []}
    routes: list[list[str]] = []

    def walk(n: str, trail: list[str]) -> None:
        nxt = [t for t in g["edges"][n] if t not in trail]
        if not nxt:
            routes.append(trail)
        for t in nxt:
            walk(t, trail + [t])

    for e in g["entries"]:
        walk(e, [e])
    named_by: dict[str, list[str]] = {i: [] for i in decoys}
    for src, targets in g["edges"].items():
        for t in targets:
            named_by[t].append(src)
    people = [i for i, d in decoys.items() if d.get("kind") in ("account", "spn", "crackable", "service")]
    led = [i for i in people if named_by[i]]
    return {"routes": routes, "longest": max((len(r) for r in routes), default=0), "entries": g["entries"],
            "carriers": g["carriers"], "named_by": named_by,
            "found_by_enumeration_only": sorted(i for i in people if not named_by[i]),
            "led_to": len(led), "of": len(people),
            "reach": {c: sorted({n for r in routes if r[0] == c for n in r[1:]}) for c in g["entries"] if g["edges"][c]}}


def chain_errors(doc: dict) -> list[str]:
    g = chain_graph(doc)
    errs = list(g["problems"])
    for i, ok in g["alerting"].items():
        if not ok:
            errs.append(f"{i}: a decoy with no detection is a lure that nobody hears")
    for c in doc.get("carriers") or []:
        if not c.get("credentials_for"):
            errs.append(f"{c['id']}: a carrier that leads to no decoy carries nothing")
    return errs


def script_lint(files: list[Path] | None = None) -> list[str]:
    files = files if files is not None else sorted((ROOT / "deceive").glob("*.ps1"))
    errs = []
    for p in files:
        text = p.read_text(encoding="utf-8", errors="ignore")
        for pat in FORBIDDEN_IN_SCRIPTS:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                line = text[:m.start()].count("\n") + 1
                errs.append(f"{p.name}:{line}: grants a right to a decoy ({m.group(0)[:40]})")
    return errs


# the groups every domain user's token holds; anything else is a right the decoy should not have
DEFAULT_TOKEN = {"domain users", "users", "everyone", "authenticated users", "this organization", "network", "interactive",
                 "local", "none", "nt authority\\authenticated users"}


def safety(rows: list[dict], doc: dict) -> list[str]:
    inventory = {str(d.get("name", "")).lower(): d for d in doc.get("decoys") or [] if d.get("kind") in ("account", "spn", "crackable")}
    errs = []
    seen = set()
    for r in rows:
        d = inventory.get(r["name"].lower())
        if d is None:
            continue
        seen.add(r["name"].lower())
        held = [g for g in r["member_of"] if g]
        if held:
            errs.append(f"{r['name']}: member of {', '.join(held)}; a decoy holds no group")
        if any(g.lower() in PROTECTED for g in held):
            errs.append(f"{r['name']}: member of a protected group")
        # the groups a logon would carry, nested ones included: this, not memberOf, is what a right is checked against
        extra = [g for g in r.get("token_groups", []) if g and g.lower() not in DEFAULT_TOKEN]
        if extra:
            errs.append(f"{r['name']}: its logon token carries {', '.join(extra)}; a decoy holds nothing beyond a user's defaults")
        if r["admin_count"]:
            errs.append(f"{r['name']}: adminCount is {int(r['admin_count'])}")
        if r["delegation"]:
            errs.append(f"{r['name']}: trusted for delegation")
        if d.get("kind") == "crackable" and r["logon_hours"].lower() not in ("none", "0", "denied", "all denied"):
            errs.append(f"{r['name']}: crackable decoy without the logon-hours lock (logon_hours '{r['logon_hours']}')")
    for name in sorted(set(inventory) - seen):
        errs.append(f"{name}: in the inventory, absent from the export")
    return errs


def enrich(event: dict, doc: dict) -> dict:
    decoys = doc.get("decoys") or []
    hit = [d for d in decoys if deceive.identity(d) and deceive.event_mentions(event, deceive.identity(d))]
    if not hit:
        return {"decoy": None, "note": "no decoy of the inventory appears in this event"}
    d = hit[0]
    g = chain_graph(doc)
    reach = []
    stack = list(g["edges"].get(d["id"], []))
    while stack:
        n = stack.pop()
        if n not in reach:
            reach.append(n)
            stack.extend(g["edges"].get(n, []))
    classes = {c.get("kind"): c for c in doc.get("classes") or []}
    cls = classes.get(d.get("kind"), {})
    by_id = {x["id"]: x for x in decoys}
    return {
        "decoy": d["id"], "kind": d.get("kind"), "pretends_to_be": d.get("looks_like"), "how_it_lured": d.get("lure"),
        "fires_when": d.get("fires_when"), "techniques": cls.get("techniques", []),
        "what_the_attacker_holds_next": [{"decoy": r, "identity": deceive.identity(by_id[r]), "kind": by_id[r].get("kind")} for r in reach],
        "detection": d.get("detection"),
        "triage": f"detect/detections/{d.get('detection')}/triage.md" if d.get("detection") else None,
        "also_seen_by": d.get("also_detected_by") or [],
    }


def decoy_tactics(doc: dict) -> dict[str, set[str]]:
    rules = {d.id: d for d in load_detections()}
    out: dict[str, set[str]] = {}
    for d in doc.get("decoys") or []:
        det = rules.get(str(d.get("detection")))
        if det is not None:
            for t in det.tactics:
                out.setdefault(t, set()).add(d["id"])
    return out


STAGES = ("discovery", "credential-access", "lateral-movement", "collection", "persistence", "privilege-escalation")


def coverage(doc: dict, plan: dict | None = None) -> dict:
    tactics = decoy_tactics(doc)
    stages = {s: sorted(tactics.get(s, [])) for s in STAGES}
    out: dict = {"stages": stages, "uncovered_stages": [s for s, ids in stages.items() if not ids]}
    if plan:
        deployed = {i for seg in plan.get("segments", []) for i in seg.get("decoys", [])}
        known = {d["id"] for d in doc.get("decoys") or []}
        out["segments"] = [{"name": seg.get("name"), "hosts": seg.get("hosts", []), "decoys": seg.get("decoys", []),
                            "empty": not seg.get("decoys")} for seg in plan.get("segments", [])]
        out["unknown_in_plan"] = sorted(deployed - known)
        out["not_in_plan"] = sorted(known - deployed)
    return out


def parse_time(text: str) -> datetime:
    return datetime.fromisoformat(str(text).replace("Z", "+00:00"))


def touch(events: list[dict], start: datetime, doc: dict) -> dict:
    identities = {deceive.identity(d): d["id"] for d in doc.get("decoys") or [] if deceive.identity(d)}
    first: dict[str, float] = {}
    for ev in sorted(events, key=lambda e: str(e.get("_time") or e.get("timestamp") or e.get("time") or "")):
        stamp = ev.get("_time") or ev.get("timestamp") or ev.get("time")
        if not stamp:
            continue
        when = parse_time(stamp)
        for ident, did in identities.items():
            if did not in first and deceive.event_mentions(ev, ident):
                first[did] = (when - start).total_seconds()
    if not first:
        return {"touched": {}, "first_touch_seconds": None, "decoys_touched": 0}
    return {"touched": dict(sorted(first.items(), key=lambda kv: kv[1])), "first_touch_seconds": min(first.values()),
            "decoys_touched": len(first), "median_seconds": statistics.median(first.values())}


def load_drafts() -> list[dict]:
    if not DRAFTS.exists():
        return []
    return (yaml.safe_load(DRAFTS.read_text(encoding="utf-8")) or {}).get("drafts", [])


def draft_errors(doc: dict) -> list[str]:
    errs = []
    planned = {c["kind"] for c in doc.get("classes") or [] if c.get("status") == "planned"}
    seen = set()
    for d in load_drafts():
        kind = d.get("kind")
        seen.add(kind)
        if kind not in planned:
            errs.append(f"drafts.yml: {kind}: not a planned class (built classes have real detections)")
            continue
        rule = d.get("rule") or {}
        tps, tns = d.get("true_positive") or [], d.get("true_negative") or []
        if not tps or not tns:
            errs.append(f"drafts.yml: {kind}: a draft needs a true positive and a true negative")
        for i, ev in enumerate(tps, 1):
            try:
                if not matches(rule, ev):
                    errs.append(f"drafts.yml: {kind}: true positive {i} is not matched by the draft rule")
            except SigmaError as e:
                errs.append(f"drafts.yml: {kind}: {e}")
        for i, ev in enumerate(tns, 1):
            try:
                if matches(rule, ev):
                    errs.append(f"drafts.yml: {kind}: true negative {i} is matched by the draft rule")
            except SigmaError as e:
                errs.append(f"drafts.yml: {kind}: {e}")
        if d.get("status") != "draft":
            errs.append(f"drafts.yml: {kind}: status must be 'draft'; the class becomes built only with a lab run")
    for kind in sorted(planned - seen):
        errs.append(f"drafts.yml: planned class {kind} has no draft")
    return errs


def check() -> int:
    print(f"{BOLD}DecoyLab · scripts, breadcrumbs, drafts, generator{RESET}")
    doc = deceive.load_inventory()
    errs = script_lint() + chain_errors(doc) + draft_errors(doc)
    pw = gen_password(forbidden=[])
    if not re.fullmatch(r"[A-Z][a-z]+\d{4}", pw):
        errs.append("generator: shape of a generated password is wrong")
    if ntlm("") != "31d6cfe0d16ae931b73c59d7e0c089c0" or ntlm("password") != "8846f7eaee8fb117ad06bdd830b7586c":
        errs.append("ntlm: the built-in MD4 disagrees with the published NTLM values")
    for e in errs:
        print(f"  {RED}✗{RESET} {e}")
    if errs:
        return 1
    g = chain_graph(doc)
    print(f"{GREEN}✓{RESET} {len(g['edges'])} decoys, {len(g['entries'])} entry point(s), deepest chain {max(g['depth'].values(), default=0)}, "
          f"{len(load_drafts())} class draft(s), scripts grant nothing")
    return 0


def read_plan(path: str | None) -> dict | None:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) if path else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("gen-password")
    p.add_argument("--estimate", action="store_true")
    p.add_argument("--rate", type=float, default=1e9)
    p = sub.add_parser("estimate")
    p.add_argument("--rate", type=float, required=True)
    p = sub.add_parser("measure")
    p.add_argument("password")
    p = sub.add_parser("names")
    p.add_argument("--from", dest="src", required=True)
    p.add_argument("--count", type=int, default=5)
    p.add_argument("--seed", type=int)
    p = sub.add_parser("realism")
    p.add_argument("--from", dest="src", required=True)
    p = sub.add_parser("adversary")
    p.add_argument("--from", dest="src", required=True)
    p.add_argument("--top", type=float, default=0.10)
    p = sub.add_parser("rotate")
    p.add_argument("--from", dest="src", required=True, help="the real directory: an accounts export")
    p.add_argument("--week", help="ISO week, default this week")
    p.add_argument("--ledger", help="the rotation ledger (hashes only); keep it outside any public repository")
    p.add_argument("--apply", action="store_true", help="rewrite the repository with the new names and re-prove it")
    sub.add_parser("chains")
    sub.add_parser("paths")
    p = sub.add_parser("safety")
    p.add_argument("--from", dest="src", required=True)
    p = sub.add_parser("enrich")
    p.add_argument("event")
    p = sub.add_parser("coverage")
    p.add_argument("--plan")
    p = sub.add_parser("touch")
    p.add_argument("--events", required=True)
    p.add_argument("--start", required=True)
    sub.add_parser("drafts")
    args = ap.parse_args()
    try:
        return dispatch(args)
    except LabError as e:
        print(f"{RED}✗{RESET} {e}")
        return 1


def dispatch(args) -> int:
    if args.check:
        return check()
    doc = deceive.load_inventory()
    if args.cmd == "gen-password":
        pw = gen_password()
        print(pw)
        if args.estimate:
            print(json.dumps(estimate(args.rate), indent=2), file=sys.stderr)
        print(f"{DIM}shown once, kept nowhere; NTLM {ntlm(pw)}{RESET}", file=sys.stderr)
        return 0
    if args.cmd == "estimate":
        print(json.dumps(estimate(args.rate), indent=2))
        return 0
    if args.cmd == "measure":
        res = measure(args.password)
        print(json.dumps(res, indent=2))
        return 0 if res.get("measured") else 2
    if args.cmd == "names":
        real = load_accounts(args.src)
        reserved = {deceive.identity(d) for d in doc.get("decoys") or []}
        for n in generate_names(real, args.count, args.seed, reserved):
            print(n)
        return 0
    if args.cmd == "rotate":
        plan, errs = rotate(load_accounts(args.src), args.week or rotation_week(), Path(args.ledger) if args.ledger else None, args.apply)
        for r in plan:
            print(f"  {r['old']:<26} -> {r['new']}" + ("   (new password at deployment: rasd decoylab gen-password)" if r["new_password"] else ""))
        for e in errs:
            print(f"  {RED}✗{RESET} {e}")
        print(f"{len(plan)} decoy account(s) {'rotated' if args.apply and not errs else 'planned'} for {args.week or rotation_week()}"
              + ("; the inventory, rules, tests and scripts still agree" if args.apply and not errs else ""))
        return 1 if errs else 0
    if args.cmd == "realism":
        rows = load_accounts(args.src)
        names = {deceive.identity(d).lower() for d in doc.get("decoys") or [] if d.get("kind") in ("account", "spn", "crackable")}
        decoy_rows = [r for r in rows if r["name"].lower() in names]
        real = [r for r in rows if r["name"].lower() not in names]
        if not decoy_rows:
            raise LabError("none of the inventory's decoy accounts appears in this export")
        for r in realism(decoy_rows, real):
            mark = GREEN if r["score"] >= 80 else (YELLOW if r["score"] >= 50 else RED)
            print(f"  {mark}{r['score']:>3}{RESET} {r['name']:<28} {DIM}{'; '.join(r['failed']) or 'keeps every regularity'}{RESET}")
        return 0
    if args.cmd == "adversary":
        rows = load_accounts(args.src)
        names = {deceive.identity(d).lower() for d in doc.get("decoys") or [] if d.get("kind") in ("account", "spn", "crackable")}
        res = adversary(rows, names, args.top)
        for r in res["decoys"]:
            mark = f"{RED}exposed{RESET}" if r["exposed"] else f"{GREEN}hidden{RESET}"
            print(f"  {mark} {r['name']:<28} rank {r['rank']}/{r['of']}  {DIM}{'; '.join(r['tells'])}{RESET}")
        return 1 if res["exposed"] else 0
    if args.cmd == "paths":
        res = paths(doc)
        for r in res["routes"]:
            print("  " + "  ->  ".join(r))
        print(f"{len(res['routes'])} route(s), longest {res['longest']} node(s); {res['led_to']} of {res['of']} decoys are named by a file or carrier")
        if res["found_by_enumeration_only"]:
            print(f"found by enumeration only (nothing leads to them): {', '.join(res['found_by_enumeration_only'])}")
        return 0
    if args.cmd == "chains":
        g = chain_graph(doc)
        for i in sorted(g["edges"]):
            print(f"  {i:<34} depth {g['depth'][i]}  -> {', '.join(g['edges'][i]) or '(leaf)'}")
        print(f"entry points: {', '.join(g['entries'])}")
        for p_ in g["problems"]:
            print(f"  {RED}✗{RESET} {p_}")
        return 1 if g["problems"] else 0
    if args.cmd == "safety":
        errs = safety(load_accounts(args.src), doc) + script_lint()
        for e in errs:
            print(f"  {RED}✗{RESET} {e}")
        if not errs:
            print(f"{GREEN}✓{RESET} every decoy account in the export holds no rights")
        return 1 if errs else 0
    if args.cmd == "enrich":
        ev = json.loads(Path(args.event).read_text(encoding="utf-8"))
        print(json.dumps(enrich(ev, doc), indent=2))
        return 0
    if args.cmd == "coverage":
        res = coverage(doc, read_plan(args.plan))
        for s, ids in res["stages"].items():
            print(f"  {s:<22} {', '.join(ids) if ids else RED + 'no decoy' + RESET}")
        for seg in res.get("segments", []):
            print(f"  segment {seg['name']}: {RED + 'no decoy' + RESET if seg['empty'] else ', '.join(seg['decoys'])}")
        return 0
    if args.cmd == "touch":
        events = [json.loads(x) for x in Path(args.events).read_text(encoding="utf-8").splitlines() if x.strip()]
        res = touch(events, parse_time(args.start), doc)
        print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "drafts":
        for d in load_drafts():
            print(f"  {d['kind']:<20} {d['rule'].get('title')}")
        errs = draft_errors(doc)
        for e in errs:
            print(f"  {RED}✗{RESET} {e}")
        return 1 if errs else 0
    return check()


if __name__ == "__main__":
    sys.exit(main())

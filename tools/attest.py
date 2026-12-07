#!/usr/bin/env python3
"""
attest.py - RASD-Attest: evidence that anyone can check without trusting its author.

`rasd evidence` turns a lab run into one page per detection, and `rasd evidence --check` recomputes
those pages from the runs kept in the repository. RASD-Attest adds what a reader outside the
repository needs, and what a reader inside it should not have to take on faith:

  bundle       one file naming every file of a kept run by SHA-256, the conclusion drawn from each
               detection (fired, SIEM alert, latency, cleanup), the SHA-256 of the rule it was
               drawn for and a fingerprint of the environment it ran in
  verify       re-hashes the files, re-derives every conclusion with this checkout's rules and
               prints the SHA-256 of the conclusions, which is the same on any machine
  keygen/sign  an Ed25519 signature over the bundle (needs the optional `cryptography` package)
  agree        two runs on two hosts must reach the same conclusion before it counts as agreed
  log          purple/ledger.jsonl, an append-only hash chain: rewriting an entry breaks every later one
  checkpoint   an Ed25519 signature over the head of each chained ledger (the evidence ledger and the gap
               ledger); purple/keys/ledger.pub verifies it, so a history rewritten before a checkpoint is
               caught even when every hash was recomputed
  decay        why a piece of evidence no longer binds: the rule changed, the environment changed,
               the evidence is older than 90 days
  latency      the distribution of lab and SIEM latency over every run, with the number of runs behind it
  negative     the rule fires with the sensor on and stays silent with it off: the alert comes from the
               telemetry and from nothing else
  twins        for every detection the nearest quiet event to its attack event, with the distance
               between them: a benign twin the lab can run to prove the rule separates the two
  scoreboard   every evasion variant the fuzzer makes, with the engine's verdict and, when a lab has
               replayed them, the live verdict beside it
  statement    the bundle as an in-toto Statement, for a system that consumes attestations

  --check      CI: every kept part has a current attestation, the ledger chain holds and records
               the digest of every attestation, every detection has a benign twin
  --refresh    write the attestations and append what changed to the ledger

Usage
  rasd attest
  rasd attest --check
  rasd attest verify purple/attestations/hosted-45453509158--lab-windows.json
  rasd attest agree A.json B.json
  rasd attest latency
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence
import fuzz
from common import BOLD, DIM, GREEN, PURPLE, RED, RESET, ROOT, VERSION, load_detections, write_output
from sigma_engine import SigmaError, matches

FORMAT = 1
LEDGER = ROOT / "purple" / "ledger.jsonl"
SIGNED_LEDGERS = (LEDGER, ROOT / "purple" / "gap_ledger.jsonl")
CHECKPOINTS = ROOT / "purple" / "ledger_checkpoints.jsonl"
LEDGER_KEY = ROOT / "purple" / "keys" / "ledger.pub"
ATTESTATIONS = ROOT / "purple" / "attestations"
PREDICATE_TYPE = "https://github.com/engziyad/RASD/attestation/evidence/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
MAX_AGE_DAYS = 90
TWIN_FLOOR = 0.40
FEW_RUNS = 5
RULE_FILES = ("rule.yml", "correlation.yml", "base.yml")
ENVIRONMENT_FILES = {
    "sysmon_windows": ROOT / "red" / "lab" / "sysmon-rasd.xml",
    "sysmon_linux": ROOT / "red" / "lab" / "sysmon-rasd-linux.xml",
}
SPLUNK_APPS = ROOT / "queries" / "splunk_app"


class AttestError(Exception):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def tree_digest(root: Path) -> str | None:
    if not root.is_dir():
        return None
    h = hashlib.sha256()
    for p in sorted(f for f in root.rglob("*") if f.is_file() and "__pycache__" not in f.parts):
        h.update(p.relative_to(root).as_posix().encode("utf-8"))
        h.update(b"\0")
        h.update(sha256_file(p).encode("ascii"))
        h.update(b"\0")
    return h.hexdigest()


def environment_fingerprint() -> dict:
    out: dict = {"rasd_version": VERSION}
    for name, path in ENVIRONMENT_FILES.items():
        out[name] = sha256_file(path) if path.is_file() else None
    out["splunk_apps"] = tree_digest(SPLUNK_APPS)
    return out


def rule_digest(folder: Path) -> str | None:
    h = hashlib.sha256()
    found = False
    for name in RULE_FILES:
        p = folder / name
        if p.is_file():
            found = True
            h.update(name.encode("ascii"))
            h.update(b"\0")
            h.update(sha256_file(p).encode("ascii"))
    return h.hexdigest() if found else None


def part_files(part: evidence.Part) -> dict[str, str]:
    out: dict[str, str] = {}
    base = part.paths[0].parent.parent
    for p in part.paths:
        if p.is_file():
            out[p.relative_to(base).as_posix()] = sha256_file(p)
        elif p.is_dir():
            for f in sorted(x for x in p.rglob("*") if x.is_file()):
                out[f.relative_to(base).as_posix()] = sha256_file(f)
    return out


def conclusion(front: dict, body: str, folder: Path | None) -> dict:
    siem = front.get("siem") or {}
    return {
        "result": front.get("result"),
        "run_utc": str(front.get("run_utc") or ""),
        "host": front.get("host"),
        "test": front.get("test"),
        "step": front.get("step"),
        "bound_by": front.get("bound_by"),
        "latency_seconds": front.get("latency_seconds"),
        "cleanup": front.get("cleanup"),
        "siem_alerts": siem.get("alerts"),
        "siem_latency_seconds": siem.get("latency_seconds"),
        "siem_platform": siem.get("platform"),
        "evidence_sha256": sha256_bytes(body.encode("utf-8")),
        "rule_sha256": rule_digest(folder) if folder else None,
    }


def folders() -> dict[str, Path]:
    return dict(evidence.library())


def find_part(label: str) -> evidence.Part:
    parts, _notes, problems = evidence.kept_parts()
    for p in parts:
        if p.label == label:
            return p
    known = ", ".join(p.label for p in parts) or "none kept"
    raise AttestError(f"no kept part {label!r} (kept: {known}); {'; '.join(problems)}".rstrip("; "))


def recorded_environment(label: str) -> dict | None:
    """The environment an attestation was first drawn in. A later build keeps it as written: a run made
    before the Splunk app or a sensor configuration changed must not be re-stamped with today's."""
    path = attestation_path(label)
    if not path.is_file():
        return None
    try:
        env = json.loads(path.read_text(encoding="utf-8")).get("environment")
    except ValueError:
        return None
    return env if isinstance(env, dict) else None


def build_bundle(part: evidence.Part) -> dict:
    try:
        bodies = evidence.derive(part)
    except evidence.RunError as e:
        raise AttestError(f"{part.label}: {e}") from e
    where = folders()
    conclusions = {}
    for det_id, body in sorted(bodies.items()):
        conclusions[det_id] = conclusion(evidence.front_of(body), body, where.get(det_id))
    return {
        "rasd_attest": FORMAT,
        "subject": part.label,
        "files": part_files(part),
        "conclusions": conclusions,
        "conclusions_sha256": sha256_bytes(canonical(conclusions)),
        "environment": recorded_environment(part.label) or environment_fingerprint(),
    }


def bundle_name(label: str) -> str:
    return label.replace("/", "--") + ".json"


def bundle_text(bundle: dict) -> str:
    return json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def verify_bundle(bundle: dict, part: evidence.Part | None = None) -> list[str]:
    problems: list[str] = []
    if bundle.get("rasd_attest") != FORMAT:
        return [f"not a RASD attestation (rasd_attest: {FORMAT})"]
    label = str(bundle.get("subject") or "")
    if part is None:
        try:
            part = find_part(label)
        except AttestError as e:
            return [str(e)]
    have = part_files(part)
    want = bundle.get("files") or {}
    for name in sorted(set(want) | set(have)):
        if name not in have:
            problems.append(f"{name}: in the bundle, missing from the run")
        elif name not in want:
            problems.append(f"{name}: in the run, not in the bundle")
        elif want[name] != have[name]:
            problems.append(f"{name}: SHA-256 differs from the bundle")
    if problems:
        return problems
    fresh = build_bundle(part)
    recorded = bundle.get("conclusions") or {}
    for det_id in sorted(set(recorded) | set(fresh["conclusions"])):
        if det_id not in fresh["conclusions"]:
            problems.append(f"{det_id}: the bundle concludes it, and this checkout's rule no longer fires on the run")
        elif det_id not in recorded:
            problems.append(f"{det_id}: this checkout's rule fires on the run and the bundle does not say so")
        elif recorded[det_id] != fresh["conclusions"][det_id]:
            changed = sorted(k for k in fresh["conclusions"][det_id] if recorded[det_id].get(k) != fresh["conclusions"][det_id][k])
            problems.append(f"{det_id}: conclusion differs in {', '.join(changed)}")
    if bundle.get("conclusions_sha256") != sha256_bytes(canonical(recorded)):
        problems.append("conclusions_sha256 does not match the conclusions it covers")
    return problems


def keygen(out_dir: Path) -> tuple[Path, Path]:
    ed = _ed25519()
    from cryptography.hazmat.primitives import serialization
    key = ed.Ed25519PrivateKey.generate()
    out_dir.mkdir(parents=True, exist_ok=True)
    priv = out_dir / "rasd-attest.key"
    pub = out_dir / "rasd-attest.pub"
    priv.write_bytes(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                       serialization.NoEncryption()))
    pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    with_mode = priv
    with_mode.chmod(0o600)
    return priv, pub


def _ed25519():
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as e:
        raise AttestError("signing needs the optional 'cryptography' package: pip install cryptography") from e
    return ed25519


def sign_bytes(data: bytes, private_key: bytes) -> str:
    ed = _ed25519()
    key = ed.Ed25519PrivateKey.from_private_bytes(private_key)
    return base64.b64encode(key.sign(data)).decode("ascii")


def verify_signature(data: bytes, signature: str, public_key: bytes) -> bool:
    ed = _ed25519()
    from cryptography.exceptions import InvalidSignature
    try:
        ed.Ed25519PublicKey.from_public_bytes(public_key).verify(base64.b64decode(signature), data)
    except (InvalidSignature, ValueError):
        return False
    return True


# --------------------------------------------------------------------------- #
# signed checkpoints: a hash chain proves order, a signature proves who closed it
# --------------------------------------------------------------------------- #
def checkpoint_message(ledger: str, seq: int, head: str, time: str) -> bytes:
    return f"rasd-ledger-checkpoint\n{ledger}\n{seq}\n{head}\n{time}".encode("ascii")


def ledger_public_key() -> bytes | None:
    return base64.b64decode(LEDGER_KEY.read_text(encoding="ascii")) if LEDGER_KEY.is_file() else None


def checkpoints(path: Path | None = None) -> list[dict]:
    return ledger_entries(path or CHECKPOINTS)


def checkpoint(private_key: bytes, now: datetime | None = None) -> list[dict]:
    """Sign the head of every chained ledger that has grown since its last signed checkpoint."""
    done = {(c["ledger"], c["head"]) for c in checkpoints()}
    added = []
    for path in SIGNED_LEDGERS:
        entries = ledger_entries(path)
        if not entries or ledger_verify(entries):
            continue
        rel = path.relative_to(ROOT).as_posix()
        head = entries[-1]["hash"]
        if (rel, head) in done:
            continue
        time = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cp = {"ledger": rel, "seq": len(entries), "head": head, "time": time,
              "signature": sign_bytes(checkpoint_message(rel, len(entries), head, time), private_key)}
        added.append(cp)
    if added:
        CHECKPOINTS.parent.mkdir(parents=True, exist_ok=True)
        with open(CHECKPOINTS, "a", encoding="utf-8", newline="\n") as f:
            for cp in added:
                f.write(json.dumps(cp, sort_keys=True) + "\n")
    return added


def checkpoint_problems() -> tuple[list[str], dict[str, int]]:
    """Every signature verifies and still names an entry of its ledger: a history rewritten before a
    checkpoint is caught even when the rewriter recomputed every hash, because the signature cannot be."""
    problems: list[str] = []
    unsigned: dict[str, int] = {}
    cps = checkpoints()
    key = ledger_public_key()
    if cps and key is None:
        return [f"{LEDGER_KEY.relative_to(ROOT).as_posix()} is missing: no signature can be checked"], unsigned
    signed_to: dict[str, int] = {}
    for n, cp in enumerate(cps, 1):
        entries = ledger_entries(ROOT / cp["ledger"])
        seq = int(cp["seq"])
        if not 1 <= seq <= len(entries) or entries[seq - 1].get("hash") != cp["head"]:
            problems.append(f"checkpoint {n}: {cp['ledger']} no longer holds entry {seq} with the signed hash - "
                            "the history before it was rewritten")
            continue
        if key is None or not verify_signature(checkpoint_message(cp["ledger"], seq, cp["head"], cp["time"]),
                                               cp["signature"], key):
            problems.append(f"checkpoint {n}: the signature over {cp['ledger']} entry {seq} does not verify")
            continue
        signed_to[cp["ledger"]] = max(signed_to.get(cp["ledger"], 0), seq)
    for path in SIGNED_LEDGERS:
        rel = path.relative_to(ROOT).as_posix()
        unsigned[rel] = len(ledger_entries(path)) - signed_to.get(rel, 0)
    return problems, unsigned


def agree(a: dict, b: dict) -> dict:
    rows = []
    both = sorted(set(a["conclusions"]) & set(b["conclusions"]))
    for det_id in both:
        ca, cb = a["conclusions"][det_id], b["conclusions"][det_id]
        reasons = []
        if ca.get("result") != cb.get("result"):
            reasons.append(f"result {ca.get('result')} / {cb.get('result')}")
        if bool(ca.get("siem_alerts")) != bool(cb.get("siem_alerts")):
            reasons.append(f"SIEM alerts {ca.get('siem_alerts')} / {cb.get('siem_alerts')}")
        if ca.get("cleanup") != cb.get("cleanup"):
            reasons.append(f"cleanup {ca.get('cleanup')} / {cb.get('cleanup')}")
        independent = bool(ca.get("host")) and ca.get("host") != cb.get("host") and a["subject"] != b["subject"]
        if not independent:
            reasons.append("not independent: the same run or the same host")
        rows.append({"detection": det_id, "agreed": not reasons, "reasons": reasons})
    single = sorted(set(a["conclusions"]) ^ set(b["conclusions"]))
    return {"agreed": bool(rows) and all(r["agreed"] for r in rows), "rows": rows, "single_run": single}


def ledger_entries(path: Path = LEDGER) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return sha256_bytes(canonical(body))


def ledger_verify(entries: list[dict]) -> list[str]:
    problems = []
    prev = "0" * 64
    for i, e in enumerate(entries, 1):
        if e.get("seq") != i:
            problems.append(f"entry {i}: seq is {e.get('seq')}")
        if e.get("prev") != prev:
            problems.append(f"entry {i}: prev does not match the hash of entry {i - 1}")
        if e.get("hash") != entry_hash(e):
            problems.append(f"entry {i}: hash does not match its contents")
        prev = str(e.get("hash"))
    return problems


def ledger_append(kind: str, subject: str, digest: str, path: Path = LEDGER, now: datetime | None = None) -> dict:
    entries = ledger_entries(path)
    entry = {
        "seq": len(entries) + 1,
        "prev": entries[-1]["hash"] if entries else "0" * 64,
        "time": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": kind,
        "subject": subject,
        "digest": digest,
    }
    entry["hash"] = entry_hash(entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def ledger_latest(entries: list[dict]) -> dict[str, dict]:
    latest: dict[str, dict] = {}
    for e in entries:
        latest[f"{e['kind']}:{e['subject']}"] = e
    return latest


def parse_utc(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None


def decay(bundle: dict, now: datetime | None = None, rules: dict[str, Path] | None = None,
          environment: dict | None = None) -> dict[str, list[str]]:
    now = now or datetime.now(timezone.utc)
    rules = rules if rules is not None else folders()
    environment = environment if environment is not None else environment_fingerprint()
    out: dict[str, list[str]] = {}
    changed_env = sorted(k for k in environment if (bundle.get("environment") or {}).get(k) != environment[k])
    for det_id, c in sorted((bundle.get("conclusions") or {}).items()):
        why = []
        run = parse_utc(c.get("run_utc"))
        if run is None:
            why.append("run time unreadable")
        elif (now - run).days > MAX_AGE_DAYS:
            why.append(f"older than {MAX_AGE_DAYS} days ({(now - run).days})")
        folder = rules.get(det_id)
        if folder is None:
            why.append("the detection no longer exists")
        elif rule_digest(folder) != c.get("rule_sha256"):
            why.append("the rule changed since the run")
        if changed_env:
            why.append("environment changed since the bundle: " + ", ".join(changed_env))
        out[det_id] = why
    return out


def percentile(values: list[float], q: float) -> float:
    s = sorted(values)
    if not s:
        raise ValueError("no values")
    rank = max(1, -(-int(q * 100) * len(s) // 100))
    return s[min(rank, len(s)) - 1]


def latency_distribution(bundles: list[dict]) -> dict[str, dict]:
    series: dict[str, dict[str, list[float]]] = {}
    for b in bundles:
        for det_id, c in (b.get("conclusions") or {}).items():
            slot = series.setdefault(det_id, {"lab": [], "siem": []})
            if isinstance(c.get("latency_seconds"), (int, float)):
                slot["lab"].append(float(c["latency_seconds"]))
            if isinstance(c.get("siem_latency_seconds"), (int, float)):
                slot["siem"].append(float(c["siem_latency_seconds"]))
    out = {}
    for det_id, s in sorted(series.items()):
        row: dict = {"runs": max(len(s["lab"]), len(s["siem"]))}
        for kind in ("lab", "siem"):
            v = s[kind]
            row[kind] = ({"n": len(v), "min": min(v), "p50": percentile(v, 0.5), "p95": percentile(v, 0.95), "max": max(v)}
                         if v else None)
        row["p95_stated"] = row["runs"] >= FEW_RUNS
        out[det_id] = row
    return out


def negative(rule: dict, with_sensor: list[dict], without_sensor: list[dict]) -> dict:
    on = [i for i, ev in enumerate(with_sensor) if matches(rule, ev)]
    off = [i for i, ev in enumerate(without_sensor) if matches(rule, ev)]
    return {
        "fired_with_sensor": len(on),
        "fired_without_sensor": len(off),
        "caused_by_the_telemetry": bool(on) and not off,
    }


def tokens(ev: dict) -> set[str]:
    text = " ".join(f"{k}={v}" for k, v in ev.items() if not k.startswith("_"))
    return set(re.findall(r"[a-z0-9_.\\/:-]+", text.lower()))


def similarity(a: dict, b: dict) -> float:
    ta, tb = tokens(a), tokens(b)
    return len(ta & tb) / max(1, len(ta | tb))


def twin_of(det) -> dict:
    positives, negatives = det.tests("true_positive"), det.tests("true_negative")
    best = None
    for pi, tp in enumerate(positives):
        for ni, tn in enumerate(negatives):
            s = similarity(tp, tn)
            if best is None or s > best[0]:
                best = (s, pi, ni)
    if best is None:
        return {"detection": det.id, "similarity": 0.0, "attack": None, "twin": None, "command": None, "separates": False}
    s, pi, ni = best
    tp, tn = positives[pi], negatives[ni]
    try:
        separates = bool(matches(det.rule, tp)) and not matches(det.rule, tn)
    except SigmaError:
        separates = False
    return {
        "detection": det.id, "similarity": round(s, 2), "attack": tp.get("_case"), "twin": tn.get("_case"),
        "command": tn.get("CommandLine") or tn.get("command_line") or None, "separates": separates,
    }


def scoreboard(det, live: dict | None = None) -> list[dict]:
    rows = []
    for i, ev in enumerate(det.tests("true_positive"), 1):
        for name, cat, new in fuzz.variants(ev):
            vid = f"tp{i}:{name}"
            try:
                engine = bool(matches(det.rule, new))
            except SigmaError:
                engine = False
            row = {"id": vid, "category": cat, "engine": engine, "live": None, "agree": None}
            if live is not None and vid in live:
                row["live"] = bool(live[vid])
                row["agree"] = row["live"] == engine
            rows.append(row)
    return rows


def statement(bundle: dict) -> dict:
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": det_id, "digest": {"sha256": c["evidence_sha256"]}}
                    for det_id, c in sorted(bundle["conclusions"].items())],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "run": bundle["subject"],
            "conclusions_sha256": bundle["conclusions_sha256"],
            "conclusions": bundle["conclusions"],
            "environment": bundle["environment"],
            "files": bundle["files"],
        },
    }


def current_bundles() -> tuple[list[tuple[evidence.Part, dict]], list[str]]:
    parts, _notes, problems = evidence.kept_parts()
    out, errors = [], list(problems)
    for part in parts:
        try:
            out.append((part, build_bundle(part)))
        except AttestError as e:
            errors.append(str(e))
    return out, errors


def attestation_path(label: str) -> Path:
    return ATTESTATIONS / bundle_name(label)


def check() -> int:
    print(f"{BOLD}Attestations · bundles of the kept runs, the ledger and the benign twins{RESET}")
    failed = False
    built, errors = current_bundles()
    for e in errors:
        print(f"  {RED}✗{RESET} {e}")
        failed = True
    entries = ledger_entries()
    problems = ledger_verify(entries)
    for p in problems:
        print(f"  {RED}✗{RESET} ledger: {p}")
        failed = True
    cp_problems, unsigned = checkpoint_problems()
    for p in cp_problems:
        print(f"  {RED}✗{RESET} {p}")
        failed = True
    for rel, n in unsigned.items():
        print(f"  {DIM}{rel}: {'every entry signed' if n == 0 else f'{n} entr' + ('y' if n == 1 else 'ies') + ' after the last signed checkpoint'}{RESET}")
    latest = ledger_latest(entries)
    for part, bundle in built:
        path = attestation_path(part.label)
        text = bundle_text(bundle)
        if not path.is_file():
            print(f"  {RED}✗{RESET} {part.label}: no attestation - run: rasd attest --refresh")
            failed = True
            continue
        if path.read_text(encoding="utf-8") != text:
            print(f"  {RED}✗{RESET} {path.relative_to(ROOT).as_posix()} is not what the kept run gives today - run: rasd attest --refresh")
            failed = True
            continue
        digest = sha256_bytes(text.encode("utf-8"))
        recorded = latest.get(f"attestation:{part.label}")
        if recorded is None or recorded["digest"] != digest:
            print(f"  {RED}✗{RESET} {part.label}: the ledger does not record this attestation - run: rasd attest --refresh")
            failed = True
            continue
        print(f"  {GREEN}✓{RESET} {part.label:<40} {len(bundle['conclusions'])} conclusion(s), {len(bundle['files'])} file(s), in the ledger")
    kept = {attestation_path(p.label).name for p, _ in built}
    for extra in sorted(p.name for p in ATTESTATIONS.glob("*.json")) if ATTESTATIONS.is_dir() else []:
        if extra not in kept:
            print(f"  {RED}✗{RESET} purple/attestations/{extra}: no kept part gives it")
            failed = True
    for det in load_detections():
        t = twin_of(det)
        if t["similarity"] < TWIN_FLOOR or not t["separates"]:
            print(f"  {RED}✗{RESET} {det.id}: no benign twin close enough (similarity {t['similarity']}, floor {TWIN_FLOOR}) "
                  "that the rule separates from an attack event")
            failed = True
    if not failed:
        print(f"{GREEN}✓{RESET} {len(built)} attestation(s), ledger of {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}, "
              f"every detection has a benign twin the rule separates")
    return 1 if failed else 0


def refresh() -> int:
    built, errors = current_bundles()
    if errors:
        for e in errors:
            print(f"  {RED}✗{RESET} {e}")
        return 1
    latest = ledger_latest(ledger_entries())
    for part, bundle in built:
        text = bundle_text(bundle)
        write_output(attestation_path(part.label), text)
        digest = sha256_bytes(text.encode("utf-8"))
        recorded = latest.get(f"attestation:{part.label}")
        if recorded is None or recorded["digest"] != digest:
            ledger_append("attestation", part.label, digest)
            print(f"  {GREEN}+{RESET} {part.label}: attested and recorded in the ledger")
        else:
            print(f"  {DIM}= {part.label}: unchanged{RESET}")
    return check()


def standing() -> int:
    built, errors = current_bundles()
    print(f"{BOLD}Attestations{RESET}")
    for e in errors:
        print(f"  {RED}✗{RESET} {e}")
    for part, bundle in built:
        reasons = {d: w for d, w in decay(bundle).items() if w}
        print(f"  {part.label}: {len(bundle['conclusions'])} conclusion(s), conclusions sha256 {bundle['conclusions_sha256'][:16]}")
        for d, w in reasons.items():
            print(f"    {PURPLE}{d}{RESET}: {'; '.join(w)}")
    entries = ledger_entries()
    print(f"  ledger: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}, "
          f"{'chain holds' if not ledger_verify(entries) else 'CHAIN BROKEN'}")
    return 1 if errors else 0


def load_bundle(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--refresh", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("bundle")
    p.add_argument("part")
    p.add_argument("--out")
    p = sub.add_parser("verify")
    p.add_argument("bundle")
    p.add_argument("--sig")
    p.add_argument("--pub")
    p = sub.add_parser("keygen")
    p.add_argument("--out", default=".")
    p = sub.add_parser("checkpoint")
    p.add_argument("--key", required=True)
    p = sub.add_parser("sign")
    p.add_argument("bundle")
    p.add_argument("--key", required=True)
    p = sub.add_parser("agree")
    p.add_argument("a")
    p.add_argument("b")
    p = sub.add_parser("log")
    p.add_argument("--verify", action="store_true")
    sub.add_parser("decay")
    sub.add_parser("latency")
    p = sub.add_parser("negative")
    p.add_argument("--detection", required=True)
    p.add_argument("--on", required=True)
    p.add_argument("--off", required=True)
    p = sub.add_parser("twins")
    p.add_argument("--filter")
    p = sub.add_parser("scoreboard")
    p.add_argument("--filter")
    p.add_argument("--live")
    p = sub.add_parser("statement")
    p.add_argument("bundle")
    args = ap.parse_args()
    try:
        return dispatch(args)
    except AttestError as e:
        print(f"{RED}✗{RESET} {e}")
        return 1


def dispatch(args) -> int:
    if args.check:
        return check()
    if args.refresh:
        return refresh()
    if args.cmd is None:
        return standing()
    if args.cmd == "bundle":
        bundle = build_bundle(find_part(args.part))
        text = bundle_text(bundle)
        if args.out:
            write_output(args.out, text)
            print(f"wrote {args.out}")
        else:
            sys.stdout.write(text)
        return 0
    if args.cmd == "verify":
        raw = Path(args.bundle).read_bytes()
        bundle = json.loads(raw.decode("utf-8"))
        problems = verify_bundle(bundle)
        for p in problems:
            print(f"  {RED}✗{RESET} {p}")
        if args.sig:
            if not args.pub:
                raise AttestError("--sig needs --pub")
            ok = verify_signature(raw, Path(args.sig).read_text(encoding="ascii").strip(), Path(args.pub).read_bytes())
            print(f"  {GREEN + '✓' if ok else RED + '✗'}{RESET} signature {'valid' if ok else 'INVALID'}")
            if not ok:
                problems.append("signature")
        if not problems:
            print(f"{GREEN}✓{RESET} every file and every conclusion re-derived; conclusions sha256 {bundle['conclusions_sha256']}")
        return 1 if problems else 0
    if args.cmd == "keygen":
        priv, pub = keygen(Path(args.out))
        print(f"wrote {priv} (keep it secret) and {pub}")
        return 0
    if args.cmd == "checkpoint":
        added = checkpoint(Path(args.key).read_bytes())
        for cp in added:
            print(f"  {GREEN}+{RESET} {cp['ledger']}: entry {cp['seq']} signed")
        if not added:
            print("every ledger head is already signed")
        return 0
    if args.cmd == "sign":
        raw = Path(args.bundle).read_bytes()
        sig = sign_bytes(raw, Path(args.key).read_bytes())
        out = Path(args.bundle + ".sig")
        out.write_text(sig + "\n", encoding="ascii", newline="\n")
        print(f"wrote {out}")
        return 0
    if args.cmd == "agree":
        res = agree(load_bundle(args.a), load_bundle(args.b))
        for r in res["rows"]:
            mark = f"{GREEN}✓{RESET}" if r["agreed"] else f"{RED}✗{RESET}"
            print(f"  {mark} {r['detection']} {'; '.join(r['reasons'])}")
        for d in res["single_run"]:
            print(f"  {DIM}- {d}: in one run only{RESET}")
        print(f"{GREEN + 'agreed' if res['agreed'] else RED + 'not agreed'}{RESET}")
        return 0 if res["agreed"] else 1
    if args.cmd == "log":
        entries = ledger_entries()
        problems = ledger_verify(entries)
        for e in entries:
            print(f"  {e['seq']:>3} {e['time']} {e['kind']:<12} {e['subject']:<40} {e['digest'][:16]}")
        for p in problems:
            print(f"  {RED}✗{RESET} {p}")
        if args.verify and not problems:
            print(f"{GREEN}✓{RESET} chain of {len(entries)} holds")
        return 1 if problems else 0
    if args.cmd == "decay":
        built, errors = current_bundles()
        for err in errors:
            print(f"  {RED}✗{RESET} {err}")
        for part, bundle in built:
            for d, w in decay(bundle).items():
                print(f"  {part.label} {d}: {'; '.join(w) if w else 'binds'}")
        return 1 if errors else 0
    if args.cmd == "latency":
        built, _errors = current_bundles()
        dist = latency_distribution([b for _p, b in built])
        print(f"{BOLD}Latency over {len(built)} kept part(s){RESET}")
        for det_id, row in dist.items():
            lab, siem = row["lab"], row["siem"]
            note = "" if row["p95_stated"] else f"  {DIM}({row['runs']} run(s): no p95 stated below {FEW_RUNS}){RESET}"
            print(f"  {det_id:<46} lab {fmt(lab)}  siem {fmt(siem)}{note}")
        return 0
    if args.cmd == "negative":
        det = next((d for d in load_detections() if d.id == args.detection), None)
        if det is None:
            raise AttestError(f"no detection {args.detection!r}")
        res = negative(det.rule, evidence.load_jsonl(Path(args.on)), evidence.load_jsonl(Path(args.off)))
        print(json.dumps(res, indent=2))
        return 0 if res["caused_by_the_telemetry"] else 1
    if args.cmd == "twins":
        for det in load_detections(args.filter):
            t = twin_of(det)
            mark = f"{GREEN}✓{RESET}" if t["separates"] and t["similarity"] >= TWIN_FLOOR else f"{RED}✗{RESET}"
            print(f"  {mark} {det.id:<46} {t['similarity']:.2f}  attack: {t['attack']}  |  twin: {t['twin']}")
            if t["command"]:
                print(f"      {DIM}run in the lab: {t['command']}{RESET}")
        return 0
    if args.cmd == "scoreboard":
        live = json.loads(Path(args.live).read_text(encoding="utf-8")) if args.live else {}
        bad = 0
        for det in load_detections(args.filter):
            rows = scoreboard(det, live.get(det.id) if args.live else None)
            missed = [r for r in rows if not r["engine"]]
            replayed = [r for r in rows if r["live"] is not None]
            diff = [r for r in replayed if not r["agree"]]
            bad += len(diff)
            print(f"  {det.id:<46} {len(rows)} variant(s): engine misses {len(missed)}"
                  + (f", replayed live {len(replayed)}, disagreements {len(diff)}" if args.live else ""))
            for r in diff:
                print(f"      {RED}✗{RESET} {r['id']}: engine {r['engine']}, live {r['live']}")
        return 1 if bad else 0
    if args.cmd == "statement":
        print(json.dumps(statement(load_bundle(args.bundle)), indent=2, sort_keys=True))
        return 0
    return 2


def fmt(row: dict | None) -> str:
    if not row:
        return "-"
    return f"n={row['n']} p50={row['p50']:g} p95={row['p95']:g} max={row['max']:g}"


if __name__ == "__main__":
    sys.exit(main())

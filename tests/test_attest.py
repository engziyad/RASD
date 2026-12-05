import json
import sys
import tempfile
import unittest
from typing import ClassVar
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import attest  # noqa: E402


def conclusions(**over):
    base = {"result": "pass", "run_utc": "2026-11-20T10:00:00Z", "host": "a", "test": "t", "step": 1, "bound_by": "marker",
            "latency_seconds": 1.0, "cleanup": "verified", "siem_alerts": 1, "siem_latency_seconds": 300.0,
            "siem_platform": "splunk", "evidence_sha256": "e" * 64, "rule_sha256": "r" * 64}
    base.update(over)
    return base


def bundle(subject, host, **over):
    c = {"D1": conclusions(host=host, **over)}
    return {"rasd_attest": 1, "subject": subject, "files": {}, "conclusions": c,
            "conclusions_sha256": attest.sha256_bytes(attest.canonical(c)), "environment": {"x": "1"}}


class LedgerTests(unittest.TestCase):
    def test_chain_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "l.jsonl"
            for i in range(3):
                attest.ledger_append("attestation", f"s{i}", "d" * 64, p)
            self.assertEqual(attest.ledger_verify(attest.ledger_entries(p)), [])
            lines = p.read_text().splitlines()
            e = json.loads(lines[1])
            e["digest"] = "0" * 64
            lines[1] = json.dumps(e, sort_keys=True)
            p.write_text("\n".join(lines) + "\n")
            problems = attest.ledger_verify(attest.ledger_entries(p))
            self.assertTrue(any("entry 2" in x for x in problems))

    def test_deleting_an_entry_breaks_the_chain(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "l.jsonl"
            for i in range(3):
                attest.ledger_append("attestation", f"s{i}", "d" * 64, p)
            lines = p.read_text().splitlines()
            p.write_text(lines[0] + "\n" + lines[2] + "\n")
            self.assertTrue(attest.ledger_verify(attest.ledger_entries(p)))


class AgreeTests(unittest.TestCase):
    def test_independent_runs_agree(self):
        self.assertTrue(attest.agree(bundle("r1/a", "h1"), bundle("r2/b", "h2"))["agreed"])

    def test_disagreement_on_siem(self):
        r = attest.agree(bundle("r1/a", "h1"), bundle("r2/b", "h2", siem_alerts=0))
        self.assertFalse(r["agreed"])

    def test_same_host_is_not_independent(self):
        self.assertFalse(attest.agree(bundle("r1/a", "h1"), bundle("r2/b", "h1"))["agreed"])


class DecayTests(unittest.TestCase):
    def test_old_evidence_and_changed_rule(self):
        b = bundle("r/a", "h")
        now = datetime(2027, 3, 1, tzinfo=timezone.utc)
        out = attest.decay(b, now=now, rules={}, environment={"x": "2"})
        why = " ".join(out["D1"])
        self.assertIn("older than 90", why)
        self.assertIn("no longer exists", why)
        self.assertIn("environment changed", why)

    def test_fresh_binds(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)
            (f / "rule.yml").write_text("title: x\n")
            b = bundle("r/a", "h", rule_sha256=attest.rule_digest(f))
            now = datetime(2026, 11, 25, tzinfo=timezone.utc)
            self.assertEqual(attest.decay(b, now=now, rules={"D1": f}, environment={"x": "1"}), {"D1": []})


class StatsTests(unittest.TestCase):
    def test_percentile(self):
        self.assertEqual(attest.percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 0.5), 5)
        self.assertEqual(attest.percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 0.95), 10)

    def test_few_runs_no_p95(self):
        d = attest.latency_distribution([bundle("a", "h")])
        self.assertFalse(d["D1"]["p95_stated"])


class NegativeTests(unittest.TestCase):
    RULE: ClassVar[dict] = {"title": "t", "logsource": {"product": "windows"},
            "detection": {"s": {"CommandLine|contains": "evil"}, "condition": "s"}}

    def test_caused_by_telemetry(self):
        r = attest.negative(self.RULE, [{"CommandLine": "evil.exe"}], [])
        self.assertTrue(r["caused_by_the_telemetry"])

    def test_fires_without_sensor_is_suspect(self):
        r = attest.negative(self.RULE, [{"CommandLine": "evil"}], [{"CommandLine": "evil"}])
        self.assertFalse(r["caused_by_the_telemetry"])


class SigningTests(unittest.TestCase):
    def test_sign_verify_and_tamper(self):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("cryptography not installed")
        with tempfile.TemporaryDirectory() as d:
            priv, pub = attest.keygen(Path(d))
            data = b"bundle"
            sig = attest.sign_bytes(data, priv.read_bytes())
            self.assertTrue(attest.verify_signature(data, sig, pub.read_bytes()))
            self.assertFalse(attest.verify_signature(b"bundlf", sig, pub.read_bytes()))


class RepositoryTests(unittest.TestCase):
    def test_every_detection_has_a_twin(self):
        for det in attest.load_detections():
            t = attest.twin_of(det)
            self.assertTrue(t["separates"], det.id)

    def test_kept_bundles_verify(self):
        built, errors = attest.current_bundles()
        self.assertEqual(errors, [])
        for part, b in built:
            self.assertEqual(attest.verify_bundle(b, part), [])

    def test_tampered_bundle_fails(self):
        built, _ = attest.current_bundles()
        part, b = built[0]
        b = json.loads(json.dumps(b))
        det = next(iter(b["conclusions"]))
        b["conclusions"][det]["result"] = "forged"
        self.assertTrue(attest.verify_bundle(b, part))

    def test_scoreboard_rows(self):
        det = attest.load_detections("T1059.001")[0]
        rows = attest.scoreboard(det, {"tp1:x": True})
        self.assertTrue(rows and all("engine" in r for r in rows))

    def test_statement_shape(self):
        built, _ = attest.current_bundles()
        s = attest.statement(built[0][1])
        self.assertEqual(s["_type"], attest.STATEMENT_TYPE)
        self.assertTrue(s["subject"])


if __name__ == "__main__":
    unittest.main()


class CheckpointTests(unittest.TestCase):
    """A rewriter who recomputes every hash still cannot forge the signed checkpoint."""

    def setUp(self):
        from unittest import mock
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.ledger = root / "purple" / "gap_ledger.jsonl"
        keys = root / "keys"
        self.priv, pub = attest.keygen(keys)
        pubfile = root / "purple" / "keys" / "ledger.pub"
        pubfile.parent.mkdir(parents=True)
        import base64
        pubfile.write_text(base64.b64encode(pub.read_bytes()).decode() + "\n", encoding="ascii", newline="\n")
        for i in range(3):
            attest.ledger_append("gap", f"rule::gap {i}", f"{i:064x}", path=self.ledger)
        self.patches = [mock.patch.object(attest, "ROOT", root), mock.patch.object(attest, "SIGNED_LEDGERS", (self.ledger,)),
                        mock.patch.object(attest, "CHECKPOINTS", root / "purple" / "ledger_checkpoints.jsonl"),
                        mock.patch.object(attest, "LEDGER_KEY", pubfile)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def test_a_signed_head_verifies_and_new_entries_are_counted_unsigned(self):
        self.assertEqual(len(attest.checkpoint(self.priv.read_bytes())), 1)
        attest.ledger_append("gap", "rule::gap 3", "f" * 64, path=self.ledger)
        problems, unsigned = attest.checkpoint_problems()
        self.assertEqual(problems, [])
        self.assertEqual(unsigned, {"purple/gap_ledger.jsonl": 1})

    def test_a_rewritten_history_with_recomputed_hashes_is_caught(self):
        attest.checkpoint(self.priv.read_bytes())
        entries = attest.ledger_entries(self.ledger)
        entries[1]["subject"] = "rule::gap quietly closed"
        prev = "0" * 64
        for e in entries:
            e["prev"] = prev
            e["hash"] = attest.entry_hash(e)
            prev = e["hash"]
        self.ledger.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries), encoding="utf-8", newline="\n")
        self.assertEqual(attest.ledger_verify(entries), [])
        problems, _ = attest.checkpoint_problems()
        self.assertTrue(any("rewritten" in p for p in problems))

    def test_a_checkpoint_signed_by_another_key_is_refused(self):
        other, _ = attest.keygen(Path(self.tmp.name) / "other")
        attest.checkpoint(other.read_bytes())
        problems, _ = attest.checkpoint_problems()
        self.assertTrue(any("does not verify" in p for p in problems))

    def test_the_repository_checkpoints_verify(self):
        for p in self.patches:
            p.stop()
        try:
            problems, _ = attest.checkpoint_problems()
            self.assertEqual(problems, [])
            self.assertTrue(attest.checkpoints())
        finally:
            for p in self.patches:
                p.start()

import sys
import tempfile
import unittest
from typing import ClassVar
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import infer_audit as I  # noqa: E402

W = I.sample_world()


class WeightTests(unittest.TestCase):
    def test_repository_weights(self):
        m = I.load_weights()
        self.assertEqual(set(m["weights"]), set(I.PROOFS))

    def test_missing_weight_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.yml"
            p.write_text("weights: {alert: 1.0}\n")
            with self.assertRaises(I.PlusError):
                I.load_weights(p)

    def test_out_of_range_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.yml"
            p.write_text("weights: {" + ", ".join(f"{k}: 2" for k in I.PROOFS) + "}\n")
            with self.assertRaises(I.PlusError):
                I.load_weights(p)

    def test_proof_orders_the_weights(self):
        rows = I.confidence(W)
        by = {r["proof"]: r["weight"] for r in rows}
        self.assertGreaterEqual(by.get("alert", 1), by.get("break", 0))

    def test_feedback_lowers_weight_of_noisy_rules(self):
        base = I.confidence(W)
        rule = base[0]["alert"]
        fb = [{"rule": rule, "verdict": "benign"}] * 8
        after = {(r["alert"], r["leg"], r["time"]): r["weight"] for r in I.confidence(W, feedback=fb)}
        before = {(r["alert"], r["leg"], r["time"]): r["weight"] for r in base}
        key = next(k for k in before if k[0] == rule)
        self.assertLess(after[key], before[key])

    def test_precision(self):
        p = I.feedback_precision([{"rule": "a", "verdict": "tp"}, {"rule": "a", "verdict": "fp"}, {"rule": "b", "verdict": "tp"}])
        self.assertAlmostEqual(p["a"], 0.5)
        self.assertAlmostEqual(p["b"], 2 / 3)


class SelftestTests(unittest.TestCase):
    def test_broken_steps_are_reported(self):
        r = I.selftest(W)
        self.assertGreater(r["cases"], 0)
        self.assertEqual(r["caught"], r["cases"])


class ReadingTests(unittest.TestCase):
    def test_forward_stays_after_the_alert(self):
        a = next(x for x in W.inferred["alerts"] if x["stage"] == "execution")
        legs = I.forward(W, a)
        self.assertTrue(legs and all(leg["leg"] > 1 for leg in legs))

    def test_requests_name_host_and_window(self):
        rs = I.requests(W)
        self.assertTrue(rs)
        self.assertTrue(all(r["host"] and r["from"] and r["to"] and r["ask"] for r in rs))

    def test_attested_reading(self):
        for r in I.attested(W):
            self.assertEqual(r["gap"], bool(r["attested"]))

    def test_fuse_covers_every_alert(self):
        g = I.fuse(W)
        self.assertEqual(sum(len(x["alerts"]) for x in g), len(W.inferred["alerts"]))

    def test_benign_hypotheses(self):
        b = I.benign("T1059.001_powershell_encoded_command")
        self.assertTrue(b["hypotheses"])
        self.assertIsNotNone(b["nearest_benign"]["case"])
        self.assertEqual(I.benign("T1110.003_password_spray_burst")["hypotheses"], [])


class SkewTests(unittest.TestCase):
    PAIRS: ClassVar[list] = [{"host_a": "R", "host_b": "H", "time_a": "2026-12-01T10:00:00Z", "time_b": "2026-12-01T10:00:05Z"},
             {"host_a": "R", "host_b": "H", "time_a": "2026-12-01T11:00:00Z", "time_b": "2026-12-01T11:00:07Z"}]

    def test_estimate(self):
        s = I.estimate_skew(self.PAIRS, "R")
        self.assertEqual(s["H"]["offset_seconds"], 6.0)
        self.assertEqual(s["H"]["uncertainty_seconds"], 2.0)

    def test_order_within_uncertainty_is_unknown(self):
        s = I.estimate_skew(self.PAIRS, "R")
        t = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        self.assertIsNone(I.before_robustly(t, "R", t.replace(second=1), "R", {}, floor=5))
        self.assertTrue(I.before_robustly(t, "R", t.replace(minute=5), "H", s))
        self.assertFalse(I.before_robustly(t.replace(minute=5), "R", t, "H", s))

    def test_offset_corrects_the_order(self):
        s = {"H": {"offset_seconds": 60.0, "uncertainty_seconds": 1.0}}
        t = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        later_clock = t.replace(minute=0, second=30).replace(minute=1)
        self.assertTrue(I.before_robustly(t, "R", later_clock.replace(minute=2, second=30), "H", s))


class ExportTests(unittest.TestCase):
    def test_navigator(self):
        n = I.navigator(W)
        self.assertEqual(n["domain"], "enterprise-attack")
        self.assertTrue(all(0 <= t["score"] <= 1 for t in n["techniques"]))

    def test_stix_is_consistent_and_deterministic(self):
        b = I.stix(W)
        self.assertEqual(I.stix_errors(b), [])
        self.assertEqual(b, I.stix(W))

    def test_stix_dangling_reference(self):
        b = I.stix(W)
        b["objects"][-1]["object_refs"].append("attack-pattern--00000000-0000-0000-0000-000000000000")
        self.assertTrue(I.stix_errors(b))


if __name__ == "__main__":
    unittest.main()


class BreakSelftestTests(unittest.TestCase):
    def test_a_cleared_log_and_a_stopped_sensor_are_read_as_breaks(self):
        res = I.break_selftest()
        kinds = {r["break"] for r in res["rows"]}
        self.assertTrue({"alert removed", "log cleared", "sensor stopped"} <= kinds)
        self.assertEqual(res["caught"], res["cases"])
        self.assertTrue(all(r["proof"] == "break" for r in res["rows"] if r["break"] != "alert removed"))


class CalibrateTests(unittest.TestCase):
    def test_calibrate_moves_weights_toward_the_verdicts(self):
        world = I.sample_world()
        rows = I.confidence(world)
        base = I.load_weights()["weights"]

        def said(kind):
            return [{"alert": r["alert"], "host": r["host"], "time": r["time"], "leg": r["leg"],
                     "verdict": kind} for r in rows]

        denied = I.calibrate(world, said("denied"))
        confirmed = I.calibrate(world, said("confirmed"))
        self.assertEqual(denied["steps_judged"], len(rows))
        for proof in denied["by_proof"]:
            self.assertLess(denied["weights"][proof], base[proof])
            self.assertGreaterEqual(confirmed["weights"][proof], base[proof])
        # a few verdicts cannot overturn a weight: the prior counts as ten
        self.assertTrue(all(w > 0.5 * base[p] for p, w in denied["weights"].items() if p in denied["by_proof"] and base[p] > 0.5 and denied["by_proof"][p]["steps"] < 3))


    def test_calibrate_ignores_unanswered_steps(self):
        world = I.sample_world()
        res = I.calibrate(world, [])
        self.assertEqual(res["steps_judged"], 0)
        self.assertIsNone(res["accuracy_at_half"])

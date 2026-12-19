"""The readiness layer, gap analysis, report and export: each read from the computed record, never typed."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import campaign  # noqa: E402
import operate  # noqa: E402


class Readiness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = operate.readiness()
        cls.by = {r["detection"]: r for r in cls.rows}

    def test_files_are_current(self):
        self.assertEqual(json.loads(operate.OUT_JSON.read_text(encoding="utf-8")), json.loads(json.dumps(self.rows)))
        self.assertEqual(operate.OUT_MD.read_text(encoding="utf-8"), operate.readiness_md(self.rows))

    def test_recommendation_follows_the_bars(self):
        for r in self.rows:
            if r["lab"] != "fired":
                self.assertEqual(r["recommendation"], "Lab Only")
            elif r["short_of"]:
                self.assertEqual(r["recommendation"], "Staging")
            else:
                self.assertEqual(r["recommendation"], "Production Candidate")
                for k, bar in operate.BARS.items():
                    self.assertTrue(r[k] is None or r[k] >= bar, (r["detection"], k))

    def test_scores_are_read_from_their_records(self):
        resist = json.loads((ROOT / "detect" / "evasion" / "resistance.json").read_text(encoding="utf-8"))
        public = {x["detection"]: x for x in json.loads((ROOT / "datasets" / "scores.json").read_text(encoding="utf-8"))["detections"]}
        for r in self.rows:
            self.assertEqual(r["resistance"], (resist.get(r["detection"]) or {}).get("score"))
            self.assertEqual(r["public"], public[r["detection"]]["score"])

    def test_strength_is_its_parts(self):
        row = {"variants": 10, "gaps": 2, "mutations": 5, "true_positives": 20, "true_negatives": 4}
        self.assertEqual(operate.strength_score(row), round(60 * 0.8 + 20 * 0.5 + 20 * 0.4))
        self.assertIsNone(operate.strength_score(None))

    def test_a_decoy_is_not_held_back_for_missing_public_data(self):
        r = self.by["T1552.001_honey_file_access"]
        self.assertIsNone(r["public"])
        self.assertFalse(any("public" in s for s in r["short_of"]))

    def test_telemetry_comes_from_the_contract(self):
        t = self.by["T1569.002_suspicious_service_installation"]["telemetry"]
        self.assertIn("ImagePath", t["fields"])
        self.assertEqual(t["log_source"].get("service"), "system")


class GapsReportExport(unittest.TestCase):
    def test_gaps_are_sorted_and_name_a_next_step(self):
        gs = operate.gaps()
        self.assertEqual([g["weight"] for g in gs], sorted((g["weight"] for g in gs), reverse=True))
        kinds = {g["kind"] for g in gs}
        # no campaign stage is quiet since 17 Dec 2026 (T1486 got its correlation): a quiet stage would be a gap of its own
        self.assertTrue({"technique", "evasion", "readiness"} <= kinds, kinds)
        quiet = [s for c in campaign.build()[0] for s in c["stages"] if s["gap"]]
        self.assertEqual("campaign stage" in kinds, bool(quiet))
        self.assertTrue(all(g["next"] for g in gs))

    def test_export_writes_clean_json_and_markdown(self):
        with tempfile.TemporaryDirectory() as d:
            for what in ("readiness", "gaps", "report"):
                j, m = Path(d) / f"{what}.json", Path(d) / f"{what}.md"
                self.assertEqual(operate.main(["export", what, "--format", "json", "--out", str(j)]), 0)
                json.loads(j.read_text(encoding="utf-8"))
                self.assertEqual(operate.main(["export", what, "--format", "md", "--out", str(m)]), 0)
                self.assertTrue(m.read_text(encoding="utf-8").startswith("# "))


if __name__ == "__main__":
    unittest.main()

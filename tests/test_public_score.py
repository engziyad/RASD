"""Public Evidence Score: the arithmetic, decoys left unscored, and the computed cause of each quiet recording."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import public_score as ps  # noqa: E402


class PublicScore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = ps.build()
        cls.by = {r["detection"]: r for r in cls.doc["detections"]}

    def test_files_are_current(self):
        for path, body in ps.files(self.doc).items():
            self.assertEqual(path.read_text(encoding="utf-8"), body, path.name)

    def test_decoys_get_no_score(self):
        for det in ("T1552.001_honey_file_access", "T1078.002_honey_account_authentication", "T1039_decoy_document_beacon"):
            self.assertIsNone(self.by[det]["score"])

    def test_score_is_its_parts(self):
        r = self.by["T1569.002_suspicious_service_installation"]
        want = 40 * 7 / 9 * 0.5 + 30 * 2 / 2 + 20 + 10 * min(len(r["sources"]), 3) / 3
        self.assertEqual(r["score"], round(want))
        for r in self.doc["detections"]:
            if r["score"] is not None:
                self.assertTrue(0 <= r["score"] <= 100)

    def test_cause_follows_what_reached_the_rule(self):
        results = json.loads((ROOT / "datasets" / "results.json").read_text(encoding="utf-8"))["datasets"]
        for f in self.doc["false_negatives"]:
            routed = (results.get(f["dataset"], {}).get("routed") or {}).get(f["log_source"], 0)
            self.assertEqual(f["routed"], routed)
            self.assertEqual(f["cause"], "rule logic" if routed else "no telemetry")
        createdump = next(f for f in self.doc["false_negatives"] if f["dataset"].endswith("createdump_windows-sysmon"))
        self.assertEqual((createdump["log_source"], createdump["cause"]), ("process_access", "no telemetry"))

    def test_review_marks_only_disagreements(self):
        for f in self.doc["false_negatives"]:
            agrees = f["catalog"] in (ps.NO_TELEMETRY_KINDS if f["cause"] == "no telemetry" else ps.LOGIC_KINDS)
            self.assertEqual(f["review"], not agrees)


if __name__ == "__main__":
    unittest.main()

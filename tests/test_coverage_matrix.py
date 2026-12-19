"""The coverage matrix: each status follows from the record, the priority from its stated parts, and the files are current."""
import json
import math
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import coverage_matrix as cm  # noqa: E402


class Matrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = cm.build()
        cls.by = {r["technique"]: r for r in cls.rows}

    def test_files_are_current(self):
        for path, body in cm.files(self.rows).items():
            self.assertEqual(path.read_text(encoding="utf-8"), body, path.name)

    def test_status_follows_the_record(self):
        dets = cm.detections_by_technique()
        for r in self.rows:
            mine = dets.get(r["technique"], [])
            if r["status"] == "Verified":
                self.assertTrue(any(d["fired"] for d in mine))
            elif r["status"] == "Partial":
                self.assertTrue(mine)
                self.assertFalse(any(d["fired"] for d in mine))
            else:
                self.assertEqual(mine, [])
        self.assertEqual(self.by["T1569.002"]["status"], "Verified")
        self.assertEqual(self.by["T1003.001"]["status"], "Partial")
        # 17 Dec 2026: the campaign stages of T1490, T1560.001 and T1047 got rules, read on the kept runs of 16 Dec
        for t in ("T1490", "T1560.001", "T1047"):
            self.assertEqual(self.by[t]["status"], "Verified")
        # 17 Dec 2026 (evening): T1486 got the file encryption burst correlation, Partial until a kept run raises it
        self.assertIn(self.by["T1486"]["status"], ("Partial", "Verified"))

    def test_priority_is_its_parts(self):
        attack = json.loads(cm.ATTACK.read_text(encoding="utf-8"))["techniques"]
        most = max(v["groups"] for v in attack.values())
        for r in self.rows:
            raw = 50 * math.log1p(r["groups"]) / math.log1p(most) + (15 if r["actor"] else 0) + (15 if r["tests"] else 0)
            self.assertEqual(r["priority"], round(raw * cm.KEEP[r["status"]]), r["technique"])
            self.assertTrue(0 <= r["priority"] <= 100)

    def test_every_technique_not_verified_has_a_next_step(self):
        for r in self.rows:
            if r["status"] != "Verified":
                self.assertTrue(r["next"], r["technique"])

    def test_sigmahq_counts_come_from_the_pinned_release(self):
        doc = json.loads(cm.COUNTS.read_text(encoding="utf-8"))
        pinned = json.loads((cm.SIGMAHQ / f"{cm.RELEASE}.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["sha256"], pinned["sha256"])
        r = self.by["T1059"] if "T1059" in self.by else self.by["T1059.001"]
        self.assertEqual(r["sigmahq"], doc["techniques"].get(r["technique"], 0))

    def test_layer_colours_each_status(self):
        layer = cm.layer(self.rows)
        self.assertEqual(len(layer["techniques"]), len(self.rows))
        for t in layer["techniques"]:
            self.assertEqual(t["color"], cm.COLORS[self.by[t["techniqueID"]]["status"]])

    def test_a_wrong_archive_is_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            z = Path(d) / "x.zip"
            z.write_bytes(b"not the release")
            self.assertEqual(cm.main(["--sigmahq", str(z), "--sha256", "00"]), 1)


if __name__ == "__main__":
    unittest.main()

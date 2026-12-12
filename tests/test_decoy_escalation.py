"""A decoy touched and then other behaviour on the same entity is read as one intruder's storyline, scored at least 95."""
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import campaign  # noqa: E402
import replay  # noqa: E402
from common import load_detections  # noqa: E402


def alerts_of(stages, start=datetime(2026, 12, 12, 10, 0), entity="LAB-WS01"):
    dets = {d.id: d for d in load_detections()}
    out = []
    for i, s in enumerate(stages):
        for r in s["fired"]:
            d = dets[r]
            out.append({"time": start + timedelta(minutes=i), "entity": entity, "rule": r, "title": d.title,
                        "level": d.level, "technique": d.technique, "tactics": d.tactics})
    return out


class DecoyEscalation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stages = next(c for c in campaign.build()[0] if c["id"] == "deception")["stages"]

    def test_the_decoy_rules_are_the_inventorys(self):
        self.assertIn("T1552.001_honey_file_access", replay.decoy_rules())
        self.assertNotIn("T1059.001_powershell_encoded_command", replay.decoy_rules())

    def test_touch_then_behaviour_is_escalated(self):
        st = replay.storylines(alerts_of(self.stages), 60)[0]
        self.assertTrue(st["decoy_escalated"])
        self.assertGreaterEqual(st["score"], replay.DECOY_ESCALATION)
        self.assertIn("A decoy was touched first", st["narrative"])

    def test_behaviour_before_the_touch_is_not(self):
        order = self.stages[-2:] + self.stages[:-2]
        st = replay.storylines(alerts_of(order[:3]), 60)[0]
        first_decoy = next(a["time"] for a in st["steps"] if a["rule"] in replay.decoy_rules())
        self.assertTrue(all(a["time"] <= first_decoy for a in st["steps"] if a["rule"] not in replay.decoy_rules()))
        self.assertFalse(st["decoy_escalated"] and not replay.decoy_then_behaviour(st["steps"]))

    def test_behaviour_alone_is_scored_as_before(self):
        plain = [a for a in alerts_of(self.stages) if a["rule"] not in replay.decoy_rules()]
        st = replay.storylines(plain, 60)[0]
        self.assertFalse(st["decoy_escalated"])
        self.assertLess(st["score"], replay.DECOY_ESCALATION)

    def test_another_entity_is_not_escalated(self):
        a = alerts_of(self.stages[:5], entity="LAB-WS01") + alerts_of(self.stages[5:], entity="LAB-WS02")
        for st in replay.storylines(a, 60):
            if st["entity"] == "LAB-WS02":
                self.assertFalse(st["decoy_escalated"])


if __name__ == "__main__":
    unittest.main()

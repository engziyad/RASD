"""Operational playbooks: every detection and correlation has one, each section is computed from the record, and
the readiness score falls when a part of the record is missing."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import playbook  # noqa: E402


class Playbooks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.recs, cls.errs, cls.by_pb = playbook.build()
        cls.items = playbook.load_items()

    def test_every_detection_and_correlation_is_served(self):
        self.assertEqual(self.errs, [])
        self.assertEqual({r["detection"] for r in self.recs}, set(self.items))

    def test_sections_are_current_and_keep_the_narrative(self):
        for path, recs in self.by_pb.items():
            text = path.read_text(encoding="utf-8")
            self.assertEqual(text, playbook.updated(path, recs), path.name)
            self.assertIn("## First 15 Minutes", text.split(playbook.START)[0])
            self.assertEqual(text.count(playbook.START), 1)

    def test_timeline_is_the_kept_lab_run(self):
        rec = next(r for r in self.recs if r["detection"] == "T1569.002_suspicious_service_installation")
        ev = self.items[rec["detection"]]["evidence"]
        self.assertIn(f"T+{ev['latency_seconds']} s", " ".join(rec["timeline"]))
        self.assertIn(f"T+{ev['siem']['latency_seconds']} s", " ".join(rec["timeline"]))

    def test_no_lab_run_costs_the_timeline_points(self):
        for r in self.recs:
            if self.items[r["detection"]]["evidence"] is None:
                self.assertEqual(r["timeline"], [])
                self.assertIn("timeline", r["missing"])
                self.assertLessEqual(r["readiness"], 100 - playbook.READINESS["timeline"] - playbook.READINESS["siem timeline"])

    def test_readiness_is_the_sum_of_its_parts(self):
        for r in self.recs:
            want = sum(v for k, v in playbook.READINESS.items() if k not in r["missing"])
            if "queries" in r["missing"] and len(r["queries"]) == 1:
                want += playbook.READINESS["queries"] // 2
            self.assertEqual(r["readiness"], want, r["detection"])
            self.assertTrue(0 <= r["readiness"] <= 100)

    def test_commands_follow_the_log_source(self):
        by = {r["detection"]: r for r in self.recs}
        svc = by["T1569.002_suspicious_service_installation"]
        self.assertEqual(svc["shell"], "powershell")
        self.assertIn("LogName='System'; Id=7045", svc["host_commands"][0])
        self.assertIn("select(.EventID == 7045)", svc["jq"])
        lin = by["T1059.004_linux_suspicious_shell_execution"]
        self.assertEqual(lin["shell"], "bash")
        self.assertEqual(sorted(svc["queries"]), ["kql", "spl"])
        self.assertEqual(svc["queries"]["spl"], (ROOT / "queries" / "spl" / f"{svc['detection']}.spl").read_text(encoding="utf-8").strip())

    def test_escalation_levels(self):
        by = {r["detection"]: r for r in self.recs}
        self.assertTrue(by["T1552.001_honey_file_access"]["l3"][0].startswith("Always: a decoy"))
        self.assertIn("credential-access", by["T1558.003_kerberoasting_rc4_tgs"]["l3"][0])
        for r in self.recs:
            self.assertTrue(r["l1"], r["detection"])
            self.assertTrue(r["l2"], r["detection"])

    def test_contract_link_and_fields(self):
        for r in self.recs:
            self.assertTrue((ROOT / r["contract"]).is_file())
            self.assertTrue(r["required_fields"], r["detection"])


if __name__ == "__main__":
    unittest.main()

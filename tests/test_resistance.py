"""Evasion Resistance Score: the rewritings, the real misses they find, the score's arithmetic and the record."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import resistance as rs  # noqa: E402
from common import find_detection, load_detections  # noqa: E402


def tp(det: str, case_part: str) -> dict:
    d = find_detection(det)
    return next({k: v for k, v in e.items() if k != "_case"} for e in d.tests("true_positive") if case_part in e.get("_case", ""))


class Rewritings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dets = load_detections()

    def names(self, ev):
        return {n: new for n, _k, new in rs.substitutions(ev)}

    def test_rundll32_javascript_moves_to_mshta_and_nothing_sees_it(self):
        subs = self.names(tp("T1218.011", "red: rundll32_execution"))
        mshta = subs["lolbin_mshta"]
        self.assertTrue(mshta["Image"].endswith("mshta.exe"))
        self.assertIn("javascript:", mshta["CommandLine"])
        self.assertEqual(rs._fires_anywhere(mshta, self.dets), [])

    def test_encoded_payload_decoded_in_the_script_is_missed(self):
        subs = self.names(tp("T1059.001", "red: powershell_encoded_command"))
        dec = subs["decoded_in_script"]
        self.assertIn("FromBase64String('VwByAGkAdABl", dec["CommandLine"])
        self.assertNotRegex(dec["CommandLine"], r"(?i)\s-enc\s")
        self.assertEqual(rs._fires_anywhere(dec, self.dets), [])
        self.assertIn("T1059.001_powershell_encoded_command", rs._fires_anywhere(subs["lolbin_pwsh"], self.dets))

    def test_busybox_runs_the_tmp_script_unseen_and_bash_is_seen(self):
        subs = self.names(tp("T1059.004", "script run from /tmp"))
        self.assertEqual(rs._fires_anywhere(subs["lolbin_busybox"], self.dets), [])
        self.assertIn("T1059.004_linux_suspicious_shell_execution", rs._fires_anywhere(subs["lolbin_bash"], self.dets))

    def test_clear_eventlog_and_register_task_are_caught_by_another_rule(self):
        clear = self.names(tp("T1685.005_event_log_clearing", "red: event_log_clearing emulation (test log)"))["lolbin_clear_eventlog"]
        self.assertIn("T1685.005_event_log_clearing", rs._fires_anywhere(clear, self.dets))
        task = self.names(tp("T1053.005_schtasks", "red: scheduled_task_creation emulation (schtasks)"))["lolbin_register_task"]
        self.assertIn("T1053.005_powershell_scheduled_task_creation", rs._fires_anywhere(task, self.dets))

    def test_every_miss_kind_has_a_suggestion(self):
        for name in ("decoded_in_script", "lolbin_mshta", "lolbin_pwsh", "lolbin_clear_eventlog", "lolbin_register_task",
                     "lolbin_busybox", "lolbin_bash"):
            self.assertIn(name, rs.SUGGEST)


class Score(unittest.TestCase):
    def test_score_is_caught_over_tried_and_matches_the_record(self):
        rep = rs.score("T1218.011")["T1218.011_rundll32_suspicious_execution"]
        self.assertEqual(rep["caught"] + len(rep["misses"]), rep["tried"])
        self.assertEqual(rep["score"], round(100 * rep["caught"] / rep["tried"]))
        rec = json.loads(rs.RECORD.read_text(encoding="utf-8"))["T1218.011_rundll32_suspicious_execution"]
        self.assertEqual(rec, {"score": rep["score"], "misses": sorted(m["id"] for m in rep["misses"])})

    def test_a_rule_no_rewriting_reaches_has_no_score(self):
        rep = rs.score("T1685.002")["T1685.002_azure_diagnostic_setting_deleted"]
        self.assertEqual((rep["tried"], rep["score"]), (0, None))
        rec = json.loads(rs.RECORD.read_text(encoding="utf-8"))["T1685.002_azure_diagnostic_setting_deleted"]
        self.assertIsNone(rec["score"])

    def test_every_detection_is_recorded(self):
        rec = json.loads(rs.RECORD.read_text(encoding="utf-8"))
        self.assertEqual(sorted(rec), sorted(d.id for d in load_detections()))


if __name__ == "__main__":
    unittest.main()

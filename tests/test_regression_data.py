"""rasd datasets sigmahq: SigmaHQ's regression samples read as RASD reads an export, and results held to the rules."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import regression_data as rd  # noqa: E402
from replay import route  # noqa: E402

SYSMON = {"Event": {"#attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"},
                    "System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}}, "EventID": 1,
                               "TimeCreated": {"#attributes": {"SystemTime": "2025-12-25T14:30:27.369114Z"}},
                               "EventRecordID": 16094, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "host1"},
                    "EventData": {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                  "CommandLine": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
                                  "OriginalFileName": "PowerShell.EXE"}}}
CLEARED = {"Event": {"System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Eventlog"}}, "EventID": {"#text": "1102"},
                                "Channel": "Security", "Computer": "dc1"},
                     "UserData": {"LogFileCleared": {"SubjectUserName": "admin", "SubjectDomainName": "LAB"}}}}


class Reader(unittest.TestCase):
    def test_an_evtx_export_reads_as_the_native_fields(self):
        ev = rd.flatten(SYSMON)
        self.assertEqual((ev["EventID"], ev["Channel"], ev["Provider_Name"], ev["Computer"]),
                         (1, "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", "host1"))
        self.assertTrue(ev["CommandLine"].startswith("powershell.exe -enc"))
        self.assertEqual(route(ev), "process_creation")
        cleared = rd.flatten(CLEARED)
        self.assertEqual((cleared["EventID"], cleared["SubjectUserName"]), (1102, "admin"))

    def test_records_pretty_printed_concatenated_or_after_a_record_line_are_all_read(self):
        text = "Record 1\n" + json.dumps(SYSMON, indent=2) + "\nRecord 2\n" + json.dumps(CLEARED) + "\n" + json.dumps([SYSMON, SYSMON])
        self.assertEqual(len(rd.read_events(text)), 4)


class Results(unittest.TestCase):
    def test_the_committed_results_are_current_and_rendered(self):
        self.assertEqual(rd.check(), [])
        res = json.loads(rd.RESULTS.read_text(encoding="utf-8"))
        self.assertEqual(len(res["samples"]), len(json.loads(rd.CATALOG.read_text(encoding="utf-8"))["samples"]))
        for det, v in res["detections"].items():
            self.assertLessEqual(v["fired"], v["samples"], det)
            self.assertEqual(len(v["quiet"]), v["samples"] - v["fired"], det)
            self.assertTrue(all(q["cause"] in ("no event of its log source", "events reached the rule and did not match")
                                for q in v["quiet"]), det)

    def test_a_changed_rule_makes_the_results_stale(self):
        with mock.patch.object(rd, "rules_digest", return_value="0" * 64):
            self.assertTrue(any("other rules" in e for e in rd.check()))

    def test_nothing_of_a_sample_is_copied(self):
        res = json.loads(rd.RESULTS.read_text(encoding="utf-8"))
        for v in res["samples"].values():
            self.assertEqual(set(v), {"sha256", "events", "routed", "fired", "own"})
            self.assertTrue(all(isinstance(n, int) for n in [v["events"], *v["routed"].values(), *v["fired"].values()]))
        for v in res["detections"].values():
            for q in v["quiet"]:
                self.assertEqual(set(q), {"sample", "sigma_rule", "cause"})


if __name__ == "__main__":
    unittest.main()

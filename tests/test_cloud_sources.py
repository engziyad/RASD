"""Cloud control-plane sources: AWS CloudTrail records are routed, timed and read from the files a trail delivers, and the
playbook of a cloud detection collects the cloud's own record."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import datasets  # noqa: E402
import playbook  # noqa: E402
import replay  # noqa: E402
from common import find_detection  # noqa: E402
from convert import logsource_key  # noqa: E402
from sigma_engine import matches  # noqa: E402

AWS = "T1685.002_aws_cloudtrail_logging_stopped"


class CloudTrail(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = find_detection(AWS)
        cls.tps = cls.det.tests("true_positive")

    def test_a_record_is_routed_to_its_rule_and_carries_its_time(self):
        for ev in self.tps:
            self.assertEqual(replay.route(ev), logsource_key(self.det.rule), ev["_case"])
        self.assertEqual(replay.parse_time(self.tps[0]).isoformat(), "2026-12-13T06:10:41")
        self.assertIsNone(replay.route({"eventName": "StopLogging", "eventSource": "cloudtrail.example.com"}))

    def test_a_trail_file_is_read_record_by_record(self):
        a, b = self.tps[0], self.tps[1]
        recs = list(datasets.text_records("cloudtrail-json", json.dumps({"Records": [a, b]})))
        self.assertEqual([n for n, _sha, _ev in recs], [1, 2])
        self.assertEqual(recs[1][2]["eventName"], "DeleteTrail")
        same = list(datasets.text_records("cloudtrail-json", json.dumps({"Records": [dict(reversed(list(a.items())))]})))
        self.assertEqual(same[0][1], recs[0][1], "the record's hash does not depend on the order of its keys")
        self.assertEqual(list(datasets.text_records("cloudtrail-json", "{not json")), [(1, "", None)])

    def test_success_is_no_error_code_or_the_splunk_add_on_s_success(self):
        stop = self.tps[0]
        self.assertTrue(matches(self.det.rule, stop))
        self.assertTrue(matches(self.det.rule, {**stop, "errorCode": "success"}))
        for refused in ("AccessDenied", "TrailNotFoundException"):
            self.assertFalse(matches(self.det.rule, {**stop, "errorCode": refused}), refused)


class Playbook(unittest.TestCase):
    def test_a_cloud_detection_collects_the_cloud_s_own_record(self):
        items = playbook.load_items()
        shell, aws = playbook._host_commands(items[AWS])
        self.assertEqual(shell, "bash")
        self.assertIn("for name in StopLogging DeleteTrail; do", aws)
        self.assertTrue(any("aws cloudtrail lookup-events" in line for line in aws))
        _shell, az = playbook._host_commands(items["T1685.002_azure_diagnostic_setting_deleted"])
        self.assertTrue(any('IN("microsoft.insights/diagnosticsettings/delete")' in line for line in az), az)
        self.assertFalse(any("sudo cp" in line for line in aws + az))


if __name__ == "__main__":
    unittest.main()

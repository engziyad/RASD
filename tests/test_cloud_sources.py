"""Cloud and cluster control-plane sources: AWS CloudTrail records and Kubernetes audit records are routed, timed and read
from the files their sources write, and the playbook of a cloud detection collects the cloud's own record."""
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
K8S = "T1552.007_kubernetes_secret_read"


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


class KubernetesAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = find_detection(K8S)
        cls.tps = cls.det.tests("true_positive")

    def test_a_record_is_routed_to_its_rule_and_carries_its_time(self):
        for ev in self.tps + self.det.tests("true_negative"):
            self.assertEqual(replay.route(ev), logsource_key(self.det.rule), ev["_case"])
        self.assertEqual(replay.parse_time(self.tps[0]).isoformat(), "2026-12-13T10:20:31.512345")

    def test_a_record_that_only_resembles_one_is_not_routed(self):
        self.assertIsNone(replay.route({"kind": "Event", "apiVersion": "v1", "reason": "Pulled"}), "a core Event object")
        self.assertIsNone(replay.route({"type": "DELETED", "object": {"kind": "Event"}}), "a watch notification")

    def test_an_audit_log_is_read_line_by_line(self):
        text = "".join(json.dumps(ev) + "\n" for ev in self.tps[:2])
        records = list(datasets.text_records("k8s-audit-json", text))
        self.assertEqual([n for n, _sha, _ev in records], [1, 2])
        self.assertEqual(records[1][2]["verb"], "list")

    def test_an_extract_keeps_the_objects_a_dotted_field_reads(self):
        plan = datasets.build_plan()
        self.assertTrue({"kind", "apiVersion"} <= plan.keep, "the keys that route the record")
        self.assertIn("objectRef.resource", plan.keep)

    def test_identities_are_compared_in_exact_case(self):
        ev = dict(self.det.tests("true_negative")[0])
        self.assertFalse(matches(self.det.rule, ev), "a kubelet")
        ev["user"] = {**ev["user"], "username": "System:Node:rasd-lab-worker"}
        self.assertTrue(matches(self.det.rule, ev), "System:Node:x is another identity than a kubelet")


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
        _shell, k8s = playbook._host_commands(items[K8S])
        self.assertTrue(any('.objectRef.resource == "secrets"' in line for line in k8s), k8s)
        self.assertTrue(any("kube-apiserver-audit.log" in line for line in k8s), k8s)


if __name__ == "__main__":
    unittest.main()

"""Cloud and cluster control-plane sources: AWS CloudTrail records and Kubernetes audit records are routed, timed and read
from the files their sources write, and the playbook of a cloud detection collects the cloud's own record."""
import json
import sys
import tempfile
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
ENTRA = "T1098.001_entra_application_credential_added"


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


class EntraAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = find_detection(ENTRA)
        cls.tps = cls.det.tests("true_positive")

    def test_a_record_is_routed_to_its_rule_and_carries_its_time(self):
        for ev in self.tps + self.det.tests("true_negative"):
            self.assertEqual(replay.route(ev), logsource_key(self.det.rule), ev["_case"])
        self.assertEqual(replay.parse_time(self.tps[0]).isoformat(), "2026-12-13T19:40:12.345678")

    def test_a_sign_in_record_of_the_same_export_is_not_an_audit_record(self):
        sign_in = {**self.tps[0], "category": "NonInteractiveUserSignInLogs", "operationName": "Sign-in activity"}
        self.assertIsNone(replay.route(sign_in))
        self.assertIsNone(replay.route({**self.tps[0], "properties": "not an object"}))

    def test_an_azure_activity_record_carries_its_time(self):
        ev = find_detection("T1685.002_azure_diagnostic_setting_deleted").tests("true_positive")[0]
        self.assertEqual(replay.parse_time(ev).isoformat(), "2026-12-13T01:31:40.118223")

    def test_an_export_is_read_line_by_line(self):
        text = "".join(json.dumps(ev, ensure_ascii=False) + "\n" for ev in self.tps[:2])
        records = list(datasets.text_records("azure-json", text))
        self.assertEqual([n for n, _sha, _ev in records], [1, 2])
        self.assertEqual(records[1][2]["properties"]["result"], "success")

    def test_the_activity_is_read_with_its_en_dash_and_trailing_space(self):
        ev = self.tps[1]
        self.assertTrue(ev["properties"]["activityDisplayName"].endswith(" management "))
        self.assertIn("\u2013", ev["properties"]["activityDisplayName"])
        self.assertTrue(matches(self.det.rule, ev))
        removed = {**ev, "properties": {**ev["properties"], "activityDisplayName": "Remove service principal credentials"}}
        self.assertFalse(matches(self.det.rule, removed))


class KindJudge(unittest.TestCase):
    MARKER = "rasd_0a1b2c3d"

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "red" / "linux" / "k8s_secret_read" / "kind"))
        import judge
        cls.judge = judge

    def record(self, verb, username, stage="ResponseComplete", namespace="rasd-0a1b2c3d", status=None):
        ev = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "stage": stage, "verb": verb,
              "requestReceivedTimestamp": "2026-12-13T13:05:49.000000Z", "user": {"username": username},
              "objectRef": {"resource": "secrets", "namespace": namespace, "name": "rasd-token"},
              "responseStatus": {"code": 200}}
        if status:
            ev["responseStatus"] = {"code": 403, "status": status}
        return ev

    def run_of(self, *, with_list=True):
        sa = "system:serviceaccount:rasd-0a1b2c3d:rasd-0a1b2c3d"
        events = [self.record("get", "kubernetes-admin", stage="RequestReceived"),
                  self.record("get", "kubernetes-admin"),
                  self.record("list", "system:serviceaccount:kube-system:namespace-controller"),
                  self.record("get", sa, status="Failure"),
                  self.record("watch", "system:apiserver", stage="ResponseStarted", namespace=None)]
        if with_list:
            events.append(self.record("list", sa))
        return events

    def runs(self, test="k8s_secret_read"):
        return [{"test": test, "marker": self.MARKER}]

    def test_the_runs_are_read_from_the_runner_s_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "emulation-results.json").write_text(json.dumps([{"test": "k8s_secret_read",
                                                                         "marker": self.MARKER}]))
            self.assertEqual(self.judge.runs_of([Path(tmp)]), self.runs())
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(SystemExit):
            Path(tmp, "emulation-results.json").write_text(json.dumps([{"test": "k8s_secret_read", "marker": "not-a-marker"}]))
            self.judge.runs_of([Path(tmp)])

    def test_a_run_passes_only_when_both_reads_fire_and_nothing_else_does(self):
        verdict = self.judge.judge(self.run_of(), self.runs())
        run = verdict["runs"][0]
        self.assertEqual(verdict["verdict"], "PASS", run["checks"])
        self.assertEqual(run["records_of_the_run"], 5)
        self.assertEqual((run["checks"]["admin_get"]["fired"], run["checks"]["service_account_list"]["fired"]), (1, 1))
        missing = self.judge.judge(self.run_of(with_list=False), self.runs())
        self.assertEqual(missing["verdict"], "FAIL")
        self.assertFalse(missing["runs"][0]["checks"]["service_account_list"]["ok"])

    def test_the_cluster_s_own_records_stay_quiet_but_for_what_the_judge_expects(self):
        outside = self.record("get", "kubernetes-admin", namespace="default")
        verdict = self.judge.judge([*self.run_of(), outside], self.runs())
        self.assertEqual(verdict["verdict"], "FAIL")
        self.assertEqual([a["namespace"] for a in verdict["outside_the_runs"]["unexplained"]], ["default"])
        kubeadm = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "stage": "ResponseComplete", "verb": "create",
                   "level": "Request", "requestReceivedTimestamp": "2026-12-16T19:16:47.000000Z",
                   "user": {"username": "kubernetes-super-admin"},
                   "objectRef": {"resource": "clusterrolebindings", "name": "kubeadm:cluster-admins"},
                   "requestObject": {"metadata": {"name": "kubeadm:cluster-admins"},
                                     "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}},
                   "responseStatus": {"code": 201}}
        verdict = self.judge.judge([*self.run_of(), kubeadm], self.runs())
        self.assertEqual(verdict["verdict"], "PASS", verdict["outside_the_runs"])
        self.assertEqual(len(verdict["outside_the_runs"]["expected"]), 1)


class Contracts(unittest.TestCase):
    TEXT_LISTS = (("triage", "first_checks"), ("triage", "escalate_if"), ("response", "evidence"),
                  ("response", "containment"), ("detection_logic", "blind_spots"), ("data_contract", "required_events"))

    def test_every_text_item_of_a_contract_is_text(self):
        import yaml
        for path in sorted((ROOT / "detect" / "detections").glob("*/contract.yml")):
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            for section, key in self.TEXT_LISTS:
                for item in (doc.get(section) or {}).get(key) or []:
                    self.assertIsInstance(item, str, f"{path.parent.name} {section}.{key}: an unquoted ': ' made an item a mapping")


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
        _shell, entra = playbook._host_commands(items[ENTRA])
        text = "\n".join(entra)
        self.assertIn("auditLogs/directoryAudits", text)
        self.assertIn('"add service principal credentials"', text)
        self.assertIn('"update application \u2013 certificates and secrets management"', text)
        self.assertNotIn("activity-log", text, "the Entra audit log is not the subscription's activity log")


if __name__ == "__main__":
    unittest.main()

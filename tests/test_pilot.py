"""The pilot: an export row the engine can read, and a standing rule that cannot be reached early."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import pilot  # noqa: E402


def readings(verdicts: list[str], baseline: int = 24) -> list[dict]:
    out = [{"kind": "baseline day", "read_at": f"b{i}", "verdicts": {"D": "READY"}} for i in range(baseline)]
    out += [{"kind": "health", "read_at": f"h{i}", "verdicts": {"D": v}} for i, v in enumerate(verdicts)]
    return out


class Rows(unittest.TestCase):
    def test_a_windows_record_gets_its_event_data_channel_and_times(self):
        raw = ("<Event><System><Channel>Security</Channel></System><EventData>"
               "<Data Name='ObjectName'>C:\\Shares\\a.txt</Data><Data Name='SubjectUserName'>pilot_u1</Data></EventData></Event>")
        row = pilot.row_of({"_time": "2026-12-08 00:33:20.000 UTC", "rasd_epoch": "1796690000", "rasd_indexed": "1796690030", "index": "wineventlog", "host": "FS01",
                            "EventCode": "4663", "_raw": raw, "punct": "x", "date_hour": "2"})
        self.assertEqual(row["EventID"], 4663)
        self.assertEqual(row["Channel"], "Security")
        self.assertEqual(row["ObjectName"], "C:\\Shares\\a.txt")
        self.assertEqual(row["Computer"], "FS01")
        self.assertEqual(row["TimeCreated"], "2026-12-08T00:33:20.000Z")
        self.assertEqual(row["IngestionTime"], "2026-12-08T00:33:50.000Z")
        self.assertNotIn("punct", row)
        self.assertNotIn("rasd_epoch", row)
        self.assertNotIn("date_hour", row)

    def test_a_web_request_is_also_named_as_the_rules_name_it(self):
        row = pilot.row_of({"rasd_epoch": "1796690000.25", "index": "web", "host": "web01", "clientip": "192.168.56.132",
                            "uri_path": "/about", "status": "200", "method": "GET", "_raw": "x"})
        self.assertEqual((row["c-ip"], row["cs-uri-stem"], row["sc-status"], row["cs-method"]),
                         ("192.168.56.132", "/about", "200", "GET"))

    def test_splunk_metadata_is_left_out_so_an_event_routes_by_what_it_is(self):
        from replay import route
        web = pilot.row_of({"rasd_epoch": "1796690000", "index": "web", "host": "web01", "source": "/var/log/rasd-web/access.log",
                            "sourcetype": "access_combined", "clientip": "192.168.56.132", "uri_path": "/", "status": "200", "_raw": "x"})
        decoy = pilot.row_of({"rasd_epoch": "1796690000", "index": "deception", "host": "lab-web01", "source": "/lab/canary/opencanary.log",
                              "logtype": "4000", "node_id": "lab-canary-01", "src_host": "192.168.56.128", "_raw": "{}"})
        self.assertNotIn("source", web)
        self.assertEqual(route(web), "webserver")
        self.assertEqual(route(decoy), "opencanary/honeypot")
        self.assertEqual(decoy["Computer"], "lab-canary-01")

    def test_web_names_are_not_given_to_other_indexes(self):
        row = pilot.row_of({"rasd_epoch": "1796690000", "index": "sysmon", "host": "FS01", "status": "0x0", "_raw": "x"})
        self.assertNotIn("sc-status", row)


class Standing(unittest.TestCase):
    def one(self, verdicts: list[str]) -> dict:
        return pilot.summarise(readings(verdicts), 7)["detections"][0]

    def test_a_full_healthy_week_is_standing(self):
        row = self.one(["healthy"] * 168)
        self.assertTrue(row["standing_in_pilot"])
        self.assertEqual((row["hours_read"], row["hours_healthy"]), (168, 168))

    def test_six_days_is_not_yet_standing(self):
        self.assertFalse(self.one(["healthy"] * 144)["standing_in_pilot"])

    def test_the_baseline_day_does_not_count_towards_the_week(self):
        doc = pilot.summarise(readings([], baseline=200), 7)
        self.assertEqual((doc["baseline_hours"], doc["health_hours"], doc["standing_in_pilot"]), (200, 0, 0))

    def test_a_blind_hour_in_the_last_day_is_not_standing(self):
        self.assertFalse(self.one(["healthy"] * 160 + ["blind"] + ["healthy"] * 7)["standing_in_pilot"])

    def test_a_few_bad_hours_early_in_the_week_are_within_the_allowance(self):
        self.assertTrue(self.one(["degraded"] * 8 + ["healthy"] * 160)["standing_in_pilot"])

    def test_too_many_bad_hours_are_not(self):
        self.assertFalse(self.one(["degraded"] * 20 + ["healthy"] * 148)["standing_in_pilot"])

    def test_every_report_says_it_is_a_pilot(self):
        self.assertEqual(pilot.summarise([], 7)["environment"], "lab pilot, not production")


if __name__ == "__main__":
    unittest.main()

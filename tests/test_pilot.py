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

    def test_a_reading_of_no_record_at_all_is_not_an_hour_read(self):
        """16 Dec 2026: 97 of the pilot's 166 readings held no record, all of them after the lab SIEM refused searches."""
        doc = pilot.summarise(readings(["healthy"] * 3) + [{"kind": "health", "read_at": f"e{i}", "events": 0,
                                                             "verdicts": {"D": "unknown"}} for i in range(5)], 7)
        self.assertEqual((doc["health_hours"], doc["empty_hours"], doc["empty_from"]), (3, 5, "e0"))
        self.assertEqual((doc["detections"][0]["hours_read"], doc["detections"][0]["latest"]), (3, "healthy"))


if __name__ == "__main__":
    unittest.main()


class WhatTheRecordItselfSays(unittest.TestCase):
    RAW = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog'/>"
           "<EventID>104</EventID><EventRecordID>48211</EventRecordID><Channel>System</Channel><Computer>FS01.lab.local</Computer>"
           "</System><UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
           "<SubjectUserName>SYSTEM</SubjectUserName><Channel>rasd-canary-0123456789ab</Channel><BackupPath></BackupPath>"
           "</LogFileCleared></UserData></Event>")

    def row(self, raw=None):
        return pilot.row_of({"_raw": raw or self.RAW, "host": "FS01", "EventCode": "104", "rasd_epoch": "1796728855"})

    def test_a_clear_names_the_log_that_was_cleared(self):
        row = self.row()
        self.assertEqual((row["Channel"], row["Channel_Cleared"]), ("System", "rasd-canary-0123456789ab"))
        self.assertEqual(row["SubjectUserName"], "SYSTEM")

    def test_the_record_number_is_kept_as_a_number(self):
        self.assertEqual(self.row()["EventRecordID"], 48211)

    def test_a_record_without_user_data_gains_nothing(self):
        raw = "<Event><System><EventID>1</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name='Image'>C:\\a.exe</Data></EventData></Event>"
        row = self.row(raw)
        self.assertNotIn("Channel_Cleared", row)
        self.assertEqual(row["Image"], "C:\\a.exe")

    def test_an_export_can_take_what_arrived_instead_of_what_is_stamped(self):
        by_time, by_arrival = pilot.export_search("-24h@h", "now"), pilot.export_search("-24h@h", "now", arrived=True)
        self.assertIn("earliest=-24h@h latest=now", by_time)
        self.assertNotIn("_index_earliest", by_time)
        self.assertIn("earliest=-30d _index_earliest=-24h@h _index_latest=now", by_arrival)


class RareCanaries(unittest.TestCase):
    def setUp(self):
        import canary
        self.canary = canary
        self.rows = canary.plan("r1", [("lab-fs01", "windows"), ("lab-kali", "linux")], rare=True)

    def test_rare_kinds_are_planned_for_windows_only_and_only_on_request(self):
        rare = [r for r in self.rows if r["source"] in self.canary.RARE]
        self.assertEqual({r["host"] for r in rare}, {"lab-fs01"})
        self.assertEqual(len(rare), len(self.canary.RARE))
        plain = self.canary.plan("r1", [("lab-fs01", "windows")])
        self.assertFalse([r for r in plain if r["source"] in self.canary.RARE])

    def test_every_rare_kind_says_what_it_proves_and_where_it_must_arrive(self):
        for kind in self.canary.RARE:
            self.assertIn(kind, self.canary.PROVES)
            self.assertIn(kind, self.canary.EXPECT)
            self.assertIn(kind, self.canary.INDEXES)

    def test_whatever_a_rare_canary_creates_it_removes(self):
        script = self.canary.windows_script([r for r in self.rows if r["host"] == "lab-fs01"])
        for made, removed in (("sc.exe create", "sc.exe delete"), ("New-EventLog", "Remove-EventLog"),
                              ("Set-Content", "Remove-Item"), ("Set-ItemProperty", "Remove-ItemProperty")):
            self.assertIn(made, script)
            self.assertGreater(script.index(removed), script.index(made))

    def test_a_decoy_is_touched_only_when_its_address_is_given(self):
        rows = self.canary.plan("r1", [("lab-fs01", "windows"), ("lab-kali", "linux")], decoy="http://192.168.56.131")
        mine = [r for r in rows if r["source"] == "decoy"]
        self.assertEqual([(r["host"], r["index"]) for r in mine], [("lab-fs01", "deception")])
        script = self.canary.windows_script([r for r in rows if r["host"] == "lab-fs01"], "http://192.168.56.131")
        self.assertIn(f'username="rasd-canary-{mine[0]["token"]}"', script)
        self.assertIn('-Uri "http://192.168.56.131/index.html"', script)
        self.assertNotIn("Invoke-WebRequest", self.canary.windows_script([r for r in self.rows if r["host"] == "lab-fs01"]))

    def test_a_decoy_address_that_could_carry_a_command_is_refused(self):
        for bad in ('http://h/"; Remove-Item C:\\ -Recurse #', "http://h/path", "ftp://h", "h"):
            with self.assertRaises(SystemExit):
                self.canary.decoy_script("0123456789ab", bad)

    def test_the_security_log_is_never_cleared(self):
        script = self.canary.windows_script([r for r in self.rows if r["host"] == "lab-fs01"])
        self.assertNotIn("Clear-EventLog", script)
        self.assertNotRegex(script, r"(?i)wevtutil(\.exe)? cl (security|system|application)\b")


class Pulse(unittest.TestCase):
    def setUp(self):
        import canary
        self.canary = canary
        self.hosts = [("lab-fs01", "windows"), ("lab-dc01", "windows"), ("lab-kali", "linux")]
        self.rows = canary.pulse_plan("p1", self.hosts, "http://192.168.56.131")

    def script(self, host="lab-fs01", **kw):
        args = {"decoy": "http://192.168.56.131", "every": 20, "days": 8, **kw}
        return self.canary.pulse_script("p1", host, [r for r in self.rows if r["host"] == host], **args)

    def test_a_pulse_beats_on_windows_hosts_and_touches_the_decoy_from_one(self):
        self.assertEqual({r["host"] for r in self.rows}, {"lab-fs01", "lab-dc01"})
        self.assertEqual([r["host"] for r in self.rows if r["source"] == "decoy"], ["lab-fs01"])
        self.assertNotIn("Invoke-WebRequest", self.script("lab-dc01"))

    def test_every_beat_says_where_it_must_arrive(self):
        for r in self.rows:
            self.assertIn(r["source"], self.canary.EXPECT)

    def test_whatever_the_task_raises_reads_as_a_canary(self):
        import replay
        script = self.script()
        name = f"rasd-canary-{self.canary.token('p1', 'lab-fs01', 'pulse')}"
        self.assertIn(f'-TaskName "{name}"', script)
        self.assertTrue(replay.canary_of({"_event": {"CommandLine": f'powershell.exe -File "C:\\ProgramData\\{name}\\beat.ps1"'}}))
        for r in self.rows:
            if r["host"] == "lab-fs01":
                self.assertIn(r["token"], script)

    def test_a_pulse_ends_by_itself_and_is_bounded(self):
        self.assertIn("-RepetitionDuration (New-TimeSpan -Days 8)", self.script())
        for bad in ({"every": 1}, {"every": 5000}, {"days": 0}, {"days": 90}):
            with self.assertRaises(SystemExit):
                self.script(**bad)

    def test_removing_leaves_nothing_registered_and_writes_nothing(self):
        script = self.script(remove=True)
        self.assertIn("Unregister-ScheduledTask", script)
        self.assertIn("Remove-Item", script)
        self.assertNotIn("Register-ScheduledTask -TaskName", script.replace("Unregister-ScheduledTask -TaskName", ""))
        self.assertNotIn("Set-Content", script)

    def test_installing_twice_replaces_the_first(self):
        script = self.script()
        self.assertLess(script.index("Unregister-ScheduledTask"), script.index("Register-ScheduledTask -TaskName"))

    def test_the_script_survives_a_path_that_flattens_its_lines(self):
        script = self.script()
        self.assertNotIn("@'", script)
        for line in script.splitlines():
            self.assertEqual(line.count("'") % 2, 0, line)
            self.assertEqual(line.count("(") - line.count(")"), 0, line)

    def test_a_record_that_holds_several_tokens_answers_for_each(self):
        # Seen on the lab: the script block record held the whole beat, and only its first token was read.
        spl = self.canary.verify_search(self.rows, last=True)
        self.assertIn("max_match=0", spl)
        self.assertIn("mvexpand tok", spl)
        self.assertIn("max(_time)", spl)
        self.assertIn("min(_time)", self.canary.verify_search(self.rows))

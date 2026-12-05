"""The SIEM pipeline, measured (purple/pipeline): every number recomputed from the times the lab kept."""
import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "red" / "lab"))

import pipeline  # noqa: E402
import pipeline_lab  # noqa: E402

T0 = 1796461200.0


def synthetic(delays: list[float], outage: list[float | None]) -> dict:
    """A run of len(delays) measured steps a minute apart, and steps while the forwarder was down."""
    run_steps, got = [], []
    for i, delay in enumerate(delays, 1):
        t = T0 + 60 * (i - 1)
        utc = f"2026-12-05T09:{(i - 1) % 60:02d}:00.0000000Z"
        run_steps.append({"phase": "measure", "n": i, "command_line": f"p -enc {i}", "utc": utc, "exit_code": 0})
        got.append({"phase": "measure", "n": i, "ran_utc": utc, "event": t, "indexed": t + 4, "alert": t + delay})
    for i, late in enumerate(outage, 1):
        utc = f"2026-12-05T10:{i:02d}:00.0000000Z"
        t = pipeline.when(utc).timestamp()
        run_steps.append({"phase": "outage", "n": i, "command_line": f"p -enc o{i}", "utc": utc, "exit_code": 0})
        got.append({"phase": "outage", "n": i, "ran_utc": utc, "event": None if late is None else t,
                    "indexed": None if late is None else t + late, "alert": None})
    return {"name": "synthetic",
            "run": {"marker": "rasd_x", "host": "FS01", "interval_seconds": 60, "steps": run_steps,
                    "outage": {"stopped_utc": "2026-12-05T10:00:00Z", "started_utc": "2026-12-05T10:15:00Z", "minutes": 15}},
            "result": {"detection": "T1059.001_powershell_encoded_command", "steps": got,
                       "watchdog": {"results": 1, "rows": [{"carrier": "Sysmon", "host": "FS01", "events": "40", "late": "12", "p95_lag": "830"}]}},
            "about": {"date": "2026-12-05", "host": "FS01", "siem": "Splunk", "how": "a test"}}


class Numbers(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        values = [float(v) for v in range(1, 21)]
        self.assertEqual(pipeline.nearest_rank(values, 0.50), 10)
        self.assertEqual(pipeline.nearest_rank(values, 0.95), 19)
        self.assertEqual(pipeline.summary(values), {"n": 20, "min": 1, "p50": 10, "p95": 19, "max": 20})
        self.assertEqual(pipeline.summary([]), {"n": 0})

    def test_the_schedule_is_read_from_the_app_the_repository_ships(self):
        self.assertEqual(pipeline.schedule("T1059.001_powershell_encoded_command"),
                         {"cron_minutes": 5, "window": [10, 5], "low": 300, "high": 600})

    def test_a_measured_delay_outside_what_the_schedule_allows_is_named(self):
        m = pipeline.measure(synthetic([400, 500, 1200], []))
        self.assertEqual(m["outside"], [3])
        self.assertEqual(m["pipeline"]["n"], 3)
        self.assertIn("Outside it: steps 3.", pipeline.page([synthetic([400, 500, 1200], [])]))

    def test_an_outage_step_indexed_late_and_never_alerted_is_shown_so(self):
        r = synthetic([400] * 5, [900.0, None])
        m = pipeline.measure(r)
        self.assertEqual(m["down"], [{"n": 1, "indexed_after": 900.0, "alerted": False},
                                     {"n": 2, "indexed_after": None, "alerted": False}])
        text = pipeline.page([r])
        self.assertIn("| outage 1 | 15.0 min | none |", text)
        self.assertIn("| outage 2 | never | none |", text)


class Refusals(unittest.TestCase):
    def setUp(self):
        self.r = synthetic([400, 450, 500], [900.0])

    def test_a_whole_run_has_no_problems(self):
        self.assertEqual(pipeline.problems([self.r]), [])

    def test_two_sides_that_list_different_steps_are_refused(self):
        r = copy.deepcopy(self.r)
        r["result"]["steps"].pop()
        self.assertTrue(any("same steps" in p for p in pipeline.problems([r])))

    def test_an_event_far_from_its_step_is_refused(self):
        r = copy.deepcopy(self.r)
        r["result"]["steps"][0]["event"] += 600
        self.assertTrue(any("within two minutes" in p for p in pipeline.problems([r])))

    def test_an_alert_before_its_event_is_refused(self):
        r = copy.deepcopy(self.r)
        r["result"]["steps"][1]["alert"] = r["result"]["steps"][1]["event"] - 1
        self.assertTrue(any("an alert before its event" in p for p in pipeline.problems([r])))


class Kept(unittest.TestCase):
    def test_every_kept_run_recomputes_and_the_page_is_current(self):
        items = pipeline.runs()
        self.assertEqual(pipeline.problems(items), [])
        self.assertEqual(pipeline.PAGE.read_text(encoding="utf-8"), pipeline.page(items))


class LabSide(unittest.TestCase):
    def test_each_step_is_matched_to_its_own_event_and_the_alert_that_holds_it(self):
        run = {"host": "FS01.lab.local", "steps": [
            {"phase": "measure", "n": 1, "command_line": '"C:\\p.exe" -enc AAA', "utc": "2026-12-05T09:00:00Z"},
            {"phase": "outage", "n": 1, "command_line": '"C:\\p.exe" -enc BBB', "utc": "2026-12-05T09:40:00Z"},
            {"phase": "outage", "n": 2, "command_line": '"C:\\p.exe" -enc CCC', "utc": "2026-12-05T09:41:00Z"}]}
        events = [{"host": "FS01", "CommandLine": '"c:\\p.exe"  -enc AAA', "rasd_time": "100", "rasd_indextime": "103"},
                  {"host": "FS01", "CommandLine": '"C:\\p.exe" -enc BBB', "rasd_time": "2500", "rasd_indextime": "3400"},
                  {"host": "OTHER", "CommandLine": '"C:\\p.exe" -enc CCC', "rasd_time": "2560", "rasd_indextime": "2561"}]
        alerts = [{"alert_host": "FS01", "first_event": "90", "last_event": "110", "trigger_time": "520"},
                  {"alert_host": "FS01", "first_event": "95", "last_event": "100", "trigger_time": "820"}]
        got = pipeline_lab.match(run, events, alerts)
        self.assertEqual([(g["event"], g["indexed"], g["alert"]) for g in got],
                         [(100.0, 103.0, 520.0), (2500.0, 3400.0, None), (None, None, None)])


if __name__ == "__main__":
    unittest.main()

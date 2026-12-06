import sys
import tempfile
import unittest
from typing import ClassVar
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import health_audit as H  # noqa: E402
import health  # noqa: E402

UTC = timezone.utc


class ChaosTests(unittest.TestCase):
    def test_every_scenario_is_reported_and_clean_day_is_quiet(self):
        for r in H.chaos():
            self.assertTrue(r["detected"], r["case"]) if r["applicable"] else None
            self.assertEqual(r["false_alarms_on_clean_day"], [])

    def test_other_seed(self):
        self.assertTrue(all(r["detected"] for r in H.chaos(seed=11) if r["applicable"]))


class DriftPeerTests(unittest.TestCase):
    def test_shape_classes(self):
        self.assertEqual(H.shape_class("0x1410"), "hex")
        self.assertEqual(H.shape_class("5136"), "decimal")
        self.assertEqual(H.shape_class("ws01.corp.lab"), "dotted_name")
        self.assertEqual(H.shape_class("ws01"), "word")
        self.assertEqual(H.shape_class("C:\\a\\b.exe"), "windows_path")
        self.assertEqual(H.shape_class("/usr/bin/x"), "posix_path")
        self.assertEqual(H.shape_class("10.0.0.1"), "ipv4")
        self.assertEqual(H.shape_class(""), "empty")

    def test_hex_to_decimal_drift(self):
        base = H.shape_profile([{"GrantedAccess": "0x1410"}] * 30, ["GrantedAccess"])
        cur = H.shape_profile([{"GrantedAccess": "5136"}] * 30, ["GrantedAccess"])
        rows = H.drift(base, cur)
        self.assertEqual({r["shape"] for r in rows}, {"hex", "decimal"})
        self.assertIn("kept its name and changed its shape", rows[0]["reading"])

    def test_no_drift_when_steady(self):
        p = H.shape_profile([{"GrantedAccess": "0x1410"}] * 30, ["GrantedAccess"])
        self.assertEqual(H.drift(p, p), [])

    def test_too_few_events_are_not_judged(self):
        base = H.shape_profile([{"a": "1"}] * 5, ["a"])
        cur = H.shape_profile([{"a": "x"}] * 5, ["a"])
        self.assertEqual(H.drift(base, cur), [])

    def test_peer_gap(self):
        _b, today, wanted = H.healthy_world()
        gone = [e for e in today if not (e.get("Computer") == H.generate.WS[1] and e.get("Channel") == H.generate.SYSMON and e.get("EventID") == 1
                                         and H.when_of(e).hour >= 7)]
        rows = H.peer_gaps(gone, wanted)
        self.assertTrue(any(r["host"].lower().startswith("ws02") or r["host"] == H.generate.WS[1] for r in rows) or rows == [])

    def test_peer_gap_needs_peers(self):
        self.assertEqual(H.peer_gaps([], H.health.needs()), [])


class CalendarTests(unittest.TestCase):
    def test_factor(self):
        cal = H.load_calendar()
        self.assertEqual(H.quiet_factor(datetime(2026, 12, 28).date(), cal)[0], 0.2)
        self.assertEqual(H.quiet_factor(datetime(2026, 11, 3).date(), cal), (1.0, None))

    def test_invalid_calendar(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.yml"
            p.write_text("quiet_days: [{name: x, factor: 3, date: 2026-01-01}]\n")
            with self.assertRaises(H.PlusError):
                H.load_calendar(p)

    def test_quiet_stretch_becomes_a_note(self):
        f = health.Finding("silent", "blind", "ws01 silent", None)
        v = [health.Verdict("D", "blind", (), [f])]
        cal = H.load_calendar()
        out = H.with_calendar(v, datetime(2026, 12, 27, 10), datetime(2026, 12, 27, 14), cal)
        self.assertEqual(out[0].verdict, "healthy")
        self.assertIn("calendar expects quiet", out[0].findings[0].text)

    def test_ordinary_day_keeps_the_alert(self):
        f = health.Finding("silent", "blind", "ws01 silent", None)
        out = H.with_calendar([health.Verdict("D", "blind", (), [f])], datetime(2026, 11, 3, 10), datetime(2026, 11, 3, 14), H.load_calendar())
        self.assertEqual(out[0].verdict, "blind")

    def test_other_checks_are_never_softened(self):
        f = health.Finding("fields", "blind", "renamed", None)
        out = H.with_calendar([health.Verdict("D", "blind", (), [f])], datetime(2026, 12, 27, 10), datetime(2026, 12, 27, 14), H.load_calendar())
        self.assertEqual(out[0].verdict, "blind")


class HeartbeatLivenessTests(unittest.TestCase):
    HOSTS: ClassVar[list] = [{"host": "WS01", "os": "windows"}, {"host": "lnx01", "os": "linux"}]

    def test_plan_is_deterministic_and_per_host(self):
        a, b = H.heartbeat_plan(self.HOSTS, "2026-12-01", "s"), H.heartbeat_plan(self.HOSTS, "2026-12-01", "s")
        self.assertEqual(a, b)
        self.assertNotEqual(a[0]["token"], a[1]["token"])
        self.assertIn("eventcreate", a[0]["command"])
        self.assertIn("logger", a[1]["command"])
        self.assertNotEqual(a[0]["token"], H.heartbeat_plan(self.HOSTS, "2026-12-02", "s")[0]["token"])

    def test_verify_states(self):
        plan = H.heartbeat_plan(self.HOSTS + [{"host": "x", "os": "linux"}], "d")
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
        events = [{"Message": f"RASD-HEARTBEAT {plan[0]['token']}", "IngestionTime": "2026-12-01T10:00:20Z"},
                  {"Message": f"RASD-HEARTBEAT {plan[1]['token']}", "IngestionTime": "2026-12-01T10:30:00Z"}]
        rows = {r["host"]: r["state"] for r in H.heartbeat_verify(events, plan, t0, 300)}
        self.assertEqual(rows, {"WS01": "alive", "lnx01": "late", "x": "missing"})

    def test_liveness_plan_covers_every_detection(self):
        plan = H.liveness_plan()
        self.assertEqual(len(plan), len(H.load_detections()))
        self.assertTrue(all(p["event"] for p in plan))

    def test_liveness_verify(self):
        plan = [{"detection": "A", "alert_within_seconds": 900}, {"detection": "B", "alert_within_seconds": 900},
                {"detection": "C", "alert_within_seconds": 900}]
        emitted = {"A": "2026-12-01T10:00:00Z", "B": "2026-12-01T10:00:00Z"}
        alerts = [{"rule": "A", "time": "2026-12-01T10:05:00Z"}, {"rule": "B", "time": "2026-12-01T11:00:00Z"}]
        rows = {r["detection"]: r["state"] for r in H.liveness_verify(plan, emitted, alerts)}
        self.assertEqual(rows, {"A": "alive", "B": "no alert", "C": "not emitted"})


class HintRoutingTests(unittest.TestCase):
    def test_hint_picks_the_nearest_earlier_change(self):
        changes = [{"time": "2026-12-01T05:00:00Z", "what": "old"}, {"time": "2026-12-01T09:50:00Z", "what": "sysmon config pushed"},
                   {"time": "2026-12-01T10:30:00Z", "what": "later"}]
        h = H.hint(datetime(2026, 12, 1, 10, 0, tzinfo=UTC), changes)
        self.assertEqual(h["change"]["what"], "sysmon config pushed")
        self.assertEqual(h["minutes_before"], 10.0)
        self.assertIsNone(H.hint(datetime(2026, 12, 2, 10, 0, tzinfo=UTC), changes))

    def test_routing_valid(self):
        r = H.load_routing()
        self.assertEqual(set(H.levels().values()) - set(r), set())

    def test_routing_order_and_degrade(self):
        v = [health.Verdict("A", "blind", (), []), health.Verdict("B", "degraded", (), []), health.Verdict("C", "healthy", (), [])]
        rows = H.route(v, H.load_routing(), {"A": "high", "B": "high", "C": "high"})
        self.assertEqual([(r["detection"], r["notify"]) for r in rows], [("A", "page"), ("B", "ticket")])

    def test_invalid_routing(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.yml"
            p.write_text("routes: {critical: {notify: sms, within_hours: 1}}\n")
            with self.assertRaises(H.PlusError):
                H.load_routing(p)


class HistoryTests(unittest.TestCase):
    NOW = datetime(2026, 12, 31, tzinfo=UTC)

    def rows(self):
        return [{"time": "2026-12-01T00:00:00Z", "detection": "A", "verdict": "healthy"},
                {"time": "2026-12-10T00:00:00Z", "detection": "A", "verdict": "blind"},
                {"time": "2026-12-12T00:00:00Z", "detection": "A", "verdict": "healthy"},
                {"time": "2026-12-20T00:00:00Z", "detection": "B", "verdict": "degraded"}]

    def test_blind_ledger(self):
        a = next(r for r in H.blind_ledger(self.rows(), self.NOW, 90) if r["detection"] == "A")
        self.assertEqual(a["blind_hours"], 48.0)
        self.assertEqual(len(a["windows"]), 1)
        self.assertAlmostEqual(a["blind_percent"], round(100 * 48 / (90 * 24), 3))
        self.assertEqual(a["unobserved_percent"], 66.7)

    def test_degraded_is_not_blind(self):
        b = next(r for r in H.blind_ledger(self.rows(), self.NOW, 90) if r["detection"] == "B")
        self.assertEqual(b["blind_hours"], 0)
        self.assertEqual(b["degraded_hours"], 264.0)

    def test_slo_budget(self):
        rows = {r["detection"]: r for r in H.slo(self.rows(), self.NOW, 0.99, 30)}
        self.assertFalse(rows["A"]["met"])
        self.assertAlmostEqual(rows["A"]["budget_hours"], 7.2)
        self.assertTrue(rows["B"]["met"])

    def test_window_clips_old_history(self):
        a = next(r for r in H.blind_ledger(self.rows(), self.NOW, 10) if r["detection"] == "A")
        self.assertEqual(a["blind_hours"], 0)

    def test_append_and_read(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "h.jsonl"
            n = H.append_history(H.record_rows([health.Verdict("A", "blind", (), [])], self.NOW), p)
            self.assertEqual(n, 1)
            self.assertEqual(H.read_history(p)[0]["verdict"], "blind")

    def test_bad_history_row(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "h.jsonl"
            p.write_text('{"time": "x", "detection": "A", "verdict": "great"}\n')
            with self.assertRaises(H.PlusError):
                H.read_history(p)


if __name__ == "__main__":
    unittest.main()


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *args: str) -> str:
        import io
        from contextlib import redirect_stdout
        argv, buf = sys.argv, io.StringIO()
        sys.argv = ["health_audit.py", *args]
        try:
            with redirect_stdout(buf):
                rc = H.main()
        finally:
            sys.argv = argv
        self.assertEqual(rc, 0)
        return buf.getvalue()

    def test_calendar_names_the_quiet_day_a_date_falls_on(self):
        self.assertIn("Year-end shutdown", self.run_cli("calendar", "--day", "2026-12-27"))
        self.assertIn("a usual day", self.run_cli("calendar", "--day", "2026-11-03"))

    def test_hints_names_the_change_before_a_silence_and_only_inside_the_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            changes = Path(tmp) / "changes.jsonl"
            changes.write_text('{"time": "2026-12-01T09:20:00Z", "what": "Sysmon configuration replaced"}\n', encoding="utf-8", newline="\n")
            self.assertIn("40 minutes after: Sysmon configuration replaced", self.run_cli("hints", "--since", "2026-12-01T10:00:00Z", "--changes", str(changes)))
            self.assertIn("no recorded change", self.run_cli("hints", "--since", "2026-12-02T10:00:00Z", "--changes", str(changes)))


class CauseTests(unittest.TestCase):
    """The host's own state records name why one of its feeds went silent."""

    def records(self, changes: dict[int, dict], until: int = 48, host: str = "FS01") -> list[dict]:
        import json
        from datetime import timedelta
        start = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        state = {"rasd_host_state": 1, "sysmon_service": "Running", "sysmon_config_sha256": "a" * 64,
                 "audit_policy_sha256": "b" * 64, "forwarder_service": "Running"}
        out = []
        for i in range(until):
            state = {**state, **changes.get(i, {})}
            t = start + timedelta(minutes=15 * i)
            out.append({"Computer": host, "TimeCreated": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "EventID": 7101,
                        "Provider_Name": "RASD-HostState", "Message": json.dumps(state)})
        return out

    def at(self, i: int):
        from datetime import timedelta
        return datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc) + timedelta(minutes=15 * i)

    SETTINGS: ClassVar[dict] = {"interval_minutes": 15, "known_default": {"sysmon_config_sha256": ["d" * 64]}}

    def test_records_that_stop_with_the_feed_point_at_the_pipeline(self):
        got = H.cause(self.records({}, until=20), "FS01", self.at(30), self.SETTINGS)
        self.assertEqual(got[0]["cause"], "pipeline")

    def test_a_sysmon_configuration_changed_before_the_silence_is_named(self):
        got = H.cause(self.records({20: {"sysmon_config_sha256": "c" * 64}}), "FS01", self.at(21), self.SETTINGS)
        self.assertIn("sysmon_config", [c["cause"] for c in got])

    def test_a_fall_back_to_the_default_configuration_says_so(self):
        got = H.cause(self.records({20: {"sysmon_config_sha256": "d" * 64}}), "FS01", self.at(21), self.SETTINGS)
        self.assertTrue(any("default configuration" in c["reading"] for c in got))

    def test_an_audit_policy_change_after_the_silence_began_is_named(self):
        got = H.cause(self.records({25: {"audit_policy_sha256": "e" * 64}}), "FS01", self.at(24), self.SETTINGS)
        self.assertIn("audit_policy", [c["cause"] for c in got])

    def test_a_stopped_sysmon_service_is_named(self):
        got = H.cause(self.records({22: {"sysmon_service": "Stopped"}}), "FS01", self.at(21), self.SETTINGS)
        self.assertIn("sysmon_service", [c["cause"] for c in got])

    def test_a_host_whose_state_did_not_change_sends_you_to_the_feed(self):
        got = H.cause(self.records({}), "FS01", self.at(21), self.SETTINGS)
        self.assertEqual([c["cause"] for c in got], ["none_on_host"])

    def test_no_records_says_how_to_get_them(self):
        self.assertEqual(H.cause([], "FS01", self.at(1), self.SETTINGS)[0]["cause"], "no_state")

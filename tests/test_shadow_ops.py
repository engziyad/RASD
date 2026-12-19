import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import shadow_ops as S  # noqa: E402

DS = S.dets()
EVENTS = S.corpus()


def det(prefix):
    return next(d for d in DS if d["id"].startswith(prefix))


class PlanTests(unittest.TestCase):
    def test_plan_has_every_example(self):
        plan = S.lab_plan(DS)
        self.assertTrue(plan)
        self.assertTrue(all(p["expect"] == {"shadow_alerts": True, "rule_alerts": False} for p in plan))

    def test_verify_states(self):
        plan = S.lab_plan(DS)[:3]
        results = [{"shadow": plan[0]["shadow"], "example": plan[0]["example"], "shadow_alerted": True, "rule_alerted": False},
                   {"shadow": plan[1]["shadow"], "example": plan[1]["example"], "shadow_alerted": False, "rule_alerted": False}]
        rows = {(r["shadow"], r["example"]): r["state"] for r in S.lab_verify(plan, results)["rows"]}
        self.assertEqual(rows[(plan[0]["shadow"], plan[0]["example"])], "verified")
        self.assertIn("silent", rows[(plan[1]["shadow"], plan[1]["example"])])
        self.assertTrue(any(v == "not run" for v in rows.values()) or len(plan) < 3)

    def test_rule_alerting_too_is_not_a_gap(self):
        plan = S.lab_plan(DS)[:1]
        r = S.lab_verify(plan, [{"shadow": plan[0]["shadow"], "example": 1, "shadow_alerted": True, "rule_alerted": True}])
        self.assertIn("rule alerted", r["rows"][0]["state"])


class NoiseTests(unittest.TestCase):
    def test_no_shadow_fires_on_benign_events(self):
        self.assertTrue(all(r["hits"] == 0 for r in S.price(DS, EVENTS)))

    def test_a_noisy_event_is_counted(self):
        d = det("T1059.001")
        gap_event = d["gaps"]["Quoted parts inside an argument"].examples[0]
        rows = S.price([d], [gap_event, gap_event])
        self.assertTrue(any(r["hits"] == 2 for r in rows))

    def test_promotion_needs_days_and_quiet(self):
        self.assertTrue(S.promote_ready(14, 0.5)["promote"])
        self.assertIn("observed", " ".join(S.promote_ready(3, 0.5)["why"]))
        self.assertIn("ceiling", " ".join(S.promote_ready(20, 5)["why"]))


class ClosersTests(unittest.TestCase):
    def test_repository_closers_hold(self):
        _rows, errs = S.closers(DS, EVENTS)
        self.assertEqual(errs, [])

    def test_decimal_normalization(self):
        d = det("T1003.001")
        ev = d["gaps"]["Memory read access written in decimal"].examples[0]
        self.assertFalse(S.safe_match(d["rule"], ev))
        self.assertTrue(S.safe_match(d["rule"], S.decimal_to_hex(ev)))

    def test_floor_prices_options(self):
        d = det("T1059.001")
        t4, t12 = S.floor_price(d, 4, EVENTS), S.floor_price(d, 12, EVENTS)
        self.assertTrue(t4["fires_on_the_gap"])
        self.assertFalse(t12["fires_on_the_gap"])

    def test_add_alternative(self):
        d = det("T1053.005_powershell")
        new = S.add_alternative(d["rule"], "Register-ScheduledTask", "Register-ScheduledJob")
        ev = d["gaps"]["Register-ScheduledJob"].examples[0]
        self.assertFalse(S.safe_match(d["rule"], ev))
        self.assertTrue(S.safe_match(new, ev))

    def test_no_signal_needs_a_reason(self):
        d = det("T1110.002")
        row = S.closer_row(d, {"gap": "Right password presented over Kerberos while the lock is in place", "kind": "no_signal", "reason": "no"}, EVENTS)
        self.assertFalse(row["proven"])


class ProposeDeeperTests(unittest.TestCase):
    def test_candidate_is_checked(self):
        c = S.candidate(det("T1059.001"), "Base64 text shorter than 16 characters")
        self.assertTrue(c["accepted"])
        self.assertTrue(c["checks"]["fires_on_the_gap_event"])

    def test_unknown_gap(self):
        with self.assertRaises(S.OpsError):
            S.candidate(det("T1059.001"), "not a gap")

    def test_every_second_order_spelling_is_closed(self):
        rows = [r for d in DS for r in S.deeper(d)]
        self.assertTrue(rows and all(r["tried"] > 0 for r in rows))
        self.assertEqual([r["shadow"] for r in rows if r["missed"]], [])

    def test_deeper_finds_a_spelling_a_narrow_shadow_misses(self):
        import copy
        d = copy.deepcopy(next(x for x in DS if "event_log_clearing" in str(x["folder"])))
        s = next(s for s in d["usable"] if s.get("name") == "eventlog_objects_cleared")
        s["detection"]["eventlog_clear"] = {"CommandLine|contains|all": ["Get-EventLog", "-List", ".Clear()"]}
        rows = [r for r in S.deeper(d) if r["shadow"].endswith("eventlog_objects_cleared")]
        self.assertTrue(rows and rows[0]["missed"] > 0)


class IntentTests(unittest.TestCase):
    def ev(self, t, host, shadow):
        return {"_time": f"2026-12-01T10:{t:02d}:00Z", "host": host, "shadow": shadow}

    def test_escalation(self):
        out = S.intent([self.ev(0, "A", "s1"), self.ev(10, "A", "s2"), self.ev(20, "A", "s1"), self.ev(0, "B", "s1")])
        by = {r["host"]: r for r in out}
        self.assertEqual(by["A"]["level"], "critical")
        self.assertEqual(by["B"]["level"], "medium")

    def test_outside_window_does_not_count(self):
        out = S.intent([self.ev(0, "A", "s1"), {"_time": "2026-12-01T13:00:00Z", "host": "A", "shadow": "s1"}])
        self.assertEqual(out[0]["alerts"], 1)


class LedgerLifecycleTests(unittest.TestCase):
    def test_repository_state_is_current(self):
        self.assertEqual(S.lifecycle_errors(DS), [])
        self.assertEqual(S.ledger_errors(DS), [])

    def test_ledger_notices_a_missing_state(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(S.ledger_errors(DS, Path(d) / "l.jsonl"))
            added = S.ledger_refresh(DS, Path(d) / "l.jsonl")
            self.assertEqual(added, len(S.gap_states(DS)))
            self.assertEqual(S.ledger_errors(DS, Path(d) / "l.jsonl"), [])
            self.assertEqual(S.ledger_refresh(DS, Path(d) / "l.jsonl"), 0)

    def test_stale_digest_is_caught(self):
        doc = S.lifecycle_doc(DS)
        k = next(iter(doc["shadows"]))
        doc["shadows"][k]["rule_sha256"] = "0" * 64
        orig = S.LIFECYCLE
        with tempfile.TemporaryDirectory() as d:
            S.LIFECYCLE = Path(d) / "l.yml"
            S.LIFECYCLE.write_text(S.lifecycle_text(doc))
            try:
                self.assertIn("rule changed", " ".join(S.lifecycle_errors(DS)))
            finally:
                S.LIFECYCLE = orig

    def test_promoted_needs_evidence(self):
        doc = S.lifecycle_doc(DS)
        k = next(iter(doc["shadows"]))
        doc["shadows"][k]["state"] = "promoted"
        orig = S.LIFECYCLE
        with tempfile.TemporaryDirectory() as d:
            S.LIFECYCLE = Path(d) / "l.yml"
            S.LIFECYCLE.write_text(S.lifecycle_text(doc))
            try:
                self.assertIn("evidence", " ".join(S.lifecycle_errors(DS)))
            finally:
                S.LIFECYCLE = orig

    def test_a_promoted_part_names_its_evidence_and_only_a_part_may(self):
        import yaml
        doc = yaml.safe_load(S.LIFECYCLE.read_text(encoding="utf-8"))
        parts = sorted(k for k, e in doc["shadows"].items() if e.get("promoted_part"))
        self.assertEqual(len(parts), 4)
        self.assertTrue(all(k.endswith(".short_name_in_the_path") and doc["shadows"][k]["state"] == "observe" for k in parts),
                        "the rest of what each shadow reads stays in observation")
        self.assertEqual(S.lifecycle_doc(DS, doc), doc, "--write keeps the evidence a person wrote")
        orig = S.LIFECYCLE
        for change, want in ((lambda e: e.pop("promoted_part"), "needs promoted_part.evidence"),
                             (lambda e: e.update(promoted_part={"evidence": "purple/evasion_board/no-such-board"}), "needs promoted_part.evidence")):
            broken = yaml.safe_load(S.lifecycle_text(doc))
            change(broken["shadows"][parts[0]])
            with tempfile.TemporaryDirectory() as d:
                S.LIFECYCLE = Path(d) / "l.yml"
                S.LIFECYCLE.write_text(S.lifecycle_text(broken))
                try:
                    self.assertIn(want, " ".join(S.lifecycle_errors(DS)))
                finally:
                    S.LIFECYCLE = orig
        stray = yaml.safe_load(S.lifecycle_text(doc))
        other = next(k for k in stray["shadows"] if k not in parts)
        stray["shadows"][other]["promoted_part"] = {"evidence": "purple/evasion_board/azure-20261211-short-paths"}
        with tempfile.TemporaryDirectory() as d:
            S.LIFECYCLE = Path(d) / "l.yml"
            S.LIFECYCLE.write_text(S.lifecycle_text(stray))
            try:
                self.assertIn("holds no promoted part", " ".join(S.lifecycle_errors(DS)))
            finally:
                S.LIFECYCLE = orig

    def test_the_public_price_reads_each_shadow_and_its_promoted_part_on_its_own_source(self):
        from replay import route
        task = "C:\\Windows\\System32\\schtasks.exe"
        line = "schtasks.exe /create /tn Upd /tr {} /sc onlogon"
        events = [("a.json", {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "h1", "Image": task,
                              "CommandLine": line.format(path)})
                  for path in ("C:\\PROGRA~3\\u\\u.exe", "C:\\PROGRA~1\\Vendor\\a.exe", "C:\\ProgramData\\u\\u.exe",
                               "C:\\PROGRA~3\\rasd-canary-0123456789ab\\u.exe")]
        events.append(("b.json", {"EventID": 13, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "h1",
                                  "TargetObject": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x",
                                  "Details": "C:\\PROGRA~3\\x\\x.exe"}))
        res = S.price_records(DS, ((f, route(ev), ev) for f, ev in events))
        rows = {(r["shadow"], r["tier"]): r for r in res["rows"]}
        wide, part = rows[("T1053.005_schtasks_suspicious_creation.short_name_in_the_path", "shadow")], \
            rows[("T1053.005_schtasks_suspicious_creation.short_name_in_the_path", "promoted")]
        self.assertEqual((wide["read"], wide["hits"], wide["canary_hits"]), (4, 2, 1))
        self.assertEqual((part["hits"], part["files"]), (1, {"a.json": 1}))
        run_key = rows[("T1547.001_registry_run_key_persistence.short_name_in_the_path", "promoted")]
        self.assertEqual((run_key["read"], run_key["hits"], run_key["files"]), (1, 1, {"b.json": 1}))
        self.assertEqual((res["files"], res["records"]), (2, 5))
        self.assertEqual(sum(1 for r in res["rows"] if r["tier"] == "promoted"), 4)

    def test_economics_orders_close_now_first(self):
        rows = S.economics(DS, EVENTS)
        order = {"close now": 0, "decide": 1, "done": 2}
        self.assertEqual([r["act"] for r in rows], sorted((r["act"] for r in rows), key=order.get))
        self.assertEqual(rows[-1]["act"], "done")


if __name__ == "__main__":
    unittest.main()

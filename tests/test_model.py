"""The model: one place for every command, a control on every link, and a chain per detection whose grades
follow the three laws."""
import json
import copy
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import MappingProxyType

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import adopt  # noqa: E402
import model  # noqa: E402

CODE = [("Tests", "passed"), ("Mutations", "passed"), ("Evasion fuzzer", "passed"), ("Exact automaton", "passed"),
        ("Query parity", "passed"), ("Public attack data", "passed")]
LAB = [("Lab run", "passed"), ("Live SIEM", "passed"), ("Cleanup", "passed")]
ORDER = ["broken", "open", "claimed", "modelled", "witnessed", "standing"]


def record(stages, verdict="Unverified", contract=True, evidence=None):
    checks = [{"stage": s, "layer": "x", "state": state, "detail": f"{s} said {state}", "proof": f"proof/{s}"}
              for s, state in stages]
    return {"id": "T0000_example", "verdict": verdict, "folder": "detect/detections/T0000_example", "checks": checks,
            "foundation": {"contract": ["a record"] if contract else []}, "evidence": evidence}


class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = model.load_model()
        cls.cli = model.cli_commands()

    def test_the_model_is_in_order_against_the_command_line(self):
        self.assertEqual(model.check_model(self.model, self.cli), [])

    def test_every_command_has_exactly_one_place(self):
        self.assertEqual(set(self.model["commands"]), self.cli)
        placed = [name for place in model.places(self.model) for name in model.on(self.model, place["id"])]
        self.assertEqual(sorted(placed), sorted(self.cli))

    def test_a_command_with_no_place_fails_the_check(self):
        problems = model.check_model(self.model, self.cli | {"newcommand"})
        self.assertTrue(any("`newcommand` has no place" in p for p in problems), problems)

    def test_a_place_for_a_command_that_does_not_exist_fails_the_check(self):
        problems = model.check_model(self.model, self.cli - {"blindpath"})
        self.assertTrue(any("`blindpath`, which is not a rasd command" in p for p in problems), problems)

    def test_a_link_with_no_control_fails_the_check(self):
        broken = copy.deepcopy(self.model)
        for entry in broken["commands"].values():
            if entry["place"] == "carried":
                entry.pop("control", None)
        problems = model.check_model(broken, self.cli)
        self.assertTrue(any(p.startswith("Carried: no control") for p in problems), problems)

    def test_a_link_stated_in_a_missing_folder_fails_the_check(self):
        broken = copy.deepcopy(self.model)
        broken["links"][0]["stated_in"].append("no/such/folder")
        self.assertTrue(any("no/such/folder" in p for p in model.check_model(broken, self.cli)))

    def test_every_link_and_the_route_has_a_claim_a_breaker_and_a_control(self):
        for link in [*self.model["links"], self.model["route"]]:
            self.assertTrue(link["claim"].strip())
            self.assertTrue(model.on(self.model, link["id"], "assurance"), link["id"])
            self.assertTrue(model.on(self.model, link["id"], control=True), link["id"])

    def test_where_names_the_place_of_a_companion(self):
        self.assertEqual(self.model["commands"]["certify audit"]["place"], "matched")
        self.assertEqual(model.show_where(self.model, "no such command"), 2)


class Chain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = model.load_model()

    def grades(self, rec):
        row = model.grade_chain(rec, self.model)
        return row, {link: entry["grade"] for link, entry in row["links"].items()}

    def test_code_checks_alone_never_reach_witnessed(self):
        row, grades = self.grades(record(CODE))
        self.assertEqual(grades, {"seen": "claimed", "delivered": "open", "matched": "modelled", "carried": "modelled",
                                  "raised": "open"})
        self.assertTrue(all(ORDER.index(g) < ORDER.index("witnessed") for g in grades.values()))
        self.assertEqual(row["weakest"], "raised")
        self.assertTrue(row["quiet"].startswith("Not evidence yet: Raised is open."))

    def test_a_lab_run_and_a_live_alert_witness_every_link(self):
        row, grades = self.grades(record(CODE + LAB, verdict="Verified"))
        self.assertEqual(set(grades.values()), {"witnessed"})
        self.assertIsNone(row["weakest"])
        self.assertIn("Seen and Delivered can only be witnessed there", row["quiet"])
        self.assertIn("`rasd doctor`", row["quiet"])

    def test_a_lab_run_with_no_alert_leaves_raised_open(self):
        row, grades = self.grades(record(CODE + [("Lab run", "passed"), ("Live SIEM", "pending")]))
        self.assertEqual((grades["seen"], grades["matched"], grades["carried"], grades["raised"]),
                         ("witnessed", "witnessed", "modelled", "open"))
        self.assertEqual(row["weakest"], "raised")

    def test_production_health_lifts_delivered_to_standing_or_breaks_it(self):
        _, healthy = self.grades(record(CODE + LAB + [("Telemetry health", "passed")], verdict="Verified"))
        self.assertEqual(healthy["delivered"], "standing")
        row, degraded = self.grades(record(CODE + LAB + [("Telemetry health", "degraded")], verdict="Degraded"))
        self.assertEqual(degraded["delivered"], "broken")
        self.assertEqual(row["weakest"], "delivered")

    def test_a_failed_check_breaks_its_own_link_only(self):
        stages = [(s, "failed" if s == "Mutations" else state) for s, state in CODE]
        row, grades = self.grades(record(stages, verdict="Failed"))
        self.assertEqual(grades["matched"], "broken")
        self.assertEqual(grades["carried"], "modelled")
        self.assertEqual(row["weakest"], "matched")

    def test_an_expired_witness_falls_back_to_what_code_alone_showed(self):
        row, grades = self.grades(record(CODE + LAB, verdict="Stale", evidence={"fresh_until": "2026-01-01"}))
        self.assertEqual(grades, {"seen": "claimed", "delivered": "open", "matched": "modelled", "carried": "modelled",
                                  "raised": "open"})
        self.assertIn("expired on 2026-01-01", row["links"]["raised"]["why"])

    def test_no_contract_leaves_seen_open(self):
        _, grades = self.grades(record(CODE, contract=False))
        self.assertEqual(grades["seen"], "open")

    def test_a_stage_the_model_does_not_map_is_reported(self):
        row, _ = self.grades(record(CODE + [("New stage", "passed")]))
        self.assertEqual(row["unmapped_stages"], ["New stage"])


class Written(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = model.load_model()
        cls.doc = model.chains(cls.model)

    def test_the_written_files_are_current(self):
        for path, text in model.files(self.model, self.doc).items():
            self.assertEqual(path.read_text(encoding="utf-8"), text, path.name)

    def test_the_library_summary_counts_every_link_once(self):
        s = self.doc["summary"]
        self.assertEqual(sum(s["cells"].values()), s["links"])
        self.assertEqual(s["links"], s["detections"] * len(self.model["links"]))
        self.assertLessEqual(s["witnessed_end_to_end"], s["detections"])

    def test_every_status_stage_in_the_record_maps_to_a_link(self):
        self.assertEqual([r["id"] for r in self.doc["detections"] if r["unmapped_stages"]], [])

    def test_the_diagram_is_well_formed_and_names_every_link(self):
        svg = model.render_svg(self.model)
        ET.fromstring(svg)  # noqa: S314
        for link in self.model["links"]:
            self.assertIn(f">{link['name']}<", svg)

    def test_the_page_lists_every_command(self):
        page = model.render_page(self.model, self.doc)
        for name in self.model["commands"]:
            self.assertIn(f"`rasd {name}`", page)


class Adoption(unittest.TestCase):
    WITNESSED = MappingProxyType({"verdict": "Verified", "weakest": None, "links": {}})
    OPEN = MappingProxyType({"verdict": "Blocked", "weakest": "raised", "links": {"raised": {"grade": "open"}}})

    def decide(self, verdict="READY", alerts=0, per_day=None, chain=None, health=None, issues=None, forecast=None):
        seen = {"detection": "T0000_example", "verdict": verdict, "issues": issues or [], "fixes": [], "events": 5}
        return adopt.decide(seen, forecast or {"alerts": alerts, "per_day": per_day}, dict(chain or self.WITNESSED), health, 20)

    def test_a_missing_source_is_held(self):
        row = self.decide("BLIND", issues=["no events for log source 'webserver'"])
        self.assertEqual((row["decision"], row["seen"]), ("hold", "open"))
        self.assertIn("webserver", row["why"])

    def test_a_log_that_arrives_without_the_rare_event_is_proved_first(self):
        # even a healthy channel and a witnessed chain do not turn its silence here into evidence
        row = self.decide("QUIET", issues=["EventID 1102 never appears among 900 events of its log"], health={"verdict": "healthy"})
        self.assertEqual((row["decision"], row["seen"]), ("prove first", "open"))
        self.assertIn("1102", row["why"])

    QUIET_7045 = MappingProxyType({"detection": "T0000_example", "verdict": "QUIET", "events": 900, "fixes": [],
                                   "issues": ["EventID 7045 never appears among 900 events of its log"],
                                   "lacks": {"logsource": "windows/system", "event_ids": ["7045"]}})

    def proofs(self, age_days=0, **over):
        import tempfile
        from datetime import datetime, timedelta, timezone
        made = (datetime.now(timezone.utc) - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        row = {"host": "lab-fs01", "source": "service", "state": "alive", "proves": {"logsource": "windows/system", "event_id": "7045"}}
        row.update(over)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "canary.json"
            path.write_text(json.dumps({"run": "r1", "generated_utc": made, "canaries": [row]}), encoding="utf-8")
            return adopt.read_proofs(path)

    def lifted(self, proofs):
        return adopt.decide(dict(self.QUIET_7045), {"alerts": 0, "per_day": None}, dict(self.WITNESSED), None, 20, proofs)

    def test_a_canary_that_arrived_lifts_prove_first(self):
        row = self.lifted(self.proofs())
        self.assertEqual((row["decision"], row["seen"]), ("deploy", "witnessed"))
        self.assertIn("run r1, lab-fs01", row["why"])

    def test_a_canary_that_never_arrived_proves_nothing(self):
        self.assertEqual(self.lifted(self.proofs(state="missing"))["decision"], "prove first")
        self.assertEqual(self.lifted(self.proofs(state="wrong-channel"))["decision"], "prove first")

    def test_a_canary_of_another_kind_proves_nothing(self):
        other = self.proofs(proves={"logsource": "windows/system", "event_id": "104"})
        self.assertEqual(self.lifted(other)["decision"], "prove first")

    def test_an_old_proof_has_expired(self):
        self.assertEqual(self.proofs(age_days=8), [])
        self.assertEqual(self.lifted(self.proofs(age_days=8))["decision"], "prove first")

    def test_a_decoy_with_no_record_is_lifted_by_its_own_canary_and_by_no_other(self):
        held = {"detection": "T0000_example", "verdict": "BLIND", "events": 0, "fixes": [],
                "issues": ["no events for log source 'opencanary/honeypot' in the sample"],
                "lacks": {"logsource": "opencanary/honeypot", "event_ids": []}}
        touch = self.proofs(source="decoy", proves={"logsource": "opencanary/honeypot", "event_id": None})
        row = adopt.decide(dict(held), {"alerts": 0, "per_day": None}, dict(self.WITNESSED), None, 20, touch)
        self.assertEqual((row["decision"], row["seen"]), ("deploy", "witnessed"))
        self.assertEqual(adopt.decide(dict(held), {"alerts": 0, "per_day": None}, dict(self.WITNESSED), None, 20, self.proofs())["decision"], "hold")

    def test_a_proof_does_not_excuse_an_unwitnessed_chain(self):
        row = adopt.decide(dict(self.QUIET_7045), {"alerts": 0, "per_day": None}, dict(self.OPEN), None, 20, self.proofs())
        self.assertEqual(row["decision"], "deploy silent")
        self.assertIn("Raised is open", row["why"])

    def test_an_alert_on_a_canary_is_not_a_case_to_read(self):
        row = self.decide("READY", forecast={"alerts": 2, "per_day": None, "canary": 2})
        self.assertEqual((row["decision"], row["alerts"], row["canary_alerts"]), ("deploy", 0, 2))
        self.assertIn("fired 2 times on a canary record", row["why"])
        mixed = self.decide("READY", forecast={"alerts": 3, "per_day": None, "canary": 2})
        self.assertEqual((mixed["decision"], mixed["alerts"]), ("deploy silent", 1))

    def test_a_cut_field_is_fixed_first(self):
        row = self.decide("DEGRADED", issues=["command lines truncated"])
        self.assertEqual((row["decision"], row["seen"]), ("fix first", "broken"))

    def test_health_that_reads_blind_is_fixed_first_even_when_the_export_looks_ready(self):
        row = self.decide(health={"verdict": "blind", "findings": [{"text": "every host is silent"}]})
        self.assertEqual((row["decision"], row["delivered"]), ("fix first", "broken"))
        self.assertIn("every host is silent", row["why"])

    def test_a_record_that_used_to_arrive_and_stopped_is_a_break_not_a_quiet_export(self):
        # found by running health and adopt together: the export held none of the kind, and health had a
        # baseline in which it did arrive. That is a break to repair, not an event to wait for
        row = self.decide("QUIET", issues=["no 'process_access' record among 191 events of the Sysmon log"],
                          health={"verdict": "blind", "findings": [{"text": "every host that sent it is silent"}]})
        self.assertEqual(row["decision"], "fix first")
        self.assertIn("every host that sent it is silent", row["why"])

    def test_a_chain_the_library_has_not_witnessed_is_never_deployed_loud(self):
        row = self.decide(chain=self.OPEN)
        self.assertEqual(row["decision"], "deploy silent")
        self.assertIn("Raised is open", row["why"])

    def test_an_alert_in_the_export_is_read_before_alerting_is_turned_on(self):
        self.assertEqual(self.decide(alerts=1)["decision"], "deploy silent")
        self.assertIn("tune", self.decide(alerts=400, per_day=57.0)["why"])

    def test_a_ready_quiet_witnessed_detection_is_deployed(self):
        row = self.decide(health={"verdict": "healthy"})
        self.assertEqual((row["decision"], row["seen"], row["delivered"]), ("deploy", "standing", "standing"))

    def test_delivered_is_open_until_health_is_read(self):
        self.assertEqual(self.decide()["delivered"], "open")

    def test_the_sample_day_gets_one_decision_per_detection_and_a_report(self):
        sample = adopt.SAMPLE
        doc = adopt.assess([str(sample / "lab-day.jsonl")], None, str(sample / "assets.csv"), str(sample / "users.csv"), None, 20)
        library = model.chains(model.load_model())["summary"]["detections"]
        self.assertEqual(sum(doc["counts"].values()), library)
        self.assertEqual(len({r["detection"] for r in doc["detections"]}), library)
        order = [adopt.ORDER.index(r["decision"]) for r in doc["detections"]]
        self.assertEqual(order, sorted(order))
        text = adopt.report(doc)
        self.assertIn("## The first thirty days", text)
        self.assertIn("| `T1003.001_lsass_memory_access` | deploy silent |", text)


if __name__ == "__main__":
    unittest.main()


class Reproduction(unittest.TestCase):
    """The published fingerprint is the committed files', and a result names its files the same on every platform."""

    def test_the_published_fingerprint_is_current(self):
        import reproduce
        self.assertEqual(reproduce.EXPECTED.read_text(encoding="utf-8"), reproduce.expected_text())

    def test_no_recorded_path_carries_a_platform_separator(self):
        import json
        doc = json.loads((ROOT / "datasets" / "results.json").read_text(encoding="utf-8"))
        files = [d["extract"]["file"] for d in doc["datasets"].values() if d.get("extract")]
        self.assertTrue(files)
        self.assertEqual([f for f in files if "\\" in f], [])
        source = (ROOT / "tools" / "datasets.py").read_text(encoding="utf-8")
        self.assertIn('"file": ds.extract.relative_to(ROOT).as_posix()', source)

    def test_a_difference_is_named_by_its_json_path_or_its_line(self):
        import reproduce
        self.assertEqual(reproduce.where_they_differ(b'{"a": {"b": 1}}', b'{"a": {"b": 2}}'), ["/a/b: 1 became 2"])
        self.assertIn("line endings", reproduce.where_they_differ(b"x\ny\n", b"x\r\ny\r\n")[0])
        self.assertEqual(reproduce.where_they_differ(b"x\ny\n", b"x\nz\n"), ["line 2: 'y' became 'z'"])
        self.assertEqual(reproduce.where_they_differ(None, b"x"), ["the file is missing on one side"])

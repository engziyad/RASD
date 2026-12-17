"""Sigma rules from outside the library, read by doctor, replay and adopt the way the library's own are (tools/ownrules.py)."""
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import adopt  # noqa: E402
import doctor  # noqa: E402
import ownrules  # noqa: E402
import replay  # noqa: E402

OWN = ROOT / "samples" / "own"
T0 = datetime(2026, 12, 9, 10, 0, 0)

TASK = yaml.safe_load(r"""
title: Scheduled Task Created Outside An Installer
id: 5a0e7c1d-2b7e-4a53-9a55-0c5f6f6f0001
logsource: {product: windows, category: process_creation}
tags: [attack.persistence, attack.t1053.005]
detection:
  selection_img:
    - Image|endswith: '\schtasks.exe'
    - OriginalFileName: schtasks.exe
  selection_cli:
    CommandLine|contains: ' /create'
  filter_parent:
    ParentImage|endswith: '\msiexec.exe'
  filter_user:
    User|contains: SYSTEM
    CommandLine|contains: Updater
  condition: all of selection_* and not 1 of filter_*
level: medium
""")


def proc(minute: int, cmd: str, **more) -> dict:
    return {"TimeCreated": (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1, "Computer": "WS07.corp.example", "Image": "C:\\Windows\\System32\\schtasks.exe", "OriginalFileName": "schtasks.exe",
            "CommandLine": cmd, "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CORP\\amal", **more}


def own(rule: dict, name: str = "mine") -> ownrules.OwnRule:
    return ownrules.OwnRule(Path(f"{name}.yml"), rule, name, ownrules.contract_of(rule))


class WhatARuleStatesByHowItIsWritten(unittest.TestCase):
    def test_a_field_is_needed_a_branch_or_an_exclusion(self):
        self.assertEqual(ownrules.read_fields(TASK), {"CommandLine": "needed", "Image": "branch", "OriginalFileName": "branch",
                                                      "ParentImage": "exclusion", "User": "exclusion"})

    def test_a_count_of_selections_needs_a_field_only_when_too_few_fire_without_it(self):
        rule = yaml.safe_load("""
logsource: {product: windows, service: security}
detection:
  a: {EventID: 4625, SubStatus: '0xc000006a'}
  b: {EventID: 4771, Status: '0x18'}
  c: {EventID: 4776}
  condition: 2 of them
""")
        self.assertEqual(ownrules.read_fields(rule), {"EventID": "needed", "Status": "branch", "SubStatus": "branch"})
        rule["detection"]["condition"] = "all of them"
        self.assertEqual(set(ownrules.read_fields(rule).values()), {"needed"})

    def test_a_field_the_rule_asks_to_be_absent_is_not_needed(self):
        rule = yaml.safe_load("""
logsource: {product: windows, category: process_creation}
detection:
  selection: {Image|endswith: '\\\\cmd.exe', ParentCommandLine: null}
  condition: selection
""")
        self.assertEqual(ownrules.read_fields(rule), {"Image": "needed", "ParentCommandLine": "branch"})

    def test_the_contract_has_the_shape_of_a_contract_file(self):
        dc = ownrules.contract_of(TASK)["data_contract"]
        self.assertEqual(dc["read_from"], "rule")
        self.assertEqual(dc["required_fields"], ["CommandLine", "Image", "OriginalFileName", "ParentImage", "User"])
        self.assertEqual(dc["telemetry_risk"], {"missing_image": "branch", "missing_originalfilename": "branch",
                                                "missing_parentimage": "exclusion", "missing_user": "exclusion"})

    def test_a_rule_names_its_technique_and_tactics_by_its_tags(self):
        rule = own(TASK)
        self.assertEqual((rule.technique, rule.tactics, rule.title, rule.level, rule.folder, rule.tests("true_positive")),
                         ("T1053.005", ["persistence"], "Scheduled Task Created Outside An Installer", "medium", None, []))
        self.assertEqual(own({"detection": {"s": {"a": 1}, "condition": "s"}}).technique, "")


class TheFiles(unittest.TestCase):
    def test_a_folder_is_walked_and_what_cannot_be_read_is_listed_with_the_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "rules"
            (folder / "deep").mkdir(parents=True)
            (folder / "task.yml").write_text(yaml.safe_dump(TASK), encoding="utf-8")
            (folder / "notes.yml").write_text("just: notes\n", encoding="utf-8")
            (folder / "broken.yaml").write_text("a: [1,\n", encoding="utf-8")
            (folder / "deep" / "dns.yml").write_text(yaml.safe_dump(
                {"title": "DNS", "logsource": {"product": "windows", "category": "dns_query"},
                 "detection": {"s": {"QueryName|endswith": ".example"}, "condition": "s"}}), encoding="utf-8")
            (folder / "count.yml").write_text(yaml.safe_dump(
                {"title": "Many", "logsource": {"product": "windows", "service": "security"},
                 "detection": {"s": {"EventID": 4625}, "timeframe": "5m", "condition": "s | count() by IpAddress > 10"}}), encoding="utf-8")
            (folder / "odd.yml").write_text(yaml.safe_dump(
                {"title": "Odd", "logsource": {"product": "windows", "category": "process_creation"},
                 "detection": {"s": {"Image|nosuchmodifier": "x"}, "condition": "s"}}), encoding="utf-8")
            rules, skipped = ownrules.load([str(folder)])
            self.assertEqual([r.id for r in rules], ["task"])
            why = {s["detection"]: s["why"] for s in skipped}
            self.assertEqual(sorted(why), ["count", "dns", "odd"])
            self.assertIn("routes no record to its log source 'dns_query'", why["dns"])
            self.assertIn("counts or correlates", why["count"])
            self.assertIn("the engine does not read it", why["odd"])

    def test_a_file_named_alone_must_be_a_rule_and_a_path_must_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            notes = Path(tmp) / "notes.yml"
            notes.write_text("just: notes\n", encoding="utf-8")
            for given, said in ((str(notes), "not a Sigma rule"), (str(Path(tmp) / "none.yml"), "no such file or folder"), (tmp, "no Sigma rule in")):
                with self.assertRaises(ownrules.OwnRulesError) as caught:
                    ownrules.load([given])
                self.assertIn(said, str(caught.exception))

    def test_a_rule_named_as_a_detection_of_the_library_is_called_by_its_folder_too(self):
        taken = sorted(ownrules.library_ids())[0]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "mine"
            folder.mkdir()
            (folder / f"{taken}.yml").write_text(yaml.safe_dump(TASK), encoding="utf-8")
            rules, _skipped = ownrules.load([str(folder / f"{taken}.yml")])
            self.assertEqual(rules[0].id, f"mine/{taken}")


class TheDoctorOnARuleOfOnesOwn(unittest.TestCase):
    def verdict(self, events: list[dict]) -> dict:
        return doctor.diagnose(events, [own(TASK)])[0]

    def test_with_every_field_it_is_ready_and_marked_as_yours(self):
        got = self.verdict([proc(i, "schtasks /query") for i in range(4)])
        self.assertEqual((got["verdict"], got["yours"], got["issues"]), ("READY", True, []))

    def test_without_a_needed_field_it_is_blind(self):
        got = self.verdict([{k: v for k, v in proc(i, "x").items() if k != "CommandLine"} for i in range(4)])
        self.assertEqual(got["verdict"], "BLIND")
        self.assertIn("required field 'CommandLine' missing", got["issues"])

    def test_without_a_branch_field_or_an_exclusion_field_it_is_degraded_and_told_what_it_loses(self):
        got = self.verdict([{k: v for k, v in proc(i, "x").items() if k not in ("OriginalFileName", "ParentImage")} for i in range(4)])
        self.assertEqual(got["verdict"], "DEGRADED")
        self.assertIn("field 'OriginalFileName' missing - the rule still fires without it; the ways of firing that read it are blind", got["issues"])
        self.assertIn("field 'ParentImage' missing - only an exclusion reads it: the exclusion never applies, and the rule alerts on what it "
                      "was written to leave out", got["issues"])

    def test_a_field_it_can_fire_without_may_be_empty_in_some_records(self):
        events = [proc(i, "x") for i in range(10)]
        for ev in events[:6]:
            ev["OriginalFileName"] = ""
            ev["ParentImage"] = ""
        self.assertEqual(self.verdict(events)["verdict"], "READY")
        for ev in events[:6]:
            ev["CommandLine"] = ""
        got = self.verdict(events)
        self.assertEqual((got["verdict"], got["issues"]), ("DEGRADED", ["'CommandLine' empty in 60% of events"]))

    def test_a_field_under_another_name_is_given_its_mapping(self):
        events = [{**{k: v for k, v in proc(i, "x").items() if k != "ParentImage"}, "ParentProcessName": "C:\\Windows\\explorer.exe"} for i in range(4)]
        got = self.verdict(events)
        self.assertEqual(got["verdict"], "DEGRADED")
        self.assertIn("field 'ParentImage' missing, but 'ParentProcessName' exists", got["issues"][0])
        self.assertEqual(got["fixes"], ["add 'ParentImage: [ParentProcessName]' for process_creation to a profile in profiles/ and pass --profile"])

    def test_the_library_s_own_rows_are_judged_as_before(self):
        from common import load_detections
        events = [proc(i, "schtasks /query") for i in range(4)]
        dets = load_detections("T1053.005")
        alone = doctor.diagnose(events, dets)
        beside = [r for r in doctor.diagnose(events, [*dets, own(TASK)]) if not r.get("yours")]
        self.assertEqual(alone, beside)


FROM_TEMP = yaml.safe_load(r"""
title: Task From The Temp Folder
id: 5a0e7c1d-2b7e-4a53-9a55-0c5f6f6f0002
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\schtasks.exe'
    CommandLine|contains: '%TEMP%\upd'
  condition: selection
level: medium
""")
CHAINED = yaml.safe_load(r"""
title: Task Created By A Chained Command
id: 5a0e7c1d-2b7e-4a53-9a55-0c5f6f6f0003
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\schtasks.exe'
    ParentCommandLine|contains: ' & schtasks'
  condition: selection
level: medium
""")


class TheDoctorOnRecordsAsTheyWereDelivered(unittest.TestCase):
    """A record can reach the export otherwise than the host logged it (tools/sensor.py): doctor runs each rule on
    both and names the records a rule matches only as the host logged them."""

    TYPED = 'schtasks /create /tn Upd /tr "%TEMP%\\upd.exe" /sc onlogon'
    PARENT = 'cmd.exe /c "whoami & schtasks /create /tn Upd /tr %TEMP%\\upd.exe"'

    def events(self, **over) -> list[dict]:
        quiet = [proc(i, "schtasks /query", ParentCommandLine="cmd.exe") for i in range(6)]
        return [*quiet, proc(7, self.TYPED, **{"ParentCommandLine": self.PARENT, **over})]

    def test_a_rule_that_needs_what_follows_the_sign_misses_sysmon_s_record_and_is_told(self):
        row = doctor.diagnose(self.events(CommandLine=self.TYPED.replace("%", "%%")), [own(FROM_TEMP)])[0]
        self.assertEqual((row["verdict"], row["delivery"]), ("DEGRADED", {"records": 1, "entities": [], "percent": True}))
        self.assertIn("1 record(s) of the sample are the rule's as the host logged them and are missed as the export holds them: "
                      "Sysmon wrote each percent sign of the command line twice", row["issues"])
        self.assertTrue(any("%%?" in fix for fix in row["fixes"]))
        as_typed = doctor.diagnose(self.events(), [own(FROM_TEMP)])[0]
        self.assertEqual((as_typed["verdict"], "delivery" in as_typed), ("READY", False))

    def test_a_field_left_with_xml_entities_is_named_when_the_rule_reads_it(self):
        coded = self.PARENT.replace("&", "&amp;")
        row = doctor.diagnose(self.events(ParentCommandLine=coded, User="CORP\\amal &amp; co"), [own(CHAINED)])[0]
        self.assertEqual((row["verdict"], row["delivery"]), ("DEGRADED", {"records": 1, "entities": ["ParentCommandLine"], "percent": False}))
        self.assertIn("ParentCommandLine holds XML entities (&amp; for &)", row["issues"][-1])
        self.assertEqual(row["fixes"][-1], "decode the XML entities of ParentCommandLine where the SIEM reads the field out of the event XML")

    def test_where_both_stand_in_the_way_only_what_trips_the_rule_is_named(self):
        both = self.events(CommandLine=self.TYPED.replace("%", "%%"), ParentCommandLine=self.PARENT.replace("&", "&amp;"))
        rows = {r["detection"]: r for r in doctor.diagnose(both, [own(FROM_TEMP, "from_temp"), own(CHAINED, "chained"), own(TASK, "task")])}
        self.assertEqual(rows["from_temp"]["delivery"], {"records": 1, "entities": [], "percent": True})
        self.assertEqual(rows["chained"]["delivery"], {"records": 1, "entities": ["ParentCommandLine"], "percent": False})
        self.assertEqual((rows["task"]["verdict"], "delivery" in rows["task"]), ("READY", False), "a rule that reads neither is not touched")

    def test_the_library_s_rules_lose_nothing_on_the_lab_s_records(self):
        """The process records kept from the lab hold both differences, and no rule of the library misses one for it."""
        from common import load_detections, load_jsonl
        kept = load_jsonl(ROOT / "purple" / "lab_walks" / "azure-20261210-object-walk" / "host.jsonl")
        self.assertEqual(len(doctor.delivered(kept)), 6)
        self.assertFalse([r["detection"] for r in doctor.diagnose(kept, load_detections()) if r.get("delivery")])

    def test_the_command_says_what_the_export_holds_and_which_rules_it_costs(self):
        with tempfile.TemporaryDirectory() as tmp:
            export, rule = Path(tmp) / "export.jsonl", Path(tmp) / "from_temp.yml"
            both = self.events(CommandLine=self.TYPED.replace("%", "%%"), ParentCommandLine=self.PARENT.replace("&", "&amp;"))
            export.write_text("".join(json.dumps(e) + "\n" for e in both), encoding="utf-8")
            rule.write_text(yaml.safe_dump(FROM_TEMP), encoding="utf-8")
            run = lambda *argv: subprocess.run([sys.executable, str(ROOT / "rasd.py"), "doctor", str(export), *argv],
                                               capture_output=True, text=True, encoding="utf-8", timeout=300, check=False)
            out, plain = run("--rules", str(rule)), run()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("as delivered: 1 field value(s) hold XML entities (ParentCommandLine 1); 1 Sysmon command line(s) hold each percent "
                      "sign twice. 1 rule(s) above miss records because of it", out.stdout)
        self.assertIn("No rule above misses a record because of it", plain.stdout)


class ReplayAndAdopt(unittest.TestCase):
    def test_an_alert_of_one_s_own_rule_is_marked_and_a_rule_with_no_technique_is_no_technique_of_a_storyline(self):
        bare = {k: v for k, v in TASK.items() if k != "tags"}
        events = [proc(0, "schtasks /create /tn a /tr b"), proc(1, "schtasks /create /tn c /tr d")]
        alerts, stats = replay.replay(events, [own(TASK, "tagged"), own(bare, "bare")], {})
        self.assertEqual(sorted({(a["rule"], a.get("yours"), a["technique"]) for a in alerts}), [("bare", True, ""), ("tagged", True, "T1053.005")])
        story = replay._story("WS07", alerts)
        self.assertEqual(story["techniques"], 1)
        self.assertNotIn("()", story["narrative"])
        rows = replay.forecast(alerts, stats, [own(TASK, "tagged")], 20)
        self.assertEqual((rows[0]["rule"], rows[0]["yours"], rows[0]["alerts"]), ("tagged", True, 2))

    def test_a_canary_s_alerts_are_left_out_of_the_volume_and_the_storylines(self):
        events = [proc(0, "schtasks /create /tn a /tr b"), proc(1, "schtasks /create /tn rasd-canary-0123456789ab /tr d")]
        alerts, stats = replay.replay(events, [own(TASK, "tagged")], {})
        judged, canary = replay.apart(alerts)
        self.assertEqual((len(alerts), len(judged), len(canary)), (2, 1, 1))
        self.assertEqual(replay.canary_of(canary[0]), "0123456789ab")
        self.assertEqual(replay.forecast(judged, stats, [own(TASK, "tagged")], 20)[0]["alerts"], 1)
        self.assertIn("1 more alert on a canary's own records, from 1 detection", replay.canary_note(canary))
        self.assertEqual(replay.apart(judged), (judged, []), "an export with no canary record is read as before")

    def test_the_replay_command_says_how_many_alerts_were_a_canary_s(self):
        with tempfile.TemporaryDirectory() as tmp:
            export, rule, out = Path(tmp, "export.jsonl"), Path(tmp, "task.yml"), Path(tmp, "out.json")
            export.write_text("".join(json.dumps(e) + "\n" for e in (
                proc(0, "schtasks /create /tn a /tr b"), proc(1, "schtasks /create /tn rasd-canary-0123456789ab /tr d"),
                proc(2, "schtasks /create /tn rasd-canary-0123456789ab_2 /tr d"))), encoding="utf-8")
            rule.write_text(yaml.safe_dump(TASK), encoding="utf-8")
            r = subprocess.run([sys.executable, str(ROOT / "rasd.py"), "replay", str(export), "--filter", "no-library-rule", "--rules", str(rule),
                                "--json", str(out)], capture_output=True, text=True, encoding="utf-8", timeout=300, check=False)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("1 alerts", r.stdout)
            self.assertIn("2 more alerts on a canary's own records, from 1 detection", r.stdout)
            self.assertIn("2 more on canary records", r.stdout)
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual([bool(a.get("canary")) for a in doc["alerts"]], [False, True, True], "every alert is kept in the JSON, marked")
            self.assertEqual((doc["forecast"][0]["alerts"], doc["forecast"][0]["canary"]), (1, 2))

    def seen(self, verdict: str = "READY", **more) -> dict:
        return {"detection": "mine", "logsource": "process_creation", "events": 9, "verdict": verdict, "issues": [], "fixes": [], "yours": True, **more}

    def test_a_decision_for_one_s_own_rule(self):
        d = adopt.decide_own
        self.assertEqual(d(self.seen("BLIND", issues=["no events for log source 'x' in the sample"]), None, 20)["decision"], "hold")
        self.assertEqual(d(self.seen("DEGRADED", issues=["'CommandLine' empty in 60% of events"]), None, 20)["decision"], "fix first")
        self.assertEqual(d(self.seen("QUIET", issues=["EventID 4663 never appears"]), None, 20)["decision"], "prove first")
        quiet = d(self.seen(), {"alerts": 0, "per_day": 0.0}, 20)
        self.assertEqual((quiet["decision"], quiet["library"], quiet["witnessed"]), ("deploy silent", "yours", False))
        self.assertIn("does not show that it fires", quiet["why"])
        self.assertEqual(d(self.seen(), {"alerts": 3, "per_day": None}, 20)["decision"], "deploy silent")
        self.assertIn("tune it", d(self.seen(), {"alerts": 90, "per_day": 45.0}, 20)["why"])
        shown = d(self.seen(), {"alerts": 1, "per_day": None}, 20, None, "the task step", 1)
        self.assertEqual((shown["decision"], shown["alerts"], shown["run_alerts"]), ("deploy", 0, 1))
        self.assertIn("seen to fire on the step 'the task step' of your own run", shown["why"])
        canary = d(self.seen(), {"alerts": 2, "per_day": None, "canary": 2}, 20)
        self.assertEqual((canary["decision"], canary["canary_alerts"]), ("deploy", 2))
        still = d(self.seen(), {"alerts": 2, "per_day": None}, 20, None, "the task step", 1)
        self.assertEqual((still["decision"], still["alerts"]), ("deploy silent", 1))

    def run_it(self, tool: str, *argv: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(ROOT / "rasd.py"), tool, *argv], capture_output=True, text=True, encoding="utf-8", cwd=ROOT)

    def test_doctor_and_adopt_take_the_rules_from_the_command_line(self):
        export, rule = str(OWN / "run-export.jsonl"), str(OWN / "schtasks_cmd.yml")
        with tempfile.TemporaryDirectory() as tmp:
            seen = self.run_it("doctor", export, "--rules", rule, "--json", str(Path(tmp) / "doctor.json"))
            self.assertEqual(seen.returncode, 0, seen.stdout + seen.stderr)
            self.assertIn("schtasks_cmd (yours)", seen.stdout)
            self.assertIn("1 of them yours", seen.stdout)
            self.assertIn(f"rasd adopt {export} --rules {rule}", seen.stdout)
            rows = json.loads((Path(tmp) / "doctor.json").read_text(encoding="utf-8"))
            self.assertEqual([(r["verdict"], r["events"]) for r in rows if r.get("yours")], [("READY", 3)])

            run = Path(tmp) / "run.json"
            made = self.run_it("evidence", "--steps", str(OWN / "run.yml"), "--logs", export, "--rules", rule, "--json", str(run))
            self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
            plain = self.run_it("adopt", export, "--rules", rule, "--json", str(Path(tmp) / "plain.json"))
            self.assertEqual(plain.returncode, 0, plain.stdout + plain.stderr)
            doc = json.loads((Path(tmp) / "plain.json").read_text(encoding="utf-8"))
            mine = [r for r in doc["detections"] if r.get("yours")]
            self.assertEqual([(r["detection"], r["decision"], r["alerts"]) for r in mine], [("schtasks_cmd", "deploy silent", 1)])
            self.assertEqual(doc["yours"], {"rules": 1, "counts": {"deploy": 0, "deploy silent": 1, "prove first": 0, "fix first": 0, "hold": 0},
                                            "not_read": []})
            self.assertEqual(sum(doc["counts"].values()), len(doc["detections"]))

            out = Path(tmp) / "adopt.md"
            shown = self.run_it("adopt", export, "--rules", rule, "--witnessed", str(run), "--json", str(Path(tmp) / "shown.json"), "--out", str(out))
            self.assertEqual(shown.returncode, 0, shown.stdout + shown.stderr)
            doc = json.loads((Path(tmp) / "shown.json").read_text(encoding="utf-8"))
            mine = [r for r in doc["detections"] if r.get("yours")]
            self.assertEqual([(r["decision"], r["alerts"], r["run_alerts"], r["witnessed"]) for r in mine], [("deploy", 0, 1, True)])
            page = out.read_text(encoding="utf-8")
            self.assertIn("## Your own rules", page)
            self.assertIn("| `schtasks_cmd` | deploy | standing | open | yours | 0 |", page)

    def test_what_does_not_add_up_is_refused(self):
        export = str(OWN / "run-export.jsonl")
        self.assertEqual(self.run_it("doctor", export, "--rules", "no-such-folder").returncode, 2)
        self.assertNotEqual(self.run_it("adopt", export, "--rules", "no-such-folder").returncode, 0)
        self.assertNotEqual(self.run_it("adopt", export, "--witnessed", "x.json").returncode, 0)

    def test_without_rules_of_one_s_own_the_answer_has_no_part_for_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            done = self.run_it("adopt", str(OWN / "run-export.jsonl"), "--json", str(Path(tmp) / "a.json"))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            doc = json.loads((Path(tmp) / "a.json").read_text(encoding="utf-8"))
            self.assertNotIn("yours", doc)
            self.assertFalse(any(r.get("yours") for r in doc["detections"]))


class SilenceOnARuleOfOnesOwn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import silence
        import survivability
        from common import load_jsonl
        from replay import load_assets
        cls.silence = silence
        cls.sm, cls.trace = silence.load_model(), survivability.load_model()
        cls.events = load_jsonl(silence.SAMPLE_EXPORT)
        cls.assets = load_assets(str(silence.SAMPLE_ASSETS))
        cls.alone = silence.assess(cls.events, cls.sm, cls.trace, assets=cls.assets)
        cls.task = own(TASK, "task")
        cls.beside = silence.assess(cls.events, cls.sm, cls.trace, assets=cls.assets, extra=[cls.task])

    def target(self, rule: dict):
        return self.silence.targets(self.sm, self.trace, extra=[own(rule, "probe")])[-1]

    def test_it_is_judged_by_the_record_it_reads_as_the_library_s_rule_on_that_record_is(self):
        t = self.target(TASK)
        self.assertEqual((t.id, t.artifact, t.reach, t.channel), ("probe", "sysmon_1", "host", "microsoft-windows-sysmon/operational"))
        logon = {"logsource": {"product": "windows", "service": "security"}, "detection": {"s": {"EventID": 4625}, "condition": "s"}}
        t = self.target(logon)
        self.assertIsNotNone(t.artifact)
        self.assertIn("4625", next(x for x in self.silence.targets(self.sm, self.trace) if x.artifact == t.artifact and "4625" in x.ids).ids)

    def test_a_record_the_library_does_not_read_is_judged_on_its_own_records_alone(self):
        made = {"logsource": {"product": "windows", "service": "security"}, "detection": {"s": {"EventID": 4720}, "condition": "s"}}
        t = self.target(made)
        self.assertEqual((t.artifact, t.reach), (None, "remote"))
        self.assertIn("the library reads no record of this kind", t.why)

    def test_its_quiet_is_attested_where_the_sensor_s_record_is_whole_and_not_where_the_sensor_is_missing(self):
        mine = [r for r in self.beside["pairs"] if r.get("yours")]
        self.assertTrue(mine and all(r["detection"] == "task" for r in mine))
        verdicts = {r["host"]: r["verdict"] for r in mine}
        self.assertIn("attested", verdicts.values())
        self.assertEqual(verdicts.get("SRV-FS01.corp.lab"), "unattested")
        like = {r["host"]: r["verdict"] for r in self.alone["pairs"] if r["detection"] == "T1059.001_powershell_encoded_command"}
        quiet = {h: v for h, v in like.items() if v != "fired"}             # the same record, so the same verdict where neither fired
        self.assertEqual({h: verdicts[h] for h in quiet}, quiet)
        d = self.beside["detections"]["task"]
        self.assertEqual((d["yours"], d["behaviour"]["yours"], d["behaviour"]["spec"]), (True, True, False))
        self.assertIn("a rule of yours", self.silence.scope_text(d["behaviour"]))

    def test_the_library_s_own_verdicts_do_not_move(self):
        theirs = [r for r in self.beside["pairs"] if not r.get("yours")]
        self.assertEqual(theirs, self.alone["pairs"])
        self.assertEqual({k: v for k, v in self.beside["detections"].items() if k != "task"}, self.alone["detections"])
        self.assertEqual(self.beside["breaks"], self.alone["breaks"])

    def test_the_command_takes_the_rules_and_says_which_verdicts_are_theirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "rules"
            folder.mkdir()
            (folder / "task.yml").write_text(yaml.safe_dump(TASK), encoding="utf-8")
            (folder / "dns.yml").write_text(yaml.safe_dump(
                {"title": "DNS", "logsource": {"product": "windows", "category": "dns_query"},
                 "detection": {"s": {"QueryName|endswith": ".example"}, "condition": "s"}}), encoding="utf-8")
            cert, out = Path(tmp) / "silence.md", Path(tmp) / "silence.json"
            done = subprocess.run([sys.executable, str(ROOT / "rasd.py"), "silence", str(self.silence.SAMPLE_EXPORT), "--assets",
                                   str(self.silence.SAMPLE_ASSETS), "--rules", str(folder), "--certificate", str(cert), "--json", str(out)],
                                  capture_output=True, text=True, encoding="utf-8", cwd=ROOT)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("task (yours)", done.stdout)
            self.assertIn("of them yours:", done.stdout)
            self.assertIn("not read  dns (yours): the engine routes no record to its log source 'dns_query'", done.stdout)
            self.assertIn(f"--rules {folder}", done.stdout.splitlines()[-1])
            page = cert.read_text(encoding="utf-8")
            self.assertIn("## Rules of your own", page)
            self.assertIn("- `task`: reads Sysmon 1 (ProcessCreate);", page)
            self.assertIn("- `dns`: not read.", page)
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual([u["detection"] for u in doc["not_read"]], ["dns"])
            self.assertTrue(any(r.get("yours") for r in doc["pairs"]))


AT = yaml.safe_load(r"""
title: Task Scheduled With at.exe
logsource: {product: windows, category: process_creation}
tags: [attack.persistence, attack.t1053.005]
detection:
  selection: {Image|endswith: '\at.exe'}
  condition: selection
""")
CREATE = yaml.safe_load(r"""
title: Scheduled Task Created From The Command Line
logsource: {product: windows, category: process_creation}
tags: [attack.persistence, attack.t1053.005]
detection:
  selection: {Image|endswith: '\schtasks.exe', CommandLine|contains: ' /create'}
  condition: selection
""")


class TheRouteWithRulesOfOnesOwn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import blindpath
        import silence
        from common import load_jsonl
        from replay import load_assets
        cls.blindpath, cls.silence = blindpath, silence
        cls.events = load_jsonl(silence.SAMPLE_EXPORT)
        cls.assets = load_assets(str(silence.SAMPLE_ASSETS))
        cls.alone = blindpath.assess(silence.assess(cls.events, assets=cls.assets), assets=cls.assets)
        way = next(w for w in cls.alone["ways"] if w["used"] and not w["fired"] and len(w["events"]) == 1 and w["events"][0].get("CommandLine"))
        cls.way = way
        catcher = {"title": "The Spelling The Library Lets Past", "logsource": {"product": "windows", "category": "process_creation"},
                   "detection": {"s": {"CommandLine": way["events"][0]["CommandLine"].replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")},
                                 "condition": "s"}}
        cls.own = [own(CREATE, "create"), own(AT, "at"), own(catcher, "catcher")]
        cls.quiet = silence.assess(cls.events, assets=cls.assets, extra=cls.own)
        cls.res = blindpath.assess(cls.quiet, assets=cls.assets, extra=cls.own)

    def test_a_rule_watches_a_behaviour_when_it_fires_on_the_act_and_not_by_its_tag(self):
        self.assertEqual(self.res["yours"]["watch"].get("scheduled_task_schtasks"), ["create"])
        self.assertNotIn("at", [r for rules in self.res["yours"]["watch"].values() for r in rules])
        self.assertIn("create", self.res["steps"]["scheduled_task_schtasks"]["observers"])
        self.assertIn("at", self.res["yours"]["apart"])

    def test_a_way_past_the_library_that_a_rule_of_one_s_own_catches_is_said_so_and_no_longer_proves_a_step_unseen(self):
        caught = {c["way"]: c for c in self.res["yours"]["catch"]}
        self.assertIn(self.way["id"], caught)
        self.assertEqual((caught[self.way["id"]]["by"], caught[self.way["id"]]["rule"]), (["catcher"], self.way["rule"]))
        now = next(w for w in self.res["ways"] if w["id"] == self.way["id"])
        self.assertEqual(now["fired"], ["catcher"])
        cited = lambda res: [(c["host"], s["step"]) for c in res["cells"] for s in c["steps"] if self.way["id"] in s["ways"]]
        self.assertTrue(cited(self.alone))
        self.assertEqual(cited(self.res), [])
        change = self.blindpath.since(self.res, self.alone)
        self.assertFalse(change["worse"])
        self.assertFalse(change["now_unseen"])

    def test_the_library_alone_reads_as_it_did(self):
        again = self.blindpath.assess(self.silence.assess(self.events, assets=self.assets), assets=self.assets)
        self.assertEqual(again, self.alone)
        self.assertNotIn("yours", again)

    def test_an_alert_of_one_s_own_rule_implies_the_steps_before_the_behaviour_it_watches(self):
        import infer
        from common import load_jsonl
        from replay import load_assets
        day = ROOT / "samples" / "replay"
        events, assets = load_jsonl(day / "lab-day.jsonl"), load_assets(str(day / "assets.csv"))
        rules = [own(CREATE, "create"), own(AT, "at")]
        quiet = self.silence.assess(events, assets=assets, extra=rules)
        answer = infer.assess(events, quiet, self.blindpath.assess(quiet, assets=assets, extra=rules), extra=rules)
        mine = [r for r in answer["alerts"] if r.get("yours")]
        self.assertTrue(mine)
        self.assertEqual({(r["rule"], r["stage"]) for r in mine}, {("create", "persistence")})
        self.assertTrue(all(r["before"] for r in mine))
        plain = infer.assess(events, self.silence.assess(events, assets=assets),
                             self.blindpath.assess(self.silence.assess(events, assets=assets), assets=assets))
        self.assertEqual([r for r in answer["alerts"] if not r.get("yours")], plain["alerts"])

    def test_the_commands_take_the_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "rules"
            folder.mkdir()
            (folder / "create.yml").write_text(yaml.safe_dump(CREATE), encoding="utf-8")
            (folder / "at.yml").write_text(yaml.safe_dump(AT), encoding="utf-8")
            cert, out = Path(tmp) / "route.md", Path(tmp) / "route.json"
            run = lambda *argv: subprocess.run([sys.executable, str(ROOT / "rasd.py"), *argv], capture_output=True, text=True,
                                               encoding="utf-8", cwd=ROOT)
            done = run("blindpath", str(self.silence.SAMPLE_EXPORT), "--assets", str(self.silence.SAMPLE_ASSETS), "--rules", str(folder),
                       "--certificate", str(cert), "--json", str(out))
            self.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
            self.assertIn("Your own rules on the route", done.stdout)
            self.assertIn("watches: Create a scheduled task with schtasks.exe", done.stdout)
            self.assertIn("not on the route (fires on no act and no way the route walks): at", done.stdout)
            self.assertIn("## Rules of your own", cert.read_text(encoding="utf-8"))
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual((doc["yours"]["rules"], doc["yours"]["not_read"], doc["yours"]["change"]["worse"]), (["at", "create"], [], False))
            day = ROOT / "samples" / "replay"
            told = run("infer", str(day / "lab-day.jsonl"), "--assets", str(day / "assets.csv"), "--rules", str(folder))
            self.assertEqual(told.returncode, 0, told.stdout[-2000:] + told.stderr[-2000:])
            self.assertIn("create (yours)  Stay", told.stdout)
            self.assertIn("came from your own rules; on the route: create", told.stdout)


class TheRouteWithTheShadowsDeployed(unittest.TestCase):
    """A shadow is a rule a team may deploy. Blindpath walks through the rules alone; with --shadows it also says
    what the same walk becomes with the shadows beside them."""

    @classmethod
    def setUpClass(cls):
        import blindpath
        import silence
        from common import load_jsonl
        from replay import load_assets
        cls.blindpath, cls.silence = blindpath, silence
        events = load_jsonl(silence.SAMPLE_EXPORT)
        assets = load_assets(str(silence.SAMPLE_ASSETS))
        cls.plain = blindpath.assess(silence.assess(events, assets=assets), assets=assets)
        cls.beside = blindpath.shadows_beside()
        cls.judged = silence.assess(events, assets=assets, extra=cls.beside)
        cls.walked = blindpath.assess(cls.judged, assets=assets, extra=cls.beside)
        cls.part = blindpath.deployed(cls.plain, cls.walked)

    def test_every_proven_shadow_is_walked_as_a_rule_and_is_not_called_the_user_s(self):
        import shadow
        written = sum(len(d["doc"].get("shadows") or []) for d in shadow.load())
        self.assertEqual((len(self.beside), self.part["rules"]), (written, written))
        self.assertTrue(all(not d.yours and "." in d.id for d in self.beside))
        self.assertNotIn("yours", self.walked)
        rows = [r for r in self.judged["pairs"] if r["detection"] in {d.id for d in self.beside}]
        self.assertTrue(rows and all(r.get("shadow") and not r.get("yours") for r in rows))
        one = self.judged["detections"][self.beside[0].id]
        self.assertEqual(self.silence.scope_text(one["behaviour"]), "a shadow: proven to fire on the gap it closes and never with its rule")

    def test_a_way_its_shadow_closes_no_longer_proves_a_step_unseen(self):
        caught = {c["way"] for c in self.part["catch"]}
        self.assertTrue(caught)
        ways = {w["id"]: w for w in self.walked["ways"]}
        shadows = {d.id for d in self.beside}
        self.assertTrue(all(set(ways[i]["fired"]) & shadows for i in caught), "each is caught because a shadow fires on its events")
        cited = {s["way"] for c in self.walked["cells"] for s in c["steps"] if s["way"]}
        self.assertFalse(caught & cited)
        c, now = self.part["counts"], self.plain["counts"]
        self.assertLess(c["unseen"], now["unseen"])
        self.assertLessEqual(c["routes_unseen"], now["routes_unseen"])
        self.assertEqual((c["routes"], c["walked"]), (now["routes"], now["walked"]))
        self.assertFalse(self.part["change"]["worse"])
        self.assertTrue(self.part["change"]["now_seen"])
        self.assertFalse(self.part["change"]["now_unseen"])

    def test_the_sample_fleet_in_numbers(self):
        c = self.part["counts"]
        self.assertEqual((self.plain["counts"]["routes_unseen"], self.plain["counts"]["unseen"]), (12, 88))
        self.assertEqual((c["routes_unseen"], c["routes"], c["unseen"], c["walked"]), (0, 12, 54, 104))

    def test_the_command_keeps_its_own_answer_and_adds_the_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, cert = Path(tmp) / "route.json", Path(tmp) / "route.md"
            done = subprocess.run([sys.executable, str(ROOT / "rasd.py"), "blindpath", str(self.silence.SAMPLE_EXPORT), "--assets",
                                   str(self.silence.SAMPLE_ASSETS), "--shadows", "--json", str(out), "--certificate", str(cert)],
                                  capture_output=True, text=True, encoding="utf-8", cwd=ROOT)
            self.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(doc["counts"], self.plain["counts"])
            self.assertEqual(doc["routes"], self.plain["routes"])
            self.assertEqual(doc["shadows"]["counts"], self.part["counts"])
            self.assertIn("With the shadows deployed", done.stdout)
            self.assertIn("0 of 12 routes can then be walked unseen (now 12); 54 of 104 steps unseen (now 88)", done.stdout)
            page = cert.read_text(encoding="utf-8")
            self.assertIn("## With the shadows deployed", page)
            self.assertIn("rasd blindpath", page.split("## How it was made")[1])
            self.assertIn("--shadows", page.split("## How it was made")[1])


if __name__ == "__main__":
    unittest.main()

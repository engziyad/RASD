"""RASD-Infer: an alert implies the steps the route puts before it, and each one that raised no alert is
answered with what RASD-Silence, RASD-Blindpath and RASD-Shadow prove about it there."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import blindpath  # noqa: E402
import infer  # noqa: E402
import profiles  # noqa: E402
import silence  # noqa: E402
from common import load_jsonl  # noqa: E402
from replay import load_assets  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
B64 = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"


def answer(extra: list[dict] = (), **kw) -> dict:
    raw = load_jsonl(silence.SAMPLE_EXPORT) + list(extra)
    events, used = profiles.apply(raw, None)
    assets = load_assets(str(silence.SAMPLE_ASSETS))
    quiet = silence.assess(events, assets=assets, profile=used)
    return infer.assess(events, quiet, blindpath.assess(quiet, assets=assets), **kw)


def after_last(host: str, n: int) -> list[tuple[str, int]]:
    """Times and record numbers that continue one host's Sysmon log, so no break is made."""
    rows = [r for r in load_jsonl(silence.SAMPLE_EXPORT) if r.get("Computer") == host and r.get("Channel") == SYSMON]
    last = max(r["EventRecordID"] for r in rows)
    return [(f"2026-11-03T05:5{2 + k}:00.000Z", last + 1 + k) for k in range(n)]


class SampleFleet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = answer()

    def test_the_numbers_of_the_results_page(self):
        c = self.res["counts"]
        self.assertEqual((c["alerts"], c["implying"], c["steps"], c["seen"], c["unseen"]), (5, 3, 3, 2, 1))
        self.assertEqual((c["with_break"], c["with_way"], c["no_way_known"], c["unwatched"], c["shadow_hits"]), (1, 1, 0, 0, 0))

    def test_an_alert_on_a_canary_record_implies_nothing(self):
        quiet = {"alerts": [{"rule": "T1569.002_suspicious_service_installation", "time": "2026-11-03 05:00:00", "host": "WS07.corp.lab",
                             "summary": "service", "canary": "0123456789ab"}]}
        events, used = profiles.apply(load_jsonl(silence.SAMPLE_EXPORT), None)
        assets = load_assets(str(silence.SAMPLE_ASSETS))
        real = silence.assess(events, assets=assets, profile=used)
        res = infer.assess(events, {**real, "alerts": quiet["alerts"]}, blindpath.assess(real, assets=assets))
        self.assertEqual((res["counts"]["alerts"], res["counts"]["canary_alerts"], res["counts"]["steps"]), (0, 1, 0))
        self.assertIn("1 alert(s) on canary records left out", infer.summary_line(res))

    def alerts_only(self, rows: list[dict]) -> dict:
        """The sample fleet's own answer with these alerts in place of its own."""
        events, used = profiles.apply(load_jsonl(silence.SAMPLE_EXPORT), None)
        assets = load_assets(str(silence.SAMPLE_ASSETS))
        real = silence.assess(events, assets=assets, profile=used)
        return infer.assess(events, {**real, "alerts": rows}, blindpath.assess(real, assets=assets))

    def test_a_step_taken_on_a_machine_that_is_not_ours_names_the_machine(self):
        """The lab's film: seven tickets were asked for from the intruder's own machine, and the answer did not say which."""
        asked = [{"rule": "T1558.003_kerberoasting_rc4_tgs", "time": f"2026-11-03 05:00:0{k}", "host": "DC01.corp.lab",
                  "entity": "::ffff:192.168.56.128", "summary": "ticket"} for k in range(3)]
        res = self.alerts_only(asked)
        self.assertEqual({r["note"] for r in res["alerts"]}, {"the step was taken on 192.168.56.128, which is not a host of this export"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            infer.print_report(res)
        text = out.getvalue()
        self.assertEqual(text.count("T1558.003_kerberoasting_rc4_tgs"), 1, "one act that raised its rule three times is told once")
        self.assertIn("3 alerts, the last at 05:00:02", text)

    def test_an_act_past_the_end_of_the_route_is_not_called_a_decoy(self):
        res = self.alerts_only([{"rule": "T1490_shadow_copy_deletion", "time": "2026-11-03 05:00:00", "host": "WS07.corp.lab", "summary": "copies"}])
        self.assertEqual(res["alerts"][0]["note"], "an act past the end of the route: the model ties no earlier step to it")

    def test_an_earlier_alert_on_the_same_host_is_sight_of_the_earlier_step(self):
        lsass = next(a for a in self.res["alerts"] if a["rule"] == "T1003.001_lsass_memory_access")
        self.assertEqual([(s["title"], s["seen"]) for s in lsass["before"]], [("Run code on the origin", True)])
        self.assertEqual(lsass["before"][0]["by"][0]["rule"], "T1059.001_powershell_encoded_command")
        first = next(a for a in self.res["alerts"] if a["rule"] == "T1059.001_powershell_encoded_command")
        self.assertEqual(first["before"], [], "the first leg of the route implies nothing")

    def test_the_cleared_log_explains_the_step_nobody_saw(self):
        cleared = next(a for a in self.res["alerts"] if a["rule"] == "T1685.005_system_log_cleared")
        step, = cleared["before"]
        self.assertEqual((step["title"], step["seen"], step["hosts"]), ("Run code on the origin", False, ["WS03.corp.lab"]))
        place, = step["on"]
        self.assertEqual([(b["kind"], b["channels"]) for b in place["breaks"]], [("cleared", [SYSMON])])
        closed = {w["variant"]: w["shadow"] for w in place["ways"]}
        self.assertEqual(closed["Quoted parts inside an argument"]["name"], "quote_inside_switch_or_payload")
        self.assertEqual(closed["Quoted parts inside an argument"]["hits"], [], "the records it would read are gone")
        self.assertEqual(closed["Base64 text shorter than 16 characters"]["name"], "short_encoded_command")
        self.assertEqual(closed["Base64 text shorter than 16 characters"]["hits"], [], "the records it would read are gone")

    def test_the_results_page_is_current(self):
        text = infer.README.read_text(encoding="utf-8")
        self.assertEqual(infer.with_block(text, infer.render(self.res)), text, "run: rasd infer --write")


class Inference(unittest.TestCase):
    def test_a_shadow_that_fires_in_the_window_is_the_evidence_a_way_was_used(self):
        (t1, n1), (t2, n2) = after_last("WS04.corp.lab", 2)
        shaped = {"TimeCreated": t1, "Channel": SYSMON, "Computer": "WS04.corp.lab", "EventRecordID": n1, "EventID": 1, "User": "CORP\\eman",
                  "Image": PS, "OriginalFileName": "PowerShell.EXE", "CommandLine": f'powershell.exe -nop -e"n"c {B64}',
                  "ParentImage": "C:\\Windows\\explorer.exe"}
        run_key = {"TimeCreated": t2, "Channel": SYSMON, "Computer": "WS04.corp.lab", "EventRecordID": n2, "EventID": 13, "EventType": "SetValue",
                   "Image": PS, "TargetObject": "HKU\\S-1-5-21-1000-5\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
                   "Details": "C:\\Users\\eman\\AppData\\Roaming\\upd\\u.exe"}
        res = answer([shaped, run_key], host="WS04")
        alert, = res["alerts"]
        self.assertEqual(alert["rule"], "T1547.001_registry_run_key_persistence")      # the shaped command raised nothing
        step, = alert["before"]
        self.assertFalse(step["seen"])
        way = next(w for w in step["on"][0]["ways"] if w["variant"] == "Quoted parts inside an argument")
        self.assertEqual(len(way["shadow"]["hits"]), 1)
        self.assertIn('-e"n"c', way["shadow"]["hits"][0]["record"])
        self.assertEqual(res["counts"]["shadow_hits"], 1)
        text = "\n".join(infer.place_lines(step["on"][0]))
        self.assertIn("FIRES on 1 record(s)", text)
        # the same two records with a shorter look back: the shaped command is outside it
        res = answer([shaped, run_key], host="WS04", window_hours=0.01)
        way = next(w for w in res["alerts"][0]["before"][0]["on"][0]["ways"] if w["variant"] == "Quoted parts inside an argument")
        self.assertEqual(way["shadow"]["hits"], [])
        # the shadow did fire on this export, an hour of look back earlier: what it is, is quiet in the window
        text = "\n".join(infer.place_lines(res["alerts"][0]["before"][0]["on"][0]))
        self.assertIn("shadow `quote_inside_switch_or_payload` is quiet there in the window", text)
        self.assertNotIn("quiet on this export", text)

    def test_a_shadow_s_hit_on_a_canary_s_own_record_is_counted_apart(self):
        """The lab pilot's third day: under the one alert that was not a canary's, three hits of the service shadow
        were shown beside the implied steps, and each was a board's own tagged service."""
        (t1, n1), (t2, n2) = after_last("WS04.corp.lab", 2)
        ours = {"TimeCreated": t1, "Channel": SYSMON, "Computer": "WS04.corp.lab", "EventRecordID": n1, "EventID": 1, "User": "CORP\\eman",
                "Image": PS, "OriginalFileName": "PowerShell.EXE", "CommandLine": f'powershell.exe -nop -e"n"c {B64} # rasd-canary-0123456789ab',
                "ParentImage": "C:\\Windows\\explorer.exe"}
        run_key = {"TimeCreated": t2, "Channel": SYSMON, "Computer": "WS04.corp.lab", "EventRecordID": n2, "EventID": 13, "EventType": "SetValue",
                   "Image": PS, "TargetObject": "HKU\\S-1-5-21-1000-5\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
                   "Details": "C:\\Users\\eman\\AppData\\Roaming\\upd\\u.exe"}
        res = answer([ours, run_key], host="WS04")
        way = next(w for w in res["alerts"][0]["before"][0]["on"][0]["ways"] if w["variant"] == "Quoted parts inside an argument")
        self.assertEqual((way["shadow"]["hits"], way["shadow"]["canary_hits"]), ([], 1))
        self.assertEqual((res["counts"]["shadow_hits"], res["counts"]["shadow_canary_hits"]), (0, 1))
        text = "\n".join(infer.place_lines(res["alerts"][0]["before"][0]["on"][0]))
        self.assertIn("shadow `quote_inside_switch_or_payload` is quiet there in the window (1 more on a canary's own records, left out)", text)
        self.assertIn("0 shadow hit(s) · 1 shadow hit(s) on canary records left out", infer.summary_line(res))

    def test_a_paced_witness_is_named_by_its_pace(self):
        """The lab pilot's third day: "passes unseen: AES-256 service ticket for a SQL service account" stood under an
        alert. That is the name of the correlation's own true positive, which the rule reads; what passes is the pace."""
        pace = "paced under its threshold: 4 distinct ServiceName in each 10 min window, where the rule counts 5"
        place = {"breaks": [], "dark": [], "verdict": "open", "ways": [
            {"step": "kerberoast", "rule": "T1558.003_kerberoasting_volume", "variant": "AES-256 service ticket for a SQL service account",
             "kind": "pace", "label": pace, "needs": "", "fix": "", "shadow": None}]}
        self.assertEqual(infer.place_lines(place), [f"passes unseen: {pace} (`T1558.003_kerberoasting_volume`) · no shadow closes it"])
        res = answer(host="WS03")
        ways = [w for a in res["alerts"] for b in a["before"] for p in b["on"] for w in p["ways"]]
        self.assertTrue(ways)
        self.assertTrue(all(w["kind"] in ("variant", "pace", "burst", "uncounted") and w["label"] for w in ways), {w["kind"] for w in ways})

    def test_the_watch_can_be_stated(self):
        """An export taken by arrival can begin with records stamped before the collection did: --from says where the watch starts."""
        _events, bare, _res = infer.load([str(silence.SAMPLE_EXPORT)], None, None, [], [])
        _events, stated, _res = infer.load([str(silence.SAMPLE_EXPORT)], None, None, [], [], (), "2026-11-02T09:00:00Z", None)
        self.assertEqual(stated["window"]["start"], "2026-11-02 09:00:00")
        self.assertLess(bare["window"]["start"], stated["window"]["start"])
        with self.assertRaises(infer.InferError) as caught:
            infer.load([str(silence.SAMPLE_EXPORT)], None, None, [], [], (), "yesterday", None)
        self.assertIn("--from yesterday: not a time", str(caught.exception))

    def test_a_shadow_s_hit_on_a_record_with_no_command_line_shows_what_the_rule_read(self):
        """The lab pilot's first day: the service shadow's one hit, Sysmon's own service, would have read "7045"."""
        rule = {"logsource": {"product": "windows", "service": "system"},
                "detection": {"selection": {"EventID": 7045, "ImagePath|startswith": "C:\\Windows\\"}, "condition": "selection"}}
        sh = {"source": infer.logsource_key(rule), "match": infer.compile_rule(rule), "rule": rule}
        service = {"TimeCreated": "2026-12-08T04:37:43.000Z", "EventID": 7045, "Channel": "System", "Provider_Name": "Service Control Manager",
                   "Computer": "FS01.lab.local", "ServiceName": "Sysmon64", "ImagePath": "C:\\Windows\\Sysmon64.exe"}
        hits = infer.shadow_hits(sh, [service], "FS01.lab.local", datetime(2026, 12, 8, 4, 0), datetime(2026, 12, 8, 5, 0))
        self.assertEqual(hits, [{"time": "2026-12-08 04:37:43", "record": "ImagePath C:\\Windows\\Sysmon64.exe"}])

    def test_what_a_stage_implies_follows_the_route_and_the_role_of_the_host(self):
        m = infer.load_model()
        legs = [{"n": 1, "stage": "execution", "at": "origin", "title": "Run code on the origin"},
                {"n": 2, "stage": "credentials", "at": "origin", "title": "Take credentials from the origin"},
                {"n": 3, "stage": "movement", "at": "target", "title": "Move into the target"},
                {"n": 4, "stage": "execution", "at": "target", "title": "Run code on the target"}]
        res = {"legs": legs, "origins": ["ws1", "ws2"], "targets": ["dc1"]}
        self.assertEqual(infer.implied("execution", "ws1", res, m), [])
        self.assertEqual([(x["n"], x["hosts"]) for x in infer.implied("credentials", "ws1", res, m)], [(1, ["ws1"])])
        self.assertEqual([(x["n"], x["hosts"]) for x in infer.implied("execution", "dc1", res, m)],
                         [(1, ["ws1", "ws2"]), (2, ["ws1", "ws2"]), (3, ["dc1"])])
        self.assertEqual([(x["n"], x["hosts"]) for x in infer.implied("movement", "dc1", res, m)], [(1, ["ws1", "ws2"]), (2, ["ws1", "ws2"])])
        # a stage off the route stands on the leg it cannot happen without, on the same host
        self.assertEqual([(x["n"], x["hosts"]) for x in infer.implied("cover", "ws2", res, m)], [(1, ["ws2"])])
        self.assertEqual([x["n"] for x in infer.implied("persistence", "dc1", res, m)], [1, 2, 3, 4])
        self.assertEqual(infer.implied("entry", "ws1", res, m), [], "getting in comes before every leg")
        self.assertEqual(infer.implied("movement", "ws1", res, m), [], "a workstation is not where a route ends")

    def test_the_model_is_checked_against_the_route(self):
        route = blindpath.load_model()
        self.assertEqual(infer.check(infer.load_model(), route), [])
        bad = {**infer.load_model(), "after": {"execution": "credentials", "cover": "entry", "nonsense": "execution"}, "window_hours": 0}
        errs = "\n".join(infer.check(bad, route))
        for part in ("'execution' is a leg of the route itself", "'cover' is tied to 'entry', which is not a leg", "'nonsense' is not a stage",
                     "window_hours is a number of hours"):
            self.assertIn(part, errs)

    def test_every_rule_with_a_stage_is_placed_and_decoys_without_one_imply_nothing(self):
        stages = infer.stages_of(blindpath.load_model())
        self.assertEqual(stages["T1685.005_system_log_cleared"], "cover")
        self.assertEqual(stages["T1110.002_crackable_decoy_correct_password"], "credentials")
        self.assertNotIn("T1046_decoy_service_interaction", stages)


class OnAnExportOfADay(unittest.TestCase):
    """What made this slow on the lab pilot's day export of 144,317 lines: every shadow proven again on each run, and the
    whole export walked once for every way and host."""

    def record(self, minute: int, host: str, cmd: str, **more) -> dict:
        return {"UtcTime": f"2026-10-05 10:{minute:02d}:00.000", "Channel": SYSMON, "EventID": 1, "Computer": host, "Image": PS,
                "CommandLine": cmd, **more}

    def test_the_export_is_indexed_once_and_a_shadow_reads_only_its_host_source_and_window(self):
        sh = {"source": "process_creation", "match": lambda ev: "hit" in ev["CommandLine"]}
        events = [self.record(1, "WS01.corp.lab", "hit one"), self.record(2, "WS02.corp.lab", "hit elsewhere"),
                  self.record(3, "ws01.CORP.lab", "hit two"), self.record(4, "WS01.corp.lab", "miss"),
                  self.record(40, "WS01.corp.lab", "hit late"), {"Channel": SYSMON, "EventID": 1, "Computer": "WS01.corp.lab", "CommandLine": "hit undated"},
                  {**self.record(5, "WS01.corp.lab", "hit other source"), "EventID": 13, "TargetObject": "HKLM\\x"}]
        lo, hi = datetime(2026, 10, 5, 10, 0), datetime(2026, 10, 5, 10, 30)
        want = [{"time": "2026-10-05 10:01:00", "record": "hit one"}, {"time": "2026-10-05 10:03:00", "record": "hit two"}]
        self.assertEqual(infer.shadow_hits(sh, events, "WS01.corp.lab", lo, hi), want)
        index = infer.Records(events)
        self.assertEqual(infer.shadow_hits(sh, index, "ws01.corp.lab", lo, hi), want)
        self.assertEqual(sorted(index.by), [("process_creation", "ws01.corp.lab"), ("process_creation", "ws02.corp.lab"),
                                            ("registry_set", "ws01.corp.lab")])

    def test_the_proven_shadows_are_kept_between_runs_and_read_back_the_same(self):
        made = {"shadows": [{"detection": "T0000_a", "name": "s1", "title": "A shadow", "closes": ["gap one", "gap two"], "problems": [],
                             "rule": {"logsource": {"product": "windows", "category": "process_creation"},
                                      "detection": {"s": {"CommandLine|contains": "x"}, "condition": "s"}}},
                            {"detection": "T0000_a", "name": "s2", "title": "Unproven", "closes": ["gap three"], "problems": ["fires with its rule"],
                             "rule": {"logsource": {"product": "windows", "category": "process_creation"},
                                      "detection": {"s": {"CommandLine|contains": "y"}, "condition": "s"}}}]}
        try:
            with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"RASD_CACHE": tmp}), \
                    mock.patch.object(infer.shadow, "run", return_value=made) as run:
                infer.shadow_rules.cache_clear()
                first = infer.shadow_rules()
                self.assertEqual(sorted(first), [("T0000_a", "gap one"), ("T0000_a", "gap two")], "an unproven shadow is not read")
                self.assertTrue(first[("T0000_a", "gap one")]["match"]({"CommandLine": "x"}))
                self.assertEqual([p.name for p in Path(tmp).iterdir()], [f"shadows-{blindpath.kept_digest(infer.SHADOWS_ALSO)}.json"])
                self.assertNotEqual(blindpath.kept_digest(infer.SHADOWS_ALSO), blindpath.certificate_inputs(),
                                    "the ATT&CK reference the shadows are held against is part of what they are kept under")
                infer.shadow_rules.cache_clear()
                again = infer.shadow_rules()
                self.assertEqual(run.call_count, 1)
                self.assertEqual({k: (v["name"], v["rule"], v["source"]) for k, v in again.items()},
                                 {k: (v["name"], v["rule"], v["source"]) for k, v in first.items()})
        finally:
            infer.shadow_rules.cache_clear()


if __name__ == "__main__":
    unittest.main()

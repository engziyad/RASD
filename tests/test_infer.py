"""RASD-Infer: an alert implies the steps the route puts before it, and each one that raised no alert is
answered with what RASD-Silence, RASD-Blindpath and RASD-Shadow prove about it there."""
import sys
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()

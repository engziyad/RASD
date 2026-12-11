"""RASD-Shadow: a shadow closes its gap, stays apart from its rule and quiet on its exclusions - and the
tool says so only when the automata prove it."""
import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import shadow  # noqa: E402
from sigma_engine import matches  # noqa: E402

PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
B64 = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAHAAdQByAHAAbABlACcA"


def find(report: dict, name: str) -> dict:
    return next(r for r in report["shadows"] if r["name"] == name)


class Library(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = shadow.run()

    def test_every_shadow_is_proven_and_every_gap_is_accounted_for(self):
        self.assertEqual(self.report["problems"], [])
        for r in self.report["shadows"]:
            self.assertTrue(r["closes_proven"] and r["apart_proven"] and not r["quiet"], r["name"])
            self.assertGreaterEqual(r["examples_shadow"], 1, r["name"])
            self.assertIsNotNone(r["fires"], r["name"])
            self.assertTrue(r["needed"] and set(r["only"]) == set(r["closes"]), r["name"])
        closed = sum(len(r["closes"]) for r in self.report["shadows"])
        self.assertEqual(closed + len(self.report["open"]), self.report["gaps"])
        self.assertEqual((len(self.report["shadows"]), closed, len(self.report["open"])), (26, 39, 10))

    def test_generated_rules_queries_and_page_are_current(self):
        self.assertEqual(shadow.stale(self.report), [], "run: rasd shadow --write")

    def test_a_shadow_fires_where_its_rule_is_blind_and_only_there(self):
        det = next(d for d in shadow.load("T1059.001"))
        row = find(self.report, "quote_inside_switch_or_payload")
        evasive = {"Image": PS, "CommandLine": f'powershell.exe -NoP -e"n"c {B64}'}
        plain = {"Image": PS, "CommandLine": f"powershell.exe -NoP -enc {B64}"}
        wrapped = {"Image": PS, "CommandLine": f'powershell.exe "-enc" "{B64}"'}
        self.assertFalse(matches(det["rule"], evasive))
        self.assertTrue(matches(row["rule"], evasive))
        for ev in (plain, wrapped):                                   # the rule's own ground: one alert, the rule's
            self.assertTrue(matches(det["rule"], ev))
            self.assertFalse(matches(row["rule"], ev))
        sccm = {**evasive, "ParentImage": "C:\\Windows\\CCM\\CcmExec.exe"}
        self.assertFalse(matches(row["rule"], sccm), "the rule's exclusion holds for its shadow")
        self.assertFalse(matches(row["rule"], {"Image": PS, "CommandLine": "powershell.exe -ExecutionPolicy Bypass -File a.ps1"}))
        self.assertEqual(row["rule"]["x_rasd_shadow"], {"of": det["id"], "closes": "Quoted parts inside an argument", "kind": "evasion"})
        # the second shadow of the same rule reads white space, and leaves this command line to the first
        spaced = find(self.report, "white_space_inside_quotes")
        self.assertFalse(matches(spaced["rule"], evasive))
        broken = {"Image": PS, "CommandLine": f'powershell.exe -enc "{B64[:8]} {B64[8:]}"'}
        blank = {"Image": "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "CommandLine": f'pwsh.exe "-enc " {B64}'}
        for ev in (broken, blank):
            self.assertFalse(matches(det["rule"], ev))
            self.assertTrue(matches(spaced["rule"], ev))
            self.assertFalse(matches(row["rule"], ev))
        self.assertEqual(spaced["closes"], ["White space inside the Base64 text", "Blanks around the switch inside its quotes (pwsh)"])
        self.assertFalse([x for x in self.report["shared"] if x["detection"] == det["id"]], "one command line, one shadow")
        self.assertIn("attack.t1027.010", row["rule"]["tags"])
        self.assertEqual(row["rule"]["related"], [{"id": det["rule"]["id"], "type": "derived"}])

    def test_the_quoting_shadows_follow_the_argument_split_not_a_list_of_spellings(self):
        row = find(self.report, "quote_inside_wevtutil_verb")
        wev = "C:\\Windows\\System32\\wevtutil.exe"
        for line in ('wevtutil c"l" Security', 'wevtutil "c"l Security', 'wevtutil cl"" Security', 'wevtutil clear-"log" System',
                     'wevtutil c"lear-l"og System', 'wevtutil.exe  c""l  Application'):
            self.assertTrue(matches(row["rule"], {"Image": wev, "CommandLine": line}), line)
        for line in ("wevtutil cl Security", 'wevtutil "cl" Security', "wevtutil qe Security /c:1"):
            self.assertFalse(matches(row["rule"], {"Image": wev, "CommandLine": line}), line)


class Proofs(unittest.TestCase):
    def setUp(self):
        self.det = next(d for d in shadow.load("T1685.005_event_log_clearing"))
        self.det["usable"] = []                                                          # each shadow judged alone with its rule
        self.shadows = {s["name"]: s for s in self.det["doc"]["shadows"]}

    def test_a_pattern_too_narrow_leaves_an_event_and_the_event_is_shown(self):
        sh = copy.deepcopy(self.shadows["quote_inside_wevtutil_verb"])
        sh["detection"]["quoted_verb"]["CommandLine|re"] = '(?i)\\sc"l(\\s|$)'          # one spelling, not the split
        row = shadow.prove(self.det, sh)
        self.assertFalse(row["closes_proven"])
        self.assertIn('"', row["left"]["CommandLine"])
        self.assertTrue(any("fires neither the rule nor any of its shadows" in p for p in row["problems"]))

    def test_a_shadow_never_repeats_its_rule_whatever_its_pattern(self):
        sh = copy.deepcopy(self.shadows["quote_inside_wevtutil_verb"])
        sh["detection"]["quoted_verb"]["CommandLine|re"] = "(?i)\\s"                    # as wide as a pattern gets
        row = shadow.prove(self.det, sh)
        self.assertTrue(row["apart_proven"], "the composition subtracts the rule")
        self.assertTrue(any("true negative" in p for p in row["problems"]), "and the rule's negatives show it is too wide")

    def test_a_shadow_that_ignores_an_exclusion_is_refused(self):
        det = next(d for d in shadow.load("T1059.001"))
        det["usable"] = []
        sh = copy.deepcopy(next(s for s in det["doc"]["shadows"] if s["name"] == "quote_inside_switch_or_payload"))
        sh["detection"]["condition"] = "selection_img and quoted_inside"                # the SCCM filter dropped
        row = shadow.prove(det, sh)
        self.assertTrue(row["quiet"] and row["quiet"][0]["variant"] == "SCCM client as the parent", row["quiet"])

    def test_names_the_rule_can_reach_and_gaps_that_do_not_exist_are_refused(self):
        sh = copy.deepcopy(self.shadows["quote_inside_wevtutil_verb"])
        sh["detection"] = {"selection_wevtutil_quoted": sh["detection"]["quoted_verb"],
                           "condition": "selection_wevtutil_img and selection_wevtutil_quoted"}
        with self.assertRaises(shadow.ShadowError) as ctx:                              # all of selection_wevtutil_* would take it
            shadow.prove(self.det, sh)
        self.assertIn("selection_wevtutil_*", str(ctx.exception))
        sh = copy.deepcopy(self.shadows["quote_inside_wevtutil_verb"])
        sh["detection"]["selection_wmi"] = {"CommandLine|contains": "x"}
        with self.assertRaises(shadow.ShadowError):                                     # redefining the rule's selection
            shadow.prove(self.det, sh)
        bad = {**self.shadows["quote_inside_wevtutil_verb"], "closes": "A gap nobody wrote down", "title": "Shadow of a doubt"}
        errs = shadow.static_errors("shadows.yml", bad, self.det["gaps"], {}, shadow.attack_reference())
        self.assertTrue(any("is not a known gap" in e for e in errs) and any("starts with 'Evasion - '" in e for e in errs), errs)

    def test_a_shadow_that_copies_a_sibling_is_refused(self):
        det = next(d for d in shadow.load("T1685.005_event_log_clearing"))
        det["usable"] = list(det["doc"]["shadows"])
        twin = copy.deepcopy(self.shadows["quote_inside_cmdlet_name"])
        twin.update(name="quote_inside_cmdlet_name_again", id="3c0e7a52-6f0b-4b1e-9f43-2d8d5a7c1e90")
        det["usable"].append(twin)
        row = shadow.prove(det, twin)
        self.assertFalse(row["needed"])
        self.assertTrue(any("this shadow closes nothing there" in p for p in row["problems"]), row["problems"])

    def test_a_gap_must_be_closed_or_listed_open_with_a_reason(self):
        gaps = set(self.det["gaps"])
        self.assertEqual({g for s in self.det["doc"]["shadows"] for g in shadow.closed_by(s)}, gaps)       # all four closed here
        det = next(d for d in shadow.load("T1110.002"))
        self.assertEqual(det["doc"]["shadows"], [])
        self.assertEqual({o["gap"] for o in det["doc"]["open"]}, set(det["gaps"]))


if __name__ == "__main__":
    unittest.main()

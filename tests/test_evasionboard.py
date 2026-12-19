"""The evasion board (purple/evasion_board): a lab host's steps and a SIEM's searches, recomputed, not trusted."""
import copy
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "red" / "lab"))

import evasion_board  # noqa: E402
import evasionboard  # noqa: E402


class KeptBoard(unittest.TestCase):
    def setUp(self):
        self.items = evasionboard.boards()
        self.assertTrue(self.items, "no board is kept")

    def test_the_kept_boards_are_whole_and_every_shadow_is_fired_or_excused(self):
        self.assertEqual(evasionboard.problems(self.items), [])

    def test_the_page_is_what_the_boards_say(self):
        self.assertEqual(evasionboard.PAGE.read_text(encoding="utf-8"), evasionboard.page(self.items))

    def test_every_query_a_board_ran_has_been_run_as_it_stands_today(self):
        """A board keeps the digest of each query as it ran. When a rule changes afterwards, the board stays as the
        record of the earlier text and another board has to have run today's."""
        self.assertEqual(evasionboard.unanswered(self.items), [])
        for b in self.items:
            for path in evasionboard.changed(b):
                self.assertTrue(evasionboard.run_again(path, self.items), f"{b['name']} {path}")

    def test_every_rule_on_a_board_has_a_core_step_and_a_twin_and_its_shadows_are_run_between_the_boards(self):
        """A board is one dated run, and a shadow written after it gets a board of its own: a board may run a part
        of a rule's shadows, and the boards together run every one."""
        ran: dict[str, set] = {}
        for b in self.items:
            for rule in {s["rule"] for s in b["steps"]}:
                kinds = [s["kind"] for s in b["steps"] if s["rule"] == rule]
                self.assertIn("core", kinds, f"{b['name']} {rule}")
                self.assertIn("benign", kinds, f"{b['name']} {rule}")
                ran.setdefault(rule, set()).update(s["shadow"] for s in b["steps"] if s["rule"] == rule and s["kind"] == "evasion")
        for rule, names in ran.items():
            shadows = {p.stem.split(".", 2)[-1] for p in evasionboard.SHADOW_SPL.glob(f"{rule}.*.spl")}
            self.assertEqual(names, shadows, rule)

    def test_a_promoted_part_is_listed_with_whether_a_board_ran_its_own_text(self):
        """A promoted part narrows a shadow a board fired; its own search is new text, and the page says no board has
        run it until one has, while every board's own queries still read as they ran."""
        parts = evasionboard.promoted_parts()
        self.assertEqual(len(parts), 4)
        for name, path in parts.items():
            self.assertTrue(path.startswith("queries/shadows/promoted/spl/"), path)
            self.assertEqual(evasionboard.run_again(path, self.items), [], "no board has run a promoted part yet")
            self.assertIn(f"| `{name}` | not yet | fired on azure-20261211-short-", evasionboard.page(self.items))
        self.assertFalse([p for p in evasionboard.all_shadows() if p.endswith(".promoted")], "a part is not counted as a shadow")


class Page(unittest.TestCase):
    def test_a_command_line_is_shown_without_the_program_folder(self):
        self.assertEqual(evasionboard.short('"C:\\Windows\\System32\\sc.exe" create x'), "sc.exe create x")
        self.assertEqual(evasionboard.short('"C:\\Windows\\System32\\rundll32.exe"'), "rundll32.exe")
        self.assertEqual(evasionboard.short("C:\\Windows\\System32\\cmd.exe /c x"), "cmd.exe /c x")

    def test_an_encoded_step_shows_the_text_its_value_decodes_to(self):
        import base64
        value = base64.b64encode("Clear-EventLog -LogName x".encode("utf-16-le")).decode()
        ps = '"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile '
        self.assertEqual(evasionboard.decoded(ps + "-EncodedCommand " + value), "Clear-EventLog -LogName x")
        self.assertEqual(evasionboard.decoded(ps + '-enc "' + value[:9] + " " + value[9:] + '"'), "Clear-EventLog -LogName x")
        self.assertEqual(evasionboard.decoded(ps + "-e " + value[:9] + '"' + value[9:20] + '"' + value[20:]), "Clear-EventLog -LogName x")
        self.assertIsNone(evasionboard.decoded(ps + "-Command Clear-EventLog -LogName x"))
        self.assertIsNone(evasionboard.decoded(ps + "-ExecutionPolicy Bypass -File x.ps1"))
        page = evasionboard.page(evasionboard.boards())
        self.assertIn("(the value decodes to `Limit-EventLog -LogName rasd-canary-c6487fb951e0 -MaximumSize 1MB`)", page)
        self.assertIn("(the value decodes to one blank and `Clear-EventLog -LogName rasd-canary-c6487fb951e0`)", page)
        self.assertIn("(the value decodes to two blanks and `Clear-EventLog -LogName rasd-canary-c6487fb951e0`)", page)

    def test_a_rule_without_shadows_shows_no_shadow_column_value(self):
        text = evasionboard.page(evasionboard.boards())
        self.assertIn("| benign | `rundll32.exe advapi32.dll,ProcessIdleTasks` | quiet | - | as expected |", text)


class Verdicts(unittest.TestCase):
    def setUp(self):
        self.board = copy.deepcopy(evasionboard.boards()[0])

    def first(self, kind):
        return next(i for i, s in enumerate(self.board["steps"]) if s["kind"] == kind)

    def test_an_evasion_the_rule_also_fires_on_is_not_as_expected(self):
        got = dict(self.board["result"]["steps"][self.first("evasion")], rule_fired=True)
        self.assertFalse(evasionboard.verdict(self.board["steps"][self.first("evasion")], got))

    def test_a_twin_that_fires_any_shadow_is_not_as_expected(self):
        i = self.first("benign")
        got = copy.deepcopy(self.board["result"]["steps"][i])
        name = next(iter(got["shadows"]))
        got["shadows"][name] = True
        self.assertFalse(evasionboard.verdict(self.board["steps"][i], got))

    def test_an_open_step_is_a_gap_nothing_reads(self):
        """A known gap that no shadow closes is run so that the board shows it: as expected while neither the rule
        nor a shadow fires, and no longer once either does. It names no shadow and is no evasion without one."""
        i = self.first("benign")
        step = dict(self.board["steps"][i], kind="open", shadow=None)
        got = copy.deepcopy(self.board["result"]["steps"][i])
        self.assertTrue(evasionboard.verdict(step, got))
        self.assertFalse(evasionboard.verdict(step, dict(got, rule_fired=True)))
        name = next(iter(got["shadows"]))
        self.assertFalse(evasionboard.verdict(step, dict(got, shadows={**got["shadows"], name: True})))
        self.board["steps"][i] = step
        self.assertEqual(evasionboard.problems([self.board]), evasionboard.problems([copy.deepcopy(evasionboard.boards()[0])]))
        self.board["steps"][i] = dict(step, kind="unheard of")
        self.assertTrue(any("of no known kind" in line for line in evasionboard.problems([self.board])))

    def test_a_written_verdict_its_results_do_not_give_is_refused(self):
        i = self.first("core")
        self.board["result"]["steps"][i]["rule_fired"] = False
        bad = evasionboard.problems([self.board])
        self.assertTrue(any("the verdict written" in line for line in bad), bad)

    def test_two_files_that_do_not_list_the_same_steps_are_refused(self):
        self.board["result"]["steps"].pop()
        bad = evasionboard.problems([self.board])
        self.assertTrue(any("do not list the same steps" in line for line in bad), bad)

    def test_a_shadow_on_no_board_and_with_no_reason_is_refused(self):
        self.board["about"]["not_run"] = {}
        bad = evasionboard.problems([self.board])
        self.assertTrue(any("fired on no board and listed with no reason" in line for line in bad), bad)


class Staleness(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.board = copy.deepcopy(evasionboard.boards()[0])
        for path in self.board["about"]["queries"]:
            (self.tmp / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / path, self.tmp / path)

    def test_a_query_changed_since_the_board_ran_is_named_on_the_page(self):
        path = next(iter(self.board["about"]["queries"]))
        (self.tmp / path).write_text("index=sysmon changed\n", encoding="utf-8")
        self.assertEqual(evasionboard.changed(self.board, self.tmp), [path])
        self.assertIn(f"`{path}`", evasionboard.page([self.board], self.tmp))

    def test_a_changed_query_no_board_has_run_since_is_refused(self):
        path = next(iter(self.board["about"]["queries"]))
        (self.tmp / path).write_text("index=sysmon changed\n", encoding="utf-8")
        self.assertEqual(evasionboard.run_again(path, [self.board], self.tmp), [])
        bad = evasionboard.unanswered([self.board], self.tmp)
        self.assertEqual(len(bad), 1)
        self.assertIn("no board has run it as it stands today", bad[0])
        self.assertIn(bad[0], evasionboard.problems([self.board], self.tmp))

    def test_a_later_board_that_ran_today_s_text_answers_for_it(self):
        path = next(iter(self.board["about"]["queries"]))
        (self.tmp / path).write_text("index=sysmon changed\n", encoding="utf-8")
        later = copy.deepcopy(self.board)
        later["name"] = "a-later-board"
        later["about"]["queries"] = {path: hashlib.sha256((self.tmp / path).read_bytes()).hexdigest()}
        both = [self.board, later]
        self.assertEqual(evasionboard.run_again(path, both, self.tmp), ["a-later-board"])
        self.assertEqual(evasionboard.unanswered(both, self.tmp), [])
        self.assertEqual(evasionboard.changed(self.board, self.tmp), [path], "the earlier board still speaks for the earlier text")
        self.assertIn(f"`{path}` (run as it stands today on a-later-board)", evasionboard.page(both, self.tmp))

    def test_the_digests_kept_are_the_sha256_of_the_query_text(self):
        for path, digest in self.board["about"]["queries"].items():
            self.assertEqual(hashlib.sha256((self.tmp / path).read_bytes()).hexdigest(), digest)


class LabSide(unittest.TestCase):
    def test_a_powershell_round_trip_time_reads_as_utc(self):
        self.assertEqual(evasion_board.when("2026-12-05T08:49:31.3594482Z"),
                         datetime(2026, 12, 5, 8, 49, 31, 359448, tzinfo=timezone.utc))
        self.assertEqual(evasion_board.when("2026-12-05T08:49:31Z"), datetime(2026, 12, 5, 8, 49, 31, tzinfo=timezone.utc))

    def test_command_lines_compare_without_case_or_spacing(self):
        self.assertEqual(evasion_board.norm('"C:\\X.exe"  -E  a'), evasion_board.norm('"c:\\x.exe" -e a'))
        self.assertEqual(evasion_board.norm("a &quot;b&quot;"), evasion_board.norm('a "b"'))
        self.assertEqual(evasion_board.norm("-Xml &quot;&lt;Task version=&apos;1.2&apos;&gt;&quot; a&amp;b"), evasion_board.norm("-xml \"<Task version='1.2'>\" a&b"))

    def test_what_each_kind_expects(self):
        self.assertEqual(evasion_board.expected({"kind": "core"}), (True, None))
        self.assertEqual(evasion_board.expected({"kind": "evasion"}), (False, True))
        self.assertEqual(evasion_board.expected({"kind": "benign"}), (False, False))
        self.assertEqual(evasion_board.expected({"kind": "open"}), (False, False))

    def test_the_kept_result_came_from_the_kept_board(self):
        b = evasionboard.boards()[0]
        start = min(evasion_board.when(s["start_utc"]) for s in b["steps"]).timestamp()
        end = max(evasion_board.when(s["end_utc"]) for s in b["steps"]).timestamp()
        lo, hi = b["result"]["window"]
        self.assertLess(lo, start)
        self.assertGreater(hi, end)
        self.assertEqual(json.loads(json.dumps(b["result"]["steps"][0]))["id"], b["steps"][0]["id"])


if __name__ == "__main__":
    unittest.main()

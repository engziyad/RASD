"""The glossary: every state the code uses is defined once, and a retired word cannot come back."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import terms  # noqa: E402


class Glossary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = terms.load_terms()

    def test_every_state_the_code_uses_is_defined_and_nothing_else(self):
        self.assertEqual(terms.undefined(self.doc), [])

    def test_no_tracked_file_uses_a_retired_word(self):
        self.assertEqual(terms.retired_uses(self.doc), [])

    def test_the_page_is_current(self):
        self.assertEqual(terms.PAGE.read_text(encoding="utf-8"), terms.render(self.doc))

    def test_a_state_with_no_definition_is_reported(self):
        doc = {"groups": [{"name": "Verdicts", "source": "status.DISPLAY", "terms": {"Verified": "x"}}]}
        problems = terms.undefined(doc)
        self.assertTrue(any("`Blocked` is used by the code and has no definition" in p for p in problems), problems)

    def test_a_definition_the_code_dropped_is_reported(self):
        doc = {"groups": [{"name": "Decisions", "source": "adopt.ORDER",
                           "terms": {"deploy": "x", "deploy silent": "x", "prove first": "x", "fix first": "x", "hold": "x",
                                     "wait": "x"}}]}
        self.assertEqual(terms.undefined(doc), ["Decisions: `wait` is defined and the code no longer uses it"])

    def test_a_retired_word_in_a_file_is_reported_with_its_line(self):
        with tempfile.NamedTemporaryFile("w", suffix=".md", dir=ROOT / "docs", delete=False, encoding="utf-8") as handle:
            handle.write("first line\nThe detection is " + "Valid" + "ated now.\n")
            name = Path(handle.name)
        try:
            found = terms.retired_uses(self.doc, [name.relative_to(ROOT).as_posix()])
        finally:
            name.unlink()
        self.assertEqual(len(found), 1)
        self.assertIn(":2: ", found[0])
        self.assertIn("write `Verified`", found[0])

    def test_files_kept_as_written_are_not_scanned(self):
        kept = [f for f in terms.tracked() if f.startswith("purple/lab_runs/")][:50]
        self.assertTrue(kept)
        self.assertEqual(terms.retired_uses(self.doc, kept), [])

    def test_the_verified_level_and_the_verified_verdict_rest_on_the_same_fact(self):
        levels = self.doc["groups"][3]["terms"]
        self.assertIn("live SIEM raised the alert", levels["verified"])


if __name__ == "__main__":
    unittest.main()

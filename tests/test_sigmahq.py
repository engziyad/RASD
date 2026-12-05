"""Tests for tools/sigmahq.py: a Sigma archive judged rule by rule, on archives built here."""
import hashlib
import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import sigmahq as Q  # noqa: E402

REFUSED = {"title": "uses base64offset", "logsource": {"product": "windows", "category": "process_creation"},
           "detection": {"sel": {"CommandLine|base64offset|contains": "IEX"}, "condition": "sel"}}
REGISTRY = {"title": "a registry rule", "logsource": {"product": "windows", "category": "registry_set"},
            "detection": {"sel": {"TargetObject|contains": "\\Run\\"}, "condition": "sel"}}
CMD_C = {"title": "cmd /c with one blank", "logsource": {"product": "windows", "category": "process_creation"},
         "detection": {"img": {"Image|endswith": "\\schtasks.exe"}, "sel": {"CommandLine|contains": "cmd /c"},
                       "condition": "img and sel"}}
ANY_CASE = {"title": "whoami in any form", "logsource": {"product": "windows", "category": "process_creation"},
            "detection": {"sel": {"Image|endswith": "\\whoami.exe"}, "condition": "sel"}}


def archive(rules: dict) -> Path:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, rule in rules.items():
            z.writestr(f"rules/{name}.yml", yaml.safe_dump(rule))
    path = Path(tempfile.mkdtemp()) / "rules.zip"
    path.write_bytes(buf.getvalue())
    return path


class SigmaHQTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = archive({"refused": REFUSED, "registry": REGISTRY, "cmd_c": CMD_C, "any_case": ANY_CASE})
        cls.rows = {r["rule"].split("/")[-1][:-4]: r for _n, r in [(n, Q.judge(n, r)) for n, r in Q.rules_in(cls.path)]}

    def test_a_construct_the_engine_refuses_is_counted_not_judged(self):
        self.assertEqual(self.rows["refused"]["state"], "refused")

    def test_only_process_creation_is_judged(self):
        self.assertEqual(self.rows["registry"]["state"], "not judged")

    def test_a_fixed_blank_count_is_a_proven_evasion_on_a_realistic_event(self):
        row = self.rows["cmd_c"]
        self.assertEqual(row["state"], "evaded")
        self.assertIn("cmd_double_space", [e["variant"] for e in row["evasions"]])
        self.assertTrue(row["fires"]["CommandLine"].lower().startswith("schtasks"), "the firing event starts with its program")

    def test_a_rule_on_the_program_alone_holds(self):
        self.assertEqual(self.rows["any_case"]["state"], "held")

    def test_the_rasd_library_holds_except_the_documented_gap(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for p in sorted((ROOT / "detect" / "detections").glob("*/rule.yml")):
                z.writestr(p.parent.name + ".yml", p.read_text(encoding="utf-8"))
        path = Path(tempfile.mkdtemp()) / "own.zip"
        path.write_bytes(buf.getvalue())
        evaded = sorted(r["title"] for r in (Q.judge(n, r) for n, r in Q.rules_in(path)) if r["state"] == "evaded")
        self.assertEqual(evaded, ["Scheduled Task Created With Suspicious Action"],
                         "the schtasks rule's cmd spacing gap is documented in its behavior.yml and closed by a shadow")

    def test_a_wrong_digest_is_refused(self):
        argv = sys.argv
        sys.argv = ["sigmahq.py", str(self.path), "--sha256", "0" * 64]
        try:
            self.assertEqual(Q.main(), 1)
        finally:
            sys.argv = argv
        self.assertNotEqual(hashlib.sha256(self.path.read_bytes()).hexdigest(), "0" * 64)


if __name__ == "__main__":
    unittest.main()

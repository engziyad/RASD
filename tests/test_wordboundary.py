"""A pattern with \\b, rewritten without it: the same verdict on every string, or an honest refusal."""
import random
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import attest  # noqa: E402
import convert  # noqa: E402
import elasticlive  # noqa: E402
import wordboundary as wb  # noqa: E402
from sigma_engine import SigmaError  # noqa: E402

ALPHABET = 'abAB shSH-d|/._ 0249,"\\\n\tzipfldr.dll RouteTheCall #+-:;xyqkw'
SEEDS = ["base64 -d | sh", "base64 --decode|sudo /bin/bash", "base64 -di x | zsh", "rundll32 zipfldr.dll,RouteTheCall x",
         "#24", "#+000024 ", "#-4294967272", "minidump", "C:\\Users\\bob\\x.dll", "x.dllx", ".bat", ".cmd ", '.exe"',
         "shell32.dll,ShellExec_RunDLLA", "url.dll,OpenURL", "_url,OpenURL", "cmd", "acmd", "cmd.exe", "foo", "foo bar",
         "afoo", "foo_", "ab x", "ab,x", "abx", "12 xy", "12,qy", "1y", "x y", "x,y", "end", "end\n", "endx", "b", "b_",
         "aa", "cc ", "ccc", "a,z", "a;xz", "axz", "wq", "w kq", "w  kq", "wkq"]
SYNTHETIC = [r"(?i)\bcmd\b", r"foo\b", r"\bfoo", r"^ab\b.*x$", r"a\b\s+b", r"\d+\b[^x]*y", r"(?i)x\b.?y", r"end\b$",
             r"(?i)(aa|b\b|cc\b)", r"a\b[,;x]+z", r"w\b(\s+k)?q"]


def rule_patterns() -> list[tuple[str, str]]:
    found = []
    for path in sorted((ROOT / "detect" / "detections").glob("*/rule.yml")):
        for m in re.finditer(r"\|re: '(.*)'\s*$", path.read_text(encoding="utf-8"), re.M):
            if wb.has_boundary(split_flags(m.group(1))[1]):
                found.append((path.parent.name, m.group(1)))
    return found


def strings(seed: int, count: int) -> list[str]:
    rnd = random.Random(seed)
    out = list(SEEDS)
    for _ in range(count):
        if rnd.random() < 0.5:
            out.append("".join(rnd.choice(ALPHABET) for _ in range(rnd.randint(0, 14))))
        else:
            w = rnd.choice(SEEDS)
            i = rnd.randint(0, len(w))
            s = w[:i] + rnd.choice(ALPHABET) * rnd.randint(0, 2) + w[i:]
            out.append(rnd.choice(ALPHABET) + s + rnd.choice(ALPHABET) if rnd.random() < 0.3 else s)
    return out


def split_flags(pattern: str) -> tuple[set[str], str]:
    lead = re.match(r"\(\?([ims]+)\)", pattern)
    return (set(lead.group(1)), pattern[lead.end():]) if lead else (set(), pattern)


class Rewrite(unittest.TestCase):
    def assert_same_verdicts(self, pattern: str, count: int = 4000) -> int:
        flags, body = split_flags(pattern)
        compiled = re.ASCII | (re.I if "i" in flags else 0) | (re.S if "s" in flags else 0)
        original = re.compile(body, compiled)
        rewritten = re.compile(wb.render(wb.rewrite(body, "s" in flags), "python"), compiled)
        self.assertFalse(wb.has_boundary(rewritten.pattern))
        hits = 0
        for s in strings(7, count):
            want = bool(original.search(s))
            hits += want
            self.assertEqual(bool(rewritten.fullmatch(s)), want, f"{pattern!r} on {s!r}")
        return hits

    def test_every_rule_pattern_with_a_word_boundary_keeps_its_verdict_on_every_string(self):
        patterns = rule_patterns()
        self.assertGreaterEqual(len({name for name, _ in patterns}), 4)
        for _name, pattern in patterns:
            self.assert_same_verdicts(pattern)

    def test_synthetic_shapes_keep_their_verdict_and_are_exercised(self):
        for pattern in SYNTHETIC:
            self.assertGreater(self.assert_same_verdicts(pattern), 0, f"{pattern!r} matched no test string")

    def test_a_boundary_between_two_undecided_classes_is_refused(self):
        for pattern in (r"[^x]\b[^y]", r"(a\b)+c", r"a\b(?=c)", r".\bz"):
            with self.assertRaises(wb.Refused, msg=pattern):
                wb.rewrite(pattern)

    def test_a_branch_that_can_never_match_is_dropped_and_a_pattern_of_only_such_branches_refused(self):
        self.assertEqual(len(wb.rewrite(r"(aa|b\bc|cc\b)")), 2)
        with self.assertRaises(wb.Refused):
            wb.rewrite(r"a\bb")

    def test_the_four_rules_lucene_refused_now_have_an_esql_query(self):
        for prefix in ("T1059.004", "T1218.011", "T1547.001", "T1569.002"):
            folder = next((ROOT / "detect" / "detections").glob(prefix + "_*"))
            rule = yaml.safe_load((folder / "rule.yml").read_text(encoding="utf-8"))
            query = convert.convert(rule, "esql")
            self.assertIn("RLIKE", query)

    def test_an_escaped_backslash_before_a_b_is_not_a_word_boundary(self):
        self.assertFalse(wb.has_boundary(r"C:\\bin\\x"))
        self.assertFalse(wb.has_boundary(r"[\b]x"))
        self.assertTrue(wb.has_boundary(r"x\\\bin"))

    def test_what_cannot_be_decided_is_still_reported_as_untranslatable(self):
        with self.assertRaises(SigmaError):
            convert.lucene_regex(r"[^x]\b[^y]")

    def test_a_character_written_as_an_escape_is_the_same_character_inside_a_class(self):
        self.assertEqual(convert.lucene_regex(r'(?i)C["\x60]*l\x60*e'), (True, '.*c["\\`]*l\\`*e.*'))
        self.assertEqual(convert.lucene_regex(r"a[\x41\x2d]b"), (False, ".*a[\\A\\-]b.*"))


class Ecs(unittest.TestCase):
    def rule(self, prefix: str) -> dict:
        folder = next((ROOT / "detect" / "detections").glob(prefix + "*"))
        return yaml.safe_load((folder / "rule.yml").read_text(encoding="utf-8"))

    def test_process_rules_read_ecs_process_fields_from_the_sysmon_data_stream(self):
        query = convert.convert(self.rule("T1059.001"), "esql-ecs")
        self.assertIn("FROM logs-windows.sysmon_operational-*", query)
        self.assertIn('event.code == "1"', query)
        self.assertIn("`process.command_line`", query)
        self.assertIn("`process.pe.original_file_name`", query)
        self.assertNotIn("`CommandLine`", query)

    def test_event_ids_are_compared_as_text_because_ecs_holds_them_as_keywords(self):
        query = convert.convert(self.rule("T1558.003_kerberoasting_rc4"), "esql-ecs")
        self.assertIn('`event.code` == """4769"""', query)
        self.assertIn("`winlog.event_data.TicketEncryptionType`", query)

    def test_an_ip_column_is_read_as_text(self):
        query = convert.convert(self.rule("T1039"), "esql-ecs")
        self.assertIn("TO_STRING(`source.ip`)", query)
        self.assertIn("`url.path`", query)

    def test_a_log_source_with_no_elastic_integration_is_refused_by_name(self):
        with self.assertRaises(SigmaError) as raised:
            convert.convert(self.rule("T1046"), "esql-ecs")
        self.assertIn("opencanary/honeypot", str(raised.exception))

    def test_every_other_detection_has_an_ecs_query(self):
        refused = []
        for path in sorted((ROOT / "detect" / "detections").glob("*/rule.yml")):
            try:
                convert.convert(yaml.safe_load(path.read_text(encoding="utf-8")), "esql-ecs")
            except SigmaError:
                refused.append(path.parent.name)
        self.assertEqual(refused, ["T1046_decoy_service_interaction"])

    def test_the_live_tool_indexes_each_field_under_its_ecs_column_as_text(self):
        rule = self.rule("T1558.003_kerberoasting_rc4")
        columns = convert.ecs_columns(rule)
        event = {"EventID": 4769, "TicketEncryptionType": "0x17", "ServiceName": "svc"}
        doc = elasticlive.doc_of(event, ["EventID", "TicketEncryptionType"], {"EventID"}, 3, columns)
        self.assertEqual(doc, {"rasd_idx": 3, "event.code": "4769", "winlog.event_data.TicketEncryptionType": "0x17"})

    def test_an_empty_address_is_left_out_of_an_ip_column(self):
        # found live: Elasticsearch refuses "" in a field mapped as ip, and nine corpus events went uncompared
        columns = {"c-ip": ("source.ip", "ip"), "cs-uri-stem": ("url.path", "keyword")}
        doc = elasticlive.doc_of({"c-ip": "", "cs-uri-stem": "/a"}, ["c-ip", "cs-uri-stem"], set(), 1, columns)
        self.assertEqual(doc, {"rasd_idx": 1, "url.path": "/a"})
        doc = elasticlive.doc_of({"c-ip": "10.0.0.5", "cs-uri-stem": "/a"}, ["c-ip", "cs-uri-stem"], set(), 1, columns)
        self.assertEqual(doc["source.ip"], "10.0.0.5")


class AttestationKeepsItsEnvironment(unittest.TestCase):
    def test_a_later_build_does_not_restamp_the_environment_of_an_existing_attestation(self):
        built, errors = attest.current_bundles()
        self.assertEqual(errors, [])
        part, bundle = built[0]
        recorded = attest.recorded_environment(part.label)
        self.assertIsNotNone(recorded)
        changed = {**recorded, "splunk_apps": "0" * 64}
        with mock.patch.object(attest, "environment_fingerprint", return_value=changed):
            again = attest.build_bundle(part)
            self.assertEqual(again["environment"], recorded)
            self.assertEqual(attest.bundle_text(again), attest.bundle_text(bundle))
            reasons = attest.decay(again)
        self.assertTrue(all(any("splunk_apps" in why for why in whys) for whys in reasons.values()))

    def test_a_run_with_no_attestation_yet_records_the_environment_it_is_first_drawn_in(self):
        self.assertIsNone(attest.recorded_environment("no-such/run"))


if __name__ == "__main__":
    unittest.main()

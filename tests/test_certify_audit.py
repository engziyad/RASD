import json
import sys
import tempfile
import unittest
from typing import ClassVar
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import attest  # noqa: E402
import certify  # noqa: E402
import certify_audit as C  # noqa: E402

RULE = {"title": "t", "detection": {"s": {"A|contains": "evil"}, "f": {"B": "ok"}, "condition": "s and not f"}}


class CorpusTests(unittest.TestCase):
    def test_every_case_has_a_verdict_and_the_backends_agree(self):
        cases = C.corpus("lsass")
        self.assertTrue(any(c["label"] == "fires" for c in cases))
        res = C.compare_backends("lsass")
        self.assertEqual(res["mismatch"], [])
        self.assertEqual(res["cases"], len(cases))

    def test_live_results_are_compared(self):
        cases = [{"case": "a#w1", "rule": "a", "expect": True}, {"case": "a#w2", "rule": "a", "expect": False}]
        res = C.verify_live([{"case": "a#w1", "fired": True}, {"case": "a#w2", "fired": True}], cases)
        self.assertEqual([w["case"] for w in res["wrong"]], ["a#w2"])
        self.assertEqual(res["unanswered"], 0)

    def test_malformed_results_are_refused(self):
        with self.assertRaises(C.PlusError):
            C.verify_live([{"case": "x"}], [])


class DialectTests(unittest.TestCase):
    def test_features(self):
        self.assertIn("lookaround", C.regex_features(r"a(?=b)"))
        self.assertIn("lookaround", C.regex_features(r"(?<!x)a"))
        self.assertIn("backreference", C.regex_features(r"(a)\1"))
        self.assertIn("lazy", C.regex_features(r"a.*?b"))
        self.assertIn("shorthand", C.regex_features(r"\d+"))
        self.assertIn("shorthand", C.regex_features(r"[\w.]+"))
        self.assertIn("noncapturing", C.regex_features(r"(?:ab)+"))
        self.assertIn("inline_flag", C.regex_features(r"(?i)ab"))
        self.assertIn("anchor", C.regex_features(r"^ab$"))
        self.assertEqual(C.regex_features(r"ab|cd[0-9]"), set())

    def test_flags_given_by_modifier_are_not_inline(self):
        import re
        self.assertNotIn("inline_flag", C.regex_features("ab", re.IGNORECASE))

    def test_re2_rejects_lookaround_and_pcre_accepts(self):
        rule = {"detection": {"s": {"A|re": "a(?=b)"}, "condition": "s"}}
        items = C.regex_items(rule)
        feats = C.regex_features(items[0][1], items[0][2])
        self.assertTrue(feats & C.DIALECTS["re2"][1])
        self.assertFalse(feats & C.DIALECTS["pcre"][1])

    def test_lists_and_modifier_flags_are_found(self):
        rule = {"detection": {"s": [{"A|re|i": ["x", "y+"]}, {"B": "plain"}], "condition": "s"}}
        self.assertEqual([i[1] for i in C.regex_items(rule)], ["x", "y+"])

    def test_the_rules_are_all_readable(self):
        self.assertEqual(C.dialects()["unreadable"], [])


class CutTests(unittest.TestCase):
    def test_plan_has_every_cut(self):
        plan = C.cut_plan()
        self.assertEqual(len(plan), len(C.silence.load_model().cuts))
        self.assertTrue(all(x["known"] for p in plan for x in p["actions"]))
        first = next(p for p in plan if p["cut"] == "security_cleared")["actions"][0]
        self.assertEqual(first["red_step"], "emulate_clear_security_log.ps1")

    def test_every_cut_is_reported_in_the_sample_fleet(self):
        rows = C.cut_selftest()
        self.assertTrue(rows and all(r["reported"] for r in rows if r["tested"]))

    def test_verify_names_the_records_in_an_export(self):
        res = C.cut_verify(C.load_jsonl(C.silence.SAMPLE_EXPORT))
        self.assertTrue(res["rows"])
        self.assertEqual(res["missed"], [])


class MiniTests(unittest.TestCase):
    def test_agrees_with_the_engine_everywhere(self):
        res = C.mini()
        self.assertEqual(res["differ"], [])
        self.assertGreater(res["agree"], 100)

    def test_semantics(self):
        self.assertTrue(C.mini_matches(RULE, {"A": "xEvILx", "B": "no"}))
        self.assertFalse(C.mini_matches(RULE, {"A": "xEvILx", "B": "OK"}))
        self.assertFalse(C.mini_matches(RULE, {"B": "no"}))

    def test_wildcards_and_regex_and_missing(self):
        rule = {"detection": {"a": {"X": "a?c*"}, "b": {"Y|re": "^q+$"}, "c": {"Z|exists": False}, "condition": "all of them"}}
        self.assertTrue(C.mini_matches(rule, {"X": "ABCdef", "Y": "qqq"}))
        self.assertFalse(C.mini_matches(rule, {"X": "ABCdef", "Y": "qqq", "Z": "1"}))
        self.assertFalse(C.mini_matches(rule, {"X": "AC", "Y": "qqq"}))

    def test_one_of_and_dotted_fields(self):
        rule = {"detection": {"s1": {"a.b": "1"}, "s2": {"c": "2"}, "condition": "1 of s*"}}
        self.assertTrue(C.mini_matches(rule, {"A": {"B": "1"}}))
        self.assertFalse(C.mini_matches(rule, {"c": "3"}))

    def test_keywords(self):
        rule = {"detection": {"k": ["Mimi", "kerb"], "condition": "k"}}
        self.assertTrue(C.mini_matches(rule, {"x": "run MIMIkatz"}))
        self.assertFalse(C.mini_matches(rule, {"x": "notepad"}))
        self.assertEqual(C.mini_matches(rule, {"x": "run MIMIkatz"}), C.matches(rule, {"x": "run MIMIkatz"}))

    def test_wildcard_keywords_are_left_to_the_engine(self):
        with self.assertRaises(C.Unsupported):
            C.mini_matches({"detection": {"k": ["a*"], "condition": "k"}}, {"x": "a"})

    def test_it_catches_a_wrong_verdict(self):
        rule = {"detection": {"s": {"A|startswith": "ab"}, "condition": "s"}}
        self.assertTrue(C.mini_matches(rule, {"A": "AB1"}))
        self.assertFalse(C.mini_matches(rule, {"A": "1ab"}))


class StrengthTests(unittest.TestCase):
    BASE: ClassVar[dict] = {"r": {"true_positives": 3, "true_negatives": 2, "mutations": 1, "variants": 4, "proven": 3, "gaps": 1,
                  "failed": 0, "level": 3, "digest": "d1"}}

    def test_nothing_fell(self):
        self.assertEqual(C.weakened(self.BASE, self.BASE), [])

    def test_a_fall_in_each_direction(self):
        now = {"r": {**self.BASE["r"], "true_positives": 2, "gaps": 2, "digest": "d2"}}
        got = {d["metric"] for d in C.weakened(self.BASE, now)}
        self.assertEqual(got, {"true_positives", "gaps"})

    def test_a_removed_rule_is_a_fall(self):
        self.assertEqual(C.weakened(self.BASE, {})[0]["metric"], "present")

    def test_a_better_rule_is_not_flagged(self):
        now = {"r": {**self.BASE["r"], "true_positives": 9, "gaps": 0}}
        self.assertEqual(C.weakened(self.BASE, now), [])

    def _waiver(self, **kw):
        w = {"rule": "r", "metric": "true_positives", "digest": "d2", "approver": "lead", "reason": "merged duplicate",
             "expires": (date.today() + timedelta(days=30)).isoformat()}
        w.update(kw)
        return w

    def _now(self):
        return {"r": {**self.BASE["r"], "true_positives": 2, "digest": "d2"}}

    def test_a_waiver_covers_exactly_one_digest(self):
        a = C.alarm(self.BASE, self._now(), [self._waiver()])
        self.assertEqual((len(a["unwaived"]), len(a["waived"])), (0, 1))
        a = C.alarm(self.BASE, self._now(), [self._waiver(digest="other")])
        self.assertEqual(len(a["unwaived"]), 1)

    def test_an_expired_or_unbounded_waiver_does_not_cover(self):
        old = (date.today() - timedelta(days=1)).isoformat()
        far = (date.today() + timedelta(days=C.MAX_WAIVER_DAYS + 5)).isoformat()
        for exp in (old, far):
            a = C.alarm(self.BASE, self._now(), [self._waiver(expires=exp)])
            self.assertEqual(len(a["bad_waivers"]), 1, exp)

    def test_a_waiver_needs_its_fields(self):
        self.assertTrue(C.waiver_problems({"rule": "r", "metric": "m"}))

    def test_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            try:
                priv, pub = attest.keygen(Path(tmp))
            except Exception as e:                          # the optional package is not installed
                self.skipTest(str(e))
            w = self._waiver()
            w["signature"] = attest.sign_bytes(C.waiver_payload(w), priv.read_bytes())
            self.assertEqual(C.waiver_problems(w, public_key=pub.read_bytes()), [])
            w["approver"] = "someone else"
            self.assertTrue(C.waiver_problems(w, public_key=pub.read_bytes()))

    def test_the_committed_baseline_holds(self):
        base = C.read_strength()
        self.assertTrue(base)
        a = C.alarm(base, C.strength(), C.load_waivers())
        self.assertEqual(a["unwaived"], [])


class GapTests(unittest.TestCase):
    def test_a_rule_the_engine_refuses(self):
        rule = {"title": "t", "detection": {"s": {"A|windash": "x"}, "condition": "s"}}
        gaps = C.import_gaps(rule)
        self.assertTrue(any("windash" in g for g in gaps["engine"]))

    def test_unknown_fields_and_missing_artefacts(self):
        rule = {"title": "t", "detection": {"s": {"NotAField": "x", "Image|endswith": "a.exe"}, "condition": "s"}}
        gaps = C.import_gaps(rule)
        self.assertEqual(gaps["fields"], ["NotAField"])
        self.assertIn("behavior.yml", gaps["missing"])
        self.assertIn("rule field `level`", gaps["missing"])

    def test_dialect_gaps_are_listed(self):
        rule = {"title": "t", "detection": {"s": {"CommandLine|re": "a(?=b)"}, "condition": "s"}}
        self.assertTrue(any("re2" in g for g in C.import_gaps(rule)["dialects"]))

    def test_a_rule_without_detection(self):
        self.assertTrue(C.import_gaps({"title": "t"})["engine"])


class SelfTestTests(unittest.TestCase):
    def test_known_truth(self):
        res = C.selftest()
        self.assertEqual(res["wrong"], [])
        self.assertEqual(res["variants"]["split by a caret"], "bypass")
        self.assertEqual(res["variants"]["evil in any case"], "proven")


class IdTests(unittest.TestCase):
    def ev(self, host, rid, channel="Security"):
        return {"Computer": host, "Channel": channel, "EventRecordID": rid}

    def test_gaps_and_duplicates(self):
        events = [self.ev("h", i) for i in (1, 2, 3, 7, 8, 8, 12)]
        row = C.id_continuity(events)["streams"][0]
        self.assertEqual([(g["after"], g["before"], g["missing"]) for g in row["gaps"]], [(3, 7, 3), (8, 12, 3)])
        self.assertEqual((row["duplicates"], row["missing"], row["runs"]), (1, 6, 3))

    def test_streams_are_kept_apart(self):
        events = [self.ev("h", 1), self.ev("h", 2), self.ev("h", 5, "System"), self.ev("g", 1)]
        self.assertEqual(len(C.id_continuity(events)["streams"]), 3)

    def test_records_without_an_id_are_counted(self):
        self.assertEqual(C.id_continuity([{"Computer": "h"}, self.ev("h", 1)])["without_id"], 1)

    def test_digest_changes_with_a_gap(self):
        a = C.id_continuity([self.ev("h", i) for i in (1, 2, 3)])["digest"]
        b = C.id_continuity([self.ev("h", i) for i in (1, 2, 4)])["digest"]
        self.assertNotEqual(a, b)

    def test_sample_fleet_shows_its_clear(self):
        res = C.id_continuity(C.load_jsonl(C.silence.SAMPLE_EXPORT))
        self.assertTrue(any(r["missing"] for r in res["streams"]))


class ShrinkTests(unittest.TestCase):
    def test_ddmin_finds_the_core(self):
        self.assertEqual(C.ddmin("xxxxabxxxx", lambda t: "ab" in t), "ab")

    def test_ddmin_keeps_what_is_needed(self):
        self.assertEqual(C.ddmin("abc", lambda t: t == "abc"), "abc")

    def test_every_shrunk_event_still_slips_past(self):
        out = C.shrink("T1685.005_event_log_clearing")
        self.assertTrue(out)
        det = next(d for d in C.load_detections() if d.id == "T1685.005_event_log_clearing")
        for r in out:
            self.assertFalse(C.matches(det.rule, r["shortest"]), r["variant"])
            self.assertLessEqual(sum(len(str(v)) for v in r["shortest"].values()),
                                 sum(len(str(v)) for v in r["event"].values()))

    def test_unknown_rule(self):
        with self.assertRaises(C.PlusError):
            C.shrink("nope")


class HistoryTests(unittest.TestCase):
    def test_unknown_rule(self):
        with self.assertRaises(C.PlusError):
            C.history("nope")

    def test_versions_are_recertified(self):
        if certify._git(["rev-parse", "HEAD"])[0] != 0:
            self.skipTest("not a git checkout")
        try:
            rows = C.history("T1685.005_event_log_clearing", 2)
        except C.PlusError:
            self.skipTest("no history here")
        self.assertTrue(rows and "fires" in rows[0])


if __name__ == "__main__":
    unittest.main()


class CertificateTests(unittest.TestCase):
    """The verifier must reject a certificate that no longer matches its rule or was edited."""

    def setUp(self):
        import rasd_verify
        self.V = rasd_verify
        self.doc = C.seal("T1059.001_powershell_encoded_command")[0]

    def write(self, tmp: str, doc: dict) -> Path:
        path = Path(tmp) / "cert.json"
        path.write_text(C.cert_text(doc), encoding="utf-8", newline="\n")
        return path

    def test_a_fresh_certificate_verifies_apart_from_the_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.V.verify(self.write(tmp, self.doc)), [])
        self.assertTrue(any(w["fires"] for w in self.doc["witnesses"]))
        self.assertTrue(any(not w["fires"] for w in self.doc["witnesses"]))

    def test_an_edited_witness_breaks_the_digest(self):
        doc = dict(self.doc)
        doc["witnesses"] = [dict(w) for w in self.doc["witnesses"]]
        doc["witnesses"][0]["fires"] = not doc["witnesses"][0]["fires"]
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("altered", " ".join(self.V.verify(self.write(tmp, doc))))

    def test_a_wrong_verdict_resealed_is_caught_by_the_evaluator(self):
        doc = dict(self.doc)
        doc["witnesses"] = [dict(w) for w in self.doc["witnesses"]]
        doc["witnesses"][0]["fires"] = not doc["witnesses"][0]["fires"]
        doc["digest"] = self.V.digest(doc)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("this evaluator says", " ".join(self.V.verify(self.write(tmp, doc))))

    def test_a_certificate_for_other_rule_bytes_is_refused(self):
        doc = dict(self.doc, rule_sha256="0" * 64)
        doc["digest"] = self.V.digest(doc)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("not the file the certificate names", " ".join(self.V.verify(self.write(tmp, doc))))

    def test_the_automaton_digest_is_stable(self):
        self.assertEqual(C.seal("T1059.001_powershell_encoded_command")[0]["automaton_sha256"], self.doc["automaton_sha256"])

    def test_the_kept_certificates_are_current(self):
        self.assertEqual(C.seal_problems(), [])

    def test_a_certificate_sealed_under_another_unicode_version_holds_when_all_else_agrees(self):
        import copy
        kept = json.loads((C.CERTS / "T1059.004_linux_suspicious_shell_execution.json").read_text(encoding="utf-8"))
        other = copy.deepcopy(kept)
        other.update(unicode="0.0.0", automaton_sha256="0" * 64)
        other["digest"] = C.cert_digest(other)
        self.assertTrue(C.built_elsewhere(other, kept))
        tampered = dict(other, rule_sha256="1" * 64)
        tampered["digest"] = C.cert_digest(tampered)
        self.assertFalse(C.built_elsewhere(tampered, kept), "a changed rule is not excused by another Unicode version")
        broken = dict(other, automaton_sha256="2" * 64)
        self.assertFalse(C.built_elsewhere(broken, kept), "a certificate whose digest no longer holds is not excused")


class RandomRuleTests(unittest.TestCase):
    def test_three_evaluators_agree_on_random_rules(self):
        r = C.random_selftest(150, 20, seed=99)
        self.assertEqual(r["wrong"], [])
        self.assertGreater(r["fired"], r["verdicts"] // 10)
        self.assertLess(r["fired"], r["verdicts"] * 9 // 10)

    def test_a_planted_bug_in_one_evaluator_is_found(self):
        real = C._one
        bugs = {
            "startswith read as contains": lambda a, e, m: real(a, e, [x if x != "startswith" else "contains" for x in m]),
            "case kept for plain values": lambda a, e, m: real(a, e, m or ["cased"]),
            "regex flags dropped": lambda a, e, m: real(a, e, [x for x in m if x not in ("i", "m", "s")]),
        }
        for name, bug in bugs.items():
            with self.subTest(bug=name):
                C._one = bug
                try:
                    found = C.random_selftest(300, 20, seed=5)["wrong"]
                finally:
                    C._one = real
                self.assertTrue(found, f"the random test did not notice: {name}")

    def test_the_recorded_run_has_no_disagreement(self):
        import json
        doc = json.loads(C.RANDOM_RECORD.read_text(encoding="utf-8"))
        self.assertTrue(all(r["disagreements"] == 0 and r["verdicts"] > 100000 for r in doc["runs"]))


class TimelineTests(unittest.TestCase):
    def test_a_rule_weakened_in_a_tree_shows_more_missed_variants(self):
        specs = C.today_specs()
        ident = "T1059.001_powershell_encoded_command"
        text = (ROOT / "detect" / "detections" / ident / "rule.yml").read_text(encoding="utf-8")
        now = C._tree_point({ident: text}, {ident: specs[ident]})
        self.assertGreater(now["caught"], 0)
        weak = text.replace("-enc", "-encXX").replace("-ec", "-ecXX")
        if weak != text:
            later = C._tree_point({ident: weak}, {ident: specs[ident]})
            self.assertGreaterEqual(later["missed"], now["missed"])

    def test_the_recorded_timeline_ends_at_today(self):
        import json
        doc = json.loads(C.TIMELINE.read_text(encoding="utf-8"))
        self.assertEqual(doc["now"], C.current_point())
        self.assertTrue(doc["points"])

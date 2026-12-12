"""Elastic EQL: the converter's text and pattern forms against the engine, the model parity runs them with, the
record and the per-SIEM differences."""
from __future__ import annotations

import json
import random
import re
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import convert  # noqa: E402
import elasticlive  # noqa: E402
import parity  # noqa: E402
import siems  # noqa: E402
from sigma_engine import SigmaError, _match_single  # noqa: E402

ALPHABET = "aAiIkKsSzZ" + "\u212a\u0130\u0131\u017f\u0307\u03a3\u00df" + "09_-./\\:@ \t\n\u00a0\u2028\"*?"


def lucene(pattern: str) -> re.Pattern:
    return re.compile(parity.lucene_to_python(pattern), re.DOTALL)


def rule(name: str) -> dict:
    path = next((ROOT / "detect" / "detections").glob(f"{name}*/rule.yml"))
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class TextForms(unittest.TestCase):
    """eql_text: one Lucene expression over the raw value that holds exactly where the engine's comparison holds."""

    def agree(self, value: str, kind: str, cased: bool, strings: list[str]) -> None:
        rx = lucene(convert.eql_text(value, kind, cased))
        mods = ([kind] if kind != "equal" else []) + (["cased"] if cased else [])
        for s in strings:
            self.assertEqual(bool(rx.fullmatch(s)), _match_single(s, value, mods), (value, kind, cased, s))

    def test_random_values_and_strings_agree_with_the_engine(self):
        rng = random.Random(7)
        for _ in range(300):
            value = "".join(rng.choice("aikszAIKS09_\\@\u212a\u0130") for _ in range(rng.randint(1, 4)))
            strings = ["".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 7))) for _ in range(60)]
            strings += [value, value.upper(), value.lower(), "x" + value + "y", value.replace("k", "\u212a")]
            for kind in ("equal", "contains", "startswith", "endswith"):
                for cased in (False, True):
                    self.agree(value, kind, cased, strings)

    def test_wildcards_agree_with_the_engine(self):
        rng = random.Random(11)
        for value in ("svc_backup_adm@*", "a*b", "*k*", "ab?d", "C:\\*\\x.exe"):
            strings = ["".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 9))) for _ in range(400)]
            strings += [value.replace("*", "Q").replace("?", "Z"), "SVC_BACKUP_ADM@corp", "svc_bac\u212aup_adm@x"]
            self.agree(value, "equal", False, strings)
            self.agree(value, "equal", True, strings)

    def test_the_kelvin_sign_and_the_dotted_capital_i_read_as_the_engine_reads_them(self):
        self.assertTrue(lucene(convert.eql_text("backup", "contains", False)).fullmatch("BAC\u212aUP"))
        # lower('\u0130') is 'i' + U+0307: the dotted capital I ends a contains of 'mi' but cannot equal 'mi'
        self.assertTrue(lucene(convert.eql_text("mi", "contains", False)).fullmatch("M\u0130"))
        self.assertFalse(lucene(convert.eql_text("mi", "equal", False)).fullmatch("M\u0130"))
        self.assertTrue(lucene(convert.eql_text("i\u0307x", "equal", False)).fullmatch("\u0130X"))

    def test_what_has_no_exact_form_is_refused(self):
        with self.assertRaises(SigmaError):
            convert.eql_text("a?i", "equal", False)
        with self.assertRaises(SigmaError):
            convert.eql_text("\u03a3x", "contains", False)


class PatternForms(unittest.TestCase):
    """eql_regex: every rule's |re pattern as Lucene over the raw value, folded where the pattern ignores case."""

    def test_every_rule_pattern_agrees_with_python_on_generated_strings(self):
        rng = random.Random(5)
        seen = 0
        for path in sorted((ROOT / "detect" / "detections").glob("*/rule.yml")):
            det = yaml.safe_load(path.read_text(encoding="utf-8"))["detection"]
            for sel in det.values():
                for block in sel if isinstance(sel, list) else [sel]:
                    if not isinstance(block, dict):
                        continue
                    for key, values in block.items():
                        if "|re" not in key:
                            continue
                        for v in values if isinstance(values, list) else [values]:
                            pattern = convert.sigma_regex(v, key.split("|")[1:])
                            try:
                                rx = lucene(convert.eql_regex(pattern))
                            except SigmaError:
                                continue
                            seen += 1
                            py = re.compile(pattern)
                            pieces = re.findall(r"[A-Za-z]+|.", re.sub(r"\\.|[\[\](){}*+?|^$]", " ", pattern)) or ["x"]
                            for _ in range(150):
                                s = "".join(rng.choice(pieces + list(ALPHABET)) for _ in range(rng.randint(0, 12)))
                                s = "".join(c.upper() if rng.random() < 0.3 else c for c in s)
                                if any(ch in s for ch in "\u0130\u0131\u017f\u212a") and "\\b" in pattern:
                                    continue          # the boundary rewrite is ASCII: a documented limit
                                self.assertEqual(bool(rx.fullmatch(s)), py.search(s) is not None, (path.parent.name, pattern, s))
        self.assertGreater(seen, 20)

    def test_an_alternative_at_either_end_of_a_pattern_is_grouped(self):
        # found live (CI, Elasticsearch 8.17.0): ("|\s|$) became ("|\s.*|\n) and a quoted cmd.exe with arguments was missed
        pattern = r'(?i)(^|[\\/"\s])cmd(\.exe)?("|\s|$)'
        for text in ('"C:\\Windows\\System32\\cmd.exe" /Q /c net user support /add', "cmd /c x", "x\\cmd.exe", "cmdkey /list"):
            want = re.search(pattern, text) is not None
            self.assertEqual(bool(lucene(convert.eql_regex(pattern)).fullmatch(text)), want, text)
            body = convert.lucene_regex(pattern)[1]
            self.assertEqual(bool(lucene(body).fullmatch(text.lower())), want, text)

    def test_the_output_does_not_depend_on_the_unicode_version(self):
        # \\w and \\d are read as ASCII (the boundary rewrite's set): no class lists letters a newer Unicode adds
        self.assertEqual(convert.eql_regex(r"\w+"), ".*[0-9A-Z\\_a-z]+.*")
        self.assertEqual(convert.eql_regex(r"(?i)k"), ".*[Kk\u212a].*")


class Queries(unittest.TestCase):
    def test_every_rule_has_an_eql_query_and_ecs_refuses_only_the_honeypot(self):
        for path in sorted((ROOT / "detect" / "detections").glob("*/rule.yml")):
            r = yaml.safe_load(path.read_text(encoding="utf-8"))
            q = convert.convert(r, "eql")
            self.assertRegex(q.splitlines()[1], r"^any where")
            parity.EQLParser(convert.eql_where(q), lambda ev, f: None, set(), set(), False).parse()
            if convert.logsource_key(r) == "opencanary/honeypot":
                with self.assertRaises(SigmaError):
                    convert.convert(r, "eql-ecs")
            else:
                self.assertIn("any where", convert.convert(r, "eql-ecs"))

    def test_a_field_name_eql_cannot_read_bare_is_quoted(self):
        self.assertIn("`cs-uri-stem` != null", convert.convert(rule("T1595.003"), "eql"))

    def test_an_address_column_is_compared_as_an_address(self):
        q = convert.convert(rule("T1039"), "eql-ecs")
        self.assertIn('cidrMatch(source.ip, "10.0.0.9/32")', q)
        node = parity.compile_eql(rule("T1039"), "eql-ecs")
        self.assertTrue(node({"cs-uri-stem": "/assets/t/abc", "c-ip": "10.0.0.8"}))
        self.assertFalse(node({"cs-uri-stem": "/assets/t/abc", "c-ip": "10.0.0.9"}))
        self.assertTrue(node({"cs-uri-stem": "/assets/t/abc", "c-ip": "-"}))       # no address: the column stays empty


class Model(unittest.TestCase):
    """The model must be able to fail: without its guards a query that is right under two-valued logic is wrong."""

    def test_a_query_without_its_null_guards_diverges(self):
        r = rule("T1039")
        node = parity.compile_eql(r, "eql")
        where = convert.eql_where(convert.convert(r, "eql"))
        unguarded = re.sub(r"`?[\w.-]+`? != null and ", "", where)
        bare = parity.EQLParser(unguarded, lambda ev, f: ev.get(f), set(), set(), False).parse()
        ev = {"cs-uri-stem": "/assets/t/abc"}                 # no client address: the filter's field is missing
        self.assertTrue(node(ev))
        self.assertIsNot(bare(ev), True)

    def test_parity_holds_eql_on_the_corpus_and_the_record_is_current(self):
        report = parity.check("T1059.001")
        r = report["T1059.001_powershell_encoded_command"]
        self.assertEqual(r["eql"], [])
        self.assertEqual(r["eql_ecs"], [])
        rec = json.loads((ROOT / "detect" / "parity.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["detections"]["T1059.001_powershell_encoded_command"]["eql"]["divergent"], 0)
        self.assertEqual(rec["detections"]["T1046_decoy_service_interaction"]["eql_ecs"].keys(), {"not_translatable"})

    def test_parity_sends_the_certificate_witnesses_too(self):
        report = parity.check("T1569.002")
        r = report["T1569.002_suspicious_service_installation"]
        self.assertEqual((r["eql"], r["eql_ecs"]), ([], []))
        det = next(d for d in parity.load_detections() if d.id.startswith("T1569.002"))
        self.assertTrue(any(label.startswith("certificate: ") for label, _ in parity.with_witnesses(det, [])))

    def test_lucene_operators_left_unescaped_are_refused(self):
        for bad in ('a"b', "a#", "a@", "a&b", "a<1-2>", "~a"):
            with self.assertRaises(parity.ParseError):
                parity.lucene_to_python(bad)


class FakeElasticsearch:
    """Answers the four calls elasticlive makes, judging an EQL search with parity's model of EQL."""

    def __init__(self):
        self.docs: dict[str, dict] = {}
        self.mapping: dict = {}
        self.queries: list[dict] = []

    def call(self, method, path, body=None, ndjson=False):
        if method == "PUT":
            self.mapping = body["mappings"]["properties"]
            return 200, {}
        if method == "DELETE":
            return 200, {}
        if path.endswith("/_bulk?refresh=wait_for"):
            lines = body.strip().split("\n")
            items = []
            for head, doc in zip(lines[::2], lines[1::2], strict=True):
                i = json.loads(head)["index"]["_id"]
                self.docs[i] = json.loads(doc)
                items.append({"index": {"_id": i, "status": 201}})
            return 200, {"items": items}
        self.queries.append(body)
        m = re.fullmatch(r"any where rasd_idx >= (\d+) and rasd_idx < (\d+) and \((.*)\)", body["query"], re.S)
        node = parity.EQLParser(m.group(3), lambda ev, f: ev.get(f), set(), set(), False).parse()
        hits = [{"_id": i} for i, d in self.docs.items() if int(m.group(1)) <= d["rasd_idx"] < int(m.group(2)) and node(d) is True]
        return 200, {"hits": {"events": hits}}


class Harness(unittest.TestCase):
    def test_the_eql_run_maps_a_timestamp_and_reads_the_events_it_returns(self):
        r = rule("T1039")
        where = convert.eql_where(convert.convert(r, "eql"))
        events = [{"cs-uri-stem": "/assets/t/a", "c-ip": "10.0.0.8"}, {"cs-uri-stem": "/assets/t/a", "c-ip": "10.0.0.9"},
                  {"cs-uri-stem": "/other"}, {"cs-uri-stem": "/ASSETS/T/x"}]
        es = FakeElasticsearch()
        got, errors = elasticlive.run_detection(es, "T1039", where, ["cs-uri-stem", "c-ip"], set(), events, None, "eql")
        self.assertEqual(errors, [])
        self.assertEqual(got, {0: True, 1: False, 2: False, 3: True})
        self.assertEqual(es.mapping["@timestamp"], {"type": "date"})
        self.assertTrue(all("@timestamp" in d for d in es.docs.values()))
        self.assertEqual(es.queries[0]["timestamp_field"], "@timestamp")


class Summary(unittest.TestCase):
    def write(self, folder: Path, name: str, divergent: int, events: int = 10, matches: int = 4) -> None:
        rep = {"backend": "elasticsearch-eql", "schema": "native", "siem": {"version": "8.17.0", "build": "x"},
               "corpus_sha256": "0" * 64, "detections": {"D": {"events": events, "engine_matches": matches}},
               "totals": {"events": events, "compared": events, "divergent": divergent, "errors": 0, "not_translatable": 0}}
        (folder / f"{name}.json").write_text(json.dumps(rep), encoding="utf-8")

    def test_a_run_passes_only_with_no_divergence_and_exact_controls(self):
        import argparse
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.write(folder, "eql-native", 0)
            self.write(folder, "eql-native-always", 6)
            self.write(folder, "eql-native-never", 4)
            self.assertEqual(elasticlive.summary(argparse.Namespace(folder=tmp)), 0)
            self.write(folder, "eql-native-never", 3)            # a control that misses one event proves nothing
            self.assertEqual(elasticlive.summary(argparse.Namespace(folder=tmp)), 1)
            self.write(folder, "eql-native-never", 4)
            self.write(folder, "eql-native", 1)
            self.assertEqual(elasticlive.summary(argparse.Namespace(folder=tmp)), 1)


class Differences(unittest.TestCase):
    def test_every_detection_has_seven_forms_and_live_runs_are_tied_to_the_rule_text(self):
        rows = siems.build()
        self.assertEqual(len(rows), len(list((ROOT / "detect" / "detections").glob("*/rule.yml"))))
        for r in rows:
            self.assertEqual([s["backend"] for s in r["siems"]], [k for k, _, _ in siems.SIEMS])
        t1218 = next(r for r in rows if r["detection"].startswith("T1218.011"))
        spl = next(s for s in t1218["siems"] if s["backend"] == "spl")
        self.assertTrue(all("earlier text" in x for x in spl["live"]))        # the rule changed after 5 Dec
        t1595 = next(r for r in rows if r["detection"].startswith("T1595.003"))
        self.assertEqual(next(s for s in t1595["siems"] if s["backend"] == "kql")["live"], [])   # added after every run


if __name__ == "__main__":
    unittest.main()

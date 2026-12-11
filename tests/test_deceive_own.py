"""RASD-Deceive for decoys planted under one's own names (tools/deceive_own.py, `rasd deceive --mine`)."""
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import deceive_own as own  # noqa: E402
from sigma_engine import matches  # noqa: E402

T0 = datetime(2026, 12, 9, 10, 0, 0)


def security(minute: int, eid: int, host: str = "DC01.corp.example", **fields) -> dict:
    return {"TimeCreated": (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "Channel": "Security", "EventID": eid,
            "Computer": host, **fields}


class WhatWasGiven(unittest.TestCase):
    def test_a_decoy_is_a_kind_and_an_identity_from_the_line_or_from_a_file(self):
        self.assertEqual(own.read_decoys(["account:svc_old_backup", "ACCOUNT: adm_legacy", "spn:svc_sql_legacy"]),
                         {"account": ["svc_old_backup", "adm_legacy"], "spn": ["svc_sql_legacy"]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "decoys.yml"
            path.write_text("decoys:\n  - {kind: file, path: '\\Finance\\passwords.xlsx'}\n  - {kind: service, node_id: hq-canary-03}\n"
                            "  - {kind: document_beacon, beacon: /static/t/9f31c2.png}\n  - {kind: web_path, path: /internal/export}\n",
                            encoding="utf-8")
            self.assertEqual(own.read_decoys([str(path), "account:a1", "webpath:/old/admin"]),
                             {"file": ["\\Finance\\passwords.xlsx"], "service": ["hq-canary-03"], "beacon": ["/static/t/9f31c2.png"],
                              "webpath": ["/internal/export", "/old/admin"], "account": ["a1"]})

    def test_a_unc_path_is_read_as_the_server_stores_it(self):
        self.assertEqual(own.clean("file", "\\\\FS9\\Dept\\HR\\salaries.xlsx"), "\\HR\\salaries.xlsx")
        self.assertEqual(own.clean("file", "D:\\Shares\\HR\\salaries.xlsx"), "D:\\Shares\\HR\\salaries.xlsx")

    def test_what_cannot_be_a_decoy_is_refused_with_the_reason(self):
        for items, why in ((["svc_old_backup"], "KIND:IDENTITY"), (["crackable:svc_x"], "not a kind of decoy"), (["account:a*"], "no wildcard"),
                           (["account:LAB\\svc"], "without its domain"), (["file:passwords.xlsx"], "from the share root"),
                           (["beacon:static/t.png"], "starts with /"), (["account:a", "account:A"], "given twice"), ([], "no decoy"),
                           (["webpath:internal/export"], "starts with /"), (["webpath:/internal/%65xport"], "holds no escape"),
                           (["webpath:/internal/../export"], "none of them is empty, . or .."), (["webpath:/"], "at least one segment")):
            with self.assertRaises(own.OwnError) as caught:
                own.read_decoys(items)
            self.assertIn(why, str(caught.exception), items)


class TheRule(unittest.TestCase):
    def test_it_is_the_library_s_rule_with_the_identities_changed_and_nothing_else(self):
        for kind, identities in (("account", ["svc_old_backup", "adm_legacy_ops"]), ("spn", ["svc_sql_legacy"]),
                                 ("file", ["\\Finance\\Budget\\passwords.xlsx"])):
            base, _contract, names = own.library(kind)
            rule = own.own_rule(kind, identities, [])
            field = own.KINDS[kind]["field"]
            mine, theirs = own._holder(rule, kind), own._holder(base, kind)
            self.assertEqual({k: v for k, v in mine.items() if k != field}, {k: v for k, v in theirs.items() if k != field}, kind)
            self.assertEqual(rule["detection"]["condition"], base["detection"]["condition"])
            self.assertEqual((rule["logsource"], rule["level"], rule["title"]), (base["logsource"], base["level"], base["title"]))
            self.assertNotEqual(rule["id"], base["id"])
            self.assertEqual(rule["related"], [{"id": base["id"], "type": "derived"}])
            text = json.dumps(mine[field]).lower()
            self.assertTrue(all(i.lower().replace("\\", "\\\\") in text for i in identities), kind)
            self.assertFalse(any(n.lower().replace("\\", "\\\\") in text for n in names), "none of the library's own decoys is left")

    def test_an_account_is_read_by_its_name_and_by_its_name_at_any_domain(self):
        rule = own.own_rule("account", ["svc_old_backup"], [])
        self.assertEqual(own._holder(rule, "account")["TargetUserName"], ["svc_old_backup", "svc_old_backup@*"])

    def test_the_lab_s_scanner_is_not_excepted_and_one_s_own_is_when_named(self):
        for kind, field in (("service", "src_host"), ("beacon", "c-ip")):
            bare = own.own_rule(kind, ["hq-canary-03" if kind == "service" else "/static/t/9f.png"], [])
            self.assertNotIn("filter_authorised_scanner", bare["detection"])
            self.assertNotIn("filter_authorised_scanner", bare["detection"]["condition"])
            self.assertNotIn("10.0.0.9", json.dumps(bare))
            matches(bare, {})                                   # the condition still reads
            named = own.own_rule(kind, ["hq-canary-03" if kind == "service" else "/static/t/9f.png"], ["192.0.2.50", "192.0.2.51"])
            self.assertEqual(named["detection"]["filter_authorised_scanner"], {field: ["192.0.2.50", "192.0.2.51"]})
        self.assertEqual(own.own_rule("beacon", ["/static/t/9f.png"], [])["detection"]["condition"], "selection")
        self.assertEqual(own.own_rule("service", ["hq-canary-03"], [])["detection"]["condition"], "selection and not 1 of filter_*")


class TheProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        decoys = own.read_decoys(["account:svc_old_backup", "account:adm_legacy_ops", "spn:svc_sql_legacy",
                                  "file:\\Finance\\Budget\\passwords.xlsx", "service:hq-canary-03", "beacon:/static/t/9f31c2.png"])
        cls.doc = own.assess(decoys, scanners=["192.0.2.50"])
        cls.rows = {r["kind"]: r for r in cls.doc["kinds"]}

    def test_every_decoy_fires_its_rule_and_what_the_library_keeps_quiet_stays_quiet(self):
        self.assertEqual(sorted(self.rows), ["account", "beacon", "file", "service", "spn"])
        for kind, row in self.rows.items():
            self.assertEqual(row["problems"], [], kind)
            self.assertTrue(all(n > 0 for n in row["fired"].values()), kind)
            self.assertGreater(row["quiet"], 0, kind)
            self.assertEqual(row["parity_events"], row["events"], kind)
            self.assertTrue(row["needs"], f"{kind}: what must be on is taken from the library's contract")

    def test_a_web_path_gets_its_rule_and_the_shadow_that_reads_its_other_spellings(self):
        paths = ["/internal/config-export", "/old/admin"]
        row = own.assess(own.read_decoys([f"webpath:{p}" for p in paths]), scanners=["192.0.2.50"])["kinds"][0]
        self.assertEqual((row["kind"], row["problems"], row["library_rule"]), ("webpath", [], "T1595.003_decoy_web_path_request"))
        self.assertEqual(row["rule"]["detection"]["selection"]["cs-uri-stem|startswith"], paths)
        shadow = row["shadow"]
        self.assertEqual((shadow["name"], shadow["spellings_read"], shadow["problems"]), ("path_spelled_another_way", 14, []))
        self.assertEqual(shadow["left_out"], ["/internal/a/b/../../config-export", "/old/a/b/../../admin"])
        self.assertEqual(shadow["rule"]["detection"]["spelled"]["cs-uri-stem|re"], [own.urlpath.spelled(p) for p in paths])
        self.assertNotIn("/api/v1/backup", json.dumps(shadow["rule"]), "none of the library's own path is left in it")
        for raw, by_rule, by_shadow in (("/old/admin", True, False), ("/OLD/Admin/users", True, False), ("/old/%61dmin", False, True),
                                        ("//internal/./config-export", False, True), ("/old/x/../admin", False, True), ("/old/admins/../admin", True, False),
                                        ("/old/a/b/../../admin", False, False), ("/old/adm", False, False)):
            ev = {"cs-uri-stem": raw, "c-ip": "192.0.2.10"}
            self.assertEqual((matches(row["rule"], ev), matches(shadow["rule"], ev)), (by_rule, by_shadow), raw)
        scanner = {"cs-uri-stem": "/old/%61dmin", "c-ip": "192.0.2.50"}
        self.assertFalse(matches(shadow["rule"], scanner), "the scanner the user named is excepted in the shadow too")
        alone = own.assess(own.read_decoys(["webpath:/old/admin"]))["kinds"][0]
        self.assertEqual(alone["rule"]["detection"]["condition"], "selection")
        self.assertNotIn("filter_authorised_scanner", alone["shadow"]["rule"]["detection"])
        with tempfile.TemporaryDirectory() as tmp:
            written = {p.name for p in own.write_files({"kinds": [row], "limits": []}, Path(tmp))}
            self.assertLessEqual({"decoys.webpath.yml", "decoys.webpath.shadow.yml", "decoys.webpath.shadow.kql", "decoys.webpath.shadow.spl"}, written)
            kept = yaml.safe_load((Path(tmp) / "decoys.webpath.shadow.yml").read_text(encoding="utf-8"))
            self.assertTrue(matches(kept, {"cs-uri-stem": "/old/%61dmin", "c-ip": "192.0.2.10"}))

    def test_a_rule_that_no_longer_reads_a_decoy_is_said_not_to_be_proven(self):
        rule = own.own_rule("account", ["svc_old_backup"], [])
        broken = own.prove("account", rule, ["svc_old_backup", "someone_else"], [])
        self.assertIn("no test event fires the rule for someone_else", broken["problems"])

    def test_the_identity_is_written_into_the_test_events_whatever_characters_it_holds(self):
        row = own.assess(own.read_decoys(["file:\\Finance\\2026\\1_passwords (old).xlsx"]))["kinds"][0]
        self.assertEqual(row["problems"], [])


class OnesOwnLogs(unittest.TestCase):
    def events(self) -> list[dict]:
        return [security(0, 4768, TargetUserName="amal", IpAddress="::ffff:192.0.2.21", Status="0x0"),
                security(5, 4771, TargetUserName="svc_old_backup", IpAddress="::ffff:192.0.2.77", Status="0x18"),
                security(9, 4624, TargetUserName="SVC_OLD_BACKUP@CORP.EXAMPLE", IpAddress="192.0.2.77", LogonType="3"),
                security(12, 4625, TargetUserName="rasd-canary-0123456789ab", IpAddress="192.0.2.5"),
                security(20, 4769, ServiceName="krbtgt", TargetUserName="amal@CORP.EXAMPLE", IpAddress="::ffff:192.0.2.21",
                         TicketEncryptionType="0x12", Status="0x0")]

    def test_a_touch_is_counted_for_the_decoy_it_names_with_who_and_when(self):
        doc = own.assess(own.read_decoys(["account:svc_old_backup", "account:adm_legacy_ops"]), events=self.events())
        got = doc["kinds"][0]["export"]
        self.assertEqual((got["state"], got["doctor"]), ("armed", "READY"))
        mine = got["decoys"]["svc_old_backup"]
        self.assertEqual((mine["touches"], mine["first"], mine["last"]), (2, "2026-12-09T10:05:00Z", "2026-12-09T10:09:00Z"))
        self.assertIn("192.0.2.77 (recorded on DC01.corp.example)", mine["by"])
        self.assertEqual(got["decoys"]["adm_legacy_ops"]["touches"], 0)

    def test_a_canary_s_own_touch_is_counted_apart(self):
        doc = own.assess(own.read_decoys(["account:rasd-canary-0123456789ab"]), events=self.events())
        mine = doc["kinds"][0]["export"]["decoys"]["rasd-canary-0123456789ab"]
        self.assertEqual((mine["touches"], mine["canary"]), (0, 1))

    def test_a_decoy_whose_log_is_not_in_the_export_is_dark_and_one_whose_kind_never_happened_is_not_shown(self):
        doc = own.assess(own.read_decoys(["spn:svc_sql_legacy", "file:\\Finance\\passwords.xlsx", "beacon:/static/t/9f.png"]), events=self.events())
        rows = {r["kind"]: r["export"] for r in doc["kinds"]}
        self.assertEqual((rows["spn"]["state"], rows["spn"]["decoys"]["svc_sql_legacy"]["touches"]), ("armed", 0))
        self.assertEqual(rows["file"]["state"], "not shown")
        self.assertIn("4663 never appears", rows["file"]["why"])
        self.assertEqual(rows["beacon"]["state"], "dark")

    def test_a_canary_that_made_the_record_once_shows_the_decoy_armed(self):
        made = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "canary.json"
            path.write_text(json.dumps({"run": "p2", "generated_utc": made, "canaries": [
                {"host": "fs01", "seen_host": "FS01", "source": "audit", "state": "alive", "proves": {"logsource": "windows/security", "event_id": "4663"}}]}),
                encoding="utf-8")
            import adopt
            proofs = adopt.read_proofs(path)
        doc = own.assess(own.read_decoys(["file:\\Finance\\passwords.xlsx"]), events=self.events(), proofs=proofs)
        got = doc["kinds"][0]["export"]
        self.assertEqual(got["state"], "armed")
        self.assertIn("a canary made the record once and it arrived (run p2, fs01)", got["why"])


class CommandLine(unittest.TestCase):
    def run_it(self, *argv: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(ROOT / "rasd.py"), "deceive", *argv], capture_output=True, text=True, encoding="utf-8")

    def test_the_rules_are_written_with_their_queries_and_fire_on_one_s_own_decoy(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, export = Path(tmp) / "out", Path(tmp) / "logs.jsonl"
            export.write_text("".join(json.dumps(e) + "\n" for e in OnesOwnLogs().events()), encoding="utf-8")
            done = self.run_it("--mine", "account:svc_old_backup", "service:hq-canary-03", "--scanner", "192.0.2.50", "--export", str(export),
                               "--out", str(out))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("2 of 2 rules proven · 1 decoy(s) touched in your export", done.stdout)
            self.assertEqual(sorted(p.name for p in out.iterdir()),
                             ["decoys.account.kql", "decoys.account.spl", "decoys.account.yml", "decoys.md", "decoys.service.kql",
                              "decoys.service.spl", "decoys.service.yml"])
            rule = yaml.safe_load((out / "decoys.account.yml").read_text(encoding="utf-8"))
            self.assertTrue(matches(rule, {"Channel": "Security", "EventID": 4771, "TargetUserName": "svc_old_backup"}))
            self.assertIn("svc_old_backup", (out / "decoys.account.spl").read_text(encoding="utf-8"))
            page = (out / "decoys.md").read_text(encoding="utf-8")
            self.assertIn("| account | `svc_old_backup` |", page)
            self.assertIn("## What this does not say", page)

    def test_json_and_what_does_not_add_up(self):
        done = self.run_it("--mine", "spn:svc_sql_legacy", "--json")
        self.assertEqual(done.returncode, 0, done.stderr)
        doc = json.loads(done.stdout)
        self.assertEqual((doc["kinds"][0]["kind"], doc["kinds"][0]["problems"]), ("spn", []))
        self.assertEqual(self.run_it("--mine", "nonsense").returncode, 2)
        self.assertEqual(self.run_it("--scanner", "192.0.2.1").returncode, 2)
        self.assertEqual(self.run_it("--mine", "account:a", "--check").returncode, 2)
        self.assertEqual(self.run_it("--mine", "account:a", "--export", "no-such.jsonl").returncode, 2)


if __name__ == "__main__":
    unittest.main()

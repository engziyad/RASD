import sys
import tempfile
import unittest
from typing import ClassVar
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import decoylab as L  # noqa: E402
import deceive  # noqa: E402

REAL = [{"name": n, "description": "Finance user", "pwd_age_days": 40.0 + i, "logon_count": 100.0, "member_of": ["Staff"],
         "admin_count": None, "delegation": False, "enabled": True, "logon_hours": "", "never_expires": False}
        for i, n in enumerate(["ahmad.k", "sara.m", "omar.f", "lina.h", "khalid.s", "nora.a", "fahad.r", "huda.t",
                               "svc_print", "svc_mail", "svc_files", "adm_sara.m", "adm_omar.f", "tariq.j", "maha.q",
                               "yara.z", "badr.o", "dana.l", "rakan.v", "salma.n"])]


def row(name, **kw):
    base = {"name": name, "description": "", "pwd_age_days": 50.0, "logon_count": 10.0, "member_of": [], "admin_count": None,
            "delegation": False, "enabled": True, "logon_hours": "", "never_expires": False}
    base.update(kw)
    return base


class CryptoTests(unittest.TestCase):
    def test_ntlm_vectors(self):
        self.assertEqual(L.ntlm(""), "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertEqual(L.ntlm("password"), "8846f7eaee8fb117ad06bdd830b7586c")
        self.assertEqual(L.ntlm("Summer2024"), L.ntlm("Summer2024"))
        self.assertNotEqual(L.ntlm("a"), L.ntlm("b"))


class PasswordTests(unittest.TestCase):
    def test_shape_and_uniqueness(self):
        a, b = L.gen_password(forbidden=[]), L.gen_password(forbidden=[])
        self.assertRegex(a, r"^[A-Z][a-z]+\d{4}$")
        self.assertNotEqual(a, b)

    def test_refuses_what_the_repository_holds(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.md"
            f.write_text("the password Summer2024 is here")
            self.assertTrue(L.in_repository("summer2024", [f]))
            self.assertFalse(L.in_repository("absent", [f]))

    def test_exhausted_space_raises(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.md"
            f.write_text("a")
            class Rng:
                def choice(self, seq): return seq[0]
                def randrange(self, n): return 0
            f.write_text(L.WORDS[0].capitalize() + "0000")
            with self.assertRaises(L.LabError):
                L.gen_password(Rng(), [f], attempts=3)

    def test_estimate_is_a_labelled_model(self):
        e = L.estimate(1e9)
        self.assertTrue(e["model"])
        self.assertEqual(e["keyspace"], len(L.WORDS) * 10 ** 4)
        self.assertAlmostEqual(e["expected_seconds"], e["worst_seconds"] / 2)
        with self.assertRaises(L.LabError):
            L.estimate(0)

    def test_measure_without_hashcat_says_so(self):
        import shutil
        if shutil.which("hashcat"):
            self.skipTest("hashcat present")
        r = L.measure("Summer2024")
        self.assertFalse(r["measured"])


class NameTests(unittest.TestCase):
    def test_names_follow_the_directory(self):
        names = L.generate_names(REAL, 6, seed=3)
        self.assertEqual(len(set(names)), 6)
        known = {a["name"].lower() for a in REAL}
        for n in names:
            self.assertNotIn(n.lower(), known)
            self.assertIn(L.shape(n), {L.shape(a["name"]) for a in REAL})

    def test_deterministic_with_seed(self):
        self.assertEqual(L.generate_names(REAL, 4, seed=9), L.generate_names(REAL, 4, seed=9))

    def test_too_few_names(self):
        with self.assertRaises(L.LabError):
            L.generate_names(REAL[:2], 1, seed=1)

    def test_reserved_names_are_avoided(self):
        a = L.generate_names(REAL, 3, seed=5)
        b = L.generate_names(REAL, 3, seed=5, reserved=set(a))
        self.assertFalse({x.lower() for x in a} & {x.lower() for x in b})


class RealismAdversaryTests(unittest.TestCase):
    def test_blending_decoy_scores_higher(self):
        good = row("svc_backup", description="Finance user", logon_count=30.0, pwd_age_days=45.0)
        bad = row("HoneyAdmin_01", description="Backup admin - temp pw in spreadsheet, do not remove", logon_count=0.0, pwd_age_days=900.0)
        s = {r["name"]: r["score"] for r in L.realism([good, bad], REAL)}
        self.assertGreater(s["svc_backup"], s["HoneyAdmin_01"])
        self.assertEqual(s["svc_backup"], 100)

    def test_adversary_finds_the_bait(self):
        bait = row("svc_backup_adm", description="Backup admin - temp pw in sheet, do not remove", logon_count=0.0, pwd_age_days=700.0, never_expires=True)
        blend = row("sara.k", description="Finance user", logon_count=20.0, pwd_age_days=45.0)
        res = L.adversary(REAL + [bait, blend], {"svc_backup_adm", "sara.k"}, 0.10)
        self.assertIn("svc_backup_adm", res["exposed"])
        self.assertNotIn("sara.k", res["exposed"])


class ChainTests(unittest.TestCase):
    def test_repository_graph(self):
        g = L.chain_graph(deceive.load_inventory())
        self.assertEqual(g["problems"], [])
        self.assertIn("honey_file_service_accounts", g["entries"])
        self.assertEqual(g["depth"]["honey_file_service_accounts"], 1)

    def test_loop_and_dangling(self):
        doc = {"decoys": [{"id": "a", "credentials_for": ["b"], "detection": "x"}, {"id": "b", "credentials_for": ["a", "zz"], "detection": "x"}]}
        text = " ".join(L.chain_graph(doc)["problems"])
        self.assertIn("loop", text)
        self.assertIn("zz", text)

    def test_decoy_without_detection(self):
        self.assertTrue(L.chain_errors({"decoys": [{"id": "a"}]}))


class SafetyTests(unittest.TestCase):
    DOC: ClassVar[dict] = {"decoys": [{"id": "d", "kind": "crackable", "name": "svc_x"}, {"id": "e", "kind": "account", "name": "adm_y"}]}

    def test_clean(self):
        rows = [row("svc_x", logon_hours="none"), row("adm_y")]
        self.assertEqual(L.safety(rows, self.DOC), [])

    def test_rights_found(self):
        rows = [row("svc_x", logon_hours="all", member_of=["Domain Admins"], admin_count=1.0), row("adm_y", delegation=True)]
        text = " ".join(L.safety(rows, self.DOC))
        for needle in ("Domain Admins", "protected group", "adminCount", "delegation", "logon-hours"):
            self.assertIn(needle, text)

    def test_absent_from_export(self):
        self.assertTrue(L.safety([row("svc_x", logon_hours="none")], self.DOC))

    def test_script_lint(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.ps1"
            p.write_text("New-ADUser x\nAdd-ADGroupMember -Identity 'Domain Admins' -Members x\n")
            self.assertTrue(L.script_lint([p]))
            p.write_text("New-ADUser x\n")
            self.assertEqual(L.script_lint([p]), [])

    def test_repository_scripts_grant_nothing(self):
        self.assertEqual(L.script_lint(), [])


class EnrichTouchTests(unittest.TestCase):
    def test_enrich_names_the_next_decoys(self):
        doc = deceive.load_inventory()
        out = L.enrich({"EventID": 4663, "ObjectName": r"D:\Shares\IT\Passwords\service_accounts.xlsx"}, doc)
        self.assertEqual(out["decoy"], "honey_file_service_accounts")
        nxt = {x["decoy"] for x in out["what_the_attacker_holds_next"]}
        self.assertIn("honey_account_backup_admin", nxt)
        self.assertTrue(out["triage"].endswith("triage.md"))

    def test_enrich_unknown(self):
        self.assertIsNone(L.enrich({"x": "nothing"}, deceive.load_inventory())["decoy"])

    def test_time_to_first_touch(self):
        doc = deceive.load_inventory()
        ev = [{"time": "2026-12-01T10:05:00Z", "TargetUserName": "svc_backup_adm"},
              {"time": "2026-12-01T10:02:00Z", "ObjectName": r"x\IT\Passwords\service_accounts.xlsx"},
              {"time": "2026-12-01T10:09:00Z", "TargetUserName": "svc_backup_adm"}]
        r = L.touch(ev, datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc), doc)
        self.assertEqual(r["first_touch_seconds"], 120)
        self.assertEqual(r["touched"]["honey_account_backup_admin"], 300)
        self.assertEqual(r["decoys_touched"], 2)

    def test_no_touch(self):
        r = L.touch([], datetime(2026, 12, 1, tzinfo=timezone.utc), deceive.load_inventory())
        self.assertIsNone(r["first_touch_seconds"])


class CoverageDraftTests(unittest.TestCase):
    def test_coverage_reports_gaps(self):
        c = L.coverage(deceive.load_inventory(), {"segments": [{"name": "dmz", "hosts": ["h1"], "decoys": []}, {"name": "core", "decoys": ["nope"]}]})
        self.assertIn("collection", c["stages"])
        self.assertTrue(c["segments"][0]["empty"])
        self.assertEqual(c["unknown_in_plan"], ["nope"])

    def test_drafts_hold(self):
        self.assertEqual(L.draft_errors(deceive.load_inventory()), [])

    def test_a_bad_draft_is_caught(self):
        doc = {"classes": [{"kind": "share", "status": "planned"}]}
        orig = L.load_drafts
        L.load_drafts = lambda: [{"kind": "share", "status": "draft", "rule": {"title": "t", "logsource": {"product": "windows"},
                                  "detection": {"s": {"A": "1"}, "condition": "s"}}, "true_positive": [{"A": "2"}], "true_negative": [{"A": "1"}]}]
        try:
            text = " ".join(L.draft_errors(doc))
        finally:
            L.load_drafts = orig
        self.assertIn("true positive 1", text)
        self.assertIn("true negative 1", text)


if __name__ == "__main__":
    unittest.main()


class RotationTests(unittest.TestCase):
    def test_plan_is_stable_in_a_week_new_in_the_next_and_keeps_the_family(self):
        doc = deceive.load_inventory()
        real = REAL + [row(f"svc_{w}") for w in ("sql", "web", "mon")] + [row(f"adm_{w}") for w in ("lina.h", "nora.a")]
        a = L.rotation_plan(doc, real, "2026-W50")
        self.assertEqual(a, L.rotation_plan(doc, real, "2026-W50"))
        b = L.rotation_plan(doc, real, "2026-W51")
        self.assertNotEqual([r["new"] for r in a], [r["new"] for r in b])
        old = {r["old"] for r in a}
        held = {x["name"].lower() for x in real} | {o.lower() for o in old}
        for r in a:
            self.assertNotIn(r["new"].lower(), held)
            for fam in ("svc", "adm"):
                self.assertEqual(r["old"].lower().startswith(fam + "_"), r["new"].lower().startswith(fam + "_"))
        self.assertEqual(sum(r["new_password"] for r in a), 1)          # the crackable decoy only

    def test_a_spent_name_is_not_drawn_again(self):
        doc = deceive.load_inventory()
        real = REAL + [row(f"svc_{w}") for w in ("sql", "web", "mon")] + [row(f"adm_{w}") for w in ("lina.h", "nora.a")]
        first = L.rotation_plan(doc, real, "2026-W50")
        spent = {L._sha(r["new"]) for r in first}
        again = L.rotation_plan(doc, real, "2026-W50", spent)
        self.assertFalse({r["new"] for r in first} & {r["new"] for r in again})


class PathTests(unittest.TestCase):
    def test_carriers_lead_to_decoys_and_routes_are_measured(self):
        doc = deceive.load_inventory()
        self.assertTrue(doc.get("carriers"))
        res = L.paths(doc)
        self.assertGreaterEqual(len(res["routes"]), 5)
        carriers = set(res["carriers"])
        self.assertTrue(all(r[0] in carriers or r[0].startswith(("honey_", "decoy_", "crackable_")) for r in res["routes"]))
        self.assertTrue(any(r[0] in carriers for r in res["routes"]))
        self.assertLessEqual(res["led_to"], res["of"])
        for dec in res["found_by_enumeration_only"]:
            self.assertEqual(res["named_by"][dec], [])

    def test_a_carrier_must_name_a_decoy_that_exists(self):
        doc = {"decoys": [{"id": "d1", "detection": "x"}], "carriers": [{"id": "c1", "credentials_for": ["nope"]}]}
        self.assertTrue(any("not a decoy" in e for e in L.chain_errors(doc)))
        doc["carriers"] = [{"id": "c1"}]
        self.assertTrue(any("carries nothing" in e for e in L.chain_errors(doc)))


class TokenGroupTests(unittest.TestCase):
    def test_a_decoy_whose_token_carries_a_group_is_refused(self):
        doc = deceive.load_inventory()
        base = {"member_of": [], "admin_count": 0, "delegation": False, "logon_hours": "all"}
        names = [deceive.identity(d) for d in doc["decoys"] if d.get("kind") in ("account", "spn", "crackable")]
        clean = [{**base, "name": n, "token_groups": ["Domain Users", "Everyone"], "logon_hours": "none" if n == "svc_intranet_app" else "all"} for n in names]
        self.assertEqual(L.safety(clean, doc), [])
        dirty = [dict(r) for r in clean]
        dirty[0]["token_groups"] = ["Domain Users", "Backup Operators"]
        errs = L.safety(dirty, doc)
        self.assertTrue(any("logon token carries Backup Operators" in e for e in errs))

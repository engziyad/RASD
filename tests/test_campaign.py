"""Campaigns: every stage resolves, the chain is what the rules return, gaps stay quiet, and every script a
campaign runs is fenced by -LabConfirmed, the lab guard and the run marker."""
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import campaign  # noqa: E402
from common import load_detections  # noqa: E402
from sigma_engine import matches  # noqa: E402

PWSH = os.environ.get("RASD_PWSH") or shutil.which("pwsh")


class Campaigns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.camps, cls.errs = campaign.build()
        cls.by_id = {c["id"]: c for c in cls.camps}

    def test_the_four_campaigns_build_without_a_problem(self):
        self.assertEqual(self.errs, [])
        self.assertEqual(sorted(self.by_id), ["apt", "deception", "lotl", "ransomware"])

    def test_a_stage_is_verified_only_by_a_kept_lab_run(self):
        for c in self.camps:
            for s in c["stages"]:
                self.assertLessEqual(set(s["verified"]), set(s["fired"]))
                for d in s["verified"]:
                    self.assertEqual((campaign.evidence_front_of(d) or {}).get("result"), "fired", d)
        self.assertIn("Verified in the lab", campaign.render(self.camps))

    def test_each_campaign_follows_its_kill_chain_order(self):
        phases = {c: [s["phase"] for s in self.by_id[c]["stages"]] for c in self.by_id}
        self.assertEqual(phases["ransomware"], ["Execution", "Impact", "Impact", "Defense impairment"])
        self.assertEqual([s["technique"] for s in self.by_id["ransomware"]["stages"]], ["T1059.001", "T1490", "T1486", "T1685.005"])
        order = ["Initial access", "Persistence", "Credential access", "Lateral movement", "Collection"]
        seen = list(dict.fromkeys(phases["apt"]))
        self.assertEqual(seen, order)

    def test_living_off_the_land_uses_only_what_windows_ships(self):
        lotl = self.by_id["lotl"]["stages"]
        self.assertEqual({s["technique"] for s in lotl}, {"T1059.001", "T1047", "T1053.005", "T1547.001", "T1569.002"})

    def test_deception_touches_every_decoy_class_then_behaves(self):
        fired = [d for s in self.by_id["deception"]["stages"] for d in s["fired"]]
        for d in ("T1078.002_honey_account_authentication", "T1558.003_honey_spn_ticket_request",
                  "T1552.001_honey_file_access", "T1039_decoy_document_beacon"):
            self.assertIn(d, fired)
        last = self.by_id["deception"]["stages"][-2:]
        self.assertTrue(all(s["fired"] for s in last))

    def test_the_chain_is_what_the_rules_return(self):
        dets = load_detections()
        for c in self.camps:
            for s in c["stages"]:
                got = sorted({d.id for ev in s["events"] for d in dets if matches(d.rule, ev)})
                self.assertEqual(got, s["fired"], f"{c['id']}/{s['id']}")

    def test_a_gap_stage_that_starts_to_fire_fails_the_check(self):
        dets = {d.id: d for d in load_detections()}
        stage = dict(self.by_id["ransomware"]["stages"][1])
        stage["events"] = list(stage["events"]) + [self.by_id["ransomware"]["stages"][0]["events"][0]]
        errs = campaign.chain([stage], dets)
        self.assertTrue(any("written down as a gap" in e for e in errs), errs)

    def test_a_stage_that_stops_raising_fails_the_check(self):
        dets = {d.id: d for d in load_detections()}
        stage = dict(self.by_id["lotl"]["stages"][0])
        stage["events"] = [{"EventID": 1, "Image": "C:\\Windows\\System32\\notepad.exe", "CommandLine": "notepad.exe"}]
        errs = campaign.chain([stage], dets)
        self.assertTrue(any("expected T1059.001_powershell_encoded_command" in e for e in errs), errs)

    def test_the_gaps_are_the_four_stages_no_rule_reads(self):
        gaps = sorted({s["technique"] for c in self.camps for s in c["stages"] if s["gap"]})
        self.assertEqual(gaps, ["T1047", "T1486", "T1490", "T1560.001"])
        for c in self.camps:
            for s in c["stages"]:
                if s["gap"]:
                    self.assertEqual(s["fired"], [], f"{c['id']}/{s['id']}")

    def test_generated_files_are_current_and_the_runner_reads_every_key(self):
        self.assertEqual((ROOT / "purple" / "campaigns" / "campaigns.json").read_text(encoding="utf-8"), campaign.machine(self.camps))
        self.assertEqual((ROOT / "purple" / "campaigns" / "README.md").read_text(encoding="utf-8"), campaign.render(self.camps))
        runner = (ROOT / "red" / "Invoke-RasdCampaign.ps1").read_text(encoding="utf-8")
        for key in ("folder", "script", "cleanup", "collect", "needs_admin", "opt_in", "test", "step", "technique"):
            self.assertRegex(runner, rf"\$s\.{key}\b|'{key}'", key)

    def test_every_stage_script_is_fenced(self):
        """Each campaign stage refuses without -LabConfirmed, calls the lab guard, takes only a rasd_ marker, and
        writes only under C:\\ProgramData\\<marker>; its cleanup takes the marker alone and exits 0 only when clean."""
        for stage in sorted((ROOT / "red" / "campaigns").glob("*/stage.yml")):
            emulate = (stage.parent / "emulate.ps1").read_text(encoding="utf-8")
            cleanup = (stage.parent / "cleanup.ps1").read_text(encoding="utf-8")
            self.assertIn("if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }", emulate)
            self.assertIn("Assert-RasdLab", emulate)
            for text in (emulate, cleanup):
                self.assertIn("ValidatePattern('^rasd_[0-9a-f]{8}$')", text)
            self.assertIn('Join-Path $env:ProgramData "$Marker\\', emulate)
            self.assertNotRegex(cleanup, r"LabConfirmed")
            self.assertIn("exit 0", cleanup)
            self.assertIn("exit 1", cleanup)

    def test_shadow_copies_and_files_are_only_the_runs_own(self):
        shadow = (ROOT / "red" / "campaigns" / "shadow_copy_removal" / "emulate.ps1").read_text(encoding="utf-8")
        self.assertIn('"/shadow=$id"', shadow)
        self.assertNotRegex(shadow, r"(?i)/all\b|/oldest|resize")
        undo = (ROOT / "red" / "campaigns" / "shadow_copy_removal" / "cleanup.ps1").read_text(encoding="utf-8")
        self.assertIn("$_.ID -eq $id", undo)
        enc = (ROOT / "red" / "campaigns" / "file_encryption" / "emulate.ps1").read_text(encoding="utf-8")
        self.assertIn("key.json", enc)
        self.assertNotRegex(enc, r"Get-ChildItem")
        dec = (ROOT / "red" / "campaigns" / "file_encryption" / "cleanup.ps1").read_text(encoding="utf-8")
        self.assertIn("Get-FileHash", dec)
        self.assertLess(dec.index("if ($bad) { exit 1 }"), dec.index("Remove-Item -LiteralPath $dir"))

    def test_the_cli_lists_and_shows(self):
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "campaign.py")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ransomware", r.stdout)
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "campaign.py"), "show", "apt", "--json"],
                           capture_output=True, text=True)
        doc = json.loads(r.stdout)
        self.assertEqual(len(doc["stages"]), 7)
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "campaign.py"), "show", "nosuch"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


@unittest.skipUnless(PWSH, "pwsh not installed (set RASD_PWSH)")
class CampaignRunner(unittest.TestCase):
    def run_pwsh(self, *args):
        return subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                               str(ROOT / "red" / "Invoke-RasdCampaign.ps1"), *args],
                              cwd=ROOT, capture_output=True, text=True, timeout=120)

    def test_lists_every_campaign(self):
        r = self.run_pwsh("-List")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(line.split()[0] for line in r.stdout.splitlines() if line.strip()),
                         ["apt", "deception", "lotl", "ransomware"])

    def test_plans_each_stage_and_names_what_it_needs(self):
        r = self.run_pwsh("-Campaign", "apt", "-LabConfirmed", "-DryRun")
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = [line for line in r.stdout.splitlines() if re.match(r"^\s*\d+ ", line)]
        self.assertEqual(len(rows), 7)
        self.assertIn("skip (opt-in: add -IncludeCredentialAccess)", r.stdout)
        self.assertIn("skip (missing parameter: -Spn)", r.stdout)

    def test_refuses_without_lab_confirmed(self):
        r = self.run_pwsh("-Campaign", "lotl")
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()

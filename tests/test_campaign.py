"""Campaigns: every stage resolves, the chain is what the rules return, gaps stay quiet, and every script a
campaign runs is fenced by -LabConfirmed, the lab guard and the run marker."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import campaign  # noqa: E402
from common import find_detection, load_detections  # noqa: E402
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

    def test_the_honey_file_is_read_by_a_lab_user_and_nothing_else_changes_its_account(self):
        """The honey file rule leaves machine accounts out, so a read by SYSTEM (the VM run command) can never raise it:
        that stage alone runs as a temporary user named after the marker."""
        as_user = {(c["id"], s["id"]): s["as_user"] for c in self.camps for s in c["stages"] if s["as_user"]}
        self.assertEqual(as_user, {("deception", "honey_file"): "lab_user"})
        rule = find_detection("T1552.001_honey_file_access").rule
        stage = next(s for s in self.by_id["deception"]["stages"] if s["id"] == "honey_file")
        machine = {**stage["events"][0], "SubjectUserName": "FS01$"}
        self.assertFalse(matches(rule, machine))
        self.assertTrue(matches(rule, {**stage["events"][0], "SubjectUserName": "rasd_0123abcd"}))
        self.assertIn("runs as a temporary lab user", campaign.render(self.camps))
        camp = {"id": "x", "stages": [{"id": "s", "as": "root", "run": {"test": "honey_file_access", "step": "read_honey_file"}}]}
        _out, errs = campaign.resolve(camp, campaign.load_tests(), campaign.load_stages(), {d.id: d for d in load_detections()})
        self.assertTrue(any("as 'root' is none of lab_user" in e for e in errs), errs)

    def test_the_lab_user_is_the_marker_and_goes_with_it(self):
        lab = (ROOT / "red" / "lab" / "RasdLabUser.ps1").read_text(encoding="utf-8")
        for fn in ("Invoke-RasdAsLabUser", "Remove-RasdLabUser"):
            body = lab.split(f"function {fn} {{", 1)[1].split("\nfunction ", 1)[0]
            self.assertIn("[ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker", body, fn)
        invoke = lab.split("function Invoke-RasdAsLabUser {", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("New-LocalUser -Name $Marker", invoke)
        description = re.search(r'New-LocalUser [^\n]*-Description "([^"]*)"', invoke).group(1)
        self.assertLessEqual(len(description.replace("$Marker", "rasd_0123abcd")), 48)   # Windows refuses a longer one
        self.assertLess(invoke.index("try {"), invoke.index("New-LocalUser"))
        self.assertIn("finally {\n        $left = Remove-RasdLabUser -Marker $Marker", invoke)
        # a batch logon token, used in this process: no scheduled task, no profile loaded (a task's logon kept one loaded)
        self.assertIn("[RasdLabLogon]::LogonUser($Marker, '.', $plain, 4, 0, [ref] $token)", invoke)
        self.assertIn("WindowsIdentity]::RunImpersonated($handle, [Action] $step)", invoke)
        self.assertNotIn("Register-ScheduledTask", lab)
        # the account's random password goes to New-LocalUser and LogonUser alone, and is dropped right after
        self.assertLess(invoke.index("LogonUser($Marker"), invoke.index("$plain = $null"))
        self.assertLess(invoke.index("$plain = $null"), invoke.index("if (-not $ok)"))
        self.assertEqual(len(re.findall(r"\$plain\b", invoke)), 4, "the password is used only where it is made and handed over")
        self.assertNotRegex(lab, r"ConvertFrom-SecureString|(Write-Host|Write-Output|Out-File|Set-Content|Add-Content)[^\n]*\$(secret|plain)")
        remove = lab.split("function Remove-RasdLabUser {", 1)[1]
        self.assertIn("param([Parameter(Mandatory)] [ValidatePattern('^rasd_[0-9a-f]{8}$')] [string] $Marker)", remove)
        self.assertNotRegex(remove, r"LabConfirmed|Get-LocalUser\s*\|")   # by the marker's own name, never a listing of users
        self.assertIn("return 'verified'", remove)
        self.assertIn("return 'failed'", remove)
        step = (ROOT / "red" / "windows" / "honey_file_access" / "emulate_honey_file_read.ps1").read_text(encoding="utf-8")
        self.assertIn("as $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)", step)   # the impersonated user, not $env:USERNAME
        runner = (ROOT / "red" / "Invoke-RasdCampaign.ps1").read_text(encoding="utf-8")
        self.assertIn(". (Join-Path $PSScriptRoot 'lab\\RasdLabUser.ps1')", runner)
        self.assertLess(runner.index("Assert-RasdLab -DryRun:$DryRun"), runner.index("lab\\RasdLabUser.ps1')"))
        self.assertIn("$rec.lab_user_cleanup = Remove-RasdLabUser -Marker $Marker", runner)

    def test_the_chain_is_what_the_rules_return(self):
        dets = load_detections()
        for c in self.camps:
            for s in c["stages"]:
                got = sorted({d.id for ev in s["events"] for d in dets if matches(d.rule, ev)})
                self.assertEqual(got, s["fired"], f"{c['id']}/{s['id']}")

    def test_a_gap_stage_that_starts_to_fire_fails_the_check(self):
        dets = {d.id: d for d in load_detections()}
        # no campaign stage is a gap since 17 Dec 2026: one written down as a gap, with an event a rule fires on
        stage = dict(self.by_id["ransomware"]["stages"][2], expected=[], correlations=[], gap="no rule reads it")
        stage["events"] = [self.by_id["ransomware"]["stages"][0]["events"][0]]
        errs = campaign.chain([stage], dets)
        self.assertTrue(any("written down as a gap" in e for e in errs), errs)

    def test_a_stage_that_stops_raising_fails_the_check(self):
        dets = {d.id: d for d in load_detections()}
        stage = dict(self.by_id["lotl"]["stages"][0])
        stage["events"] = [{"EventID": 1, "Image": "C:\\Windows\\System32\\notepad.exe", "CommandLine": "notepad.exe"}]
        errs = campaign.chain([stage], dets)
        self.assertTrue(any("expected T1059.001_powershell_encoded_command" in e for e in errs), errs)

    def test_the_gaps_are_the_stages_no_rule_reads(self):
        # 17 Dec 2026: T1490, T1047 and T1560.001 got rules of their own, then T1486 the file encryption burst
        # correlation; every campaign stage became an offensive test, and each names what it must raise. 18 Dec 2026: the
        # encryption stage also names the ransom note burst
        gaps = sorted({s["technique"] for c in self.camps for s in c["stages"] if s["gap"]})
        self.assertEqual(gaps, [])
        for c in self.camps:
            for s in c["stages"]:
                self.assertTrue(s["expected"] or s["correlations"], f"{c['id']}/{s['id']}")
        encrypt = self.by_id["ransomware"]["stages"][2]
        self.assertEqual((encrypt["technique"], encrypt["correlations"]), ("T1486", ["T1486_file_encryption_burst", "T1486_ransom_note_burst"]))

    def test_generated_files_are_current_and_the_runner_reads_every_key(self):
        self.assertEqual((ROOT / "purple" / "campaigns" / "campaigns.json").read_text(encoding="utf-8"), campaign.machine(self.camps))
        self.assertEqual((ROOT / "purple" / "campaigns" / "README.md").read_text(encoding="utf-8"), campaign.render(self.camps))
        runner = (ROOT / "red" / "Invoke-RasdCampaign.ps1").read_text(encoding="utf-8")
        for key in ("folder", "script", "cleanup", "collect", "needs_admin", "opt_in", "test", "step", "technique", "as_user"):
            self.assertRegex(runner, rf"\$s\.{key}\b|'{key}'", key)

    def test_every_stage_script_is_fenced(self):
        """Each campaign stage refuses without -LabConfirmed, calls the lab guard, takes only a rasd_ marker, and
        writes only under C:\\ProgramData\\<marker>; its cleanup takes the marker alone and exits 0 only when clean.
        The stages that became offensive tests keep the same fence."""
        folders = [p.parent for p in sorted((ROOT / "red" / "campaigns").glob("*/stage.yml"))]
        folders += [ROOT / "red" / "windows" / t for t in ("shadow_copy_removal", "wmi_process_create", "archive_staging", "file_encryption")]
        for folder in folders:
            for script in sorted(folder.glob("emulate*.ps1")):
                emulate = script.read_text(encoding="utf-8")
                self.assertIn("if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }", emulate, script)
                self.assertIn("Assert-RasdLab", emulate, script)
                self.assertIn("ValidatePattern('^rasd_[0-9a-f]{8}$')", emulate, script)
                self.assertIn('Join-Path $env:ProgramData "$Marker\\', emulate, script)
            cleanup = (folder / "cleanup.ps1").read_text(encoding="utf-8")
            emulate = ""
            self.assertIn("ValidatePattern('^rasd_[0-9a-f]{8}$')", cleanup)
            self.assertNotRegex(cleanup, r"LabConfirmed")
            self.assertIn("exit 0", cleanup)
            self.assertIn("exit 1", cleanup)

    def test_shadow_copies_and_files_are_only_the_runs_own(self):
        shadow = (ROOT / "red" / "windows" / "shadow_copy_removal" / "emulate_shadow_copy_removal.ps1").read_text(encoding="utf-8")
        self.assertIn('"/shadow=$id"', shadow)
        self.assertNotRegex(shadow, r"(?i)/all\b|/oldest|resize")
        ps = (ROOT / "red" / "windows" / "shadow_copy_removal" / "emulate_shadow_copy_removal_powershell.ps1").read_text(encoding="utf-8")
        # the WQL value in single quotes: Windows PowerShell 5.1 drops the double quotes inside an argument it passes on
        self.assertIn("-Filter 'ID=''$id'''", ps)
        self.assertNotIn('`"', ps.split("$code = ", 1)[1].splitlines()[0])
        self.assertNotRegex(ps, r"(?i)ForEach-Object|/all\b")
        undo = (ROOT / "red" / "windows" / "shadow_copy_removal" / "cleanup.ps1").read_text(encoding="utf-8")
        self.assertIn("$_.ID -eq $id", undo)
        self.assertIn("'shadow.txt', 'shadow-ps.txt'", undo)
        enc = (ROOT / "red" / "windows" / "file_encryption" / "emulate_file_encryption.ps1").read_text(encoding="utf-8")
        self.assertIn("key.json", enc)
        self.assertNotRegex(enc, r"Get-ChildItem")
        dec = (ROOT / "red" / "windows" / "file_encryption" / "cleanup.ps1").read_text(encoding="utf-8")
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


class AttackProof(unittest.TestCase):
    """docs/ATTACK_PROOF.md: each campaign's kept lab run read again, stage by stage."""

    @staticmethod
    def store(tmp: Path, steps: list[dict], events: list[dict]) -> Path:
        part = tmp / "lab-x" / "camp-1" / "camp-1"
        part.mkdir(parents=True)
        (part / "emulation-results.json").write_text(json.dumps(steps), encoding="utf-8")
        (part / "lab-export.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        (tmp / "lab-x" / "run.yml").write_text("rasd_lab_run: 1\nnote: a lab made for the test\nparts:\n"
                                               "- name: camp-1\n  run: [camp-1]\n", encoding="utf-8")
        return tmp

    def test_a_rule_that_fired_on_the_stage_before_is_not_this_stage(self):
        # 16 Dec 2026: the encoded command of stage 1 showed up again as "also fired" on stages 2 and 3, because the
        # evidence window reaches 5 s back for clock skew. Only the stage's own seconds count for another rule
        tp = next(e for e in find_detection("T1059.001_powershell_encoded_command").tests("true_positive"))
        enc = {k: v for k, v in tp.items() if k != "_case"} | {"Computer": "FS01", "TimeCreated": "2026-12-16T11:44:06.300Z"}
        base = {"campaign": "ransomware", "host": "FS01", "host_netbios": "FS01", "host_ips": ["192.168.56.132"],
                "user": "LAB\\FS01$", "marker": "rasd_9e92b921", "status": "executed", "cleanup": "verified"}
        steps = [base | {"stage": "execute", "technique": "T1059.001", "name": "encoded", "utc_start": "2026-12-16T11:44:06.100Z",
                         "utc_end": "2026-12-16T11:44:06.500Z", "detections": ["T1059.001_powershell_encoded_command"]},
                 base | {"stage": "staging", "technique": "T1074.001", "name": "staging", "utc_start": "2026-12-16T11:44:09.000Z",
                         "utc_end": "2026-12-16T11:44:10.000Z", "detections": []}]     # a stage the campaign names nothing for
        with tempfile.TemporaryDirectory() as tmp:
            runs = campaign.live_runs(self.store(Path(tmp), steps, [enc]))
        self.assertEqual(len(runs), 1)
        first, second = runs[0]["stages"]
        self.assertEqual([f["detection"] for f in first["fired"]], ["T1059.001_powershell_encoded_command"])
        self.assertEqual(second["other"], [])
        page = campaign.render_proof(campaign.build()[0], runs)
        self.assertIn("| Ransomware-style chain | `rasd_9e92b921` | FS01 | 2 of 2 | 1 | 1 | 0 | verified |", page)
        self.assertIn("nothing fired in its window", page)
        self.assertIn("a lab made for the test", page)

    def test_a_correlation_written_since_the_run_reads_the_run_and_says_when_it_holds_nothing(self):
        # 17 Dec 2026: the kept ransomware run of 16 Dec recorded the encryption stage as a gap and its export kept no
        # Sysmon 11; T1486_file_encryption_burst, written after it, counts file creations. The page says the run holds
        # no record of the log source the correlation reads, instead of calling the rule quiet
        base = {"campaign": "ransomware", "host": "FS01", "host_netbios": "FS01", "host_ips": ["192.168.56.132"],
                "user": "LAB\\FS01$", "marker": "rasd_9e92b921", "status": "executed", "cleanup": "verified"}
        steps = [base | {"stage": "encrypt", "technique": "T1486", "name": "encrypt", "utc_start": "2026-12-16T11:44:09.000Z",
                         "utc_end": "2026-12-16T11:44:10.000Z", "detections": []}]
        proc = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "FS01",
                "Image": "C:\\Windows\\System32\\notepad.exe", "CommandLine": "notepad.exe", "TimeCreated": "2026-12-16T11:44:09.400Z"}
        with tempfile.TemporaryDirectory() as tmp:
            runs = campaign.live_runs(self.store(Path(tmp), steps, [proc]))
        stage = runs[0]["stages"][0]
        both = ["T1486_file_encryption_burst", "T1486_ransom_note_burst"]          # the note burst since 18 Dec 2026
        self.assertEqual((stage["expected"], stage["later"], stage["unrecorded"]), (both,) * 3)
        page = campaign.render_proof(campaign.build()[0], runs)
        self.assertIn("hold no record of the log source `T1486_file_encryption_burst` reads (rule written after the run)", page)
        # the same stage with the twenty file creations of the run raises the correlation
        files = [{"EventID": 11, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "FS01",
                  "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                  "TargetFilename": f"C:\\ProgramData\\rasd_9e92b921\\file_encryption\\data\\doc{n:02d}.txt.rasdlock",
                  "TimeCreated": f"2026-12-16T11:44:09.{n * 30:03d}Z"} for n in range(1, 21)]
        with tempfile.TemporaryDirectory() as tmp:
            runs = campaign.live_runs(self.store(Path(tmp), steps, files))
        stage = runs[0]["stages"][0]
        self.assertEqual([f["detection"] for f in stage["fired"]], ["T1486_file_encryption_burst"])
        self.assertEqual(stage["unrecorded"], [])

    def test_a_stage_is_read_with_every_rule_its_campaign_names_today(self):
        # 18 Dec 2026: the host's campaign catalog was the one of 17 Dec, so the run recorded only the file encryption
        # burst for the encryption stage; the stage names the ransom note burst today, and the note burst's own date
        # is the run's day: the page reads it on the run's records and says the catalog lacked it, not that it is newer
        base = {"campaign": "ransomware", "host": "FS01", "host_netbios": "FS01", "host_ips": ["192.168.56.132"],
                "user": "LAB\\FS01$", "marker": "rasd_c94e560c", "status": "executed", "cleanup": "verified"}
        step = base | {"stage": "encrypt", "technique": "T1486", "name": "encrypt", "utc_start": "2026-12-18T11:08:28.000Z",
                       "utc_end": "2026-12-18T11:08:29.000Z", "detections": [], "correlations": ["T1486_file_encryption_burst"]}
        notes = [{"EventID": 11, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "FS01",
                  "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                  "TargetFilename": f"C:\\ProgramData\\rasd_c94e560c\\file_encryption\\data\\share{n:02d}\\README-rasd_c94e560c.txt",
                  "TimeCreated": f"2026-12-18T11:08:28.{n * 30:03d}Z"} for n in range(1, 21)]
        with tempfile.TemporaryDirectory() as tmp:
            runs = campaign.live_runs(self.store(Path(tmp), [step], notes))
        stage = runs[0]["stages"][0]
        self.assertEqual(stage["expected"], ["T1486_file_encryption_burst", "T1486_ransom_note_burst"])
        self.assertEqual((stage["later"], stage["unlisted"]), ([], ["T1486_ransom_note_burst"]))
        self.assertEqual([f["detection"] for f in stage["fired"]], ["T1486_ransom_note_burst"])
        page = campaign.render_proof(campaign.build()[0], runs)
        self.assertIn("`T1486_ransom_note_burst` (20 event(s), ", page)
        self.assertIn("not in the catalog the run's host ran with)", page)
        # the same records a day earlier: the rule is newer than the run
        early = step | {"utc_start": "2026-12-17T11:08:28.000Z", "utc_end": "2026-12-17T11:08:29.000Z"}
        moved = [e | {"TimeCreated": e["TimeCreated"].replace("2026-12-18", "2026-12-17")} for e in notes]
        with tempfile.TemporaryDirectory() as tmp:
            stage = campaign.live_runs(self.store(Path(tmp), [early], moved))[0]["stages"][0]
        self.assertEqual((stage["later"], stage["unlisted"]), (["T1486_ransom_note_burst"], []))

    def test_a_gap_stage_is_read_with_the_rule_written_since_the_run(self):
        # 17 Dec 2026: the kept runs of 16 Dec recorded the shadow copy stage as a gap; T1490_shadow_copy_deletion,
        # written after them, is read on the run's own records and marked as written after the run
        tp = next(e for e in find_detection("T1490_shadow_copy_deletion").tests("true_positive"))
        vss = {k: v for k, v in tp.items() if k != "_case"} | {"Computer": "FS01", "TimeCreated": "2026-12-16T11:44:09.500Z"}
        base = {"campaign": "ransomware", "host": "FS01", "host_netbios": "FS01", "host_ips": ["192.168.56.132"],
                "user": "LAB\\FS01$", "marker": "rasd_9e92b921", "status": "executed", "cleanup": "verified"}
        steps = [base | {"stage": "inhibit_recovery", "technique": "T1490", "test": "shadow_copy_removal", "step": "shadow_copy_removal",
                         "name": "shadow", "utc_start": "2026-12-16T11:44:09.000Z", "utc_end": "2026-12-16T11:44:10.000Z",
                         "detections": []}]
        with tempfile.TemporaryDirectory() as tmp:
            runs = campaign.live_runs(self.store(Path(tmp), steps, [vss]))
        stage = runs[0]["stages"][0]
        self.assertEqual(stage["later"], ["T1490_shadow_copy_deletion"])
        self.assertEqual([f["detection"] for f in stage["fired"]], ["T1490_shadow_copy_deletion"])
        page = campaign.render_proof(campaign.build()[0], runs)
        self.assertIn("`T1490_shadow_copy_deletion` (1 event(s), 0.5s, rule written after the run)", page)
        self.assertIn("| 1 of 1 | 1 | 0 | 0 | verified |", page)

    def test_a_stage_that_did_not_raise_says_why(self):
        camps = campaign.build()[0]
        honey = next(s for s in next(c for c in camps if c["id"] == "deception")["stages"] if s["id"] == "honey_file")
        self.assertIn("leaves out machine accounts", honey["note"])
        stage = {"stage": "honey_file", "technique": "T1552.001", "name": "read", "user": "LAB\\FS01$", "status": "executed",
                 "error": None, "cleanup": "verified", "utc_start": "2026-12-16T12:30:38Z",
                 "expected": ["T1552.001_honey_file_access"], "fired": [], "other": []}
        blocked = {**stage, "stage": "credential_dump", "technique": "T1003.001", "status": "error", "expected": [],
                   "error": "At C:\\lab\\emulate_lsass_minidump.ps1:1 char:1 + <# + ~~ This script contains malicious content "
                            "and has been blocked by your antivirus software."}
        run = {"campaign": "deception", "part": "lab-x/camp-1", "files": [], "note": "", "marker": "rasd_02f7a1d3",
               "host": "FS01", "user": "LAB\\FS01$", "profile": "sysmon-native", "events": 1, "stages": [stage, blocked]}
        page = campaign.render_proof(camps, [run])
        self.assertIn("`T1552.001_honey_file_access` did not fire", page)
        self.assertIn("ran as `LAB\\FS01$`, and the expected rule fired on none of the events bound to it. The rule leaves "
                      "out machine accounts", page)
        self.assertIn("not run: This script contains malicious content and has been blocked by your antivirus software.", page)
        self.assertNotIn("char:1", page)
        self.assertIn("| 1 of 2 | 0 | 0 | 1 | verified |", page)

    def test_a_lifecycle_zip_that_differs_from_its_hash_is_refused(self):
        import evidence
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "lab-x"
            folder.mkdir()
            with zipfile.ZipFile(folder / "life.zip", "w") as z:
                z.writestr("manifest.json", json.dumps({"marker": "rasd_0badc0de", "objects": []}))
            (folder / "life.zip.sha256").write_text("0" * 64 + "  life.zip\n", encoding="utf-8")
            (folder / "run.yml").write_text("zip: life.zip\n", encoding="utf-8")
            with self.assertRaises(evidence.RunError):
                campaign.lifecycle_runs(Path(tmp))

    def test_the_page_is_what_the_kept_runs_show(self):
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "campaign.py"), "proof", "--check"],
                           cwd=ROOT, capture_output=True, text=True, timeout=900)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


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

    def test_plans_the_honey_file_as_a_lab_user(self):
        r = self.run_pwsh("-Campaign", "deception", "-LabConfirmed", "-DryRun")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stdout, r"honey_file\s+T1552\.001\s+run as a temporary lab user")

    def test_only_a_text_or_a_switch_crosses_to_the_lab_user(self):
        lab = ROOT / "red" / "lab" / "RasdLabUser.ps1"
        code = (f". '{lab}'; Assert-RasdLabUserParameters @{{ Marker = 'rasd_0123abcd'; LabConfirmed = $true; Note = 'x' }}; 'ok'; "
                "try { Assert-RasdLabUserParameters @{ Cred = (New-Object pscredential 'u', (ConvertTo-SecureString 'x' -AsPlainText -Force)) } } "
                "catch { 'refused: ' + $_.Exception.Message }")
        r = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", code], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["ok", "refused:", "the", "parameter", "-Cred", "cannot", "be", "handed", "to", "a", "step", "run", "as", "a", "lab", "user"])

if __name__ == "__main__":
    unittest.main()

"""Every offensive script is fenced the same three ways, whichever runner calls it: the typed acknowledgement
(-LabConfirmed / --lab-confirmed), the lab guard that checks the machine itself, and a run marker of the form
rasd_ + 8 hex characters that every created object carries and every cleanup is limited to."""
import os
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RED = ROOT / "red"
MARKER = "^rasd_[0-9a-f]{8}$"


def scripts():
    """(path, role) of every script an offensive test or campaign stage runs."""
    for t in sorted(RED.glob("*/*/test.yml")):
        doc = yaml.safe_load(t.read_text(encoding="utf-8"))
        for s in doc.get("steps") or []:
            yield t.parent / s["script"], "step"
        for role, name in (doc.get("scripts") or {}).items():
            yield t.parent / name, role
    for st in sorted((RED / "campaigns").glob("*/stage.yml")):
        doc = yaml.safe_load(st.read_text(encoding="utf-8"))
        yield st.parent / doc["script"], "step"
        yield st.parent / doc["cleanup"], "cleanup"


class Guards(unittest.TestCase):
    def test_every_step_takes_the_acknowledgement_the_guard_and_the_marker(self):
        seen = 0
        for path, role in scripts():
            text = path.read_text(encoding="utf-8")
            ext = path.suffix
            with self.subTest(script=str(path.relative_to(ROOT)), role=role):
                if ext == ".ps1":
                    self.assertIn(MARKER, text)
                    if role == "step":
                        self.assertIn("Refusing to run without -LabConfirmed.", text)
                        self.assertIn("Assert-RasdLab", text)
                        self.assertLess(text.index("Refusing to run without -LabConfirmed."), text.index("Assert-RasdLab"))
                elif ext == ".sh":
                    self.assertIn(MARKER, text)
                    if role == "step":
                        self.assertIn("Refusing to run without --lab-confirmed.", text)
                        self.assertIn("rasd_assert_lab", text)
                elif ext == ".py":
                    if role == "step":
                        self.assertIn("rasd_web.base_parser", text)
                        self.assertIn("rasd_web.check_args(args)", text)
                else:
                    self.fail(f"unexpected script type {ext}")
            seen += 1
        self.assertGreater(seen, 60)

    def test_the_shared_guards_check_the_machine_itself(self):
        ps = (RED / "lab" / "RasdLabGuard.ps1").read_text(encoding="utf-8")
        self.assertIn("EnvironmentVariableTarget]::Machine", ps)
        sh = (RED / "linux" / "lab_guard.sh").read_text(encoding="utf-8")
        self.assertIn("/etc/rasd-lab-host", sh)
        web = (RED / "web" / "rasd_web.py").read_text(encoding="utf-8")
        self.assertIn("Refusing to run without --lab-confirmed.", web)
        self.assertIn("assert_lab_host()", web)

    def test_every_runner_makes_one_marker_and_calls_the_guard(self):
        for name in ("Invoke-RasdEmulation.ps1", "Invoke-RasdCampaign.ps1"):
            text = (RED / name).read_text(encoding="utf-8")
            self.assertIn("$Marker = 'rasd_' + [guid]::NewGuid().ToString('N').Substring(0, 8)", text, name)
            self.assertIn("if (-not $LabConfirmed) { throw 'Refusing to run without -LabConfirmed.' }", text, name)
            self.assertIn("Assert-RasdLab", text, name)
            self.assertEqual(len(re.findall(r"\$Marker = ", text)), 1, name)

    def test_every_script_that_plants_a_decoy_is_fenced_the_same_way(self):
        for name in ("Deploy-RasdDecoys.ps1", "Invoke-RasdDecoyLifecycle.ps1"):
            text = (ROOT / "deceive" / name).read_text(encoding="utf-8")
            self.assertRegex(text, r"\[Parameter\(Mandatory\)\]\s*\[switch\]\s*\$LabConfirmed", name)
            self.assertIn("Refusing to run without -LabConfirmed.", text, name)
            self.assertIn("Assert-RasdLab", text, name)
            self.assertLess(text.index("Refusing to run without -LabConfirmed."), text.index("Assert-RasdLab"), name)
        life = (ROOT / "deceive" / "Invoke-RasdDecoyLifecycle.ps1").read_text(encoding="utf-8")
        self.assertIn(MARKER, life)
        self.assertNotRegex(life, r"Remove-Item[^\n]*-Recurse")          # cleanup removes named objects, never a tree

    def test_cleanups_take_only_the_marker(self):
        for path, role in scripts():
            if role != "cleanup" or path.suffix != ".ps1":
                continue
            params = re.search(r"param\((.*?)\)\s*\n", path.read_text(encoding="utf-8"), re.S)
            self.assertIsNotNone(params, path)
            self.assertIn("$Marker", params.group(1), path)
            self.assertNotIn("$Path", params.group(1), path)

    def test_impact_steps_run_only_in_the_isolated_lab(self):
        """A step of the impact tactic deletes or encrypts (shadow copies, files of its own): it is marked
        isolated_lab_only, its script refuses a hosted CI runner after the lab guard, and both Windows runners and the
        Python runner skip it on one. A machine lent for one run is never the isolated lab, even marked as a lab host."""
        fences = {".ps1": ("Assert-RasdLab", "Assert-RasdIsolatedLab"), ".sh": ("rasd_assert_lab", "rasd_assert_isolated_lab")}
        impact = 0
        for t in sorted(RED.glob("*/*/test.yml")):
            doc = yaml.safe_load(t.read_text(encoding="utf-8"))
            if "impact" not in ((doc.get("mitre") or {}).get("tactics") or []):
                for s in doc.get("steps") or []:
                    self.assertNotIn("isolated_lab_only", s, f"{t.parent.name}/{s['id']}: only impact steps are marked")
                continue
            for s in doc.get("steps") or []:
                impact += 1
                with self.subTest(step=f"{t.parent.name}/{s['id']}"):
                    self.assertIs(s.get("isolated_lab_only"), True)
                    text = (t.parent / s["script"]).read_text(encoding="utf-8")
                    lab, isolated = fences[Path(s["script"]).suffix]
                    self.assertIn(isolated, text)
                    self.assertLess(text.index(lab), text.index(isolated))
        self.assertGreaterEqual(impact, 3)          # file encryption, shadow copies through vssadmin and PowerShell
        for name in ("Invoke-RasdEmulation.ps1", "Invoke-RasdCampaign.ps1"):
            text = (RED / name).read_text(encoding="utf-8")
            self.assertIn("(Test-IsolatedLabOnly $", text, name)
            self.assertIn("Get-RasdHostedRunner", text, name)
        camps = __import__("json").loads((ROOT / "purple" / "campaigns" / "campaigns.json").read_text(encoding="utf-8"))
        marked = {(c["id"], s["id"]) for c in camps for s in c["stages"] if s.get("isolated_lab_only")}
        self.assertEqual(marked, {("ransomware", "inhibit_recovery"), ("ransomware", "encrypt")})

    def test_the_three_hosted_runner_tests_agree(self):
        """Get-RasdHostedRunner, rasd_hosted_runner and run_red.hosted_runner name the same machines: GITHUB_ACTIONS=true
        on a runner that is not self-hosted, or a hosted image's ImageOS. The bash and Python ones are run here."""
        import shutil
        import subprocess
        import sys
        sys.path.insert(0, str(RED))
        import run_red
        cases = [({}, False), ({"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}, True),
                 ({"GITHUB_ACTIONS": "true"}, True), ({"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"}, False),
                 ({"ImageOS": "ubuntu24"}, True), ({"GITHUB_ACTIONS": "false", "RUNNER_ENVIRONMENT": "github-hosted"}, False)]
        base = {k: v for k, v in os.environ.items() if k.upper() not in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "IMAGEOS")}
        guard = (RED / "linux" / "lab_guard.sh").as_posix()
        bash = shutil.which("bash") if os.name != "nt" else None       # the Linux guard is run where Linux tests run
        for extra, hosted in cases:
            with self.subTest(env=extra):
                self.assertEqual(run_red.hosted_runner(extra) is not None, hosted)
                if not bash:
                    continue
                sh = subprocess.run([bash, "-c", f"source '{guard}'; rasd_hosted_runner"], env={**base, **extra},
                                    capture_output=True, text=True)
                self.assertEqual(sh.returncode == 0, hosted, sh.stdout)
                refused = subprocess.run([bash, "-c", f"source '{guard}'; rasd_assert_isolated_lab; echo passed"],
                                         env={**base, **extra}, capture_output=True, text=True)
                self.assertEqual(refused.returncode, 2 if hosted else 0, refused.stderr)
                if hosted:
                    self.assertIn("runs only in the isolated lab you own", refused.stderr)
        ps = (RED / "lab" / "RasdLabGuard.ps1").read_text(encoding="utf-8")
        for needle in ("$env:GITHUB_ACTIONS -eq 'true'", "$env:RUNNER_ENVIRONMENT -ne 'self-hosted'", "'ImageOS'"):
            self.assertIn(needle, ps)

    def test_no_script_names_a_real_domain_as_a_lab(self):
        guard = (RED / "lab" / "RasdLabGuard.ps1").read_text(encoding="utf-8")
        suffixes = re.search(r"RasdLabSuffixes = @\((.*?)\)", guard).group(1)
        for s in re.findall(r"'([^']+)'", suffixes):
            self.assertIn(s, {".lab", ".test", ".example", ".invalid", ".localhost", ".local", ".internal", ".lan", ".home.arpa"})
        self.assertTrue(os.path.exists(RED / "lab" / "README.md"))


if __name__ == "__main__":
    unittest.main()

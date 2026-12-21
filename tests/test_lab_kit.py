"""The lab kit as it runs on machines that exist for one run: the workflow's own limits, and the faults
the first real runs found, each held in place here."""
import argparse
import configparser
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "red" / "lab"))

import evidence  # noqa: E402
import health  # noqa: E402
import splunk_lab  # noqa: E402
import red  # noqa: E402
from convert import MAPPINGS  # noqa: E402

WORKFLOW = ROOT / ".github" / "workflows" / "lab-run.yml"
LAB_HOSTS = ("windows", "linux", "web")
PINNED = re.compile(r"[^@\s]+@[0-9a-f]{40}")
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
START_SPLUNK = {"windows": "Install Splunk Enterprise on the lab host", "linux": "Start Splunk Enterprise beside the lab host",
                "web": "Start Splunk Enterprise beside the lab application"}
ASK_SPLUNK = "Ask Splunk what it alerted on"
SIEM_FAILED = "An alert the run expected did not come, or Splunk refused a search"
DECOY_LOG = "/var/tmp/opencanary.log"  # noqa: S108 - the path inside the decoy container, never opened here


def workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def steps_of(job: dict) -> list[dict]:
    return list(job.get("steps") or [])


def script_of(job: dict) -> str:
    return "\n".join(str(s.get("run") or "") for s in steps_of(job))


def position(job: dict, name: str) -> int:
    names = [str(s.get("name") or "") for s in steps_of(job)]
    if name not in names:
        raise AssertionError(f"no step named {name!r} among {names}")
    return names.index(name)


class LabWorkflow(unittest.TestCase):
    """What the hosted lab may do is decided by this file: a change that widens it has to change a test."""

    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.doc = workflow()
        cls.jobs = cls.doc["jobs"]

    def test_only_a_person_starts_a_lab_run(self):
        triggers = self.doc.get("on", self.doc.get(True))
        self.assertEqual(list(triggers), ["workflow_dispatch"],
                         "attack steps run when a person starts them: never on a push, a pull request or a schedule")
        inputs = triggers["workflow_dispatch"]["inputs"]
        self.assertEqual(sorted(inputs), ["evidence_branch", "splunk"])
        self.assertEqual((inputs["splunk"]["type"], inputs["splunk"]["default"], inputs["splunk"]["required"]), ("string", "", False),
                         "a run started without a word from its starter has no SIEM in it")
        self.assertIn("https://www.splunk.com/en_us/legal/splunk-general-terms.html", inputs["splunk"]["description"])
        self.assertEqual((inputs["evidence_branch"]["type"], inputs["evidence_branch"]["default"]), ("boolean", True))

    def test_the_jobs_are_the_three_lab_hosts_and_the_evidence(self):
        self.assertEqual(sorted(self.jobs), sorted([*LAB_HOSTS, "evidence"]))
        self.assertEqual(sorted(self.jobs["evidence"]["needs"]), sorted(LAB_HOSTS))

    def test_only_the_evidence_job_may_write_and_only_to_a_branch_of_its_own(self):
        self.assertEqual(self.doc["permissions"], {"contents": "read"})
        for name in LAB_HOSTS:
            self.assertNotIn("permissions", self.jobs[name], f"{name}: a lab host works with the read-only default")
        self.assertEqual(self.jobs["evidence"]["permissions"], {"contents": "write", "actions": "read"})
        script = script_of(self.jobs["evidence"])
        pushes = re.findall(r"git push[^\n]*", script)
        self.assertEqual(len(pushes), 1, pushes)
        self.assertIn('branch="lab-evidence/run-$GITHUB_RUN_ID"', script)
        self.assertRegex(pushes[0], r'git push --quiet origin "\$branch"$')
        self.assertNotRegex(script, r"--force|HEAD:|origin main")

    def test_a_lab_host_holds_no_credential_of_the_repository(self):
        for name in LAB_HOSTS:
            job = self.jobs[name]
            checkout = next(s for s in steps_of(job) if str(s.get("uses", "")).startswith("actions/checkout@"))
            self.assertIs(checkout.get("with", {}).get("persist-credentials"), False, name)
            block = yaml.safe_dump(job)
            self.assertNotIn("secrets.", block, name)
            self.assertNotIn("github.token", block, name)
            self.assertNotIn("GH_TOKEN", block, name)

    def test_every_action_is_pinned_to_a_commit(self):
        used = [str(s["uses"]) for job in self.jobs.values() for s in steps_of(job) if s.get("uses")]
        self.assertGreaterEqual(len(used), 8)
        for ref in used:
            self.assertRegex(ref, PINNED, f"{ref}: pin an action to a full commit SHA")

    def test_each_host_is_marked_as_a_lab_host_before_anything_runs_on_it(self):
        for name in LAB_HOSTS:
            job = self.jobs[name]
            marked = position(job, "Mark this runner as a RASD lab host")
            self.assertLess(marked, position(job, "The plan"), name)
            self.assertLess(position(job, "The plan"), position(job, "Lab run"), f"{name}: the plan is shown before the run")
        self.assertIn("'RASD_LAB_HOST', $env:COMPUTERNAME, 'Machine'", script_of(self.jobs["windows"]))
        for name in ("linux", "web"):
            self.assertIn("/etc/rasd-lab-host", script_of(self.jobs[name]), name)

    def test_the_impact_steps_and_the_cloud_tests_never_run_on_a_hosted_runner(self):
        """The hosted lab runs every default step, so what keeps the steps that delete or encrypt off it is the
        runners' own check of the machine (isolated_lab_only), and what keeps the cloud and cluster tests off it is
        that no lab setting is given there: the workflow must not touch the variables the check reads or set one."""
        impact = [f"{t['id']}/{s['id']}" for t in red.load_tests() for s in t["steps"] if s.get("isolated_lab_only")]
        self.assertGreaterEqual(len(impact), 3)
        for name in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "ImageOS"):
            self.assertNotRegex(self.text, rf"\b{name}\s*[:=]", f"the hosted lab must not set {name}")
        settings = {n for t in red.load_tests() for s in t["steps"] for n in s.get("lab_settings") or []}
        self.assertTrue(settings)
        for name in settings:
            self.assertNotIn(name, self.text, f"{name} names a lab resource: never given to a hosted runner")

    def test_the_evidence_job_can_sign_what_it_keeps(self):
        """The evidence job rebuilds the pages, and the build attests every kept run, signing a new one into the
        ledger: without the attest extra its first run after attestation began failed there (run 50869658427)."""
        script = script_of(self.jobs["evidence"])
        self.assertIn('pip install -e ".[attest]"', script)
        self.assertIn("rasd build", script)

    def test_the_opt_in_steps_never_run_on_a_hosted_runner(self):
        switches = sorted({s["opt_in"] for t in red.load_tests() for s in t["steps"] if s.get("opt_in")})
        self.assertEqual(switches, ["IncludeCredentialAccess", "IncludeSecurityLogClear", "IncludeSensorTampering"],
                         "a new opt-in switch has to be kept out of the hosted lab here")
        for switch in switches:
            self.assertNotIn(switch, self.text, f"-{switch} belongs on a machine that is ours")
        calls = re.findall(r"Invoke-RasdLabRun\.ps1[^\n]*", script_of(self.jobs["windows"]))
        self.assertEqual(len(calls), 2, "the plan and the run")
        for call in calls:
            self.assertIn("-LabConfirmed", call)
            self.assertNotRegex(call, r"-Force\b", "a run is never forced past a failed readiness check")
        for name in ("linux", "web"):
            runs = re.findall(r"red/run_red\.py[^\n|]*", script_of(self.jobs[name]))
            self.assertEqual(len(runs), 2, f"{name}: the plan and the run")
            for call in runs:
                self.assertIn("--lab-confirmed", call)
                self.assertIn(f"--platform {name}", call)

    def test_the_targets_are_the_lab_host_itself_and_what_runs_beside_it(self):
        windows = script_of(self.jobs["windows"])
        self.assertEqual(set(re.findall(r"-Target (\S+)", windows)), {"$env:COMPUTERNAME"})
        self.assertIn("-Value $env:COMPUTERNAME", windows, "the only trusted host of the WinRM client is the lab host")
        self.assertEqual(self.jobs["web"]["env"]["TARGET"], "http://127.0.0.1:3000")
        linux = script_of(self.jobs["linux"])
        self.assertIn('--volume "$PWD/deceive/opencanary/settings.json:/etc/opencanaryd/opencanary.conf:ro"', linux,
                      "the decoy host runs the configuration this repository commits, read-only")
        self.assertIn('echo "DECOY=http://$decoy"', linux)
        self.assertNotRegex(linux, r"--publish|-p \d", "the decoy is reached on the runner's own bridge, never published")
        for job, key in (("linux", "OPENCANARY_IMAGE"), ("web", "JUICE_SHOP_IMAGE")):
            image = self.jobs[job]["env"][key]
            self.assertRegex(image, r":v?\d+\.\d+\.\d+$", f"{image}: a lab image is pinned to a version")

    def test_a_live_siem_starts_only_when_the_person_who_starts_the_run_accepts_its_terms(self):
        self.assertEqual(self.doc["env"]["SPLUNK_TERMS"], "${{ inputs.splunk == 'accept' && 'accept' || '' }}",
                         "nothing but the starter's own word accepts the terms: no event, no branch name, no default")
        self.assertEqual(self.text.count("SPLUNK_TERMS:"), 1, "set once, for the whole run")
        for name in LAB_HOSTS:
            job = self.jobs[name]
            start = steps_of(job)[position(job, START_SPLUNK[name])]
            self.assertEqual(start.get("if"), "env.SPLUNK_TERMS == 'accept'", name)
            self.assertLess(position(job, "Mark this runner as a RASD lab host"), position(job, START_SPLUNK[name]), name)
            self.assertLess(position(job, START_SPLUNK[name]), position(job, "Lab run"), f"{name}: the SIEM is watching before the first step")
            others = "\n".join(str(st.get("run") or "") for st in steps_of(job) if st is not start)
            self.assertNotRegex(others, r"start_splunk\.sh|msiexec|SPLUNK_URL=", f"{name}: Splunk is started by one step and by no other")
            self.assertEqual(str(start["run"]).count("SPLUNK_URL="), 1, name)
            ask = steps_of(job)[position(job, ASK_SPLUNK)]
            self.assertEqual(ask.get("if"), "always() && env.SPLUNK_URL != ''", f"{name}: no Splunk was started, none is asked")
        for name in ("linux", "web"):
            self.assertIn('red/lab/start_splunk.sh "$SPLUNK_IMAGE"', self.jobs[name]["steps"][position(self.jobs[name], START_SPLUNK[name])]["run"])
        self.assertIn("AGREETOLICENSE=Yes", self.jobs["windows"]["steps"][position(self.jobs["windows"], START_SPLUNK["windows"])]["run"])

    def test_the_lab_splunk_is_one_pinned_release_with_a_password_nobody_wrote_down(self):
        env = self.doc["env"]
        image = re.fullmatch(r"splunk/splunk:(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}", env["SPLUNK_IMAGE"])
        self.assertTrue(image, f"{env['SPLUNK_IMAGE']}: the image is pinned to a release and to its digest")
        msi = re.fullmatch(r"https://download\.splunk\.com/products/splunk/releases/(\d+\.\d+\.\d+)/windows/"
                           r"splunk-\1-[0-9a-f]{12}-windows-x64\.msi", env["SPLUNK_MSI"])
        self.assertTrue(msi, f"{env['SPLUNK_MSI']}: the installer comes from Splunk's own download host, one release by name")
        self.assertEqual(image.group(1), msi.group(1), "the same release beside every lab host")
        self.assertRegex(env["SPLUNK_MSI_SHA256"], r"^[0-9a-f]{64}$")
        windows = self.jobs["windows"]["steps"][position(self.jobs["windows"], START_SPLUNK["windows"])]["run"]
        self.assertIn("if ($hash -ne $env:SPLUNK_MSI_SHA256) { throw", windows, "a file that is not the pinned one is never run")
        self.assertIn("$signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Splunk'", windows)
        self.assertLess(windows.index("SPLUNK_MSI_SHA256) { throw"), windows.index("msiexec.exe"))
        self.assertLess(windows.index("$signature.Status -ne 'Valid'"), windows.index("msiexec.exe"))
        self.assertEqual(sorted(set(re.findall(r"foreach \(\$app in ([^)]+)\)", windows))), ["'rasd', 'rasd_fields', 'rasd_forwarder'"],
                         "the apps of this repository and nothing else: no vendor add-on is fetched")
        self.assertEqual(len(re.findall(r"etc\\apps", windows)), 1, "one place puts apps into the lab Splunk")
        for name in LAB_HOSTS:
            start = str(self.jobs[name]["steps"][position(self.jobs[name], START_SPLUNK[name])]["run"])
            self.assertIn("::add-mask::", start, f"{name}: the password is hidden from the log before it is used")
            self.assertLess(start.index("::add-mask::"), start.index("SPLUNK_PASSWORD="), name)
            self.assertRegex(start, r"openssl rand -hex 16|RandomNumberGenerator", f"{name}: made for this run, by the run")
            self.assertNotIn("SPLUNK_PASSWORD", yaml.safe_dump(self.jobs[name].get("env") or {}), name)
            self.assertNotRegex(script_of(self.jobs[name]), r"--publish|-p \d", f"{name}: no port of the lab is published")
            self.assertNotRegex(script_of(self.jobs[name]), r"--password|-auth ", f"{name}: the password is never an argument")
        script = (ROOT / "red" / "lab" / "start_splunk.sh").read_text(encoding="utf-8")
        self.assertNotRegex(script, r"--publish|-p \d|-P\b", "the lab host reaches its Splunk on the Docker bridge")
        self.assertIn("--env SPLUNK_PASSWORD \\\n", script, "the password goes from environment to environment, never onto a command line")
        self.assertEqual(sorted(set(re.findall(r"https://[\w.:\[\]]+:8089", self.text))), ["https://127.0.0.1:8089"])

    def test_the_alerts_are_the_siem_s_own_and_reach_rasd_evidence_with_the_run(self):
        self.assertEqual(set(re.findall(r"-SiemWaitMinutes (\S+)", script_of(self.jobs["windows"]))), {"0"},
                         "the lab run does not sleep for a SIEM: the step after it waits for the alerts themselves")
        for name in LAB_HOSTS:
            job = self.jobs[name]
            ask = str(steps_of(job)[position(job, ASK_SPLUNK)]["run"])
            order = [ask.index(f"splunk_lab.py {command} ") for command in ("wait", "export", "searches", "feeds")]
            self.assertEqual(order, sorted(order), name)
            self.assertNotIn("dispatch", ask, f"{name}: the alerts are raised by Splunk's scheduler, never by this job")
            self.assertIn("SIEM_STATUS=", ask, name)
            self.assertLess(position(job, "Lab run"), position(job, ASK_SPLUNK), name)
            upload = next(st for st in steps_of(job) if str(st.get("uses", "")).startswith("actions/upload-artifact@"))
            for kept in ("siem-*", "siem.json*"):
                self.assertIn("${{ runner.temp }}/" + kept, upload["with"]["path"], name)
            self.assertNotRegex(upload["with"]["path"], r"temp \}\}/siem\*|temp \}\}/siem\s*$|temp \}\}/siem/",
                                f"{name}: the feed folder, which holds every event Splunk read, is not uploaded")
            failed = steps_of(job)[position(job, SIEM_FAILED)]
            self.assertEqual(failed.get("if"), "env.SIEM_STATUS != '' && env.SIEM_STATUS != '0'", name)
            self.assertIn("exit 1", failed["run"])
            self.assertEqual(position(job, SIEM_FAILED), len(steps_of(job)) - 1, f"{name}: the run is uploaded before it is failed")
        evidence_job = script_of(self.jobs["evidence"])
        self.assertIn('for f in "$1/siem-alerts.csv" "$1/siem.json" "$1/siem-searches.json"; do if [ -s "$f" ]; then echo "$f"; fi; done',
                      evidence_job, "what the SIEM left is given beside the run it belongs to, and only when it is there")
        self.assertEqual(evidence_job.count('mapfile -t beside < <(siem "$runs/lab-'), 3)
        self.assertNotIn("--siem-alerts", evidence_job, "files beside --run are told apart by what they hold")
        for name in ("linux", "web"):
            feeds = re.findall(r"--monitor \"?(/lab/[^\s\"]+)", script_of(self.jobs[name]))
            self.assertTrue(feeds, name)
            volumes = re.findall(r'--volume "\$RUNNER_TEMP/siem/feed/(\w+):', script_of(self.jobs[name]))
            self.assertEqual(sorted({f.split("/")[2] for f in feeds} - {"sysmon"}), sorted(volumes),
                             f"{name}: every file Splunk is told to read is one the lab host writes into the feed folder")

    def test_evidence_is_written_kept_pruned_rebuilt_and_checked_before_it_is_pushed(self):
        job = self.jobs["evidence"]
        order = [position(job, n) for n in (
            "Read the runs", "Turn each run into evidence", "Drop the kept runs this one replaces",
            "Rebuild the pages", "The evidence is what the kept runs give", "Push the evidence as a branch",
            "A detection whose step ran did not fire")]
        self.assertEqual(order, sorted(order))
        script = script_of(job)
        self.assertEqual(script.count("rasd evidence --run "), 3)
        self.assertEqual(script.count('--keep "$keep"'), 3, "every part of a hosted run is kept with its evidence")
        self.assertIn('keep="hosted-$GITHUB_RUN_ID"', script)
        self.assertIn('rasd evidence --run "$runs/lab-windows/lab-windows.zip" "${beside[@]}" --strict', script,
                      "the Windows run is a zip with a manifest: it is read in strict mode, and so is what the SIEM left beside it")
        self.assertEqual(steps_of(job)[position(job, "Push the evidence as a branch")].get("if"), "inputs.evidence_branch")
        self.assertIn("rasd evidence --prune", script)
        self.assertIn("rasd evidence --check", script)
        last = steps_of(job)[-1]
        self.assertEqual(last.get("if"), "steps.evidence.outputs.missed == '1'")
        self.assertIn("exit 1", last["run"], "a detection that missed its own step fails the run after the evidence is pushed")

    def test_a_run_is_uploaded_even_when_a_step_failed(self):
        for name in LAB_HOSTS:
            upload = next(s for s in steps_of(self.jobs[name]) if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
            self.assertEqual(upload.get("if"), "always()", name)
            self.assertEqual(upload["with"]["name"], f"lab-{name}")
        self.assertEqual(self.jobs["evidence"].get("if"), "always()")


FAKE_DOCKER = """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$FAKE_DOCKER_LOG"
case "$1 $*" in
  "image "*) echo "splunk/splunk@sha256:0000" ;;
  "inspect "*State.Health*) echo healthy ;;
  "inspect "*State.Running*) echo true ;;
  "inspect "*NetworkSettings*) echo 172.17.0.3 ;;
esac
exit 0
"""


@unittest.skipIf(os.name == "nt", "start_splunk.sh is a script for a Linux lab host")
class StartSplunk(unittest.TestCase):
    """red/lab/start_splunk.sh with a docker that only writes down what it is asked: what the script refuses,
    and what it would start."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        lab = self.tmp / "repo" / "red" / "lab"
        lab.mkdir(parents=True)
        shutil.copy(ROOT / "red" / "lab" / "start_splunk.sh", lab / "start_splunk.sh")
        (self.tmp / "repo" / "red" / "linux").mkdir()
        self.guard = self.tmp / "repo" / "red" / "linux" / "lab_guard.sh"
        self.guard.write_text("rasd_assert_lab() { :; }\n", encoding="utf-8")
        for app in ("rasd", "rasd_fields"):
            (self.tmp / "repo" / "queries" / "splunk_app" / app / "default").mkdir(parents=True)
        (self.tmp / "feed").mkdir()
        (self.tmp / "rasd_lab_inputs" / "default").mkdir(parents=True)
        (self.tmp / "bin").mkdir()
        docker = self.tmp / "bin" / "docker"
        docker.write_text(FAKE_DOCKER, encoding="utf-8")
        docker.chmod(0o755)
        self.log = self.tmp / "docker.log"
        self.script = lab / "start_splunk.sh"

    def start(self, **env):
        full = {"PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}", "FAKE_DOCKER_LOG": str(self.log), **env}
        return subprocess.run(["bash", str(self.script), "splunk/splunk:10.4.5", str(self.tmp / "feed"), str(self.tmp / "rasd_lab_inputs")],  # noqa: S607
                              capture_output=True, text=True, env=full, timeout=60, check=False)

    def asked(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def test_nothing_starts_until_the_person_running_it_accepts_the_terms(self):
        for env in ({}, {"SPLUNK_TERMS": "yes"}, {"SPLUNK_TERMS": "ACCEPT"}, {"SPLUNK_PASSWORD": "Lab-0123456789abcdef"}):
            r = self.start(**env)
            self.assertEqual(r.returncode, 2, env)
            self.assertIn("https://www.splunk.com/en_us/legal/splunk-general-terms.html", r.stderr)
            self.assertEqual(self.asked(), [], f"{env}: docker was asked for something before the terms were accepted")

    def test_it_starts_nothing_without_a_password_or_on_a_host_that_is_not_a_lab(self):
        r = self.start(SPLUNK_TERMS="accept")
        self.assertEqual((r.returncode, self.asked()), (2, []))
        self.assertIn("SPLUNK_PASSWORD", r.stderr)
        shutil.copy(ROOT / "red" / "linux" / "lab_guard.sh", self.guard)
        r = self.start(SPLUNK_TERMS="accept", SPLUNK_PASSWORD="Lab-0123456789abcdef")  # noqa: S106 - a value for the test, used nowhere
        if not Path("/etc/rasd-lab-host").exists():
            self.assertEqual((r.returncode, self.asked()), (2, []), "the lab guard is asked first")
            self.assertIn("not marked as a RASD lab", r.stderr)

    def test_what_it_starts_is_one_container_nobody_outside_can_reach(self):
        password = "Lab-0123456789abcdef"  # noqa: S105 - a value for the test, used nowhere
        r = self.start(SPLUNK_TERMS="accept", SPLUNK_PASSWORD=password)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip().splitlines()[-1], "https://172.17.0.3:8089", "the last line is the management URL")
        asked = self.asked()
        self.assertFalse(any(password in line for line in asked), "the password never reaches a command line")
        runs = [line for line in asked if line.startswith("run ")]
        self.assertEqual(len(runs), 1, runs)
        run = runs[0]
        self.assertIn("--env SPLUNK_START_ARGS=--accept-license", run)
        self.assertIn("--env SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com", run)
        self.assertIn("--env SPLUNK_PASSWORD ", run)
        self.assertIn(f"--volume {self.tmp / 'feed'}:/lab:ro", run, "Splunk reads the feed and cannot write into it")
        self.assertNotRegex(run, r"--publish|-p \d|-P\b|--network host|--privileged")
        self.assertEqual(asked[0], "pull --quiet splunk/splunk:10.4.5")
        copied = [line.split()[1].rsplit("/", 1)[-1] for line in asked if line.startswith("cp ")]
        self.assertEqual(copied, ["rasd", "rasd_fields", "rasd_lab_inputs"], "the RASD apps and the run's inputs: nothing else is put in")
        self.assertTrue(any(line.startswith("exec --user splunk rasd-splunk /opt/splunk/bin/splunk restart") for line in asked))


class FakeSplunk:
    """A Splunk that answers from a script: what the alert index holds on each poll, and the saved searches."""

    def __init__(self, polls=(), saved=(), export=(), found=None, info=None):
        self.polls = list(polls)
        self._saved = list(saved)
        self.export = list(export)
        self.found = found or {}
        self.info = info or {}
        self.asked: list[str] = []

    def search(self, spl, earliest, latest="now", timeout=300):
        self.asked.append(spl)
        if spl.startswith(f"index={splunk_lab.ALERT_INDEX} ") and "table raised detection" in spl:
            rows = self.polls.pop(0) if len(self.polls) > 1 else (self.polls[0] if self.polls else [])
            return [{"detection": d, "raised": str(t), "alert_host": "lab-linux01",
                     "first_event": str(span[0]) if span else "", "last_event": str(span[1]) if span else ""} for d, t, *span in rows]
        if spl.startswith("| savedsearch"):
            return [dict(r) for r in self.export]
        return [dict(r) for r in next((v for k, v in self.found.items() if k in spl), [])]

    def saved(self):
        return [dict(x) for x in self._saved]

    def dispatch(self, name, earliest, latest="now", timeout=300, rows=0):
        bad = name.endswith("broken")
        return {"name": name, "ok": not bad, "state": "FAILED" if bad else "DONE", "results": 0, "events_scanned": 0,
                "messages": ["ERROR: Unknown search command 'nope'."] if bad else []}

    def get(self, path, **params):
        return self.info[path]


class SplunkLab(unittest.TestCase):
    """red/lab/splunk_lab.py against a scripted Splunk: what it expects of a run, what it writes, and
    that what it writes is what `rasd evidence` reads."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.t0 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=90)

    def results(self, age=0, **extra):
        start = self.t0 - timedelta(seconds=age)
        steps = [
            {"test": "cron_persistence", "status": "executed", "detections": ["T1053.003_crontab_noninteractive_install"], "correlations": [],
             "utc_start": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "utc_end": (start + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.000Z")},
            {"test": "web", "status": "executed", "detections": [], "correlations": ["T1190_object_id_enumeration"],
             "utc_start": (start + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
             "utc_end": (start + timedelta(seconds=9)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")},
            {"test": "skipped", "status": "skipped", "detections": ["T1003.001_lsass_memory_access"], "correlations": []},
        ]
        path = self.tmp / "emulation-results.json"
        path.write_text(json.dumps(steps), encoding="utf-8")
        return path

    def run_command(self, fn, fake, **args):
        out = io.StringIO()
        with mock.patch.object(splunk_lab, "connect", return_value=fake), mock.patch.object(splunk_lab.time, "sleep"), redirect_stdout(out):
            code = fn(argparse.Namespace(url="https://127.0.0.1:8089", user="admin", **args))
        return code, out.getvalue()

    def test_it_reads_every_spelling_of_a_time_it_meets(self):
        for text, want in (("2026-11-20T18:01:01.210Z", "2026-11-20T18:01:01.210000+00:00"),
                           ("2026-10-12T06:00:00.0000000Z", "2026-10-12T06:00:00+00:00"),            # PowerShell: seven decimals
                           ("2026-11-21 00:52:00.000 GMT", "2026-11-21T00:52:00+00:00"),             # Splunk's JSON results
                           ("2026-11-21 01:55:01.000 Coordinated Universal Time", "2026-11-21T01:55:01+00:00"),   # the same on Windows
                           ("2026-11-21T04:10:03.000+0300", "2026-11-21T01:10:03+00:00"),
                           ("2026-11-21T01:10:03.000+00:00", "2026-11-21T01:10:03+00:00"),
                           ("1795225803.25", "2026-11-21T01:50:03.250000+00:00")):
            self.assertEqual(splunk_lab.utc(text).isoformat(), want, text)
        for bad in ("", "yesterday", "21/Nov/2026:00:48:50 +0000", "2026-11-21 04:55:01.000 Arab Standard Time"):
            with self.assertRaises(splunk_lab.LabError):
                splunk_lab.utc(bad)

    def test_it_talks_to_a_lab_splunk_and_to_nothing_else(self):
        for url in ("https://127.0.0.1:8089", "https://localhost:8089", "https://172.17.0.3:8089/", "https://10.0.0.5:8089", "https://[::1]:8089"):
            self.assertEqual(splunk_lab.lab_address(url), url.rstrip("/"))
        for url in ("http://127.0.0.1:8089", "https://8.8.8.8:8089", "https://splunk.example.com:8089", "https://:8089", "127.0.0.1:8089"):
            with self.assertRaises(splunk_lab.LabError, msg=url):
                splunk_lab.lab_address(url)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SPLUNK_PASSWORD", None)
            with self.assertRaises(splunk_lab.LabError):
                splunk_lab.connect(argparse.Namespace(url="https://127.0.0.1:8089", user="admin"))

    def test_what_a_run_expects_is_what_its_executed_steps_name(self):
        steps = splunk_lab.read_steps(self.results())
        self.assertEqual(splunk_lab.expected(steps), ["T1053.003_crontab_noninteractive_install", "T1190_object_id_enumeration"])
        start, end = splunk_lab.window(steps)
        self.assertEqual((start, end), (self.t0, self.t0 + timedelta(seconds=9)))
        with self.assertRaises(splunk_lab.LabError):
            splunk_lab.window([{"status": "skipped"}])

    def test_the_inputs_app_names_the_lab_host_and_the_indexes_the_searches_read(self):
        out = self.tmp / "rasd_lab_inputs"
        with redirect_stdout(io.StringIO()):
            code = splunk_lab.cmd_inputs(argparse.Namespace(host="lab-linux01", out=str(out), monitor=[
                "/lab/sysmon/sysmon.log:linux:sysmon:linux", "/lab/web/access.log*:web:access_combined"]))
        self.assertEqual(code, 0)
        conf = configparser.ConfigParser(interpolation=None)
        conf.read(out / "default" / "inputs.conf", encoding="utf-8")
        self.assertEqual(dict(conf["monitor:///lab/sysmon/sysmon.log"]), {"disabled": "0", "index": "linux", "sourcetype": "sysmon:linux", "host": "lab-linux01"})
        self.assertEqual(conf["monitor:///lab/web/access.log*"]["sourcetype"], "access_combined")
        for spec in ("relative/file.log:linux:sysmon:linux", "/lab/x.log", "/lab/x.log:linux"):
            with self.assertRaises(splunk_lab.LabError, msg=spec):
                splunk_lab.cmd_inputs(argparse.Namespace(host="h", out=str(out), monitor=[spec]))
        # what the workflow feeds is what the generated searches read
        text = WORKFLOW.read_text(encoding="utf-8")
        spl = MAPPINGS["spl"]["logsources"]
        for source, spec in (("linux/process_creation", "/lab/sysmon/sysmon.log:linux:sysmon:linux"),
                             ("opencanary/honeypot", "/lab/canary/opencanary.log:deception:opencanary"),
                             ("webserver", "/lab/web/access.log*:web:access_combined")):
            self.assertIn(f"--monitor {spec}", text.replace('"', ""))
            _path, index, sourcetype = spec.split(":", 2)
            self.assertIn(f"index={index}", spl[source])
            self.assertIn(sourcetype, spl[source].replace('"', ""))

    def test_wait_ends_when_every_expected_alert_is_there(self):
        at = self.t0.timestamp() + 300
        unasked = {"name": "RASD - T1046_decoy_service_interaction",
                   "search": 'index=deception sourcetype=opencanary | where logtype=3001 | eval rasd_detection="T1046_decoy_service_interaction" '
                             "| stats count by host"}
        fake = FakeSplunk(polls=[[], [("T1053.003_crontab_noninteractive_install", at)],
                                 [("T1053.003_crontab_noninteractive_install", at), ("T1190_object_id_enumeration", at + 60),
                                  ("T1046_decoy_service_interaction", at)]],
                          saved=[unasked], found={"| where logtype=3001  | head 3": [{"_raw": '{"logtype": 3001, "src_host": "10.0.0.9"}'}]})
        report = self.tmp / "siem-wait.txt"
        code, out = self.run_command(splunk_lab.cmd_wait, fake, results=str(self.results()), timeout=900, out=str(report))
        self.assertEqual(code, 0, out)
        self.assertIn("0/2 raised", out)
        self.assertIn("2/2 raised", out)
        text = report.read_text(encoding="utf-8")
        self.assertIn("raised  T1053.003_crontab_noninteractive_install", text)
        self.assertIn("300 s after the first step", text)
        self.assertIn("also    T1046_decoy_service_interaction", text, "an alert no step of the run expects is named, not hidden")
        self.assertIn('        an event behind it: {"logtype": 3001, "src_host": "10.0.0.9"}', text,
                      "and shown: on a host where nobody ran its attack, a person has to read what the detection saw")
        self.assertFalse(any("rasd_detection" in q and "head 3" in q for q in fake.asked), "the events are read before the summary is made")

    def test_wait_does_not_count_an_alert_over_the_events_of_another_run(self):
        # a domain run on a lab that had run the same steps eight minutes earlier: the ten-minute correlation was
        # raised a moment before the first step and again ten minutes into the run, both times over the earlier
        # run's events. `wait` called the run done, and the export taken then did not hold the run's own alert
        t = self.t0.timestamp()
        corr, cron = "T1190_object_id_enumeration", "T1053.003_crontab_noninteractive_install"
        before = (corr, t - 42, t - 992, t - 978)
        stale = (corr, t + 558, t - 511, t - 497)
        after = (cron, t + 900, t + 700, t + 702)
        own = [(cron, t + 300, t, t + 2), (corr, t + 1158, t + 5, t + 9)]
        fake = FakeSplunk(polls=[[before], [before, own[0]], [before, own[0], stale, after], [before, own[0], stale, after, own[1]]])
        report = self.tmp / "siem-wait.txt"
        code, out = self.run_command(splunk_lab.cmd_wait, fake, results=str(self.results()), timeout=3000, out=str(report))
        self.assertEqual(code, 0, out)
        self.assertIn("0/2 raised", out, "an alert raised before the first step is not the run's")
        self.assertEqual(out.count(f"1/2 raised; waiting for {corr}"), 2, "nor is one raised into the run over events from before it")
        text = report.read_text(encoding="utf-8")
        self.assertIn(f"raised  {corr}  at ", text)
        self.assertIn("1158 s after the first step", text)
        self.assertIn("300 s after the first step", text)
        self.assertNotIn("-42 s after", text)
        named = [line for line in text.splitlines() if line.startswith(("earlier ", "later   "))]
        self.assertEqual(len(named), 3, "each alert set aside is named with its reason, so a person can check the call")
        self.assertIn("before the first step, not an alert of this run", named[0])
        self.assertIn("events from before the first step, not an alert of this run", named[1])
        self.assertIn("events from after the last step, not an alert of this run", named[2])
        # the rule is the one `rasd evidence` reads the export by: the two cannot disagree on which alert is the run's
        self.assertEqual(splunk_lab.SKEW, evidence.EARLY_SECONDS)
        self.assertEqual(splunk_lab.LATE, evidence.DEFAULT_GRACE)
        # an alert of an app that writes no event span is judged by when it was raised alone
        fake = FakeSplunk(polls=[[(corr, t - 42), (cron, t + 300), (corr, t + 400)]])
        code, out = self.run_command(splunk_lab.cmd_wait, fake, results=str(self.results()), timeout=3000, out=None)
        self.assertEqual(code, 0, out)
        self.assertIn("400 s after the first step", out)

    def test_wait_lasts_as_long_as_the_slowest_search_it_expects_can_take(self):
        import splunk_app
        slice_of = {"cron_schedule": splunk_app.SCHEDULE, "dispatch.latest_time": splunk_app.WINDOW_END}
        self.assertEqual(splunk_lab.longest(slice_of), 600, "a detection: its five-minute slice closes, then the run five minutes later")
        took = {}
        for corr in evidence.load_correlations():
            cron, _earliest, latest = splunk_app.correlation_schedule(corr.params.timespan)
            took[corr.id] = splunk_lab.longest({"cron_schedule": cron, "dispatch.latest_time": latest})
            window, lag = corr.params.timespan, splunk_app.CORRELATION_LAG * 60
            run = next(at for at in range(window, 99 * window, window) if at - lag >= window)
            self.assertEqual(took[corr.id], run, f"{corr.id}: an event at the start of a window waits for the first run whose range holds the whole window")
        self.assertEqual(took["T1558.003_kerberoasting_volume"], 1200,
                         "seen on the lab: tickets requested at 22:40:46, their window closed at 22:50, the alert came at 23:00:04")
        self.assertIsNone(splunk_lab.longest({"cron_schedule": "17 3 * * 1", "dispatch.latest_time": "now"}), "not a schedule of the app: no guess")
        saved = [{"name": "RASD - T1053.003_crontab_noninteractive_install", **slice_of},
                 {"name": "RASD - T1190_object_id_enumeration", "cron_schedule": "*/10 * * * *", "dispatch.latest_time": "-3m@m"}]
        both = ["T1053.003_crontab_noninteractive_install", "T1190_object_id_enumeration"]
        self.assertEqual(splunk_lab.patience(FakeSplunk(saved=saved), both), 1200 + splunk_lab.MARGIN)
        self.assertEqual(splunk_lab.patience(FakeSplunk(saved=saved), both[:1]), splunk_lab.DEFAULT_WAIT)
        self.assertEqual(splunk_lab.patience(FakeSplunk(saved=[]), both), splunk_lab.DEFAULT_WAIT, "Splunk does not say: the default")
        self.assertGreaterEqual(splunk_lab.DEFAULT_WAIT, 600 + splunk_lab.MARGIN)
        at = self.t0.timestamp() + 300
        _code, out = self.run_command(splunk_lab.cmd_wait, FakeSplunk(polls=[[], [(both[0], at), (both[1], at)]], saved=saved),
                                     results=str(self.results()), timeout=None, out=None)
        end = self.t0 + timedelta(seconds=9)
        self.assertIn(f"waiting until {end + timedelta(seconds=1200 + splunk_lab.MARGIN):%H:%M:%S} UTC at the latest", out)

    def test_wait_says_why_an_alert_did_not_come(self):
        name = "RASD - T1190_object_id_enumeration"
        saved = [{"name": name, "search": "index=web sourcetype=access_combined | where 1=1"}]
        fake = FakeSplunk(polls=[[("T1053.003_crontab_noninteractive_install", self.t0.timestamp())]], saved=saved,
                          found={"sourcetype=scheduler": [{"status": "success", "result_count": "0"}],
                                 "| stats count by index": []})
        code, out = self.run_command(splunk_lab.cmd_wait, fake, results=str(self.results(age=3000)), timeout=10, out=None)
        self.assertEqual(code, 1)
        self.assertIn("MISSING T1190_object_id_enumeration", out)
        self.assertIn("1 scheduled run(s) since the run began: success/0 result(s)", out)
        self.assertIn("no record of this log source reached Splunk", out)
        self.assertIn("the index web holds: nothing - the events never arrived", out)
        # the events arrived, under another name than the one the searches read: say the name they have
        fake = FakeSplunk(polls=[[]], saved=saved, found={"| tstats count where index=web": [
            {"index": "web", "source": "/var/log/app/access.log", "sourcetype": "access_combined_wcookie", "host": "lab-linux01", "count": "32"}]})
        code, out = self.run_command(splunk_lab.cmd_wait, fake, results=str(self.results(age=3000)), timeout=10, out=None)
        self.assertIn("the index web holds: index=web source=/var/log/app/access.log sourcetype=access_combined_wcookie host=lab-linux01: 32 record(s)",
                      out)
        # the same search finding rows now is a different story: the events were late
        fake = FakeSplunk(polls=[[]], saved=saved, found={"where 1=1": [{"result_count": "3"}]})
        code, out = self.run_command(splunk_lab.cmd_wait, fake, results=str(self.results(age=3000)), timeout=10, out=None)
        self.assertIn("finds 1 row(s) now", out)
        fake = FakeSplunk(polls=[[]], saved=[])
        code, out = self.run_command(splunk_lab.cmd_wait, fake, results=str(self.results(age=3000)), timeout=10, out=None)
        self.assertIn("Splunk has no saved search of that name", out)

    def test_a_feed_that_arrives_under_another_name_is_shown_as_what_arrived(self):
        held = [{"index": "sysmon", "source": "WinEventLog:Microsoft-Windows-Sysmon/Operational", "sourcetype": "XmlWinEventLog", "host": "LAB-WS01",
                 "count": "40"},
                {"index": "_internal", "source": "splunkd.log", "sourcetype": "splunkd", "host": "LAB-WS01", "count": "900"}]
        search = 'index=sysmon source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 rasd-siem-probe-1'
        code, out = self.run_command(splunk_lab.cmd_ready, FakeSplunk(found={"| tstats count where index=*": held}), search=search, timeout=0)
        self.assertEqual(code, 1)
        self.assertIn("Splunk holds: index=sysmon source=WinEventLog:Microsoft-Windows-Sysmon/Operational sourcetype=XmlWinEventLog "
                      "host=LAB-WS01: 40 record(s)", out)
        self.assertNotIn("_internal", out, "Splunk's own indexes are not the lab's feed")
        code, out = self.run_command(splunk_lab.cmd_ready, FakeSplunk(), search=search, timeout=0)
        self.assertIn("the feed does not reach it", out)
        code, out = self.run_command(splunk_lab.cmd_ready, FakeSplunk(found={"rasd-siem-probe-1 | stats count": [{"count": "2"}]}), search=search,
                                     timeout=0)
        self.assertEqual(code, 0, out)
        # feeds: every channel the alerts read, and what the indexes hold whatever its name
        saved = [{"name": "RASD - T1190_object_id_enumeration", "search": "index=web sourcetype=access_combined | where 1=1"}]
        fake = FakeSplunk(saved=saved, found={"| stats count dc(host)": [{"count": "0", "hosts": "0"}], "| tstats count where index=*": held})
        out_file = self.tmp / "siem-feeds.json"
        code, out = self.run_command(splunk_lab.cmd_feeds, fake, earliest="-60m", sample=False, out=str(out_file))
        doc = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual((code, [f["records"] for f in doc["feeds"]]), (0, [0]))
        self.assertEqual(doc["holds"], [{"index": "sysmon", "source": "WinEventLog:Microsoft-Windows-Sysmon/Operational",
                                         "sourcetype": "XmlWinEventLog", "host": "LAB-WS01", "records": 40}])

    def test_the_export_is_what_rasd_evidence_reads_as_siem_alerts(self):
        at = datetime(2026, 11, 21, 0, 52, tzinfo=timezone.utc).timestamp()
        row = {"ss_name": "RASD - T1190_object_id_enumeration", "host": "::ffff:127.0.0.1", "alert_hosts": "::ffff:127.0.0.1",
               "result_count": "6", "first_event": "1795222130", "last_event": "1795222133", "_raw": "left out"}
        # Splunk writes a time out in its host's zone, under the name that host gives the zone: only the number is the same everywhere
        fake = FakeSplunk(export=[{**row, "_time": "2026-11-21 03:52:00.000 Arab Standard Time", "rasd_alert_epoch": f"{at:.3f}"},
                                  {**row, "_time": "2026-11-21 00:52:00.000 GMT"},
                                  {**row, "_time": "2026-11-21 00:52:00.000 Coordinated Universal Time"}])
        out_file = self.tmp / "siem-alerts.csv"
        code, out = self.run_command(splunk_lab.cmd_export, fake, results=str(self.results()), out=str(out_file))
        self.assertEqual(code, 0, out)
        self.assertTrue(any(q.startswith('| savedsearch "RASD - alert export" | eval rasd_alert_epoch=_time') for q in fake.asked))
        self.assertEqual(out_file.read_text(encoding="utf-8").splitlines(), [
            "_time,ss_name,host,alert_hosts,result_count,first_event,last_event",
            *["2026-11-21T00:52:00.000Z,RASD - T1190_object_id_enumeration,::ffff:127.0.0.1,::ffff:127.0.0.1,6,1795222130,1795222133"] * 3])
        digest, name = (self.tmp / "siem-alerts.csv.sha256").read_text(encoding="utf-8").split()
        self.assertEqual((digest, name), (evidence.sha256(out_file), "siem-alerts.csv"))
        self.assertEqual(evidence.export_kind(out_file), "siem")
        alert = evidence.load_siem(out_file)[0]
        self.assertEqual(evidence.siem_time(alert["_time"]).isoformat(), "2026-11-21T00:52:00")
        self.assertIn('| savedsearch "RASD - alert export"', fake.asked[0], "the export is the app's own report")

    def test_what_it_records_of_the_splunk_is_what_evidence_reads_as_the_siem(self):
        fake = FakeSplunk(info={
            "/services/server/info": {"entry": [{"content": {"product_type": "enterprise", "version": "10.4.5", "build": "de9225ad9740",
                                                             "activeLicenseGroup": "Trial", "os_name": "Linux"}}]},
            "/services/apps/local": {"entry": [{"name": "rasd", "content": {"version": "1.7.0"}}, {"name": "rasd_fields", "content": {"version": "1.7.0"}},
                                               {"name": "search", "content": {"version": "10.4.5"}},
                                               {"name": "Splunk_TA_windows", "content": {"version": "9.0.1", "disabled": True}}]},
            "/services/data/indexes": {"entry": [{"name": "linux"}, {"name": "_internal"}, {"name": "rasd_alerts"}]}})
        out_file = self.tmp / "siem.json"
        code, out = self.run_command(splunk_lab.cmd_about, fake, timeout=5, terms="accepted for this run by the person who started it", out=str(out_file))
        self.assertEqual(code, 0, out)
        doc = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual((doc["product"], doc["version"], doc["licence"], doc["vendor_addons"], doc["indexes"]),
                         ("Splunk Enterprise", "10.4.5", "Trial", [], ["linux", "rasd_alerts"]))
        self.assertEqual(evidence.platform_line(evidence.siem_platform(out_file)),
                         "Splunk Enterprise 10.4.5 (build de9225ad9740), Trial licence; apps: rasd 1.7.0, rasd_fields 1.7.0; vendor add-ons: none")

    def test_a_search_splunk_refuses_fails_the_command(self):
        fake = FakeSplunk(saved=[{"name": "RASD - T1190_object_id_enumeration", "is_scheduled": "1", "cron_schedule": "*/1 * * * *"},
                                 {"name": "RASD Health - silent", "is_scheduled": "1", "cron_schedule": "7 * * * *"}])
        out_file = self.tmp / "siem-searches.json"
        code, out = self.run_command(splunk_lab.cmd_searches, fake, earliest="-60m", show="", rows=5, out=str(out_file))
        self.assertEqual(code, 0, out)
        self.assertIn("2/2 saved searches of the rasd app ran to the end", out)
        self.assertEqual([s["scheduled"] for s in json.loads(out_file.read_text(encoding="utf-8"))["searches"]], ["*/1 * * * *", "7 * * * *"])
        fake = FakeSplunk(saved=[{"name": "RASD - broken", "is_scheduled": "1", "cron_schedule": "*/5 * * * *"}])
        code, out = self.run_command(splunk_lab.cmd_searches, fake, earliest="-60m", show="", rows=5, out=str(out_file))
        self.assertEqual(code, 1)
        self.assertIn("Unknown search command", out)
        with self.assertRaises(splunk_lab.LabError):
            self.run_command(splunk_lab.cmd_searches, FakeSplunk(), earliest="-60m", show="", rows=5, out=str(out_file))


class TheExportStream(unittest.TestCase):
    """Splunk's export endpoint repeats a running search's rows as previews before it sends the final ones. Seen on
    the lab's Splunk on 2026-12-10: a search with a join answered 24 preview rows and then its 3 final rows, and
    the lab kit's reader returned 27."""

    STREAM = "\n".join(json.dumps(x) for x in (
        {"preview": True, "offset": 0, "result": {"Image": "where.exe"}},
        {"preview": True, "offset": 0, "result": {"Image": "where.exe"}},
        {"preview": True, "offset": 1, "result": {"Image": "cmd.exe"}},
        {"preview": False, "offset": 0, "result": {"Image": "where.exe"}},
        {"preview": False, "offset": 1, "lastrow": True, "result": {"Image": "cmd.exe"}},
    )).encode()

    def test_the_lab_kit_returns_the_final_rows_of_a_search_once(self):
        splunk = splunk_lab.Splunk("https://127.0.0.1:8089", "admin", "x")
        with mock.patch.object(splunk_lab.Splunk, "call", return_value=self.STREAM):
            rows = splunk.search("index=sysmon | stats count BY Image", "-1d")
        self.assertEqual(rows, [{"Image": "where.exe"}, {"Image": "cmd.exe"}])

    def test_a_stream_with_no_preview_mark_is_read_whole(self):
        plain = b'{"result": {"n": "1"}}\n{"result": {"n": "2"}}\n'
        splunk = splunk_lab.Splunk("https://127.0.0.1:8089", "admin", "x")
        with mock.patch.object(splunk_lab.Splunk, "call", return_value=plain):
            self.assertEqual(splunk.search("index=web", "-1d"), [{"n": "1"}, {"n": "2"}])

    class Answer:
        """What urlopen gives back, with the stream as its body."""

        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return self.body

    def test_the_tools_client_drops_previews_from_the_export_stream_and_from_nothing_else(self):
        import livediff
        kept = livediff.final_rows(self.STREAM + b'\n{"messages": [{"type": "ERROR", "text": "x"}]}\nnot json "preview"\n')
        lines = [line for line in kept.decode().splitlines() if line.strip()]
        self.assertEqual(len(lines), 4, "two final rows, the message and the line that is not JSON")
        self.assertEqual([json.loads(line)["result"]["Image"] for line in lines[:2]], ["where.exe", "cmd.exe"])
        client = livediff.Splunk("https://127.0.0.1:8089", "admin", "x")
        with mock.patch.object(livediff.urllib.request, "urlopen", return_value=self.Answer(self.STREAM)):
            through_export = client.call(livediff.EXPORT, {"search": "search index=web", "output_mode": "json"})
            elsewhere = client.call("/services/server/info?output_mode=json")
        self.assertEqual(through_export.count(b'"result"'), 2)
        self.assertEqual(elsewhere, self.STREAM, "any other answer is returned as Splunk sent it")

    def test_the_pilot_export_writes_each_record_once(self):
        """The day export of the lab pilot held 168,756 lines for 93,956 records: every preview row was written."""
        import livediff
        import pilot
        record = {"_raw": "<Event/>", "index": "web", "rasd_epoch": "1796932862", "rasd_indexed": "1796932863"}
        stream = "\n".join(json.dumps(x) for x in (
            {"preview": True, "offset": 0, "result": record},
            {"preview": True, "offset": 0, "result": record},
            {"preview": False, "offset": 0, "lastrow": True, "result": record},
        )).encode()
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as said, \
                mock.patch.object(livediff.urllib.request, "urlopen", return_value=self.Answer(stream)):
            out = Path(tmp) / "hour.jsonl"
            code = pilot.export(argparse.Namespace(url="https://127.0.0.1:8089", earliest="-65m@m", latest="-5m@m", arrived=False, out=str(out)))
            written = out.read_text(encoding="utf-8").splitlines()
        self.assertEqual((code, len(written)), (0, 1), said.getvalue())


class RefusedSearches(unittest.TestCase):
    """The lab SIEM over its licence: the export stream answers HTTP 200 with no body, a oneshot job names why."""

    REFUSED = json.dumps({"messages": [{"type": "INFO", "text": "Your timerange was substituted"}, {"type": "FATAL", "text":
        "Error in 'litsearch' command: Your Splunk license expired or you have exceeded your license limit too many times."}]}).encode()

    def answers(self, *bodies):
        it = iter(bodies)
        return lambda req, **kw: TheExportStream.Answer(next(it))

    def test_an_empty_export_the_siem_refused_raises_with_its_reason(self):
        import livediff
        client = livediff.Splunk("https://127.0.0.1:8089", "admin", "x")
        with mock.patch.object(livediff.urllib.request, "urlopen", side_effect=self.answers(b"", self.REFUSED)), \
                self.assertRaises(livediff.SplunkRefused) as said:
            client.call(livediff.EXPORT, {"search": "search index=sysmon", "output_mode": "json"})
        self.assertIn("license", str(said.exception))
        self.assertNotIn("timerange", str(said.exception))

    def test_an_empty_export_the_siem_ran_is_just_empty(self):
        import livediff
        client = livediff.Splunk("https://127.0.0.1:8089", "admin", "x")
        with mock.patch.object(livediff.urllib.request, "urlopen", side_effect=self.answers(b"", b'{"results": []}')):
            self.assertEqual(client.call(livediff.EXPORT, {"search": "search index=sysmon", "output_mode": "json"}), b"")

    def test_an_export_with_rows_is_never_probed(self):
        import livediff
        client = livediff.Splunk("https://127.0.0.1:8089", "admin", "x")
        with mock.patch.object(livediff.urllib.request, "urlopen", side_effect=self.answers(TheExportStream.STREAM)) as opened:
            client.call(livediff.EXPORT, {"search": "search index=sysmon", "output_mode": "json"})
        self.assertEqual(opened.call_count, 1)

    def test_the_lab_kit_says_the_siem_refused_instead_of_no_rows(self):
        splunk = splunk_lab.Splunk("https://127.0.0.1:8089", "admin", "x")
        with mock.patch.object(splunk_lab.Splunk, "call", side_effect=[b"", self.REFUSED]), \
                self.assertRaises(splunk_lab.LabError) as said:
            splunk.search("index=sysmon", "-1h")
        self.assertIn("refused", str(said.exception))
        with mock.patch.object(splunk_lab.Splunk, "call", side_effect=[b"", b'{"results": []}']):
            self.assertEqual(splunk.search("index=sysmon", "-1h"), [])

    def test_the_pilot_writes_no_hour_when_the_siem_refuses(self):
        import livediff
        import pilot
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()) as said, \
                mock.patch.object(livediff.urllib.request, "urlopen", side_effect=self.answers(b"", self.REFUSED)):
            out = Path(tmp) / "hour.jsonl"
            code = pilot.export(argparse.Namespace(url="https://127.0.0.1:8089", earliest="-65m@m", latest="-5m@m", arrived=False, out=str(out)))
            self.assertEqual((code, out.exists()), (3, False))
        self.assertIn("refused", said.getvalue())


class WhatTheFirstRunsFound(unittest.TestCase):
    """Faults no synthetic test showed until the kit ran on a real host."""

    def test_the_exporter_reads_every_windows_event_the_detections_read(self):
        export = (ROOT / "red" / "Export-LabTelemetry.ps1").read_text(encoding="utf-8")
        ids = re.search(r"\[int\[\]\] \$EventId = @\(([^)]*)\)", export)
        channels = re.search(r"\[string\[\]\] \$LogName = @\(([^)]*)\)", export)
        self.assertTrue(ids and channels)
        exported = {int(x) for x in ids.group(1).split(",")}
        logs = {x.strip().strip("'") for x in channels.group(1).split(",")}
        self.assertEqual(logs, {SYSMON_CHANNEL, "Security", "System"})
        spl = MAPPINGS["spl"]["logsources"]
        wanted: dict[int, set[str]] = {}
        for need in health.needs(None):
            where = str(spl.get(need.source, ""))
            if need.source.startswith("windows/"):
                self.assertTrue(need.ids, f"{need.detection}: a Windows log rule names the event ids it reads")
                for eid in need.ids:
                    wanted.setdefault(int(eid), set()).add(need.detection)
            elif SYSMON_CHANNEL in where:
                code = re.search(r"EventCode=(\d+)", where)
                self.assertTrue(code, f"{need.source}: the Sysmon log source names its event id")
                wanted.setdefault(int(code.group(1)), set()).add(need.detection)
        self.assertGreaterEqual(len(wanted), 12)
        missing = {eid: sorted(dets) for eid, dets in wanted.items() if eid not in exported}
        self.assertEqual(missing, {}, "the default export leaves out an event a detection reads: its lab run can never fire")
        self.assertEqual(exported - set(wanted), set(), "the default export reads an event no detection reads")

    def test_no_script_collects_a_json_array_in_one_pipeline(self):
        """Windows PowerShell 5.1 writes a JSON array to the pipeline as one object: @(Get-Content f | ConvertFrom-Json)
        is then a list holding the whole array. The campaign runner did that with its catalog, and its first live run
        (16 Dec 2026, lab-fs01) ran the 23 stages of all four campaigns under one marker."""
        wrapped = re.compile(r"@\(\s*[^(\s][^()]*\|\s*ConvertFrom-Json\s*\)", re.IGNORECASE)   # @(... | ConvertFrom-Json), not @((...) | ...)
        found = [f"{path.relative_to(ROOT)}:{n}" for path in sorted(ROOT.rglob("*.ps1")) if ".git" not in path.parts
                 for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1)
                 if not line.lstrip().startswith("#") and wrapped.search(line)]
        self.assertTrue(wrapped.search("$c = @(Get-Content -LiteralPath $f -Raw | ConvertFrom-Json)"), "the old line is caught")
        self.assertEqual(found, [])

    def test_every_runner_records_the_host_addresses_evidence_binds_by(self):
        """A DC logs a ticket and a web server a request by the client's address: the campaign runner's first live
        results (16 Dec 2026) named no address, and every Kerberos and beacon stage was unbound."""
        for name in ("Invoke-RasdEmulation.ps1", "Invoke-RasdCampaign.ps1"):
            text = (ROOT / "red" / name).read_text(encoding="utf-8")
            self.assertIn("host_ips = $HostIps", text, name)
            self.assertIn("GetAllNetworkInterfaces()", text, name)

    def test_the_dc_export_the_lab_run_asks_for_covers_the_domain_detections(self):
        runner = (ROOT / "red" / "lab" / "Invoke-RasdLabRun.ps1").read_text(encoding="utf-8")
        asked = re.search(r"On the lab DC: \.\\red\\Export-LabTelemetry\.ps1 -LogName Security -EventId ([\d,]+)", runner)
        self.assertTrue(asked)
        on_dc = {int(x) for x in asked.group(1).split(",")}
        kerberos_and_logon = {4624, 4625, 4768, 4769, 4771, 4776}      # 4624: the decoy rules read a logon that was granted
        read = {int(eid) for need in health.needs(None) if need.source == "windows/security" for eid in need.ids}
        self.assertEqual(on_dc, kerberos_and_logon & read)

    def test_the_readiness_check_reads_sysmon_output_as_utf16(self):
        readiness = (ROOT / "red" / "lab" / "Test-LabReadiness.ps1").read_text(encoding="utf-8")
        self.assertIn("(& $sysmonExe -c 2>&1 | Out-String) -replace \"`0\", ''", readiness,
                      "Sysmon writes UTF-16 to a pipe: read as it comes, 'ProcessAccess' is never found in it")

    def test_the_linux_sysmon_configuration_logs_every_process_and_nothing_else(self):
        import xml.etree.ElementTree as ET
        # this repository's own configuration file
        root = ET.parse(ROOT / "red" / "lab" / "sysmon-rasd-linux.xml").getroot()  # noqa: S314
        groups = {child.tag: child for rg in root.iter("RuleGroup") for child in rg}
        self.assertEqual(groups["ProcessCreate"].get("onmatch"), "exclude")
        self.assertEqual(len(groups["ProcessCreate"]), 0, "every process creation is logged")
        for tag, group in groups.items():
            if tag != "ProcessCreate":
                self.assertEqual((group.get("onmatch"), len(group)), ("include", 0), f"{tag}: nothing else is logged")

    def test_the_decoy_host_configuration_the_lab_mounts_is_the_one_the_rule_reads(self):
        import json
        settings = json.loads((ROOT / "deceive" / "opencanary" / "settings.json").read_text(encoding="utf-8"))
        self.assertTrue(settings.get("http.enabled"), "the decoy probe speaks HTTP to the decoy")
        handlers = settings["logger"]["kwargs"]["handlers"]
        self.assertTrue(any(h.get("filename") == DECOY_LOG for h in handlers.values()),
                        "the lab copies the decoy's records out of the file the decoy writes")
        self.assertIn(f"rasd-decoy:{DECOY_LOG}", WORKFLOW.read_text(encoding="utf-8"))


class DomainSteps(unittest.TestCase):
    """What the first run on a lab domain found in the Active Directory steps, and what was added for it."""

    AD = ROOT / "red" / "active_directory"

    def test_a_refused_bind_is_one_attempt(self):
        """PowerShell's ADSI adapter binds to look a member up. On an entry built with a user name and a password,
        $entry.Dispose() after the refused bind was a second attempt on the account (the DC logged two 4776 for
        one step), and it threw, so the honey account step and the spray ended in an error on a real domain.
        Reading .psbase.NativeObject instead bound once, but PowerShell swallows what a property getter throws:
        the spray then reported ten binds as successes while the DC had refused all ten. A method throws."""
        built = re.compile(r"(\$\w+)\s*=\s*New-Object System\.DirectoryServices\.DirectoryEntry\([^)]*,[^)]*,[^)]*\)")
        seen = 0
        for script in sorted(self.AD.glob("*/*.ps1")):
            text = script.read_text(encoding="utf-8")
            for name in set(built.findall(text)):
                seen += 1
                adapted = re.findall(re.escape(name) + r"\.(?!psbase\b)\w+", text)
                self.assertEqual(adapted, [], f"{script.name}: {name} carries credentials, reach it through .psbase only")
                self.assertIn(f"{name}.psbase.RefreshCache()", text)
                self.assertIn(f"{name}.psbase.Dispose()", text)
                self.assertNotIn(f"{name}.psbase.NativeObject", text, "a getter's exception never reaches the script")
        self.assertEqual(seen, 2, "the honey account bind and the spray")

    def test_the_volume_step_counts_what_the_correlation_counts(self):
        from correlation_engine import guaranteed_burst, load_correlations
        corr = next(c for c in load_correlations() if c.id == "T1558.003_kerberoasting_volume")
        text = (self.AD / "kerberoasting" / "emulate_kerberoast_burst.ps1").read_text(encoding="utf-8")
        self.assertIn(f"$Threshold = {corr.params.threshold} ", text)
        self.assertIn(f"$Guaranteed = {guaranteed_burst(corr.params)} ", text)
        self.assertIn("% 600", text, "below the guaranteed burst it starts inside a window of the correlation")
        self.assertEqual(corr.params.timespan, 600)
        self.assertIn("EndsWith('$')", text, "machine accounts are not counted by the base rule, so not by the step")
        self.assertNotRegex(text, r"(?i)Out-File|Set-Content|WriteAll|kirbi|GetRequest\(", "nothing is exported or saved")
        step = next(s for s in yaml.safe_load((self.AD / "kerberoasting" / "test.yml").read_text(encoding="utf-8"))["steps"]
                    if s["id"] == "request_tgs_burst")
        self.assertEqual((step["parameters"], step["correlations"]), (["SpnList"], [corr.id]))

    def test_a_lab_run_can_be_some_of_the_tests_and_names_the_dc_export_for_all_of_the_domain_ones(self):
        text = (ROOT / "red" / "lab" / "Invoke-RasdLabRun.ps1").read_text(encoding="utf-8")
        self.assertIn("if ($Test.Count) { $emulation.Test = $Test } else { $emulation.Technique = 'All' }", text)
        for name in sorted(p.name for p in self.AD.iterdir() if (p / "test.yml").exists()):
            test = yaml.safe_load((self.AD / name / "test.yml").read_text(encoding="utf-8"))
            on_dc = any("domain controller" in str(t.get("source", "")).lower() and t.get("used_by")
                        for t in test.get("telemetry") or [])
            if on_dc:
                self.assertIn(f"'{name}'", text, f"{name} logs on the DC: the run must ask for the DC export")
        self.assertIn("-EventId 4768,4769,4771,4776,4624,4625", text)


if __name__ == "__main__":
    unittest.main()

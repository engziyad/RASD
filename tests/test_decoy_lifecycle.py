"""rasd deceive lifecycle: every decoy has a way in, a watch and a way out, the per-run script is fenced, and a run's
manifest is matched to the touches an export holds."""
from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import decoy_lifecycle as dl  # noqa: E402

MANIFEST = {
    "marker": "rasd_1a2b3c4d", "host": "LAB-FS01", "created": "2026-12-12T21:00:00Z",
    "objects": [
        {"kind": "canary_document", "path": "D:\\Shares\\IT\\Passwords\\vpn_gateway_admin_202611.htm",
         "token": "/assets/t/00112233aabbccdd.png", "sha256": "0" * 64, "detection": "T1039_decoy_document_beacon"},
        {"kind": "web_token", "path": "D:\\Shares\\IT\\Tools\\backup_api_runbook.txt", "token": "/api/v1/backup/a1b2c3d4e5f6",
         "sha256": "1" * 64, "detection": "T1595.003_decoy_web_path_request"},
        {"kind": "credential_manager", "target": "nas01.lab.local", "user": "LAB\\svc_backup_adm", "account": "svc_backup_adm",
         "detection": "T1078.002_honey_account_authentication"},
        {"kind": "rdp_file", "path": "D:\\Shares\\IT\\Tools\\Remote\\sqlrpt01.rdp", "account": "svc_sqlreport", "sha256": "2" * 64,
         "detection": "T1558.003_honey_spn_ticket_request"},
    ],
}


class Plan(unittest.TestCase):
    def test_the_inventory_and_the_script_pass_the_check(self):
        self.assertEqual(dl.check(), [])

    def test_every_decoy_and_carrier_has_its_three_steps(self):
        rows = dl.plan()
        ids = {r["id"] for r in rows}
        inv = dl.inventory()
        for x in (inv.get("decoys") or []) + (inv.get("carriers") or []):
            self.assertIn(x["id"], ids)
        for r in rows:
            self.assertTrue(r["plant"] and r["remove"] and r["watch"], r["id"])
        self.assertEqual({r["kind"] for r in rows if r["life"] == "per run"}, set(dl.PER_RUN))

    def test_the_playbooks_name_the_manifest_for_every_watching_detection(self):
        import playbook
        self.assertEqual(playbook.PER_RUN_WATCHED, {v[1] for v in dl.PER_RUN.values()})

    def test_a_script_without_its_guard_fails_the_check(self):
        text = dl.SCRIPT.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            for cut, why in (("Assert-RasdLab -DryRun:$DryRun", "lab guard"),
                             ("$mark -ne $RunMarker -or (Get-Sha256 $o.path) -ne $o.sha256", "marker and hash")):
                p = Path(tmp) / "Invoke-RasdDecoyLifecycle.ps1"
                p.write_text(text.replace(cut, "$null"), encoding="utf-8")
                old, dl.SCRIPT = dl.SCRIPT, p
                try:
                    self.assertTrue(any(why.split()[0] in e for e in dl.check()), why)
                finally:
                    dl.SCRIPT = old


class Manifest(unittest.TestCase):
    def manifest(self, doc: dict) -> Path:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "rasd_1a2b3c4d.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_a_manifest_without_a_run_marker_is_refused(self):
        with self.assertRaises(dl.LifecycleError):
            dl.read_manifest(self.manifest({**MANIFEST, "marker": "rasd_xyz"}))
        with self.assertRaises(dl.LifecycleError):
            dl.read_manifest(self.manifest({**MANIFEST, "objects": [{"kind": "shell"}]}))

    def test_touches_name_the_planted_object_and_nothing_else(self):
        m = dl.read_manifest(self.manifest(MANIFEST))
        events = [
            {"cs-uri-stem": "/assets/t/00112233aabbccdd.png", "c-ip": "10.0.0.21", "cs-method": "GET", "date": "2026-12-12T21:05:00Z"},
            {"cs-uri-stem": "/assets/t/ffffffffffffffff.png", "c-ip": "10.0.0.21", "cs-method": "GET"},          # another token
            {"cs-uri-stem": "/api/v1/backup/a1b2c3d4e5f6", "c-ip": "10.0.0.22", "cs-method": "GET", "sc-status": 401},
            {"cs-uri-stem": "/assets/t/00112233aabbccdd.png", "c-ip": "10.0.0.9", "cs-method": "GET"},            # the scanner
            {"Channel": "Security", "EventID": 4625, "TargetUserName": "svc_backup_adm", "IpAddress": "10.0.0.23",
             "LogonType": 3, "Status": "0xc000006d", "SubStatus": "0xc000006a", "TimeCreated": "2026-12-12T21:07:00Z"},
            {"Channel": "Security", "EventID": 4769, "ServiceName": "svc_sqlreport", "TicketEncryptionType": "0x17",
             "IpAddress": "::ffff:10.0.0.24", "TargetUserName": "alice@LAB.LOCAL", "Status": "0x0"},
            {"Channel": "Security", "EventID": 4625, "TargetUserName": "alice", "IpAddress": "10.0.0.25"},
        ]
        found = dl.touches(m, events)
        got = sorted((t["kind"], t["detection"]) for t in found)
        self.assertEqual(got, [("canary_document", "T1039_decoy_document_beacon"),
                               ("credential_manager", "T1078.002_honey_account_authentication"),
                               ("rdp_file", "T1558.003_honey_spn_ticket_request"),
                               ("web_token", "T1595.003_decoy_web_path_request")])
        doc = next(t for t in found if t["kind"] == "canary_document")
        self.assertEqual((doc["source"], doc["time"]), ("10.0.0.21", "2026-12-12T21:05:00Z"))


if __name__ == "__main__":
    unittest.main()


class WhatTheFirstLiveRunFound(unittest.TestCase):
    """lab-fs01, 16 Dec 2026: Create refused a credential that did not exist and left four planted files behind."""

    SCRIPT = (ROOT / "deceive" / "Invoke-RasdDecoyLifecycle.ps1").read_text(encoding="utf-8")
    NONE = "\nCurrently stored credentials for nas01.lab.local:\n\n* NONE *\n"
    SOME = ("\nCurrently stored credentials for nas01.lab.local:\n\n    Target: LegacyGeneric:target=nas01.lab.local\n"
            "    Type: Generic \n    User: LAB\\svc_backup_adm\n")

    def test_a_stored_credential_is_a_target_line_not_the_header(self):
        pattern = re.search(r"Select-String -Pattern \('(.+?)' \+ \[regex\]::Escape\(\$Target\)\)", self.SCRIPT)
        self.assertIsNotNone(pattern, "the check reads cmdkey's Target: lines")
        rx = re.compile(pattern.group(1).replace("\\\\", "\\") + re.escape("nas01.lab.local"))
        self.assertFalse(any(rx.search(line) for line in self.NONE.splitlines()), "the header alone is no credential")
        self.assertTrue(any(rx.search(line) for line in self.SOME.splitlines()))
        self.assertNotIn("Select-String -SimpleMatch $target", self.SCRIPT)

    def test_create_names_what_it_planted_even_when_a_later_kind_fails(self):
        create = self.SCRIPT[self.SCRIPT.index("'Create' {"):self.SCRIPT.index("'Monitor' {")]
        self.assertLess(create.index("Test-DecoyCredential"), create.index("New-CanaryDocuments"), "refusals come first")
        self.assertRegex(create, r"\} finally \{[\s\S]*WriteAllText\(\$manifest")

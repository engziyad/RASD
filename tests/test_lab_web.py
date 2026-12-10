"""The lab web server's decoy paths (tools/lab/beacon_web.py) and the red step that follows robots.txt to them
(red/web/decoy_web_path_probe), end to end on a loopback port: server, access log, export, rule and shadow."""
from __future__ import annotations

import contextlib
import hashlib
import http.client
import http.server
import importlib.util
import io
import json
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "lab"))
sys.path.insert(0, str(ROOT / "red" / "web"))

import beacon_web  # noqa: E402
import deceive  # noqa: E402
import export_access_log  # noqa: E402
import ownrun  # noqa: E402
import rasd_web  # noqa: E402
import shadow  # noqa: E402
import urlpath  # noqa: E402
from sigma_engine import matches  # noqa: E402

DETECTION = ROOT / "detect" / "detections" / "T1595.003_decoy_web_path_request"
BOARD = ROOT / "purple" / "evasion_board" / "azure-20261210-decoy-web-path"
DECOY = "/api/v1/backup"
MARKER = "rasd_1a2b3c4d"


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


probe = load(ROOT / "red" / "web" / "decoy_web_path_probe" / "probe_decoy_path.py", "probe_decoy_path")


class Served:
    """The lab server on a loopback port, with its access log in a folder of its own."""

    def __init__(self, *decoys: str):
        self.decoys = decoys

    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "access.log"
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), beacon_web.handler_for(self.log, self.decoys))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def ask(self, method: str, path: str, agent: str = "test") -> tuple[int, str | None, bytes]:
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.putrequest(method, path, skip_accept_encoding=True)
        c.putheader("User-Agent", agent)
        c.endheaders()
        r = c.getresponse()
        body = r.read()
        c.close()
        return r.status, r.getheader("WWW-Authenticate"), body

    def events(self) -> list[dict]:
        since = datetime.now(timezone.utc) - timedelta(hours=1)
        return list(export_access_log.read_events(self.log.read_text(encoding="utf-8").splitlines(), since))


class TheServer(unittest.TestCase):
    def test_a_decoy_path_is_listed_in_robots_txt_and_answered_with_a_challenge(self):
        with Served(DECOY) as lab:
            status, _c, body = lab.ask("GET", "/robots.txt")
            self.assertEqual((status, body), (200, b"User-agent: *\nDisallow: /api/v1/backup\n"))
            for method, path in (("GET", DECOY), ("HEAD", DECOY + "/export.zip"), ("POST", "/API/V1/Backup")):
                status, challenge, _b = lab.ask(method, path)
                self.assertEqual((status, challenge), (401, 'Bearer realm="intranet"'), (method, path))
            for path in ("/api/v1/backups", "/api/v1/status", "/about"):
                self.assertEqual(lab.ask("GET", path)[0], 404, path)
            self.assertEqual(lab.ask("GET", "/")[0], 200)
            self.assertEqual(lab.ask("GET", "/assets/t/d32544814766adc7.png")[0], 200)

    def test_another_spelling_gets_the_same_answer_and_the_log_keeps_what_was_sent(self):
        with Served(DECOY) as lab:
            made = urlpath.examples(DECOY)
            for kind, raw in made.items():
                self.assertEqual(lab.ask("GET", raw, agent=kind)[0], 401, kind)
            logged = {ev["cs-user-agent"]: ev["cs-uri-stem"] for ev in lab.events()}
            self.assertEqual(logged, made)

    def test_without_a_decoy_it_serves_what_it_served_before(self):
        with Served() as lab:
            self.assertEqual([lab.ask("GET", p)[0] for p in ("/", "/robots.txt", DECOY, "/assets/t/a.png")], [200, 404, 404, 200])


class TheStep(unittest.TestCase):
    def test_the_paths_robots_txt_hides(self):
        text = "User-agent: *\nDisallow: /api/v1/backup\ndisallow : /old/admin   # left from 2019\nDisallow:\nDisallow: /\n" \
               "Disallow: /tmp/*.bak\nAllow: /public\nDisallow: /api/v1/backup\nSitemap: http://x/sitemap.xml\nDisallow: nopath\n"
        self.assertEqual(probe.disallowed(text), ["/api/v1/backup", "/old/admin"])

    def run_step(self, lab: Served) -> str:
        out = io.StringIO()
        argv = ["probe_decoy_path.py", "--target", f"http://127.0.0.1:{lab.port}", "--marker", MARKER, "--lab-confirmed"]
        with mock.patch.object(rasd_web, "lab_host_problems", return_value=[]), mock.patch.object(sys, "argv", argv), \
                mock.patch.object(rasd_web, "PAUSE", 0), mock.patch.dict("os.environ", {}, clear=False), contextlib.redirect_stdout(out):
            self.assertEqual(probe.main(), 0)
        return out.getvalue()

    def test_it_follows_robots_txt_and_the_rule_fires_on_what_the_server_logged(self):
        rule = yaml.safe_load((DETECTION / "rule.yml").read_text(encoding="utf-8"))
        with Served(DECOY) as lab:
            said = self.run_step(lab)
            self.assertIn("GET /robots.txt: HTTP 200: 1 path(s)", said)
            self.assertIn(f"PASS     GET {DECOY}: HTTP 401", said)
            events = lab.events()
        self.assertEqual([(ev["cs-uri-stem"], ev["sc-status"]) for ev in events], [("/robots.txt", "200"), (DECOY, "401")])
        self.assertTrue(all(MARKER in ev["cs-user-agent"] for ev in events))
        self.assertEqual([matches(rule, ev) for ev in events], [False, True])

    def test_a_server_with_no_robots_txt_gives_it_nothing_to_follow(self):
        with Served() as lab:
            said = self.run_step(lab)
            self.assertIn("REVIEW   GET /robots.txt: HTTP 404", said)
            self.assertEqual([ev["cs-uri-stem"] for ev in lab.events()], ["/robots.txt"])


class RuleAndShadowOnTheLog(unittest.TestCase):
    """Each spelling requested from the server, exported from its log and read by the rule and its shadow."""

    def test_each_spelling_is_read_by_exactly_the_one_that_should(self):
        rule = yaml.safe_load((DETECTION / "rule.yml").read_text(encoding="utf-8"))
        entry = yaml.safe_load((DETECTION / "shadows.yml").read_text(encoding="utf-8"))["shadows"][0]
        second = shadow.compose(rule, entry, DETECTION.name)
        with Served(DECOY) as lab:
            lab.ask("GET", DECOY, agent="plain")
            lab.ask("GET", "/about", agent="twin")
            for kind, raw in urlpath.examples(DECOY).items():
                lab.ask("GET", raw, agent=kind)
            read = {ev["cs-user-agent"]: (matches(rule, ev), matches(second, ev)) for ev in lab.events()}
        self.assertEqual(read.pop("plain"), (True, False))
        self.assertEqual(read.pop("twin"), (False, False))
        self.assertEqual(read.pop("deep"), (False, False), "the detour two segments deep is the gap left open")
        self.assertEqual(set(read.values()), {(False, True)}, read)
        self.assertEqual(len(read), 7)


class TheLabBoard(unittest.TestCase):
    """The board kept from the lab: the records its SIEM held, read again by today's rule and shadow. It answers for
    the path the lab's server published, so it is skipped once the inventory names another."""

    @classmethod
    def setUpClass(cls):
        cls.about = json.loads((BOARD / "run.json").read_text(encoding="utf-8"))
        cls.steps = json.loads((BOARD / "board.json").read_text(encoding="utf-8"))
        cls.result = json.loads((BOARD / "result.json").read_text(encoding="utf-8"))
        cls.events = {str(e["cs-user-agent"]).split("step=")[-1].rstrip(";"): e
                      for e in map(json.loads, (BOARD / "export.jsonl").read_text(encoding="utf-8").splitlines())}
        cls.rule = yaml.safe_load((DETECTION / "rule.yml").read_text(encoding="utf-8"))
        entry = yaml.safe_load((DETECTION / "shadows.yml").read_text(encoding="utf-8"))["shadows"][0]
        cls.name, cls.second = entry["name"], shadow.compose(cls.rule, entry, DETECTION.name)

    def setUp(self):
        paths = [deceive.identity(d) for d in deceive.load_inventory()["decoys"] if d["kind"] == "web_path"]
        if paths != [DECOY]:
            self.skipTest("the inventory's decoy web path is no longer the one this board asked for")

    def test_the_export_is_the_one_the_run_names(self):
        data = (BOARD / "export.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.about["export"]["sha256"])
        self.assertEqual(len(data.splitlines()), self.about["export"]["records"])
        self.assertEqual(len(self.events), 13)

    def test_the_engine_reads_the_records_as_the_lab_s_searches_did(self):
        doc = ownrun.run(str(BOARD / "board.json"), [str(BOARD / "export.jsonl")])
        self.assertEqual((doc["counts"]["as expected"], doc["counts"]["not as expected"], len(doc["steps"])), (11, 0, 11))
        self.assertTrue(all(row["records"] == 1 for row in doc["steps"]))
        fired = {row["id"]: {f["key"] for f in row["fired"]} for row in doc["steps"]}
        for got in self.result["steps"]:
            self.assertEqual(DETECTION.name in fired[got["id"]], got["rule_fired"], got["id"])
            self.assertEqual(f"{DETECTION.name}.{self.name}" in fired[got["id"]], got["shadows"][self.name], got["id"])
        self.assertEqual(self.result["searches"], {f"{DETECTION.name}.rule": sum(g["rule_fired"] for g in self.result["steps"]),
                                                   f"{DETECTION.name}.{self.name}": sum(g["shadows"][self.name] for g in self.result["steps"])})

    def test_the_gap_listed_as_open_was_answered_and_read_by_nothing(self):
        deep = self.events["deep"]
        self.assertEqual((deep["cs-uri-stem"], deep["sc-status"]), ("/api/v1/a/b/../../backup", "401"))
        self.assertEqual(urlpath.routed(deep["cs-uri-stem"]), DECOY)
        self.assertFalse(matches(self.rule, deep) or matches(self.second, deep))
        self.assertNotIn("webpath.deep", [s["id"] for s in self.steps])

    def test_the_log_kept_each_path_as_it_reached_the_server(self):
        asked = {s["id"].split(".", 1)[1]: "/" + s["command_line"].rsplit(" ", 1)[1].split("/", 3)[3] for s in self.steps}
        logged = {k: self.events[k]["cs-uri-stem"] for k in asked}
        self.assertEqual({k: v.lower() for k, v in logged.items()}, {k: v.lower() for k, v in asked.items()})
        self.assertEqual(sorted(k for k in asked if logged[k] != asked[k]), ["escape_all", "mixed"],
                         "curl wrote the hexadecimal digits of these two in capitals")
        for k in asked:
            self.assertEqual(urlpath.routed(logged[k]), urlpath.routed(asked[k]), k)
        self.assertEqual({k: self.events[k]["sc-status"] for k in asked}, {s["id"].split(".", 1)[1]: str(s["answer"]) for s in self.steps})


if __name__ == "__main__":
    unittest.main()

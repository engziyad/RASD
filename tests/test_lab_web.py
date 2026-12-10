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
import correlation_engine  # noqa: E402
import deceive  # noqa: E402
import export_access_log  # noqa: E402
import ownrun  # noqa: E402
import rasd_web  # noqa: E402
import sensor  # noqa: E402
import shadow  # noqa: E402
import urlpath  # noqa: E402
from sigma_engine import matches  # noqa: E402

DETECTION = ROOT / "detect" / "detections" / "T1595.003_decoy_web_path_request"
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


class KeptBoard:
    """A board kept from the lab: the records its SIEM held, read again by today's rule and shadow. It answers for
    the identity the lab's server had, so it is skipped once the inventory names another."""

    FOLDER: Path
    RULE: Path
    KIND = ""
    IDENTITY = ""
    ROUTED = ""
    STEPS = 0
    RECORDS = 0
    DEEP = ("", "")
    RESPELLED_BY_CURL: tuple[str, ...] = ()

    @classmethod
    def setUpClass(cls):
        cls.about = json.loads((cls.FOLDER / "run.json").read_text(encoding="utf-8"))
        cls.steps = json.loads((cls.FOLDER / "board.json").read_text(encoding="utf-8"))
        cls.result = json.loads((cls.FOLDER / "result.json").read_text(encoding="utf-8"))
        cls.events = {str(e["cs-user-agent"]).split("step=")[-1].rstrip(";"): e
                      for e in map(json.loads, (cls.FOLDER / "export.jsonl").read_text(encoding="utf-8").splitlines())}
        cls.rule = yaml.safe_load((cls.RULE / "rule.yml").read_text(encoding="utf-8"))
        entry = yaml.safe_load((cls.RULE / "shadows.yml").read_text(encoding="utf-8"))["shadows"][0]
        cls.name, cls.second = entry["name"], shadow.compose(cls.rule, entry, cls.RULE.name)

    def setUp(self):
        held = [deceive.identity(d) for d in deceive.load_inventory()["decoys"] if d["kind"] == self.KIND]
        if held != [self.IDENTITY]:
            self.skipTest("the inventory's decoy is no longer the one this board asked for")

    def test_the_export_is_the_one_the_run_names(self):
        data = (self.FOLDER / "export.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.about["export"]["sha256"])
        self.assertEqual(len(data.splitlines()), self.about["export"]["records"])
        self.assertEqual(len(self.events), self.RECORDS)

    def test_the_engine_reads_the_records_as_the_lab_s_searches_did(self):
        doc = ownrun.run(str(self.FOLDER / "board.json"), [str(self.FOLDER / "export.jsonl")])
        self.assertEqual((doc["counts"]["as expected"], doc["counts"]["not as expected"], len(doc["steps"])), (self.STEPS, 0, self.STEPS))
        self.assertTrue(all(row["records"] == 1 for row in doc["steps"]))
        fired = {row["id"]: {f["key"] for f in row["fired"]} for row in doc["steps"]}
        for got in self.result["steps"]:
            self.assertEqual(self.RULE.name in fired[got["id"]], got["rule_fired"], got["id"])
            self.assertEqual(f"{self.RULE.name}.{self.name}" in fired[got["id"]], got["shadows"][self.name], got["id"])
        self.assertEqual(self.result["searches"], {f"{self.RULE.name}.rule": sum(g["rule_fired"] for g in self.result["steps"]),
                                                   f"{self.RULE.name}.{self.name}": sum(g["shadows"][self.name] for g in self.result["steps"])})

    def test_the_gap_listed_as_open_was_asked_and_read_by_nothing(self):
        deep = self.events["deep"]
        self.assertEqual((deep["cs-uri-stem"], deep["sc-status"]), self.DEEP)
        self.assertEqual(urlpath.routed(deep["cs-uri-stem"]), self.ROUTED)
        self.assertFalse(matches(self.rule, deep) or matches(self.second, deep))
        self.assertNotIn("deep", [s["id"].split(".", 1)[1] for s in self.steps])

    def test_the_log_kept_each_path_as_it_reached_the_server(self):
        asked = {s["id"].split(".", 1)[1]: "/" + s["command_line"].rsplit(" ", 1)[1].split("/", 3)[3] for s in self.steps}
        logged = {k: self.events[k]["cs-uri-stem"] for k in asked}
        self.assertEqual({k: v.lower() for k, v in logged.items()}, {k: v.lower() for k, v in asked.items()})
        self.assertEqual(tuple(sorted(k for k in asked if logged[k] != asked[k])), self.RESPELLED_BY_CURL,
                         "curl wrote the hexadecimal digits of these in capitals")
        for k in asked:
            self.assertEqual(urlpath.routed(logged[k]), urlpath.routed(asked[k]), k)
        self.assertEqual({k: self.events[k]["sc-status"] for k in asked}, {s["id"].split(".", 1)[1]: str(s["answer"]) for s in self.steps})


class TheDecoyPathBoard(KeptBoard, unittest.TestCase):
    FOLDER = ROOT / "purple" / "evasion_board" / "azure-20261210-decoy-web-path"
    RULE = DETECTION
    KIND, IDENTITY, ROUTED = "web_path", DECOY, DECOY
    STEPS, RECORDS = 11, 13
    DEEP = ("/api/v1/a/b/../../backup", "401")
    RESPELLED_BY_CURL = ("escape_all", "mixed")


class TheTokenPathBoard(KeptBoard, unittest.TestCase):
    FOLDER = ROOT / "purple" / "evasion_board" / "azure-20261210-token-path"
    RULE = ROOT / "detect" / "detections" / "T1039_decoy_document_beacon"
    KIND, IDENTITY, ROUTED = "document_beacon", "/assets/t/d32544814766adc7.png", "/assets/t/d32544814766adc7.png"
    STEPS, RECORDS = 9, 10
    DEEP = ("/assets/a/b/../../t/d32544814766adc7.png", "404")
    RESPELLED_BY_CURL = ("mixed",)

    def test_the_standing_server_served_the_image_under_one_spelling_the_rule_does_not_read(self):
        served = sorted(k for k, e in self.events.items() if (e["sc-status"], e["bytes"]) == ("200", "70"))
        self.assertEqual(served, ["core", "empty_segment"])
        self.assertTrue(matches(self.rule, self.events["core"]))
        self.assertFalse(matches(self.rule, self.events["empty_segment"]))
        self.assertTrue(matches(self.second, self.events["empty_segment"]))


class TheObjectWalk(unittest.TestCase):
    """The walk kept from the lab for the object-ID correlation: four walks of three requests as the lab's SIEM held
    them, read again by today's base rule and by the rule as it stood before it read a path's other spellings."""

    FOLDER = ROOT / "purple" / "lab_walks" / "azure-20261210-object-walk"
    QUERY = "queries/spl/correlations/T1190_object_id_enumeration.spl"
    BEFORE = r"(?i)/(basket|user|account|profile|wallet)s?/\d+/?$"

    @classmethod
    def setUpClass(cls):
        cls.about = json.loads((cls.FOLDER / "run.json").read_text(encoding="utf-8"))
        cls.steps = json.loads((cls.FOLDER / "walks.json").read_text(encoding="utf-8"))
        cls.records = [json.loads(line) for line in (cls.FOLDER / "export.jsonl").read_text(encoding="utf-8").splitlines()]
        cls.events = {str(e["cs-user-agent"]).split("step=")[-1].rstrip(";"): e for e in cls.records}
        cls.corr = correlation_engine.load_correlations("T1190_object_id_enumeration")[0]

    def alerts(self, base_fn=None) -> list[dict]:
        found = correlation_engine.evaluate(self.corr, self.records, base_fn=base_fn)
        return [{"window_start": a["window_start"].strftime("%Y-%m-%dT%H:%M:%SZ"), "client": a["group"]["c-ip"],
                 "value_count": a["value_count"], "event_count": a["event_count"], "values": sorted(a["values"])} for a in found]

    def test_the_export_is_the_one_the_run_names(self):
        data = (self.FOLDER / "export.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.about["export"]["sha256"])
        self.assertEqual((len(self.records), len(self.events), len(self.steps)), (12, 12, 12))
        self.assertTrue(all(self.about["marker"] in e["cs-user-agent"] for e in self.records), "every record is tagged")

    def test_the_log_kept_each_path_as_it_was_sent(self):
        for step in self.steps:
            got = self.events[step["id"]]
            self.assertEqual((got["cs-uri-stem"], got["sc-status"], got["cs-method"]), (step["path"], str(step["answer"]), "GET"), step["id"])
            self.assertEqual(got["TimeCreated"][:19], step["start_utc"][:19], step["id"])
        self.assertEqual({s["walk"]: s["kind"] for s in self.steps},
                         {"spelled": "respelled", "core": "core", "deep": "open gap", "twin": "benign"})

    def test_the_engine_reads_the_records_as_the_lab_s_search_did(self):
        """The rule has since learned to count HEAD with GET (the head walk below). Every request of this walk was a
        GET, so today's rule reads these records as the search of that morning did."""
        self.assertEqual({e["cs-method"] for e in self.records}, {"GET"})
        now = self.about["searches"]["now"]
        read = [s["id"] for s in self.steps if matches(self.corr.base, self.events[s["id"]])]
        self.assertEqual(read, now["base_rule_read"])
        self.assertEqual(self.alerts(), now["alerts"])
        self.assertEqual([a["window_start"][11:16] for a in now["alerts"]], ["10:25", "10:26"], "the respelled walk and the plain one")

    def test_the_rule_as_it_stood_read_the_plain_walk_alone(self):
        import re
        before = self.about["searches"]["before"]
        old = re.compile(self.BEFORE)

        def stood(event: dict) -> bool:
            return str(event.get("cs-method", "")).lower() == "get" and old.search(str(event.get("cs-uri-stem", ""))) is not None

        self.assertEqual([s["id"] for s in self.steps if stood(self.events[s["id"]])], before["base_rule_read"])
        self.assertEqual(self.alerts(stood), before["alerts"])
        self.assertEqual(len(before["alerts"]), 1)

    def test_what_each_walk_asked_for(self):
        """The respelled walk and the deep one name three baskets by number, as a server that normalises a path routes
        them; the twin names none. The deep walk is the gap the spec lists as open, and nothing reads it."""
        routed = {s["id"]: urlpath.routed(s["path"]) for s in self.steps}
        for walk, first in (("spelled", 9101), ("core", 9111), ("deep", 9121)):
            self.assertEqual([routed[f"{walk}.{i}"] for i in (1, 2, 3)], [f"/rest/basket/{first + i}" for i in range(3)], walk)
        self.assertEqual([routed[f"twin.{i}"] for i in (1, 2, 3)], [f"/rest/basket/{9131 + i}/items" for i in range(3)])
        for walk in ("deep", "twin"):
            self.assertFalse(any(matches(self.corr.base, self.events[f"{walk}.{i}"]) for i in (1, 2, 3)), walk)

    def test_the_asking_host_s_two_sensors_wrote_the_same_commands_each_in_its_own_way(self):
        """host.jsonl: Sysmon's process creation holds each percent sign of a command line twice, Security 4688 and the
        ParentCommandLine of a child's Sysmon event hold it once (tools/sensor.py)."""
        import html
        about = self.about["host_records"]
        data = (self.FOLDER / "host.jsonl").read_bytes()
        self.assertEqual((hashlib.sha256(data).hexdigest(), len(data.splitlines())), (about["sha256"], about["records"]))
        rows = [json.loads(line) for line in data.decode("utf-8").splitlines()]
        sysmon = [r for r in rows if sensor.sysmon_process(r)]
        security = [r for r in rows if r["Channel"] == "Security" and r["EventID"] == 4688]
        self.assertEqual((len(sysmon), len(security)), (5, 4))
        logged = {html.unescape(r["CommandLine"]) for r in security}
        own = [r for r in sysmon if r["CommandLine"] != "hostname.exe"]
        self.assertEqual({sensor.received(r) for r in own}, logged, "read back, Sysmon's four command lines are the four of Security 4688")
        for r in own:
            self.assertIn("%%", r["CommandLine"])
            self.assertEqual(r["CommandLine"], sensor.written({**r, "CommandLine": sensor.received(r)})["CommandLine"])
            self.assertNotIn(r["CommandLine"], logged)
        child = next(r for r in sysmon if r["CommandLine"] == "hostname.exe")
        parent = next(r for r in security if "hostname.exe" in r["CommandLine"])
        self.assertEqual(child["ParentCommandLine"], parent["CommandLine"], "the sign once, in the child's record of its parent")
        self.assertIn("50%done &gt;NUL &amp; hostname.exe", child["ParentCommandLine"], "and with XML entities, as the SIEM read the field")
        self.assertIn("50%%done >NUL & hostname.exe", next(r for r in own if "hostname.exe" in r["CommandLine"])["CommandLine"])

    def test_each_command_of_the_first_walk_is_tied_to_both_of_its_records(self):
        doc = ownrun.run(str(self.FOLDER / "host-steps.json"), [str(self.FOLDER / "host.jsonl")])
        records = {row["id"]: row["records"] for row in doc["steps"]}
        self.assertEqual({k: v for k, v in records.items() if k.startswith("spelled.")}, {"spelled.1": 2, "spelled.2": 2, "spelled.3": 2})
        self.assertEqual(len(records), 12)
        steps = json.loads((self.FOLDER / "host-steps.json").read_text(encoding="utf-8"))
        self.assertEqual([s["command_line"].rsplit("http://192.168.56.130", 1)[1] for s in steps], [s["path"] for s in self.steps])
        self.assertTrue(all("%{http_code}" in s["command_line"] and "%%" not in s["command_line"] for s in steps))


class TheHeadWalk(unittest.TestCase):
    """The walk kept from the lab for HEAD: three walks of three requests as the lab's SIEM held them, read again by
    today's base rule and by the rule as it stood while it counted GET alone."""

    FOLDER = ROOT / "purple" / "lab_walks" / "azure-20261210-head-walk"
    QUERY = "queries/spl/correlations/T1190_object_id_enumeration.spl"

    @classmethod
    def setUpClass(cls):
        cls.about = json.loads((cls.FOLDER / "run.json").read_text(encoding="utf-8"))
        cls.steps = json.loads((cls.FOLDER / "walks.json").read_text(encoding="utf-8"))
        cls.records = [json.loads(line) for line in (cls.FOLDER / "export.jsonl").read_text(encoding="utf-8").splitlines()]
        cls.events = {str(e["cs-user-agent"]).split("step=")[-1].rstrip(";"): e for e in cls.records}
        cls.corr = correlation_engine.load_correlations("T1190_object_id_enumeration")[0]

    def alerts(self, base_fn=None) -> list[dict]:
        found = correlation_engine.evaluate(self.corr, self.records, base_fn=base_fn)
        return [{"window_start": a["window_start"].strftime("%Y-%m-%dT%H:%M:%SZ"), "client": a["group"]["c-ip"],
                 "value_count": a["value_count"], "event_count": a["event_count"], "values": sorted(a["values"])} for a in found]

    def test_the_export_is_the_one_the_run_names(self):
        data = (self.FOLDER / "export.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.about["export"]["sha256"])
        self.assertEqual((len(self.records), len(self.events), len(self.steps)), (9, 9, 9))
        self.assertTrue(all(self.about["marker"] in e["cs-user-agent"] for e in self.records), "every record is tagged")

    def test_the_log_kept_each_method_and_path_as_it_was_sent(self):
        for step in self.steps:
            got = self.events[step["id"]]
            self.assertEqual((got["cs-method"], got["cs-uri-stem"], got["sc-status"]), (step["method"], step["path"], str(step["answer"])), step["id"])
            self.assertEqual(got["TimeCreated"][:19], step["start_utc"][:19], step["id"])
        self.assertEqual([s["method"] for s in self.steps], ["HEAD"] * 3 + ["GET", "HEAD", "GET"] + ["HEAD"] * 3)
        self.assertEqual({s["walk"]: s["kind"] for s in self.steps}, {"head": "head", "mixed": "mixed", "twin": "benign"})

    def test_a_head_answer_carries_no_content(self):
        """The server sent the status and nothing after it: the log holds 0 bytes for HEAD and the page's 10 for GET."""
        self.assertEqual({(e["cs-method"], e["bytes"]) for e in self.records}, {("HEAD", "0"), ("GET", "10")})
        self.assertEqual({s["answer_bytes"] for s in self.steps if s["method"] == "HEAD"}, {0})

    def test_the_engine_reads_the_records_as_the_lab_s_search_did(self):
        if hashlib.sha256((ROOT / self.QUERY).read_bytes()).hexdigest() != self.about["queries"][self.QUERY]:
            self.skipTest("the search has changed since the walk ran: the record speaks for the search that ran")
        now = self.about["searches"]["now"]
        read = [s["id"] for s in self.steps if matches(self.corr.base, self.events[s["id"]])]
        self.assertEqual(read, now["base_rule_read"])
        self.assertEqual(self.alerts(), now["alerts"])
        self.assertEqual([a["window_start"][11:16] for a in now["alerts"]], ["15:10", "15:11"], "the HEAD walk and the mixed one")

    def test_the_rule_as_it_stood_counted_get_alone_and_raised_nothing(self):
        before = self.about["searches"]["before"]

        def stood(event: dict) -> bool:
            return str(event.get("cs-method", "")).lower() == "get" and matches(self.corr.base, event)

        self.assertEqual([s["id"] for s in self.steps if stood(self.events[s["id"]])], before["base_rule_read"])
        self.assertEqual(self.alerts(stood), before["alerts"])
        self.assertEqual(before["alerts"], [], "two requests of the mixed walk are under the threshold of three")

    def test_what_each_walk_asked_for(self):
        """The first two walks name three baskets by number each; the twin names none and nothing reads it."""
        routed = {s["id"]: urlpath.routed(s["path"]) for s in self.steps}
        for walk, first in (("head", 9201), ("mixed", 9211)):
            self.assertEqual([routed[f"{walk}.{i}"] for i in (1, 2, 3)], [f"/rest/basket/{first + i}" for i in range(3)], walk)
        self.assertEqual([routed[f"twin.{i}"] for i in (1, 2, 3)], [f"/rest/basket/{9221 + i}/items" for i in range(3)])
        self.assertFalse(any(matches(self.corr.base, self.events[f"twin.{i}"]) for i in (1, 2, 3)))

    def test_the_application_answered_head_with_the_status_of_get(self):
        answers = self.about["application"]["answers"]
        self.assertEqual([(a["get"]["status"], a["head"]["status"]) for a in answers], [(200, 200), (404, 404), (401, 401)])
        self.assertEqual({a["head"]["bytes"] for a in answers}, {0})
        self.assertEqual([a["head"].get("content_length") for a in answers[:2]], [a["get"]["bytes"] for a in answers[:2]])


if __name__ == "__main__":
    unittest.main()

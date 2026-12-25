"""The recording station's tools: the film definitions, the parts a film travels in, the station's
inbox, and the quality gate a film passes before it is delivered."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import ClassVar
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "tools" / "lab" / "demo"


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"demo_{name}", DEMO / f"{name}.py")
    if spec is None or spec.loader is None:
        raise ImportError(name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


parts = load("parts")
qa = load("qa")
films = load("build_filmscript")
arrive = load("arrive")
brand = load("brand")
desk_edit = load("desk_edit")
sheets = load("review_sheets")
export_window = load("export-window")


class TheCut(unittest.TestCase):
    def test_a_hidden_wait_is_dropped_and_not_shown_faster(self):
        """Ten seconds of the recorder's own reconnecting stood at the head of two scenes."""
        tl = [{"event": "start", "t": 0.0}, {"event": "wait", "step": 0, "t": 1.0, "cut": True}, {"event": "wait", "step": 1, "t": 61.0},
              {"event": "key", "step": 2, "t": 121.0}]
        pieces = desk_edit.stretches(tl, 125.0)
        self.assertEqual([p for p in pieces if p[2] == 0.0], [(1.0, 61.0, 0.0)])
        self.assertFalse([p for p in pieces if p[2] > 1 and p[0] < 61.0], pieces)
        self.assertAlmostEqual(desk_edit.remap(61.0, pieces), 1.0)

    def test_a_caption_is_drawn_smaller_and_never_under_its_chip(self):
        long = "The gap has a first minute and a last one. Inside it, no quiet rule counts as proof."
        size = brand.fit(long, 33, 1200)
        self.assertLess(size, 33)
        self.assertLessEqual(brand.text_px(long, size), 1200)
        self.assertEqual(brand.fit("short", 33, 1200), 33)
        self.assertNotIn("textLength", brand.band("L", long, "BLIND"))

    def test_no_caption_of_a_short_cut_is_gone_before_it_can_be_read(self):
        """The payoff of an executive cut, an alert and one line of text, stood for three seconds."""
        line = "The domain controller still talks. The file server stopped in the middle of a sentence."
        tl = [{"event": "cue", "step": 0, "t": 0.0, "text": line}, {"event": "wait", "step": 1, "t": 0.2},
              {"event": "cue", "step": 2, "t": 9.2, "text": "Next."}, {"event": "wait", "step": 3, "t": 9.4}, {"event": "key", "step": 4, "t": 40.0}]
        with mock.patch.multiple(desk_edit, LONG=3.5, KEEP=1.2, WAIT_FOR=1.5, TYPING=6.0):
            pieces = desk_edit.stretches(tl, 41.0, True, 1.45)
        shown = desk_edit.remap(9.2, pieces)
        self.assertGreaterEqual(shown, desk_edit.reading(line) - 0.2)
        self.assertLessEqual(shown, 9.2, "never slower than it was filmed")
        self.assertLess(desk_edit.remap(41.0, pieces) - shown, 8, "a wait nobody needs stays short")

    def test_a_caption_is_worded_by_the_scene_file_and_placed_by_the_recording(self):
        """A caption was seen to say more than the screen did, on a scene that needed no second take."""
        tl = [{"event": "cue", "step": 0, "t": 1.5, "label": "Health", "text": "now weaker, or blind", "status": "BLIND"}, {"event": "wait", "step": 1, "t": 2.0}]
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(desk_edit.captions("s08", tl, Path(d))[0]["text"], "now weaker, or blind", "no scene file: as recorded")
            scene = Path(d) / "s08.json"
            scene.write_text(json.dumps({"name": "s08", "steps": [{"do": "cue", "label": "Health", "text": "now weaker"}, {"do": "wait", "s": 9}]}), encoding="utf-8")
            cue = desk_edit.captions("s08", tl, Path(d))[0]
            self.assertEqual((cue["t"], cue["text"], cue["status"]), (1.5, "now weaker", None))
            scene.write_text(json.dumps({"name": "s08", "steps": [{"do": "wait", "s": 1}, {"do": "cue", "text": "moved"}]}), encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "record it again"):
                desk_edit.captions("s08", tl, Path(d))

    def test_every_caption_that_stays_has_a_frame_to_look_at(self):
        with tempfile.TemporaryDirectory() as d:
            index = Path(d) / "f.timestamp_index.md"
            index.write_text("# f\n\n| Time | On screen |\n|---|---|\n| 00:00 | clip: signature |\n| 00:12 | card: The seal |\n"
                             "| 00:18 | A: one |\n| 00:18 | B: two **ALERT** |\n| 01:05 | C: three |\n", encoding="utf-8")
            self.assertEqual(sheets.shots(index, 70.0), [(10.4, "clip: signature"), (16.4, "card: The seal"), (63.4, "B: two **ALERT**"), (68.4, "C: three")])


class TheExport(unittest.TestCase):
    def test_a_machine_that_is_not_the_company_s_is_left_out_by_name(self):
        self.assertIn(') NOT host="kali" | fields', export_window.search(["kali"]))
        self.assertNotIn("NOT", export_window.search([]))
        with self.assertRaises(SystemExit):
            export_window.search(['kali" OR index="*'])


class Parts(unittest.TestCase):
    def test_split_and_join_give_back_the_same_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src = t / "film.mp4"
            src.write_bytes(os.urandom((5 << 19) + 123))
            manifest = parts.split([src], 1 << 20, t / "parts")
            self.assertEqual(len(manifest["files"][0]["parts"]), 3)
            self.assertEqual(parts.verify(t / "parts"), [])
            self.assertEqual(parts.join(t / "parts", t / "out"), [])
            self.assertEqual((t / "out" / "film.mp4").read_bytes(), src.read_bytes())

    def test_a_changed_or_missing_part_is_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src = t / "film.mp4"
            src.write_bytes(os.urandom(3 << 20))
            parts.split([src], 1 << 20, t / "parts")
            p1 = t / "parts" / "film.mp4.part001"
            p1.write_bytes(b"x" + p1.read_bytes()[1:])
            (t / "parts" / "film.mp4.part002").unlink()
            problems = parts.verify(t / "parts")
            self.assertTrue(any("part001" in p and "SHA-256" in p for p in problems))
            self.assertTrue(any("part002" in p and "missing" in p for p in problems))
            self.assertNotEqual(parts.join(t / "parts", t / "out"), [])
            self.assertFalse((t / "out" / "film.mp4").exists())

    def test_sizes_read_as_written(self):
        self.assertEqual(parts.size_of("8M"), 8 << 20)
        self.assertEqual(parts.size_of("512K"), 512 << 10)
        self.assertEqual(parts.size_of("1000"), 1000)


class TextOnScreen(unittest.TestCase):
    def blocked(self, text: str, deny: list[str] | None = None) -> list[str]:
        return [f["what"] for f in qa.scan_text(text, "t", deny or []) if f["level"] == "BLOCK"]

    def test_what_must_never_be_on_screen_blocks(self):
        for text in (
            "https://acct.blob.core.windows.net/ops/a.mp4?sv=2022-11-02&se=2026-12-19T20%3A00Z&sp=r&sig=AbCdEf0123456789%2B",
            "token eyJhbGciOiJSUzI1NiIsImtpZCI6Ij.eyJhdWQiOiJodHRwczovL21hbmFnZW1lbnQ",
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
            "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=abcdefghijklmnopqrstuvwxyz0123==",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "AKIAABCDEFGHIJKLMNOP",
            "password=Winter2026!",
            "curl -sk -u admin:Winter2026 https://10.0.0.5:8089",
            "https://admin:Winter2026@10.0.0.5:8089/services",
            "signed in to contoso.onmicrosoft.com",
            "/subscriptions/0f0e0d0c-0b0a-4909-8807-060504030201/resourceGroups/x",
            "reached 20.30.40.50 on 443",
            "mail ops@example.com",
            "\u0631\u0627\u0635\u062f",
        ):
            with self.subTest(text=text):
                self.assertTrue(self.blocked(text), text)

    def test_what_a_lab_film_shows_passes(self):
        for text in (
            "export SPLUNK_PASSWORD=\"$(docker exec rasd-splunk printenv SPLUNK_PASSWORD)\"",
            "curl -sk -u \"admin:$SPLUNK_PASSWORD\" \"$SPLUNK_URL/services/search/jobs/export\"",
            "192.168.56.132 lab-fs01 · 10.0.0.4 · 127.0.0.1 · 100.64.1.2",
            "c.harris@lab.local logged on to FS01",
            "rasd_c94e560c  T1486_file_encryption_burst  20 files in 0.9 s  ─── ▶ ✓",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.blocked(text), [])

    def test_the_deny_list_blocks_its_strings_in_any_case(self):
        self.assertTrue(self.blocked("Signed in as SOMEOWNERNAME", ["someownername"]))

    def test_ocr_asks_for_a_look_where_a_misreading_is_likely(self):
        levels = {f["what"].split(":")[0]: f["level"] for f in qa.scan_text("reached 20.30.40.50", "t", [], ocr=True)}
        self.assertEqual(levels, {"public IP address 20.30.40.50": "REVIEW"})
        sas = qa.scan_text("x?sig=AbCdEf0123456789", "t", [], ocr=True)
        self.assertEqual({f["level"] for f in sas}, {"BLOCK"})


class Captions(unittest.TestCase):
    def test_a_caption_too_long_or_too_brief_blocks(self):
        script = [{"scene": "a", "captions": [
            {"at": 1.0, "until": 9.0, "label": "Detection", "text": "Each stage's alert lands as its search runs"},
            {"at": 10.0, "until": 11.0, "label": "Detection", "text": "Too brief to be read on screen in one second"},
            {"at": 12.0, "until": 40.0, "label": "Detection", "status": "PASS", "text": "W" * (qa.CAPTION_CHARS + 1)},
        ]}]
        found, sizes = qa.check_captions(script)
        whats = [f["where"] + " " + f["what"] for f in found]
        self.assertFalse(any(w.startswith("a@1.0") for w in whats))
        self.assertTrue(any(w.startswith("a@10.0") and "reading it takes" in w for w in whats))
        # measured with the brand's font where Pillow and Inter are installed, by its length where not
        self.assertTrue(any(w.startswith("a@12.0") and ("past 1540" in w or "overflows its strip" in w) for w in whats))
        self.assertGreaterEqual(sizes["caption text"], 12.0)

    def test_without_the_font_a_caption_is_judged_by_its_length(self):
        measured = qa.text_width
        qa.text_width = lambda *a, **k: None
        try:
            long = [{"scene": "a", "captions": [{"at": 0.0, "until": 60.0, "label": "L", "text": "w " * 60}]}]
            short = [{"scene": "a", "captions": [{"at": 0.0, "until": 60.0, "label": "L", "text": "a fine caption"}]}]
            self.assertTrue(any("overflows its strip" in f["what"] for f in qa.check_captions(long)[0]))
            self.assertEqual(qa.check_captions(short)[0], [])
        finally:
            qa.text_width = measured


class Alerts(unittest.TestCase):
    def test_the_alerts_shown_are_the_alerts_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Path(tmp)
            (rec / "r3.transcript.txt").write_text(
                "RASD - T1059.001_powershell_encoded_command FS01 1\nRASD - T1490_shadow_copy_deletion FS01 1\n")
            csv_path = rec / "siem-alerts.csv"
            csv_path.write_text("_time,ss_name,host\n2026-12-19T12:00:00Z,RASD - T1059.001_powershell_encoded_command,FS01\n"
                                "2026-12-19T12:01:00Z,RASD - T1486_file_encryption_burst,FS01\n")
            whats = [f["what"] for f in qa.check_alerts(rec, "r3", csv_path)]
            self.assertIn("T1490_shadow_copy_deletion is shown but the kept SIEM export holds no such alert", whats)
            self.assertIn("T1486_file_encryption_burst is in the kept SIEM export but never shown", whats)
            self.assertFalse(any("T1059.001" in w for w in whats))


class Filmscript(unittest.TestCase):
    def test_captions_follow_the_recording_and_a_missed_one_is_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = Path(tmp)
            (rec / "a.timeline.json").write_text(json.dumps([
                {"event": "start", "t": 0.0},
                {"event": "mark", "mark": "the plan", "t": 1.0},
                {"event": "cmd", "cmd": "rasd campaign show ransomware", "enter": 4.0, "done": 6.0},
                {"event": "end", "t": 20.0}]))
            film = {"film": "x", "order": ["a", "b"], "cards": {"a": [{"card": "act", "no": "I", "title": "t", "seconds": 3}]},
                    "captions": {"a": [["campaign show", {"label": "L", "text": "T"}], ["not recorded", {"label": "L", "text": "T"}]]}}
            script, problems = films.build(film, rec)
            caption = next(s for s in script if s.get("scene") == "a")["captions"][0]
            self.assertEqual((caption["at"], caption["until"]), (4.4, 19.7))
            self.assertIn("a: no recorded step carries 'not recorded': caption not placed", problems)
            self.assertIn("no timeline for b: scene left out", problems)
            self.assertEqual([s.get("card") for s in script if "card" in s], ["title", "act", "closing"])


class FilmDefinitions(unittest.TestCase):
    def test_every_film_resolves_its_scenes_and_its_captions_fit(self):
        defs = sorted((DEMO / "films").glob("*.json"))
        self.assertTrue(defs)
        for path in defs:
            film = films.load_film(path)
            fit = "delivered" not in film      # a delivered film's captions are what was delivered
            folder = DEMO / film.get("scenes_dir", "scenes")
            for scene in film["order"]:
                if scene == "signature":
                    continue
                with self.subTest(film=path.name, scene=scene):
                    steps = json.loads((folder / f"{scene}.json").read_text(encoding="utf-8"))["steps"]
                    said = [f"{s.get('cmd', '')} {s.get('label', '')} {s.get('mark', '')}".lower() for s in steps]
                    for match, cap in film["captions"].get(scene, []):
                        self.assertTrue(any(match.lower() in t for t in said), f"{scene}: no step carries '{match}'")
                        placed = [{"scene": scene, "captions": [{**cap, "at": 0.0, "until": 60.0}]}]
                        if fit:
                            self.assertEqual(qa.check_captions(placed)[0], [], cap["text"])


class Inbox(unittest.TestCase):
    def test_a_windows_zip_unpacks_into_its_folders_and_nothing_escapes(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            good = t / "run.zip"
            with zipfile.ZipFile(good, "w") as z:
                z.writestr("emulation-results.json", json.dumps([{"status": "executed", "host": "FS01", "test": "x",
                                                                   "detections": ["T1490_shadow_copy_deletion"], "marker": "rasd_0"}]))
                z.writestr("stage\\artifact.json", "{}")
            self.assertIsNone(arrive.unpack(good, t / "run"))
            self.assertTrue((t / "run" / "stage" / "artifact.json").exists())
            self.assertIn("rasd_0", arrive.summary(t / "run")[-1])
            for name in ("..\\escape.txt", "/abs.txt", "C:\\Windows\\x.txt"):
                bad = t / "bad.zip"
                with zipfile.ZipFile(bad, "w") as z:
                    z.writestr(name, "x")
                with self.subTest(name=name):
                    self.assertIsNotNone(arrive.unpack(bad, t / "bad"))


class ResultPages(unittest.TestCase):
    """The film's two result pages say what the run's own files hold, and stop when a figure is missing."""

    # test, step, sealed, start, verdict, rules that fired, why others did not, the logs its records were in
    STEPS: ClassVar[list[tuple]] = [
        ("T1087.002-1", "accounts listed", "none", "10:05:00", "as expected", [], [], ["Security", "Sysmon"]),
        ("T1003.001-2", "memory dumped", "T1218.011_rundll32_suspicious_execution", "10:10:00", "not as expected", [],
         ["no record of the step is in the export"], []),
        ("T1490-1", "copies deleted", "T1490_shadow_copy_deletion", "10:40:00", "as expected", ["T1490_shadow_copy_deletion"], [],
         ["PowerShell", "Security"]),
        ("T1685.005-1", "log cleared", "T1685.005_event_log_clearing", "11:20:00", "not as expected", [],
         ["its record was read and the condition did not hold"], ["Security", "Sysmon"]),
    ]

    def lay(self, tmp: Path) -> tuple[Path, Path]:
        case, rec = tmp / "case", tmp / "rec"
        case.mkdir()
        rec.mkdir()
        rows = [{"test": t, "id": i, "host": "FS01", "expect": e, "by": "hand" if t.startswith("T1003") else "atomic"} for t, i, e, *_ in self.STEPS]
        (case / "predictions.yml").write_text(json.dumps({"steps": rows}), encoding="utf-8")
        (case / "verdict.json").write_text(json.dumps({"steps": [
            {"id": i, "start": f"2026-12-24T{at}Z", "verdict": v, "fired": [{"key": k} for k in fired], "logs": logs, "records": 2 * len(logs),
             "missed": [{"rule": e, "why": w} for w in why]} for _t, i, e, at, v, fired, why, logs in self.STEPS]}), encoding="utf-8")
        (case / "health.txt").write_text("2 blind \u00b7 16 degraded \u00b7 5 healthy\n", encoding="utf-8")
        (case / "silence.txt").write_text("32 attested \u00b7 1 break in the record\n", encoding="utf-8")
        said = {"s01-seal": "RASD-Deceive \u00b7 11 decoys \u00b7 7 deception detections\n10 variants: 5 proven, 3 known gaps\n"
                            "next: 1 route(s) can be walked unseen; the plan\n",
                "s09-thread": "7 alerts \u00b7 1 implied step: 1 seen, 0 not seen\n",
                "s11-again": "1 shadows \u00b7 3 known gaps: 3 closed, 0 open\n"}
        for act, text in said.items():
            (rec / f"{act}.transcript.txt").write_text(text, encoding="utf-8")
        lines = {"s06-dark": [{"event": "type", "cut": True, "utc": "2026-12-24T10:19:00Z"},
                              {"event": "type", "utc": "2026-12-24T10:20:00Z"}],
                 "s08-silence": [{"event": "expect", "rows": 1, "utc": "2026-12-24T11:00:00Z"}]}
        for act, rows in lines.items():
            (rec / f"{act}.timeline.json").write_text(json.dumps(rows), encoding="utf-8")
        return case, rec

    def build(self, case: Path, rec: Path, out: Path) -> dict:
        spec = importlib.util.spec_from_file_location("ledger_build", DEMO / "films" / "corvane" / "ledger_build.py")
        if spec is None or spec.loader is None:
            raise ImportError("ledger_build")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.HERE = out
        with mock.patch.object(sys, "argv", ["ledger_build.py", str(case), str(rec)]), contextlib.redirect_stdout(io.StringIO()):
            mod.main()
        return json.loads((out / "ledger.json").read_text(encoding="utf-8"))

    def test_each_row_says_what_fired_and_in_which_log_it_was_read(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            case, rec = self.lay(Path(d))
            page = self.build(case, rec, Path(d))
            self.assertEqual([r["tone"] for r in page["rows"]], ["same", "differs", "same", "differs"])
            self.assertEqual([r["happened"] for r in page["rows"]],
                             ["nothing, as written", "no record of it", "shadow-copy deletion", "quiet: log-clearing command"])
            self.assertEqual([r["read"] for r in page["rows"]],
                             ["Sysmon and Security", "nowhere", "Security, sensor off", "Sysmon and Security"])
            self.assertIn("by hand", page["rows"][1]["name"])
            self.assertEqual(page["verdict"], "2 of 4 came out as sealed.")
            self.assertEqual(page["foot"], [
                "One raised the rules it was written to raise. One was written down as quiet, and stayed quiet.",
                "One ran with the sensor off: Windows' own logs had kept it, and RASD read it there."])

    def test_a_record_that_was_there_is_never_called_missing(self) -> None:
        """The first cut of the film said "no record: the sensor was off" of a step whose two records were in the export."""
        with tempfile.TemporaryDirectory() as d:
            case, rec = self.lay(Path(d))
            doc = json.loads((case / "verdict.json").read_text(encoding="utf-8"))
            doc["steps"][2].update(verdict="not as expected", fired=[], missed=[{"rule": "T1490_shadow_copy_deletion", "why": "its record holds other names"}])
            (case / "verdict.json").write_text(json.dumps(doc), encoding="utf-8")
            row = self.build(case, rec, Path(d))["rows"][2]
            self.assertEqual((row["tone"], row["happened"]), ("differs", "quiet: shadow-copy deletion"))

    def test_a_missing_figure_stops_the_page(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            case, rec = self.lay(Path(d))
            (case / "silence.txt").write_text("nothing\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                self.build(case, rec, Path(d))

    def test_steps_by_hand_are_counted_apart(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / "log.csv").write_text("Execution Time (UTC),Technique,Test Number\n2026-12-24T10:05:00Z,T1087.002,1\n", encoding="utf-8")
            (tmp / "extra").mkdir()
            (tmp / "extra" / "T1003.001-2.at").write_text("2026-12-24T10:10:00Z\n", encoding="utf-8")
            (tmp / "p.yml").write_text(json.dumps({"steps": [
                {"test": t, "id": t, "host": "FS01", "marker": "x", "expect": "none"} for t in ("T1087.002-1", "T1003.001-2")]}), encoding="utf-8")
            done = subprocess.run([sys.executable, str(DEMO / "atomic_run.py"), "--log", str(tmp / "log.csv"), "--predictions", str(tmp / "p.yml"),
                                   "--since", "2026-12-24T10:00:00Z", "--extra", str(tmp / "extra"), "--out", str(tmp / "run.yml")],
                                  capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("2 steps ran: 1 by Atomic Red Team's own log, 1 by hand", done.stdout)


if __name__ == "__main__":
    unittest.main()

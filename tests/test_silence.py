"""Tests for RASD-Silence (tools/silence.py): the proof on small hand-built exports, the shipped model, the sample fleet."""
import contextlib
import copy
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from itertools import pairwise
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import silence as sil  # noqa: E402
import survivability  # noqa: E402

T0 = datetime(2026, 1, 5, 8, 0, 0)
SYSMON, SECURITY, SYSTEM = "Microsoft-Windows-Sysmon/Operational", "Security", "System"
LSASS_READ = {"SourceImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe",
              "TargetImage": "C:\\Windows\\System32\\lsass.exe", "GrantedAccess": "0x1410"}
PROCESS = {"Image": "C:\\Windows\\System32\\svchost.exe", "CommandLine": "C:\\Windows\\System32\\svchost.exe -k netsvcs -p",
           "ParentImage": "C:\\Windows\\System32\\services.exe", "User": "NT AUTHORITY\\SYSTEM", "OriginalFileName": "svchost.exe"}
EVENTLOG, KERNEL, POWER = "EventLog", "Microsoft-Windows-Kernel-General", "Microsoft-Windows-Kernel-Power"
TROUBLE = "Microsoft-Windows-Power-Troubleshooter"
PSEXEC = {"Provider_Name": "Service Control Manager", "ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\PSEXESVC.exe"}
SECURITY_CLEARED, ENCODED, HONEY = ("T1685.005_security_log_cleared", "T1059.001_powershell_encoded_command",
                                    "T1078.002_honey_account_authentication")
SERVICE, SYSTEM_CLEARED, LSASS = ("T1569.002_suspicious_service_installation", "T1685.005_system_log_cleared",
                                  "T1003.001_lsass_memory_access")
RASD = (sys.executable, str(ROOT / "rasd.py"), "silence")
LOG, KRN, PWR, WAKE = ({"Provider_Name": name} for name in (EVENTLOG, KERNEL, POWER, TROUBLE))


def ev(minute: float, channel: str, eid: int, number: int | None = None, host: str = "H1", **fields) -> dict:
    t = T0 + timedelta(minutes=minute)
    out = {"TimeCreated": t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z", "Channel": channel,
           "EventID": eid, "Computer": host, **fields}
    if number is not None:
        out["EventRecordID"] = number
    return out


def steady(channel: str, n: int, *, start: float = 0, step: float = 5, first: int | None = 1000, host: str = "H1",
           eid: int = 7036, **fields) -> list[dict]:
    """n records, one every `step` minutes, numbered one after the other (first=None: no record numbers)."""
    return [ev(start + i * step, channel, eid, None if first is None else first + i, host, **fields) for i in range(n)]


def numbered(events: list[dict], first: int = 1000, by_time: bool = True) -> list[dict]:
    """The events numbered in the order they were written: by time, or as listed."""
    for n, e in enumerate(sorted(events, key=lambda e: e["TimeCreated"]) if by_time else events):
        e["EventRecordID"] = first + n
    return events


def sensors(events: list[dict], assets: dict | None = None) -> dict:
    fleet = sil.Fleet(events, sil.load_model(), assets)
    out = {key: sil.sense(fleet, key[0], key[1], {}) for key in sorted(fleet.streams)}
    sil.settle(fleet, out)
    return out


def pair(res: dict, detection: str, host: str = "H1") -> dict:
    return next(r for r in res["pairs"] if r["detection"] == detection and r["host"] == host)


def span(h) -> tuple[str, float, float]:
    """A stretch as its kind and its two ends, in minutes after T0."""
    return h.kind, round((h.start - T0).total_seconds() / 60, 2), round((h.end - T0).total_seconds() / 60, 2)


class Order(unittest.TestCase):
    def order(self, events: list[dict]) -> tuple:
        fleet = sil.Fleet(events, sil.load_model())
        return next(iter(fleet.ordered.values()))

    def test_consecutive_numbers_give_the_sequence_grade(self):
        recs, mode, note, setbacks = self.order(steady(SYSTEM, 40))
        self.assertEqual((mode, note, len(recs), setbacks), ("sequence", "", 40, set()))

    def test_an_export_that_skips_records_is_judged_by_rhythm_and_says_why(self):
        events = [ev(i * 5, SYSTEM, 7036, 1000 + 3 * i) for i in range(40)]       # a pipeline that ships one event id in three
        _recs, mode, note, _ = self.order(events)
        self.assertEqual(mode, "rhythm")
        self.assertIn("skips records", note)

    def test_records_without_numbers_are_judged_by_rhythm(self):
        _recs, mode, note, _ = self.order(steady(SYSTEM, 40, first=None))
        self.assertEqual((mode, note), ("rhythm", "the export carries no record numbers"))

    def test_the_same_record_exported_twice_counts_once(self):
        events = steady(SYSTEM, 40)
        recs, mode, _note, _ = self.order(events + events[10:15])
        self.assertEqual((mode, len(recs)), ("sequence", 40))

    def test_one_number_on_two_different_records_is_not_trusted(self):
        events = steady(SYSTEM, 40) + [ev(900, SYSTEM, 7036, 1010)]               # number 1010 again, hours later
        _recs, mode, note, _ = self.order(events)
        self.assertEqual(mode, "rhythm")
        self.assertIn("carried by two different records", note)

    def test_a_record_stamped_with_an_old_clock_keeps_its_place(self):
        """Windows stamps the record of a wake with the clock of the moment the host fell asleep."""
        events = steady(SYSTEM, 40)
        events[20]["TimeCreated"] = events[2]["TimeCreated"]                      # written twentieth, stamped an hour and a half back
        recs, mode, _note, setbacks = self.order(events)
        self.assertEqual((mode, setbacks), ("sequence", set()))
        self.assertEqual([r.rid for r in recs], list(range(1000, 1040)))
        self.assertEqual(recs[20].time, recs[19].time, "it was written after the nineteenth, whatever its own clock says")
        self.assertTrue(all(b.time >= a.time for a, b in pairwise(recs)))

    def test_a_clock_that_stays_behind_was_set_back(self):
        events = steady(SYSTEM, 20) + steady(SYSTEM, 20, start=-600, first=1020)   # from the 21st on, ten hours earlier
        _recs, mode, _note, setbacks = self.order(events)
        self.assertEqual((mode, setbacks), ("sequence", {20}))

    def test_other_names_of_the_record_number_are_read(self):
        model = sil.load_model()
        self.assertEqual(sil.record_id({"RecordNumber": "77"}, model.fields), 77)
        self.assertEqual(sil.record_id({"winlog": {"record_id": 78}}, model.fields), 78)
        self.assertIsNone(sil.record_id({"EventRecordID": True}, model.fields))
        self.assertIsNone(sil.record_id({"EventID": 1}, model.fields))


class Rhythm(unittest.TestCase):
    def test_too_few_gaps_say_nothing(self):
        self.assertIsNone(sil.rhythm([timedelta(minutes=5)] * (sil.MIN_GAPS - 1)))

    def test_the_bound_is_three_times_the_rare_gap_and_never_under_the_floor(self):
        self.assertEqual(sil.rhythm([timedelta(seconds=20)] * 200), sil.QUIET_FLOOR)
        self.assertEqual(sil.rhythm([timedelta(minutes=10)] * 200), timedelta(minutes=30))

    def test_one_long_quiet_does_not_hide_itself(self):
        gaps = [timedelta(minutes=10)] * 40 + [timedelta(hours=6)]
        self.assertEqual(sil.rhythm(gaps), timedelta(minutes=30), "the six hours must be judged against the others, not set the bound")

    def test_gaps_a_channel_has_often_set_its_bound(self):
        gaps = [timedelta(minutes=10)] * 60 + [timedelta(hours=6)] * 20      # a channel that sleeps every night
        self.assertEqual(sil.rhythm(gaps), timedelta(hours=18))


class Breaks(unittest.TestCase):
    def test_steady_records_have_no_break(self):
        s = sensors(steady(SYSTEM, 40))[("h1", "system")]
        self.assertEqual((s.mode, len(s.runs), s.holes), ("sequence", 1, []))
        self.assertEqual(s.bound, timedelta(minutes=15))

    def test_a_missing_number_breaks_the_run_and_is_counted(self):
        events = steady(SYSTEM, 30) + steady(SYSTEM, 20, start=150, first=1037)          # 1030 to 1036 are not there
        s = sensors(events)[("h1", "system")]
        self.assertEqual(len(s.runs), 2)
        h = s.holes[0]
        self.assertEqual((h.kind, h.missing, h.severity), ("missing", 7, "high"))
        self.assertIn("7 records missing between #1029 and #1037, and no record says why", h.detail)

    def test_a_record_a_time_filter_left_out_at_the_head_is_not_an_alarm(self):
        """An export cut by time leaves out the record of a wake, which is stamped before the window."""
        events = [ev(0, SYSTEM, 6013, 1000), *steady(SYSTEM, 40, start=0.1, first=1002)]
        h = sensors(events)[("h1", "system")].holes[0]
        self.assertEqual((h.kind, h.missing, h.severity), ("missing", 1, "low"))
        self.assertIn("at the head of the export: a time filter leaves out a record stamped before the window", h.detail)

    def test_a_clear_that_lost_nothing_is_not_a_break(self):
        events = steady(SECURITY, 20, eid=4624) + [ev(96, SECURITY, 1102, 1020)] + steady(SECURITY, 20, start=100, first=1021, eid=4624)
        s = sensors(events)[("h1", "security")]
        self.assertEqual((len(s.runs), s.holes), (1, []), "every record before the clear had left the host: the count is whole")

    def test_a_clear_that_took_records_is_a_break_that_names_it(self):
        events = steady(SECURITY, 30, eid=4624) + [ev(146, SECURITY, 1102, 1035)] + steady(SECURITY, 20, start=150, first=1036, eid=4624)
        h = sensors(events)[("h1", "security")].holes[0]
        self.assertEqual((h.kind, h.missing, h.severity, h.cuts), ("cleared", 5, "high", ["security_cleared"]))
        self.assertIn("5 records gone between #1029 and #1035: the channel was cleared", h.detail)

    def test_without_numbers_a_clear_always_breaks_and_says_what_cannot_be_known(self):
        events = (steady(SECURITY, 20, eid=4624, first=None) + [ev(96, SECURITY, 1102)]
                  + steady(SECURITY, 20, start=100, eid=4624, first=None))
        h = sensors(events)[("h1", "security")].holes[0]
        self.assertEqual((h.kind, h.missing), ("cleared", 0))
        self.assertIn("without record numbers nothing shows what was lost", h.detail)

    def test_a_clear_of_another_channel_is_read_from_the_system_log(self):
        sysmon = steady(SYSMON, 30, eid=3) + steady(SYSMON, 20, start=150, first=1041, eid=3)        # 11 records gone
        system = numbered(steady(SYSTEM, 50, first=None) + [ev(147.5, SYSTEM, 104, Provider_Name="Microsoft-Windows-Eventlog",
                                                               Channel_Cleared=SYSMON)], first=5000)
        got = sensors(sysmon + system)
        h = got[("h1", SYSMON.lower())].holes[0]
        self.assertEqual((h.kind, h.missing, h.cuts), ("cleared", 11, ["channel_cleared"]))
        self.assertEqual(got[("h1", "system")].holes, [], "the System log itself was not emptied")

    def night(self, clean: bool) -> list[dict]:
        """A host that stops for the night: with the records of a shutdown, or with only the records of the start."""
        stop = [ev(172, SYSTEM, 6006, Provider_Name=EVENTLOG), ev(172.1, SYSTEM, 13, Provider_Name=KERNEL)] if clean else []
        boot = [ev(600, SYSTEM, 12, Provider_Name=KERNEL), ev(600.1, SYSTEM, 6009, Provider_Name=EVENTLOG),
                ev(600.2, SYSTEM, 6005, Provider_Name=EVENTLOG)]
        if not clean:
            boot.insert(0, ev(599.9, SYSTEM, 6008, Provider_Name=EVENTLOG))
        return numbered(steady(SYSTEM, 35) + stop + boot + steady(SYSTEM, 35, start=602), by_time=False)

    def test_a_shutdown_and_the_next_start_are_time_off_not_a_break(self):
        s = sensors(self.night(clean=True))[("h1", "system")]
        self.assertEqual([(h.kind, h.severity) for h in s.holes], [("down", "low")])
        self.assertEqual(span(s.holes[0]), ("down", 172, 600.2), "from the Event Log's stop to its start")
        self.assertIn("shut down for 7 h 08 min", s.holes[0].detail)
        res = sil.assess(self.night(clean=True))
        row = pair(res, SERVICE)
        self.assertEqual((row["verdict"], row["grade"], row["coverage"]), ("attested", "sequence", 1.0))
        self.assertAlmostEqual(row["down_seconds"], 7 * 3600 + 8 * 60, delta=60)
        self.assertEqual(res["breaks"], [])
        self.assertEqual([(d["host"], d["what"]) for d in res["down"]], [("H1", "shut down")])

    def test_boot_records_written_out_of_their_own_order_are_one_stretch(self):
        """As Windows writes them: the Event Log service's own records first, the kernel's earlier ones after."""
        restart = [ev(172, SYSTEM, 6006, Provider_Name=EVENTLOG),
                   ev(172.53, SYSTEM, 6009, Provider_Name=EVENTLOG), ev(172.53, SYSTEM, 6005, Provider_Name=EVENTLOG),
                   ev(172.53, SYSTEM, 6013, Provider_Name=EVENTLOG),
                   ev(172.13, SYSTEM, 13, Provider_Name=KERNEL), ev(172.28, SYSTEM, 12, Provider_Name=KERNEL),
                   *[ev(172.28, SYSTEM, n, Provider_Name="Microsoft-Windows-Kernel-Boot") for n in (153, 18, 32, 20, 27, 30)],
                   ev(172.4, SYSTEM, 172, Provider_Name=POWER)]
        s = sensors(numbered(steady(SYSTEM, 35) + restart + steady(SYSTEM, 35, start=174), by_time=False))[("h1", "system")]
        self.assertEqual([(h.kind, round(h.seconds)) for h in s.holes], [("down", 32)], "one restart, however its records are stamped")
        self.assertEqual(len(s.runs), 2)

    def test_a_sleep_is_time_off_though_its_wake_record_carries_the_old_clock(self):
        nap = [ev(172, SYSTEM, 42, Provider_Name=POWER), ev(172.03, SYSTEM, 107, Provider_Name=POWER),      # 107: stamped as it fell asleep
               ev(600, SYSTEM, 1, Provider_Name=KERNEL), ev(600.02, SYSTEM, 131, Provider_Name=POWER),
               ev(600.07, SYSTEM, 1, Provider_Name="Microsoft-Windows-Power-Troubleshooter")]
        events = numbered(steady(SYSTEM, 35) + nap + steady(SYSTEM, 35, start=602), by_time=False)
        s = sensors(events)[("h1", "system")]
        self.assertEqual([(h.kind, h.severity) for h in s.holes], [("down", "low")])
        self.assertIn("asleep for 7 h 07 min", s.holes[0].detail)
        res = sil.assess(events)
        self.assertEqual((pair(res, SERVICE)["coverage"], res["breaks"]), (1.0, []))
        self.assertEqual([d["what"] for d in res["down"]], ["asleep"])

    def test_a_nap_too_short_to_matter_cuts_nothing(self):
        nap = [ev(172, SYSTEM, 42, Provider_Name=POWER), ev(172.03, SYSTEM, 107, Provider_Name=POWER),
               ev(172.3, SYSTEM, 1, Provider_Name=KERNEL), ev(172.33, SYSTEM, 1, Provider_Name="Microsoft-Windows-Power-Troubleshooter")]
        s = sensors(numbered(steady(SYSTEM, 35) + nap + steady(SYSTEM, 35, start=175), by_time=False))[("h1", "system")]
        self.assertEqual((s.holes, len(s.runs)), ([], 1), "a pause of seconds after a sleep record is not a stretch off")

    def test_a_start_with_no_stop_before_it_is_a_break(self):
        s = sensors(self.night(clean=False))[("h1", "system")]
        h = s.holes[0]
        self.assertEqual((h.kind, h.severity, h.opened), ("stopped", "medium", "start"))
        self.assertIn("no record for 7 h 09 min, then the previous shutdown was unexpected and the Event Log service started, "
                      "and no record of a stop before it", h.detail)
        row = pair(sil.assess(self.night(clean=False)), SERVICE)
        self.assertEqual(row["verdict"], "attested")
        self.assertLess(row["coverage"], 0.5)

    def test_a_stretch_off_that_another_host_contradicts_is_a_grave_break(self):
        dc = [ev(m, SECURITY, 4624, 9000 + i, host="DC", TargetUserName="amal", LogonType="3", WorkstationName="H1")
              for i, m in enumerate((250, 320, 400, 480))]
        for clean in (True, False):
            h = sensors(self.night(clean=clean) + copy.deepcopy(dc))[("h1", "system")].holes[0]
            self.assertEqual((h.kind, h.severity), ("stopped", "high"), "the records say off, a domain controller says otherwise")
            self.assertIn("DC recorded 4 events naming it meanwhile", h.life)

    def test_with_whole_numbers_a_long_quiet_is_not_a_break(self):
        """An idle host writes nothing for hours. Nothing was taken out, and no record says the sensor stopped."""
        events = steady(SECURITY, 40, eid=4624) + steady(SECURITY, 40, start=600, first=1040, eid=4624)
        s = sensors(events)[("h1", "security")]
        self.assertEqual((s.mode, s.holes, len(s.runs)), ("sequence", [], 1))

    def test_with_whole_numbers_a_channel_quiet_while_the_host_writes_elsewhere_is_a_break(self):
        """A sensor's driver unloaded: the service keeps running, writes no stop, and the numbers stay whole."""
        sysmon = steady(SYSMON, 40, step=1, eid=1, **PROCESS) + steady(SYSMON, 40, start=100, step=1, first=1040, eid=1, **PROCESS)
        security = steady(SECURITY, 140, step=1, first=5000, eid=4624)
        s = sensors(sysmon + security)[("h1", SYSMON.lower())]
        self.assertEqual(s.mode, "sequence")
        self.assertEqual([(h.kind, h.severity) for h in s.holes], [("quiet", "high")])
        self.assertIn("no record for 61 min", s.holes[0].detail)
        self.assertIn("while the host wrote 60 records on its other channels", s.holes[0].detail)
        idle = steady(SECURITY, 40, step=1, first=5000, eid=4624) + steady(SECURITY, 40, start=100, step=1, first=5040, eid=4624)
        self.assertEqual(sensors(sysmon + idle)[("h1", SYSMON.lower())].holes, [], "the whole host was quiet: an idle host")

    def test_a_sensor_that_fell_quiet_before_a_shutdown_is_not_credited_up_to_it(self):
        """Seen in the lab: Sysmon's driver was unloaded, the host kept writing its other logs for half an hour and
        was then restarted. The numbers stayed whole and the shutdown is on record, so the stretch was read as time
        off from the shutdown on, and the half hour before it as recorded."""
        sysmon = steady(SYSMON, 40, step=1, eid=1, **PROCESS) + steady(SYSMON, 40, start=100, step=1, first=1040, eid=1, **PROCESS)
        security = steady(SECURITY, 70, step=1, first=5000, eid=4624) + steady(SECURITY, 68, start=72, step=1, first=5070, eid=4624)
        restart = numbered([ev(70, SYSTEM, 6006, Provider_Name=EVENTLOG), ev(70.1, SYSTEM, 13, Provider_Name=KERNEL),
                            ev(71, SYSTEM, 12, Provider_Name=KERNEL), ev(71.1, SYSTEM, 6009, Provider_Name=EVENTLOG),
                            ev(71.2, SYSTEM, 6005, Provider_Name=EVENTLOG)], first=9000)
        holes = sensors(sysmon + security + restart)[("h1", SYSMON.lower())].holes
        self.assertEqual(len(holes), 1)
        kind, start, end = span(holes[0])
        self.assertEqual((start, end, holes[0].severity), (39, 100, "high"), kind)
        self.assertIn("no record for 61 min", holes[0].detail)
        idle = steady(SECURITY, 40, step=1, first=5000, eid=4624) + steady(SECURITY, 68, start=72, step=1, first=5040, eid=4624)
        quiet_host = sensors(sysmon + idle + restart)[("h1", SYSMON.lower())].holes
        self.assertEqual([span(h)[1] for h in quiet_host], [70], "the whole host was quiet before it went down: time off from the shutdown")

    def test_an_hour_without_a_sensor_is_not_lost_inside_a_channel_that_was_empty_all_day(self):
        """Seen in the lab: Application carried one record all day, and its long quiet swallowed Sysmon's 55 minutes
        into one row from the morning to the afternoon."""
        sysmon = steady(SYSMON, 40, step=1, eid=1, **PROCESS) + steady(SYSMON, 80, start=100, step=1, first=1040, eid=1, **PROCESS)
        security = steady(SECURITY, 180, step=1, first=5000, eid=4624)
        rows = sil.assess(sysmon + security + [ev(170, "Application", 901, 77)])["breaks"]
        self.assertEqual(sorted((b["channels"], int(b["seconds"])) for b in rows),
                         [(["Application"], 10200), ([SYSMON], 3660)])

    def shutdown_tail(self, late: int) -> list[dict]:
        """A host off from 02:50 to 10:00. At the start the Event Log writes its own records, then `late` records of
        the shutdown with the time of the shutdown, then goes on."""
        boot = [ev(600, SYSTEM, 6009, **LOG), ev(600, SYSTEM, 6005, **LOG), ev(600, SYSTEM, 6013, **LOG)]
        tail = [ev(170 + k / 100, SYSTEM, 7036) for k in range(late)]
        return numbered(steady(SYSTEM, 34) + boot + tail + [ev(599.9, SYSTEM, 12, **KRN)] + steady(SYSTEM, 30, start=601), by_time=False)

    def test_the_end_of_a_shutdown_written_at_the_next_start_is_not_a_clock_set_back(self):
        """Seen in the lab at every start: eight System records numbered after the start's own and stamped two days
        back. Read by their numbers they looked like a log replaced or a clock set back."""
        holes = sensors(self.shutdown_tail(8))[("h1", "system")].holes
        self.assertNotIn("restarted", [h.kind for h in holes], [h.detail for h in holes])

    def test_old_times_that_go_on_past_a_shutdowns_tail_are_still_a_set_back(self):
        holes = sensors(self.shutdown_tail(60))[("h1", "system")].holes
        self.assertIn("restarted", [h.kind for h in holes])

    def test_a_registry_record_of_sysmon_is_not_a_start_of_the_host(self):
        """Sysmon's event 12 is a registry record. Only the System log's 12 says the host started."""
        events = numbered(steady(SYSMON, 34, eid=1, **PROCESS) + [ev(600, SYSMON, 12)] + [ev(20 + k / 100, SYSMON, 1, **PROCESS) for k in range(8)]
                          + steady(SYSMON, 30, start=601, eid=1, **PROCESS), by_time=False)
        self.assertIn("restarted", [h.kind for h in sensors(events)[("h1", SYSMON.lower())].holes])

    def test_old_times_with_no_start_before_them_are_still_a_set_back(self):
        events = numbered(steady(SYSTEM, 34) + [ev(20 + k / 100, SYSTEM, 7036) for k in range(8)] + steady(SYSTEM, 30, start=172), by_time=False)
        self.assertIn("restarted", [h.kind for h in sensors(events)[("h1", "system")].holes])

    def test_quiet_within_the_channels_own_rhythm_is_not_a_break(self):
        events = steady(SYSTEM, 20, first=None) + steady(SYSTEM, 20, start=107, first=None)          # one gap of 12 minutes
        self.assertEqual(sensors(events)[("h1", "system")].holes, [])

    def test_without_numbers_quiet_beyond_the_rhythm_is_a_break_and_graver_when_someone_saw_the_host(self):
        events = steady(SECURITY, 20, eid=4624, first=None) + steady(SECURITY, 20, start=300, first=None, eid=4624)
        h = sensors(events)[("h1", "security")].holes[0]
        self.assertEqual((h.kind, h.missing, h.severity, h.life), ("quiet", 0, "medium", ""))
        self.assertIn("no record for 3 h 25 min, against gaps of at most 15 min", h.detail)
        dc = [ev(m, SECURITY, 4769, 9000 + i, host="DC", ServiceName="svc_sql", IpAddress="::ffff:10.0.0.7", Status="0x0",
                 TicketEncryptionType="0x12") for i, m in enumerate((150, 200, 250))]
        h = sensors(events + dc, assets={"10.0.0.7": {"ip": "10.0.0.7", "host": "H1.corp.lab", "role": "workstation"}})[
            ("h1", "security")].holes[0]
        self.assertEqual(h.severity, "high")
        self.assertEqual(h.life, "DC recorded 3 events naming it meanwhile")

    def test_a_logon_that_names_its_client_twice_is_one_sighting(self):
        events = steady(SECURITY, 20, eid=4624, first=None) + steady(SECURITY, 20, start=300, first=None, eid=4624)
        dc = [ev(200, SECURITY, 4624, 9000, host="DC", WorkstationName="H1", IpAddress="10.0.0.7", LogonType="3")]
        h = sensors(events + dc, assets={"10.0.0.7": {"ip": "10.0.0.7", "host": "H1", "role": "workstation"}})[("h1", "security")].holes[0]
        self.assertEqual(h.life, "DC recorded 1 event naming it meanwhile")

    def test_a_sensor_stopped_while_the_host_kept_writing_elsewhere(self):
        sysmon = (steady(SYSMON, 34, eid=3) + [ev(167, SYSMON, 4, 1034, State="Stopped"), ev(300, SYSMON, 4, 1035, State="Started")]
                  + steady(SYSMON, 34, start=301, first=1036, eid=3))
        got = sensors(sysmon + steady(SYSTEM, 95, first=5000))
        h = got[("h1", SYSMON.lower())].holes[0]
        self.assertEqual((h.kind, h.severity, h.cuts), ("stopped", "high", ["sysmon_state_stopped", "sysmon_state_started"]))
        self.assertIn("the Sysmon service stopped; no record for 2 h 13 min, then the Sysmon service started", h.detail)
        self.assertRegex(h.life, r"the host wrote \d+ records to System meanwhile")
        self.assertEqual(got[("h1", "system")].holes, [])

    def test_channels_that_went_quiet_together_do_not_vouch_for_each_other(self):
        events = (steady(SYSMON, 34, eid=3, first=None) + steady(SYSMON, 34, start=400, first=None, eid=3)
                  + steady(SYSTEM, 34, first=None, start=3) + steady(SYSTEM, 34, start=395, first=None))
        got = sensors(events)
        self.assertEqual([(h.kind, h.life) for s in got.values() for h in s.holes], [("quiet", ""), ("quiet", "")])

    def test_a_channel_that_does_not_come_back_is_a_break_to_the_end_of_the_window(self):
        events = steady(SYSMON, 34, eid=3) + steady(SYSTEM, 120, first=5000)              # System goes on for ten hours
        s = sensors(events)[("h1", SYSMON.lower())]
        h = s.holes[-1]
        self.assertEqual((h.kind, h.edge), ("quiet", "trail"))
        self.assertIn("no record after", h.detail)
        self.assertRegex(h.life, r"the host wrote \d+ records to System meanwhile")

    def test_a_clock_set_back_is_a_break(self):
        events = steady(SYSTEM, 30) + steady(SYSTEM, 30, start=-600, first=1030)
        h = sensors(events)[("h1", "system")].holes[0]
        self.assertEqual((h.kind, h.severity), ("restarted", "high"))
        self.assertIn("the record order and the clock disagree between #1029 and #1030", h.detail)

    def test_a_log_whose_numbers_start_again_is_a_break(self):
        """A log file deleted and recreated numbers its records from the start."""
        events = steady(SYSTEM, 40) + steady(SYSTEM, 40, start=200, first=1000)
        s = sensors(events)[("h1", "system")]
        self.assertEqual(s.mode, "rhythm")
        self.assertIn("carried by two different records", s.note)
        h = s.holes[0]
        self.assertEqual((h.kind, h.severity, len(s.holes)), ("restarted", "high", 1))
        self.assertIn("the record order and the clock disagree between #1039 and #1000", h.detail)

    def test_a_logger_restarted_within_seconds_is_one_short_stretch(self):
        """The stop is answered by the start five seconds later: the quiet minutes after it are not part of it."""
        events = numbered(steady(SYSTEM, 35) + [ev(172, SYSTEM, 6006, Provider_Name=EVENTLOG), ev(172.08, SYSTEM, 6005, Provider_Name=EVENTLOG)]
                          + steady(SYSTEM, 35, start=176), by_time=False)
        s = sensors(events)[("h1", "system")]
        self.assertEqual([(h.kind, h.severity, round(h.seconds)) for h in s.holes], [("stopped", "medium", 5)])
        self.assertIn("the Event Log service stopped; no record for 5 s, then the Event Log service started", s.holes[0].detail)

    def test_a_restart_quicker_than_half_a_minute_is_time_off_at_its_widest_wait(self):
        """As a fast host wrote it: nine records after the stop, 27 s of nothing, the Event Log's own start, and only
        then the kernel's records of the shutdown and of the start, each with its own earlier clock."""
        restart = [ev(172, SYSTEM, 6006, Provider_Name=EVENTLOG), *[ev(172, SYSTEM, 7036) for _ in range(9)],
                   ev(172.45, SYSTEM, 6009, Provider_Name=EVENTLOG), ev(172.45, SYSTEM, 6005, Provider_Name=EVENTLOG),
                   ev(172.45, SYSTEM, 6013, Provider_Name=EVENTLOG), ev(172.03, SYSTEM, 109, Provider_Name=POWER),
                   ev(172.08, SYSTEM, 13, Provider_Name=KERNEL), ev(172.22, SYSTEM, 12, Provider_Name=KERNEL),
                   *[ev(172.22, SYSTEM, n, Provider_Name="Microsoft-Windows-Kernel-Boot") for n in (153, 18, 32, 20, 27, 30)]]
        events = numbered(steady(SYSTEM, 35) + restart + steady(SYSTEM, 35, start=174), by_time=False)
        s = sensors(events)[("h1", "system")]
        self.assertEqual([(h.kind, round(h.seconds)) for h in s.holes], [("down", 27)], "not a break of no length at the stop record")
        res = sil.assess(events)
        self.assertEqual((res["breaks"], [(d["what"], round(d["seconds"])) for d in res["down"]]), ([], [("shut down", 27)]))
        self.assertEqual(pair(res, SERVICE)["coverage"], 1.0)

    def test_a_restart_half_a_minute_after_an_unclean_start_is_time_off_beside_the_break(self):
        """As a host wrote it: power lost, the start that says so, and twenty seconds later an ordinary restart. The
        first is a break and the second is time off: the one does not swallow the other."""
        again = [ev(600, SYSTEM, 12, **KRN), ev(600.25, SYSTEM, 6008, **LOG), ev(600.25, SYSTEM, 6009, **LOG), ev(600.25, SYSTEM, 6005, **LOG),
                 ev(600.03, SYSTEM, 41, **PWR), *[ev(600.3, SYSTEM, 7036) for _ in range(5)],
                 ev(600.6, SYSTEM, 6006, **LOG), *[ev(600.6, SYSTEM, 7036) for _ in range(3)],
                 ev(601.07, SYSTEM, 6009, **LOG), ev(601.07, SYSTEM, 6005, **LOG), ev(600.68, SYSTEM, 13, **KRN), ev(600.82, SYSTEM, 12, **KRN)]
        s = sensors(numbered(steady(SYSTEM, 35) + again + steady(SYSTEM, 35, start=603), by_time=False))[("h1", "system")]
        self.assertEqual([(*span(h), h.severity) for h in s.holes], [("stopped", 170, 600.25, "medium"), ("down", 600.6, 601.07, "low")])
        self.assertIn("no record for 7 h 10 min, then the system restarted without shutting down cleanly", s.holes[0].detail)
        self.assertIn("and no record of a stop before it", s.holes[0].detail)

    def test_the_event_log_starts_a_while_after_the_kernel_and_only_a_while(self):
        """The kernel stamps its start, and the Event Log service writes its first record later in the boot. Fifty
        seconds between the two is a boot. Three minutes of a running host with no record is not, in whatever order
        the records were written and whether or not the export numbers them."""
        def night(after: float, kernel_first: bool = False, numbers: bool = True) -> list[dict]:
            stop, log = [ev(172, SYSTEM, 6006, **LOG)], [ev(600 + after, SYSTEM, 6009, **LOG), ev(600 + after, SYSTEM, 6005, **LOG)]
            kernel = [ev(172.1, SYSTEM, 13, **KRN), ev(600, SYSTEM, 12, **KRN)]
            events = steady(SYSTEM, 35, first=None) + stop + (kernel + log if kernel_first else log + kernel) + steady(SYSTEM, 35, start=605, first=None)
            return numbered(events, by_time=False) if numbers else events
        for how in ({}, {"kernel_first": True}, {"kernel_first": True, "numbers": False}):
            slow = sensors(night(0.83, **how))[("h1", "system")].holes
            self.assertEqual([(*span(h), h.severity) for h in slow], [("down", 172, 600.83, "low")], how)
            self.assertIn("shut down for 7 h 08 min", slow[0].detail)
            late = sensors(night(3, **how))[("h1", "system")].holes
            self.assertEqual([(*span(h), h.severity) for h in late], [("stopped", 172, 603, "medium")], how)
            self.assertRegex(late[0].detail, r"^the Event Log service stopped; no record for 7 h \d\d min, then the Event Log service started$")

    def test_a_start_before_and_a_shutdown_after_are_not_the_stretchs_own(self):
        """The log service stopped for five seconds, a minute after the host started and a minute or so before it shut
        down for the night. Each of those records is within reach of one end of the stretch, and neither explains it:
        the five seconds are a break and the night is time off, however close the two are."""
        for shutdown in (173.5, 173):
            events = numbered(steady(SYSTEM, 35) + [ev(171, SYSTEM, 12, **KRN), ev(172, SYSTEM, 6006, **LOG), ev(172.08, SYSTEM, 6005, **LOG),
                                                    ev(shutdown, SYSTEM, 13, **KRN), ev(600, SYSTEM, 12, **KRN), ev(600.2, SYSTEM, 6005, **LOG)]
                              + steady(SYSTEM, 35, start=602), by_time=False)
            s = sensors(events)[("h1", "system")]
            self.assertEqual([(*span(h), h.severity) for h in s.holes], [("stopped", 172, 172.08, "medium"), ("down", shutdown, 600.2, "low")])

    def test_a_stop_hours_of_records_before_the_next_start_is_not_that_starts(self):
        """The Security log was full at 09:37 and went on. The host restarted three hours later: two things, not one."""
        sec = numbered(steady(SECURITY, 20, eid=4624, first=None) + [ev(97, SECURITY, 1104)] + steady(SECURITY, 40, start=100, eid=4624, first=None)
                       + [ev(297, SECURITY, 1100)] + steady(SECURITY, 20, start=298, eid=4624, first=None), first=3000)
        system = numbered(steady(SYSTEM, 60, first=None) + [ev(297, SYSTEM, 6006, Provider_Name=EVENTLOG), ev(297.1, SYSTEM, 13, Provider_Name=KERNEL),
                                                            ev(297.6, SYSTEM, 12, Provider_Name=KERNEL), ev(297.7, SYSTEM, 6005, Provider_Name=EVENTLOG)]
                          + steady(SYSTEM, 20, start=298, first=None), first=5000)
        got = sensors(sec + system)
        self.assertEqual([(h.kind, h.cuts, round(h.seconds)) for h in got[("h1", "security")].holes],
                         [("stopped", ["security_log_full"], 180), ("down", ["security_logging_stopped", "event_log_stopped", "event_log_started"], 42)])
        self.assertEqual([(h.kind, round(h.seconds)) for h in got[("h1", "system")].holes], [("down", 42)])

    def test_the_stop_of_every_channel_is_one_break(self):
        events = self.night(clean=False) + steady(SECURITY, 35, eid=4624, first=3000) + steady(SECURITY, 35, start=602, first=3035, eid=4624)
        res = sil.assess(events)
        self.assertEqual(len(res["breaks"]), 1)
        self.assertEqual(sorted(res["breaks"][0]["channels"]), ["Security", "System"])
        self.assertIn("no record of a stop before it", res["breaks"][0]["detail"])


class Verdicts(unittest.TestCase):
    def test_quiet_between_proofs_is_attested_and_says_how_it_knows(self):
        res = sil.assess(steady(SYSTEM, 40))
        row = pair(res, SERVICE)
        self.assertEqual((row["verdict"], row["grade"], row["coverage"], row["sensors"]), ("attested", "sequence", 1.0, ["System"]))
        self.assertEqual(pair(res, SYSTEM_CLEARED)["verdict"], "attested")
        self.assertIn("nothing confirms its fields survive this pipeline", row["caveats"][0])
        self.assertEqual(pair(sil.assess(steady(SYSTEM, 40, first=None)), SERVICE)["grade"], "rhythm")

    def test_an_alert_is_fired_whatever_the_records_around_it(self):
        events = numbered(steady(SYSTEM, 40) + [ev(51, SYSTEM, 7045, None, Provider_Name="Service Control Manager",
                                                   ServiceName="PSEXESVC", ImagePath="%SystemRoot%\\PSEXESVC.exe")])
        res = sil.assess(events)
        row = pair(res, SERVICE)
        self.assertEqual((row["verdict"], row["alerts"]), ("fired", 1))
        self.assertEqual(res["counts"]["fired"], 1)

    def test_an_alert_on_a_canary_s_own_record_is_not_a_break_of_the_quiet(self):
        canary = ev(51, SYSTEM, 7045, None, Provider_Name="Service Control Manager", ServiceName="rasd-canary-0123456789ab",
                    ImagePath="%SystemRoot%\\PSEXESVC.exe")
        res = sil.assess(numbered(steady(SYSTEM, 40) + [canary]))
        row = pair(res, SERVICE)
        self.assertEqual((row["verdict"], row["alerts"], row["canary_alerts"]), ("attested", 0, 1))
        self.assertTrue(row["first_canary_alert"])
        self.assertEqual((res["counts"]["fired"], res["counts"]["canary_alerts"]), (0, 1))
        self.assertEqual([a.get("canary") for a in res["alerts"]], ["0123456789ab"], "the alert is still listed, marked as the canary's")
        self.assertIn("1 alert on a canary's own records, counted apart", sil.summary_line(res))
        self.assertNotIn("canary_alerts", pair(res, SYSTEM_CLEARED))

    def test_a_pair_with_a_canary_s_alert_and_another_is_judged_on_the_other(self):
        canary = ev(51, SYSTEM, 7045, None, Provider_Name="Service Control Manager", ServiceName="rasd-canary-0123456789ab",
                    ImagePath="%SystemRoot%\\PSEXESVC.exe")
        real = ev(53, SYSTEM, 7045, None, **PSEXEC)
        res = sil.assess(numbered(steady(SYSTEM, 40) + [canary, real]))
        row = pair(res, SERVICE)
        self.assertEqual((row["verdict"], row["alerts"], row["canary_alerts"]), ("fired", 1, 1))
        self.assertEqual(res["counts"]["fired"], 1)
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            sil.print_report(res)
        self.assertRegex(text.getvalue(), r"FIRED\s+\S+\s+H1\s+1 alert")
        self.assertRegex(text.getvalue(), r"CANARY\s+\S+\s+H1\s+1 alert.*the pair is fired")

    def test_a_rule_that_needs_a_setting_is_unattested_until_a_record_of_its_kind_shows_it_on(self):
        quiet = steady(SYSMON, 40, eid=1, **PROCESS)
        row = pair(sil.assess(quiet), LSASS)
        self.assertEqual((row["verdict"], row["reason"]), ("unattested", "no_proof"))
        self.assertIn("no Sysmon 10 (ProcessAccess) is in it: nothing shows the sensor was set to write one", row["why"])
        shown = numbered(quiet + [ev(52, SYSMON, 10, None, **LSASS_READ)])
        row = pair(sil.assess(shown), LSASS)
        self.assertEqual((row["verdict"], row["coverage"]), ("attested", 1.0), "one record of the kind proves the whole run")

    def test_a_canary_seen_written_on_the_host_stands_for_a_kind_the_export_holds_none_of(self):
        quiet = steady(SYSMON, 40, eid=1, **PROCESS)
        run_key = "T1547.001_registry_run_key_persistence"
        self.assertEqual(pair(sil.assess(quiet), run_key)["reason"], "no_proof")
        proof = {"run": "p2", "host": "lab-h1", "seen_host": "H1", "state": "alive", "logsource": "registry_set", "event_id": None}
        row = pair(sil.assess(quiet, proofs=[proof]), run_key)
        self.assertEqual((row["verdict"], row["grade"], row["coverage"]), ("attested", "sequence", 1.0))
        self.assertEqual(row["proved"], {"run": "p2", "kinds": []})
        self.assertIn("was shown by a canary on this host (run p2), not by this export", row["caveats"][-1])
        self.assertEqual(pair(sil.assess(quiet, proofs=[proof]), LSASS)["reason"], "no_proof", "a proof speaks for its own log source")
        self.assertEqual(pair(sil.assess(quiet, proofs=[{**proof, "seen_host": "H2"}]), run_key)["reason"], "no_proof",
                         "and for the host that wrote it")

    def test_a_canary_proves_one_event_id_and_leaves_the_others_the_rule_reads_unproven(self):
        quiet = steady(SYSTEM, 40)
        proof = {"run": "p2", "host": "h1", "seen_host": "H1", "state": "alive", "logsource": "windows/system", "event_id": "104"}
        res = sil.assess(quiet, proofs=[proof])
        self.assertNotIn("proved", pair(res, SERVICE), "the System channel proves itself: nothing was borrowed")
        security = steady(SECURITY, 40, eid=4624)
        row = pair(sil.assess(security, proofs=[{**proof, "logsource": "windows/security", "event_id": "4663"}]), HONEY)
        self.assertNotIn("proved", row, "4663 is not an event the honey account rule reads")

    def test_a_canary_older_than_a_change_of_settings_does_not_stand_for_the_stretch_after_it(self):
        events = numbered(steady(SYSMON, 20, eid=1, **PROCESS) + [ev(97, SYSMON, 16, None, Configuration="new.xml")]
                          + steady(SYSMON, 20, start=100, eid=1, **PROCESS))
        run_key = "T1547.001_registry_run_key_persistence"
        before = (T0 - timedelta(days=1) - datetime(1970, 1, 1)).total_seconds()
        after = (T0 + timedelta(minutes=98) - datetime(1970, 1, 1)).total_seconds()
        proof = {"run": "p2", "host": "h1", "seen_host": "H1", "state": "alive", "logsource": "registry_set", "event_id": None}
        row = pair(sil.assess(events, proofs=[{**proof, "at": before}]), run_key)
        self.assertEqual(row["verdict"], "attested")
        self.assertAlmostEqual(row["coverage"], 97 / 195, places=2)
        self.assertEqual([h["kind"] for h in row["holes"]], ["unproven"])
        self.assertAlmostEqual(pair(sil.assess(events, proofs=[{**proof, "at": after}]), run_key)["coverage"], 98 / 195, places=2,
                               msg="a canary made after the change shows the new settings, and only those")
        self.assertAlmostEqual(pair(sil.assess(events, proofs=[proof]), run_key)["coverage"], 97 / 195, places=2,
                               msg="a proof without a time is not carried across a change")

    def test_a_change_of_settings_asks_for_a_new_proof(self):
        events = numbered(steady(SYSMON, 20, eid=3) + [ev(52, SYSMON, 10, None, **LSASS_READ),
                                                        ev(97, SYSMON, 16, None, Configuration="new.xml")]
                          + steady(SYSMON, 20, start=100, eid=3))
        row = pair(sil.assess(events), LSASS)
        self.assertEqual(row["verdict"], "attested")
        self.assertAlmostEqual(row["coverage"], 97 / 195, places=2)
        self.assertEqual([h["kind"] for h in row["holes"]], ["unproven"])
        self.assertIn("nothing shows the sensor was set to write one", row["holes"][0]["detail"])

    def test_a_field_the_rule_reads_and_the_events_lack_is_blind(self):
        bare = {k: v for k, v in PROCESS.items() if k != "CommandLine"}
        row = pair(sil.assess(steady(SYSMON, 40, eid=1, **bare)), "T1059.001_powershell_encoded_command")
        self.assertEqual((row["verdict"], row["reason"]), ("unattested", "blind"))
        self.assertIn("CommandLine", row["why"])

    def test_a_host_without_the_channel_is_unattested_and_told_what_to_forward(self):
        res = sil.assess(steady(SECURITY, 40, eid=4624))
        row = pair(res, SERVICE)
        self.assertEqual((row["verdict"], row["reason"]), ("unattested", "no_record"))
        self.assertIn("no record of the System channel", row["why"])
        self.assertEqual(res["detections"][SERVICE]["enable"], "Forward the System channel")

    def test_a_rule_an_observer_records_counts_only_the_observers(self):
        res = sil.assess(steady(SYSTEM, 40))
        rows = [r for r in res["pairs"] if r["detection"] == "T1558.003_kerberoasting_rc4_tgs"]
        self.assertEqual([(r["host"], r["reason"]) for r in rows], [(None, "no_observer")])
        dc = steady(SECURITY, 40, host="DC", eid=4769, ServiceName="svc_sql", TicketEncryptionType="0x12", Status="0x0",
                    IpAddress="::ffff:10.0.0.7")
        rows = [r for r in sil.assess(steady(SYSTEM, 40) + dc)["pairs"] if r["detection"] == "T1558.003_kerberoasting_rc4_tgs"]
        self.assertEqual([(r["host"], r["verdict"]) for r in rows], [("DC", "attested")])

    def test_the_window_the_host_and_the_detections_can_be_narrowed(self):
        events = steady(SYSTEM, 30) + steady(SYSTEM, 20, start=150, first=1037) + steady(SYSTEM, 50, host="H2", first=7000)
        res = sil.assess(events, start=T0, end=T0 + timedelta(minutes=120), filter_="T1569", only_host="h1")
        self.assertEqual([r["detection"] for r in res["pairs"]], [SERVICE])
        self.assertEqual((res["hosts"], res["breaks"]), (["H1"], []), "the missing numbers lie after the window")
        self.assertEqual(pair(res, SERVICE)["coverage"], 1.0)
        whole = sil.assess(events, filter_="T1569")
        self.assertEqual({r["host"] for r in whole["pairs"]}, {"H1", "H2"})
        self.assertEqual([b["kind"] for b in whole["breaks"]], ["missing"])
        with self.assertRaises(sil.SilenceError):
            sil.assess(events, only_host="nobody")
        with self.assertRaises(sil.SilenceError):
            sil.assess(events, start=T0 + timedelta(hours=2), end=T0)
        with self.assertRaises(sil.SilenceError):
            sil.assess([{"EventID": 1}])
        with self.assertRaises(sil.SilenceError) as one:
            sil.assess([ev(0, SYSTEM, 7036, 1)])
        self.assertIn("a stretch needs two records at different times", str(one.exception))

    def test_a_window_the_records_do_not_reach_is_not_attested(self):
        before = sil.assess(steady(SYSTEM, 60), start=T0 - timedelta(hours=20), end=T0 - timedelta(hours=8), filter_="T1569")
        row = pair(before, SERVICE)
        self.assertEqual((row["verdict"], row["attested_seconds"]), ("unattested", 0.0))
        self.assertEqual([(b["detail"], b["seconds"]) for b in before["breaks"]], [("no record of the channel inside the window", 12 * 3600.0)])
        wider = sil.assess(steady(SYSTEM, 60), start=T0 - timedelta(hours=8), end=T0 + timedelta(hours=16), filter_="T1569")
        row = pair(wider, SERVICE)
        self.assertEqual(row["verdict"], "attested")
        self.assertAlmostEqual(row["coverage"], (59 * 5) / (24 * 60), places=3)
        self.assertEqual(sorted(b["edge"] for b in wider["breaks"]), ["lead", "trail"])

    def test_a_record_without_a_time_is_counted_and_left_out(self):
        res = sil.assess([*steady(SYSTEM, 40), {"Channel": SYSTEM, "EventID": 7036, "Computer": "H1"}])
        self.assertEqual((res["records"], res["undated"]), (41, 1))

    def test_what_the_quiet_covers_is_read_from_the_behaviour_spec(self):
        res = sil.assess(steady(SYSTEM, 40))
        spec = res["detections"]["T1059.001_powershell_encoded_command"]["behaviour"]
        self.assertTrue(spec["spec"])
        self.assertGreater(spec["fires"], 0)
        self.assertIn("Quoted parts inside an argument", spec["gaps"])
        self.assertIn("slip past", sil.scope_text(spec))
        bare = res["detections"]["T1053.003_crontab_noninteractive_install"]["behaviour"]
        self.assertFalse(bare["spec"])
        self.assertIn("no behaviour spec", sil.scope_text(bare))
        service = res["detections"][SERVICE]["behaviour"]
        self.assertTrue(service["spec"])
        self.assertIn("A program copied into System32 and installed under a name of the caller's", service["gaps"])
        self.assertEqual(sil.scope_text({"spec": True, "fires": 1, "gaps": ["x"], "exclusions": 0}),
                         "1 variant proven on every event · 1 documented variant slips past")


class Soundness(unittest.TestCase):
    """Each case is an export an independent review built to make the tool say more than the records show."""

    def night(self, quick_reboot_first: bool = False) -> list[dict]:
        """An unclean stop from 10:50 to 18:00: only the records of the start, with the 6008 that says so."""
        boot = [ev(599.9, SYSTEM, 6008, Provider_Name=EVENTLOG), ev(600, SYSTEM, 12, Provider_Name=KERNEL),
                ev(600.1, SYSTEM, 6009, Provider_Name=EVENTLOG), ev(600.2, SYSTEM, 6005, Provider_Name=EVENTLOG)]
        reboot = [ev(166.0, SYSTEM, 13, Provider_Name=KERNEL), ev(166.6, SYSTEM, 12, Provider_Name=KERNEL),
                  ev(166.7, SYSTEM, 6005, Provider_Name=EVENTLOG), ev(170, SYSTEM, 7036)] if quick_reboot_first else []
        return numbered(steady(SYSTEM, 34 if quick_reboot_first else 35) + reboot + boot + steady(SYSTEM, 35, start=602), by_time=False)

    def test_a_rule_that_fired_on_a_record_with_an_old_clock_is_fired(self):
        """The alert sits where its record was written. Stamped a day early, it is still a record of this window."""
        events = steady(SYSTEM, 40)
        events.insert(20, ev(-1440, SYSTEM, 7045, None, **PSEXEC))
        res = sil.assess(numbered(events, by_time=False))
        self.assertEqual((pair(res, SERVICE)["verdict"], res["counts"]["fired"]), ("fired", 1))
        self.assertEqual(res["alerts"][0]["stamped"], "2026-01-04 08:00:00")
        self.assertGreaterEqual(res["alerts"][0]["time"], res["window"]["start"])

    def test_a_clock_set_back_for_good_hides_neither_the_alert_nor_the_break(self):
        events = steady(SYSTEM, 30) + steady(SYSTEM, 30, start=-600, first=1030)
        events[45].update(EventID=7045, **PSEXEC)
        res = sil.assess(events)
        self.assertEqual(pair(res, SERVICE)["verdict"], "fired")
        self.assertEqual([(b["severity"], b["kind"]) for b in res["breaks"]], [("high", "restarted")], "a break of no length is a break")

    def test_records_missing_between_the_last_two_records_are_a_break(self):
        res = sil.assess(steady(SYSTEM, 40) + [ev(195, SYSTEM, 7036, 1540)])
        self.assertEqual([(b["severity"], b["kind"], b["missing"]) for b in res["breaks"]], [("high", "missing", 500)])

    def test_a_shutdown_already_answered_does_not_turn_a_later_stop_into_time_off(self):
        """A reboot completed four minutes before an unclean stop: its shutdown record is not that stop's."""
        res = sil.assess(self.night(quick_reboot_first=True))
        row = pair(res, SERVICE)
        self.assertLess(row["coverage"], 0.5)
        self.assertEqual([(b["severity"], b["kind"]) for b in res["breaks"]], [("medium", "stopped")])
        self.assertEqual([(d["what"], round(d["seconds"])) for d in res["down"]], [("shut down", 42)], "the reboot itself is time off")

    def test_naps_around_a_stopped_sensor_do_not_make_it_a_sleep(self):
        sysmon = (steady(SYSMON, 34, eid=10, **LSASS_READ) + [ev(167, SYSMON, 4, 1034, State="Stopped"), ev(300, SYSMON, 4, 1035, State="Started")]
                  + steady(SYSMON, 34, start=301, first=1036, eid=10, **LSASS_READ))
        naps = [x for m in (165.0, 230.0, 300.5) for x in (ev(m, SYSTEM, 42, Provider_Name=POWER), ev(m + 0.67, SYSTEM, 1, Provider_Name=TROUBLE))]
        res = sil.assess(sysmon + numbered(steady(SYSTEM, 95, first=None) + naps, first=5000))
        self.assertAlmostEqual(pair(res, LSASS)["coverage"], 0.71, places=2)
        self.assertEqual([(b["severity"], b["kind"]) for b in res["breaks"]], [("high", "stopped")])
        self.assertRegex(res["breaks"][0]["life"], r"the host wrote \d+ records to System meanwhile", "a nap of 40 s does not silence a witness")
        self.assertEqual([(d["what"], round(d["seconds"])) for d in res["down"]], [("asleep", 40)] * 3)

    def test_a_sighting_minutes_after_a_shutdown_record_is_not_scaled_away(self):
        clean = Breaks().night(clean=True)
        dc = [ev(200, SECURITY, 4624, 9000, host="DC", TargetUserName="amal", LogonType="3", WorkstationName="H1")]
        h = sensors(clean + dc)[("h1", "system")].holes[0]
        self.assertEqual((h.kind, h.severity, h.life), ("stopped", "high", "DC recorded 1 event naming it meanwhile"))

    def test_a_short_stream_with_a_hole_in_its_numbers_is_judged_by_its_numbers(self):
        res = sil.assess(steady(SYSTEM, 5) + steady(SYSTEM, 4, start=320, first=1500))
        row = pair(res, SERVICE)
        self.assertEqual((row["grade"], [(b["severity"], b["kind"], b["missing"]) for b in res["breaks"]]),
                         ("sequence", [("high", "missing", 495)]))
        self.assertLess(row["coverage"], 0.2)
        sparse = sil.assess([ev(i * 5, SYSTEM, 7036, 1000 + 7 * i) for i in range(9)])           # every step skips: by design
        self.assertEqual((pair(sparse, SERVICE)["grade"], sparse["breaks"]), ("rhythm", []))

    def test_a_channel_too_short_to_have_a_rhythm_is_held_to_the_floor(self):
        res = sil.assess([ev(0, SYSTEM, 7036), ev(43200, SYSTEM, 7036)])                         # two records, thirty days apart
        row = pair(res, SERVICE)
        self.assertEqual((row["verdict"], row["reason"]), ("unattested", "no_stretch"))
        self.assertEqual([(b["severity"], b["kind"]) for b in res["breaks"]], [("medium", "quiet")])
        res = sil.assess(steady(SYSTEM, 16, first=None, step=10) + steady(SYSTEM, 15, first=None, step=10, start=510))
        self.assertEqual([b["kind"] for b in res["breaks"]], ["quiet"], "thirty gaps, one of six hours: it does not set its own bound")
        self.assertLess(pair(res, SERVICE)["coverage"], 0.5)

    def test_a_wake_before_the_sleep_of_the_same_pause_is_not_its_end(self):
        system = numbered([ev(0, SYSTEM, 7036), ev(60.08, SYSTEM, 1, Provider_Name=TROUBLE), ev(61, SYSTEM, 42, Provider_Name=POWER),
                           ev(240.08, SYSTEM, 1, Provider_Name=TROUBLE)] + steady(SYSTEM, 5, start=241, first=None), first=5000)
        sysmon = [ev(60.03, SYSMON, 1, 700, **PROCESS), ev(240.03, SYSMON, 1, 701, **PROCESS), ev(250, SYSMON, 1, 702, **PROCESS)]
        res = sil.assess(system + sysmon)
        self.assertEqual([(d["what"], sil.human(d["seconds"])) for d in res["down"]], [("asleep", "2 h 59 min")])

    def test_a_start_record_of_another_channel_is_tied_to_the_pause_not_to_its_own_clock(self):
        """Security's boot records are stamped twelve seconds before System's 6008: the pause is still Security's too."""
        def unclean(burst: list[float]) -> list[dict]:
            return self.night() + numbered(steady(SECURITY, 35, eid=4624) + [ev(m, SECURITY, 4826 if i == 0 else 4624) for i, m in enumerate(burst)]
                                           + steady(SECURITY, 35, start=602, eid=4624), first=3000, by_time=False)
        for burst in ([600.3 + 0.05 * i for i in range(15)], [599.7 + 0.05 * i for i in range(15)]):
            res = sil.assess(unclean(burst))
            self.assertAlmostEqual(pair(res, SECURITY_CLEARED)["coverage"], 0.44, places=2)
            self.assertAlmostEqual(pair(res, SERVICE)["coverage"], 0.44, places=2)

    def test_a_stop_record_is_read_whatever_the_export_calls_its_fields(self):
        sec = numbered(steady(SECURITY, 40, eid=4624, first=None) + [ev(196, SECURITY, 1100)] + steady(SECURITY, 40, start=380, eid=4624, first=None))
        variants = {"as written": sec,
                    "channel": [{("channel" if k == "Channel" else k): v for k, v in x.items()} for x in sec],
                    "EventCode": [{("EventCode" if k == "EventID" else k): v for k, v in x.items()} for x in sec],
                    "a number with a point": [dict(x, EventID=float(x["EventID"])) for x in sec]}
        for name, events in variants.items():
            res = sil.assess(events)
            self.assertEqual((pair(res, SECURITY_CLEARED)["coverage"], [b["kind"] for b in res["breaks"]]), (0.68, ["stopped"]), name)

    def test_a_clear_that_does_not_name_its_channel_speaks_of_every_channel_but_security(self):
        sysmon = steady(SYSMON, 30, eid=3, first=None) + steady(SYSMON, 30, start=150, eid=3, first=None)
        got = sensors(sysmon + steady(SYSTEM, 60, first=None) + steady(SECURITY, 60, first=None, eid=4624)
                      + [ev(147.5, SYSTEM, 104, Provider_Name="Microsoft-Windows-Eventlog")])
        self.assertEqual({key[1]: [h.kind for h in sensor.holes] for key, sensor in got.items()},
                         {SYSMON.lower(): ["cleared"], "system": ["cleared"], "security": []})

    def test_a_record_the_rule_cannot_read_is_blind_whatever_proves_the_sensor(self):
        events = numbered(steady(SYSTEM, 40) + [ev(m, SYSTEM, 7045, None, Provider_Name="Service Control Manager") for m in (12, 52, 92)])
        row = pair(sil.assess(events), SERVICE)
        self.assertEqual((row["verdict"], row["reason"]), ("unattested", "blind"))

    def test_another_channel_with_records_of_the_log_source_is_not_a_second_witness(self):
        """Three native 4688 in Security do not attest what five hundred missing Sysmon records leave open."""
        sysmon = steady(SYSMON, 26, eid=1, **PROCESS) + steady(SYSMON, 14, start=320, first=1526, eid=1, **PROCESS)
        sec = steady(SECURITY, 78, eid=4624, first=3000)
        for i in (5, 40, 70):
            sec[i].update(EventID=4688, NewProcessName="C:\\Windows\\System32\\svchost.exe")
        alone, both = pair(sil.assess(copy.deepcopy(sysmon)), ENCODED), pair(sil.assess(sysmon + sec), ENCODED)
        self.assertEqual((both["coverage"], both["sensors"]), (alone["coverage"], [SYSMON]))
        self.assertLess(both["coverage"], 0.5)

    def test_one_event_id_does_not_prove_the_others_the_rule_reads(self):
        """A domain controller that shows only logons does not show that failures and Kerberos requests are audited."""
        only = sil.assess(steady(SECURITY, 40, host="DC", eid=4624, TargetUserName="amal", LogonType="3"))
        row = pair(only, HONEY, "DC")
        self.assertEqual((row["verdict"], row["reason"]), ("unattested", "no_stretch"))
        self.assertIn("no record of event 4625, 4768, 4771 and 4776 in this stretch", row["why"])
        every = [ev(i * 5, SECURITY, eid, 1000 + i, host="DC", TargetUserName="amal") for i, eid in enumerate([4624, 4625, 4768, 4771, 4776] * 8)]
        self.assertEqual(pair(sil.assess(every), HONEY, "DC")["verdict"], "attested")
        mixed = every + steady(SECURITY, 40, host="WS1", eid=4624, first=7000, TargetUserName="amal")
        self.assertEqual([r["host"] for r in sil.assess(mixed)["pairs"] if r["detection"] == HONEY], ["DC"],
                         "a workstation's own logons do not make it an observer of the domain's authentication")

    def test_a_host_where_the_rule_fired_has_its_verdict_even_without_a_channel_name(self):
        proc = [{k: v for k, v in x.items() if k != "Channel"} for x in steady(SYSMON, 40, eid=1, **PROCESS)]
        proc[20].update(Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", OriginalFileName="PowerShell.EXE",
                        CommandLine="powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA")
        res = sil.assess(proc)
        self.assertEqual([(r["host"], r["verdict"]) for r in res["pairs"] if r["detection"] == ENCODED], [("H1", "fired")])
        quiet = sil.assess([{k: v for k, v in x.items() if k != "Channel"} for x in steady(SYSMON, 40, eid=1, **PROCESS)])
        self.assertEqual(pair(quiet, ENCODED)["verdict"], "attested", "the channel is read from the log source when the export drops it")

    def test_one_record_stamped_years_ahead_does_not_stretch_the_window(self):
        events = steady(SYSTEM, 40) + steady(SYSTEM, 40, host="H2", first=7000)
        events[20]["TimeCreated"] = "2036-01-05T09:40:00.000Z"
        res = sil.assess(events)
        self.assertEqual(res["window"]["end"], "2026-01-05 11:15:00")
        self.assertEqual((pair(res, SERVICE)["coverage"], pair(res, SERVICE, "H2")["coverage"]), (1.0, 1.0))

    def test_a_host_whose_records_begin_with_a_start_was_not_shown_to_be_off_before_it(self):
        h2 = numbered([ev(600, SYSTEM, 12, host="H2", Provider_Name=KERNEL), ev(600.2, SYSTEM, 6005, host="H2", Provider_Name=EVENTLOG)]
                      + steady(SYSTEM, 40, start=601, host="H2", first=None), first=7000, by_time=False)
        res = sil.assess(steady(SYSTEM, 200) + h2)
        self.assertEqual(res["down"], [], "no shutdown record, so no time off")
        lead = next(b for b in res["breaks"] if b["edge"] == "lead")
        self.assertEqual((lead["severity"], lead["kind"]), ("low", "stopped"))
        self.assertIn("the Event Log service started at 01-05 18:00: nothing before it is in this export", lead["detail"])
        self.assertLess(pair(res, SERVICE, "H2")["coverage"], 0.25)

    def test_a_host_that_leaves_its_domain_out_of_some_records_is_one_host(self):
        events = steady(SYSTEM, 20, host="WS9.corp.lab") + steady(SYSTEM, 3, start=100, first=1020, host="WS9") \
            + steady(SYSTEM, 20, start=115, first=1023, host="WS9.corp.lab")
        res = sil.assess(events)
        self.assertEqual((res["hosts"], res["breaks"], pair(res, SERVICE, "WS9.corp.lab")["coverage"]), (["WS9.corp.lab"], [], 1.0))
        two = sil.assess(events + steady(SYSTEM, 20, host="WS9.other.lab", first=9000))
        self.assertEqual(len(two["hosts"]), 3, "with two hosts it could be, the short name stays its own")

    # A second review, of the rule for time off and of where a stop and a start are placed. The host's own records say
    # when it was off; a stop and the start that answers it leave everything between them without proof.

    def hand_stop(self, after: float) -> list[dict]:
        """A restart of 27 s, `after` minutes of records, then the Event Log service stopped with no shutdown: nothing
        for eight hours, until the next restart."""
        return numbered(steady(SYSTEM, 35, first=None)
                        + [ev(172, SYSTEM, 6006, **LOG), ev(172.45, SYSTEM, 6009, **LOG), ev(172.45, SYSTEM, 6005, **LOG),
                           ev(172.08, SYSTEM, 13, **KRN), ev(172.22, SYSTEM, 12, **KRN), ev(172.6, SYSTEM, 7036), ev(172.9, SYSTEM, 7036),
                           ev(172.45 + after, SYSTEM, 6006, **LOG), ev(660.45, SYSTEM, 6009, **LOG), ev(660.45, SYSTEM, 6005, **LOG),
                           ev(660.08, SYSTEM, 13, **KRN), ev(660.22, SYSTEM, 12, **KRN)]
                        + steady(SYSTEM, 35, start=662, first=None), first=5000, by_time=False)

    def test_a_log_service_stopped_by_hand_is_not_hidden_between_two_restarts(self):
        """The first shutdown record and the last start record are eight hours apart, and the kernel was up between
        them. Forty seconds after the first restart or ninety, the eight hours are a break."""
        for after in (0.65, 1.5):
            res = sil.assess(self.hand_stop(after))
            self.assertEqual([(b["severity"], b["kind"], round(b["seconds"] / 3600)) for b in res["breaks"]], [("medium", "stopped", 8)], after)
            self.assertEqual([(d["what"], round(d["seconds"])) for d in res["down"]], [("shut down", 27)], after)
            self.assertLess(pair(res, SERVICE)["coverage"], 0.45)

    def test_two_restarts_do_not_make_the_hours_between_them_a_shutdown(self):
        """Security writes nothing from 10:50 to 18:02. System shows the host restarted at 10:52 and at 17:59 and wrote
        in between, on a fast host and on one whose log service trails its kernel by a minute."""
        for a13, a12, b13, b12 in ((172.08, 172.33, 599.5, 599.77), (172.9, 173.2, 597.1, 598.5)):
            system = numbered(steady(SYSTEM, 35, first=None)
                              + [ev(172, SYSTEM, 6006, **LOG), ev(a13, SYSTEM, 13, **KRN), ev(a12, SYSTEM, 12, **KRN), ev(a12 + 0.12, SYSTEM, 6005, **LOG)]
                              + steady(SYSTEM, 7, start=175, first=None) + steady(SYSTEM, 6, start=565, first=None)
                              + [ev(b13 - 0.1, SYSTEM, 6006, **LOG), ev(b13, SYSTEM, 13, **KRN), ev(b12, SYSTEM, 12, **KRN), ev(599.9, SYSTEM, 6005, **LOG)]
                              + steady(SYSTEM, 35, start=602, first=None), first=5000)
            events = system + steady(SECURITY, 35, eid=4624, first=3000) + steady(SECURITY, 35, start=602, first=3035, eid=4624)
            self.assertEqual([(*span(h), h.severity) for h in sensors(events)[("h1", "security")].holes], [("stopped", 172, 599.9, "medium")])
            self.assertLess(pair(sil.assess(events), SECURITY_CLEARED)["coverage"], 0.5)

    def test_two_naps_do_not_make_the_hours_between_them_a_sleep(self):
        """Sysmon says it stopped at 10:47 and started at 13:00. The host slept twelve seconds after the one and before
        the other, and System is quiet in between: nothing says the host slept for those two hours."""
        sysmon = (steady(SYSMON, 34, eid=10, **LSASS_READ) + [ev(167, SYSMON, 4, 1034, State="Stopped"), ev(300, SYSMON, 4, 1035, State="Started")]
                  + steady(SYSMON, 34, start=301, first=1036, eid=10, **LSASS_READ))
        naps = [ev(167.1, SYSTEM, 42, **PWR), ev(167.3, SYSTEM, 1, **WAKE), ev(299.6, SYSTEM, 42, **PWR), ev(299.8, SYSTEM, 1, **WAKE)]
        res = sil.assess(sysmon + numbered(steady(SYSTEM, 36, first=None) + steady(SYSTEM, 35, start=290, first=None) + naps, first=5000))
        self.assertEqual(([(b["severity"], b["kind"]) for b in res["breaks"]], res["down"]), ([("medium", "stopped")], []))
        self.assertAlmostEqual(pair(res, LSASS)["coverage"], 0.71, places=2)

    def test_a_sensor_stopped_seconds_after_a_night_off_is_not_part_of_the_night(self):
        """The host is off for the night. Sysmon starts with it, is stopped thirty seconds later and stays stopped for
        eight hours while System goes on writing: the night is time off and the eight hours are a grave break."""
        system = numbered(steady(SYSTEM, 35, first=None)
                          + [ev(172, SYSTEM, 6006, **LOG), ev(172.1, SYSTEM, 13, **KRN), ev(600, SYSTEM, 12, **KRN), ev(600.1, SYSTEM, 6009, **LOG),
                             ev(600.2, SYSTEM, 6005, **LOG)]
                          + steady(SYSTEM, 95, start=602, first=None)
                          + [ev(1080, SYSTEM, 6006, **LOG), ev(1080.08, SYSTEM, 13, **KRN), ev(1080.3, SYSTEM, 12, **KRN), ev(1080.5, SYSTEM, 6005, **LOG)]
                          + steady(SYSTEM, 35, start=1082, first=None), first=5000, by_time=False)
        for back in (1080.6, 1081.0):
            sysmon = numbered(steady(SYSMON, 35, eid=10, first=None, **LSASS_READ)
                              + [ev(600.3, SYSMON, 4, State="Started"), ev(600.4, SYSMON, 10, **LSASS_READ), ev(600.6, SYSMON, 10, **LSASS_READ),
                                 ev(600.8, SYSMON, 4, State="Stopped"), ev(back, SYSMON, 4, State="Started")]
                              + steady(SYSMON, 35, start=1082, eid=10, first=None, **LSASS_READ), first=1000, by_time=False)
            holes = sensors(copy.deepcopy(system) + sysmon)[("h1", SYSMON.lower())].holes
            self.assertEqual([(*span(h), h.severity) for h in holes], [("down", 172, 600.3, "low"), ("stopped", 600.8, back, "high")])

    def test_a_host_that_came_back_and_wrote_nothing_was_not_off(self):
        """Two restarts seven hours apart and no record between them: by the kernel's own records the host was up."""
        events = numbered(steady(SYSTEM, 35) + [ev(172, SYSTEM, 6006, **LOG), ev(600, SYSTEM, 6009, **LOG), ev(600, SYSTEM, 6005, **LOG),
                                                ev(172.08, SYSTEM, 13, **KRN), ev(172.33, SYSTEM, 12, **KRN),
                                                ev(599.5, SYSTEM, 13, **KRN), ev(599.77, SYSTEM, 12, **KRN)]
                          + steady(SYSTEM, 35, start=602), by_time=False)
        res = sil.assess(events)
        self.assertEqual(([(b["severity"], b["kind"]) for b in res["breaks"]], res["down"]), ([("medium", "stopped")], []))

    def test_a_clean_restart_does_not_explain_the_unclean_stop_after_it(self):
        events = numbered(steady(SYSTEM, 35) + [ev(172, SYSTEM, 6006, **LOG), ev(172.45, SYSTEM, 6009, **LOG), ev(172.45, SYSTEM, 6005, **LOG),
                                                ev(172.08, SYSTEM, 13, **KRN), ev(172.22, SYSTEM, 12, **KRN),
                                                ev(172.7, SYSTEM, 7036), ev(173.0, SYSTEM, 7036), ev(173.2, SYSTEM, 7036),
                                                ev(600, SYSTEM, 6008, **LOG), ev(600, SYSTEM, 6009, **LOG), ev(600, SYSTEM, 6005, **LOG),
                                                ev(599.8, SYSTEM, 41, **PWR), ev(599.77, SYSTEM, 12, **KRN)]
                          + steady(SYSTEM, 35, start=602), by_time=False)
        holes = sensors(events)[("h1", "system")].holes
        self.assertEqual([(*span(h), h.severity) for h in holes], [("down", 172, 172.45, "low"), ("stopped", 173.2, 600, "medium")])
        self.assertIn("and no record of a stop before it", holes[1].detail)

    def test_a_host_that_restarted_and_left_no_later_record_did_not_shut_down_for_good(self):
        """H1 restarts at 10:52 and System shows it back. Security's last record is the stop: the twelve hours after it,
        while another host goes on, are not the shutdown of those 27 seconds."""
        system = numbered(steady(SYSTEM, 35, first=None)
                          + [ev(172, SYSTEM, 6006, **LOG), ev(172.08, SYSTEM, 13, **KRN), ev(172.33, SYSTEM, 12, **KRN), ev(172.45, SYSTEM, 6005, **LOG),
                             ev(172.5, SYSTEM, 7036), ev(172.6, SYSTEM, 7036)], first=5000, by_time=False)
        events = system + steady(SECURITY, 35, eid=4624, first=3000) + [ev(172, SECURITY, 1100, 3035)] + steady(SYSTEM, 180, host="H2", first=9000)
        h = sensors(events)[("h1", "security")].holes[-1]
        self.assertEqual((*span(h), h.severity, h.edge), ("stopped", 172, 895, "medium", "trail"))
        shut = [x for x in events if not (x["Computer"] == "H1" and x["EventID"] in (12, 6005, 7036) and x["TimeCreated"] > "2026-01-05T10:52:10")]
        self.assertEqual(sensors(shut)[("h1", "security")].holes[-1].kind, "down", "with no start after it, the shutdown does end the export")

    def test_a_record_between_a_stop_and_its_start_does_not_show_the_sensor_back(self):
        """Sysmon says it stopped at 10:47 and started at 13:00, and one record of it is stamped in between."""
        for after, bare in ((4, "2 h 09 min"), (6, "2 h 07 min")):
            sysmon = (steady(SYSMON, 34, eid=10, **LSASS_READ)
                      + [ev(167, SYSMON, 4, 1034, State="Stopped"), ev(167 + after, SYSMON, 10, 1035, **LSASS_READ), ev(300, SYSMON, 4, 1036, State="Started")]
                      + steady(SYSMON, 34, start=301, first=1037, eid=10, **LSASS_READ))
            h = sensors(sysmon)[("h1", SYSMON.lower())].holes
            self.assertEqual([span(x) for x in h], [("stopped", 167, 300)])
            self.assertIn(f"the Sysmon service stopped; no record for {bare}, then the Sysmon service started", h[0].detail)

    def test_a_log_service_down_minutes_before_the_kernel_is_not_a_shutdown(self):
        """6006 at 10:52:00, one record at 10:56:54, the kernel's shutdown at 10:58:30: six and a half minutes of a
        running host with its log service stopped."""
        events = numbered(steady(SYSTEM, 35) + [ev(172, SYSTEM, 6006, **LOG), ev(176.9, SYSTEM, 7036), ev(600, SYSTEM, 6009, **LOG),
                                                ev(600, SYSTEM, 6005, **LOG), ev(178.5, SYSTEM, 13, **KRN), ev(599.8, SYSTEM, 12, **KRN)]
                          + steady(SYSTEM, 35, start=602), by_time=False)
        res = sil.assess(events)
        self.assertEqual(([(b["severity"], b["kind"], b["start"][11:]) for b in res["breaks"]], res["down"]), ([("medium", "stopped", "10:52:00")], []))

    def test_the_fast_restart_is_time_off_however_it_was_exported(self):
        """The restart a fast host wrote, without record numbers, and with the kernel's records written first."""
        fast = [ev(172, SYSTEM, 6006, **LOG), *[ev(172, SYSTEM, 7036) for _ in range(9)],
                ev(172.45, SYSTEM, 6009, **LOG), ev(172.45, SYSTEM, 6005, **LOG), ev(172.45, SYSTEM, 6013, **LOG), ev(172.03, SYSTEM, 109, **PWR),
                ev(172.08, SYSTEM, 13, **KRN), ev(172.22, SYSTEM, 12, **KRN),
                *[ev(172.22, SYSTEM, n, Provider_Name="Microsoft-Windows-Kernel-Boot") for n in (153, 18, 32, 20, 27, 30)]]
        bare = steady(SYSTEM, 35, first=None) + copy.deepcopy(fast) + steady(SYSTEM, 35, start=174, first=None)
        by_clock = numbered(steady(SYSTEM, 35) + sorted(copy.deepcopy(fast), key=lambda e: e["TimeCreated"]) + steady(SYSTEM, 35, start=174), by_time=False)
        for name, events in (("no record numbers", bare), ("the kernel's records first", by_clock)):
            self.assertEqual([span(h) for h in sensors(events)[("h1", "system")].holes], [("down", 172, 172.45)], name)

    def test_a_log_that_was_full_and_went_quiet_while_the_host_wrote_on_is_one_break_up_to_the_restart(self):
        """Security is full at 09:37, writes two more records and then nothing until a clean restart at 12:00, while
        System writes every five minutes. The restart's shutdown record does not vouch for those hours: a channel
        quiet beyond its rhythm on a host that is awake is a break whether or not a shutdown follows it."""
        events = (numbered(steady(SECURITY, 20, eid=4624, first=None) + [ev(97, SECURITY, 1104), ev(97.1, SECURITY, 1105), ev(98, SECURITY, 4624)]
                           + steady(SECURITY, 35, start=241, eid=4624, first=None), first=3000, by_time=False)
                  + numbered(steady(SYSTEM, 48, first=None)
                             + [ev(240, SYSTEM, 6006, **LOG), ev(240.08, SYSTEM, 13, **KRN), ev(240.3, SYSTEM, 12, **KRN), ev(240.5, SYSTEM, 6005, **LOG)]
                             + steady(SYSTEM, 35, start=241, first=None), first=5000, by_time=False))
        self.assertEqual([span(h) for h in sensors(events)[("h1", "security")].holes], [("stopped", 97, 240.5)])
        alone = [e for e in events if e["Channel"] != SYSTEM or e["EventID"] != 7036]       # the host wrote nothing else: idle
        self.assertEqual([span(h) for h in sensors(alone)[("h1", "security")].holes], [("stopped", 97, 98), ("down", 240, 240.5)])

    def test_a_log_that_was_full_is_not_answered_by_a_service_that_starts(self):
        """Security is full at 10:52, the host restarts two minutes later, and Security has no record until 19:00
        while System writes all day. The Event Log's start does not say the Security log had room again."""
        events = (numbered(steady(SECURITY, 35, eid=4624, first=None) + [ev(172, SECURITY, 1104)] + steady(SECURITY, 35, start=660, eid=4624, first=None),
                           first=3000, by_time=False)
                  + numbered(steady(SYSTEM, 35, first=None)
                             + [ev(173.6, SYSTEM, 6006, **LOG), ev(173.67, SYSTEM, 13, **KRN), ev(174.0, SYSTEM, 12, **KRN), ev(174.2, SYSTEM, 6005, **LOG)]
                             + steady(SYSTEM, 130, start=175, first=None), first=5000, by_time=False))
        holes = sensors(events)[("h1", "security")].holes
        self.assertEqual([(*span(h), h.severity) for h in holes], [("stopped", 172, 660, "high")])
        self.assertIn("the Security log was full and the Event Log service stopped; no record for 8 h 08 min", holes[0].detail)

    def test_a_record_after_a_writer_stopped_does_not_show_it_back(self):
        """Security alone: the logging service shut down at 10:52:00, one record 25 s later, nothing until 18:02."""
        events = numbered(steady(SECURITY, 35, eid=4624, first=None) + [ev(172, SECURITY, 1100), ev(172.42, SECURITY, 4624)]
                          + steady(SECURITY, 35, start=602, eid=4624, first=None), first=3000, by_time=False)
        self.assertEqual([(*span(h), h.severity) for h in sensors(events)[("h1", "security")].holes], [("stopped", 172, 602, "medium")])

    def test_a_sleep_right_after_a_start_and_a_restart_right_after_a_wake_are_each_time_off(self):
        """Two things the host's records account for, under a minute apart: neither is a break because of the other."""
        boot_then_sleep = numbered(
            steady(SYSTEM, 35) + [ev(172, SYSTEM, 6006, **LOG), ev(600, SYSTEM, 6009, **LOG), ev(600, SYSTEM, 6005, **LOG),
                                  ev(172.08, SYSTEM, 13, **KRN), ev(599.77, SYSTEM, 12, **KRN), *[ev(600 + 0.17 * i, SYSTEM, 7036) for i in range(1, 5)],
                                  ev(600.83, SYSTEM, 42, **PWR), ev(600.86, SYSTEM, 107, **PWR), ev(840, SYSTEM, 1, **KRN), ev(840.07, SYSTEM, 1, **WAKE)]
            + steady(SYSTEM, 35, start=842), by_time=False)
        wake_then_restart = numbered(
            steady(SYSTEM, 35) + [ev(172, SYSTEM, 42, **PWR), ev(172.03, SYSTEM, 107, **PWR), ev(600, SYSTEM, 1, **KRN), ev(600.07, SYSTEM, 1, **WAKE),
                                  *[ev(600.07 + 0.12 * i, SYSTEM, 7036) for i in range(1, 5)],
                                  ev(600.67, SYSTEM, 6006, **LOG), ev(601.12, SYSTEM, 6009, **LOG), ev(601.12, SYSTEM, 6005, **LOG),
                                  ev(600.75, SYSTEM, 13, **KRN), ev(600.89, SYSTEM, 12, **KRN)]
            + steady(SYSTEM, 35, start=603), by_time=False)
        for name, events, want in (("a sleep after a start", boot_then_sleep, ["shut down", "asleep"]),
                                   ("a restart after a wake", wake_then_restart, ["asleep", "shut down"])):
            res = sil.assess(events)
            self.assertEqual((res["breaks"], [d["what"] for d in res["down"]], pair(res, SERVICE)["coverage"]), ([], want, 1.0), name)

    def unclean_night(self, security: list[float], system_start: float) -> list[dict]:
        """An unclean stop from 10:50 to 18:00. Security writes at the minutes given, System's start records at theirs."""
        boot = [ev(system_start, SYSTEM, 6008, **LOG), ev(system_start, SYSTEM, 6009, **LOG), ev(system_start, SYSTEM, 6005, **LOG),
                ev(599.9, SYSTEM, 12, **KRN)]
        return (numbered(steady(SYSTEM, 35, first=None) + boot + steady(SYSTEM, 35, start=602, first=None), first=5000, by_time=False)
                + numbered(steady(SECURITY, 35, eid=4624, first=None) + [ev(m, SECURITY, 4624) for m in security], first=3000, by_time=False))

    def test_an_unclean_start_is_tied_to_the_pause_it_ended_not_to_a_lull_after_it(self):
        """Security's first records after the night are at 18:00:00; System's 6008 is stamped 70 s later. With or
        without 42 s of nothing in Security in between, the break is the night."""
        after = [602 + 5 * i for i in range(35)]
        for lull in (False, True):
            first = [600.0 + 0.1 * i for i in range(20) if not (lull and 2 <= i <= 7)]
            res = sil.assess(self.unclean_night(first + after, 601.17))
            row = pair(res, SECURITY_CLEARED)
            self.assertLess(row["coverage"], 0.45, lull)
            self.assertEqual(row["intervals"][0], ["2026-01-05 08:00:00", "2026-01-05 10:50:00"], lull)

    def test_an_unclean_start_after_the_channels_last_record_still_cuts_the_night(self):
        """Security's last records are the six it wrote as the host started; System's 6008 is stamped after them."""
        res = sil.assess(self.unclean_night([600.0 + 0.02 * i for i in range(6)], 600.2))
        row = pair(res, SECURITY_CLEARED)
        self.assertEqual(row["intervals"], [["2026-01-05 08:00:00", "2026-01-05 10:50:00"]])
        self.assertLess(row["coverage"], 0.25)

    def test_a_stretch_with_numbers_missing_is_not_narrowed_by_a_shutdown_inside_it(self):
        """Security #3029 at 10:25, then #3530 at 18:00; the host shut down at 10:39. The 500 records that are gone were
        written somewhere between the two, the quarter of an hour before the shutdown included."""
        events = (steady(SECURITY, 30, eid=4624, first=3000) + steady(SECURITY, 35, start=600, first=3530, eid=4624)
                  + numbered(steady(SYSTEM, 32, first=None)
                             + [ev(159, SYSTEM, 6006, **LOG), ev(159.1, SYSTEM, 13, **KRN), ev(599.8, SYSTEM, 12, **KRN), ev(599.9, SYSTEM, 6005, **LOG)]
                             + steady(SYSTEM, 35, start=602, first=None), first=5000, by_time=False))
        h = sensors(events)[("h1", "security")].holes
        self.assertEqual([(*span(x), x.severity, x.missing) for x in h], [("missing", 145, 600, "high", 500)])

    def test_a_host_that_wrote_while_it_says_it_was_off_was_not_off(self):
        """The kernel says it shut down at 10:52 and started at 18:00, and three records are stamped 13:00."""
        system = numbered(steady(SYSTEM, 35) + [ev(172, SYSTEM, 6006, **LOG), *[ev(300 + 0.2 * i, SYSTEM, 7036) for i in range(3)],
                                                ev(600, SYSTEM, 6009, **LOG), ev(600, SYSTEM, 6005, **LOG),
                                                ev(172.08, SYSTEM, 13, **KRN), ev(599.77, SYSTEM, 12, **KRN)]
                          + steady(SYSTEM, 35, start=602), by_time=False)
        res = sil.assess(system)
        self.assertEqual(([(b["severity"], b["kind"]) for b in res["breaks"]], res["down"]), ([("medium", "stopped")], []))
        self.assertLess(pair(res, SERVICE)["coverage"], 0.5)

    def test_a_sleep_record_the_host_went_on_writing_after_is_not_a_sleep(self):
        """Security ends at 10:50. System has a sleep record at 10:50:12, no wake record, and ten records after it: the
        twelve hours Security says nothing, while another host goes on, are not a sleep. Nor are the two hours Sysmon
        was stopped, when Sysmon itself wrote for three minutes after the sleep record."""
        trail = (steady(SECURITY, 35, eid=4624, first=3000)
                 + numbered(steady(SYSTEM, 35, first=None) + [ev(170.2, SYSTEM, 42, **PWR)] + [ev(171 + i, SYSTEM, 7036) for i in range(10)],
                            first=5000, by_time=False)
                 + steady(SYSTEM, 180, host="H2", first=9000))
        res = sil.assess(trail)
        self.assertEqual((res["down"], pair(res, SECURITY_CLEARED)["down_seconds"]), ([], 0.0))
        sysmon = (steady(SYSMON, 34, eid=10, **LSASS_READ)
                  + [ev(166, SYSMON, 10, 1034, **LSASS_READ), ev(166.5, SYSMON, 10, 1035, **LSASS_READ), ev(167, SYSMON, 4, 1036, State="Stopped"),
                     ev(300, SYSMON, 4, 1037, State="Started"), ev(300.5, SYSMON, 10, 1038, **LSASS_READ), ev(301, SYSMON, 10, 1039, **LSASS_READ)]
                  + steady(SYSMON, 34, start=302, first=1040, eid=10, **LSASS_READ)
                  + numbered(steady(SYSTEM, 33, first=None) + [ev(163, SYSTEM, 42, **PWR), ev(304, SYSTEM, 1, **WAKE)]
                             + steady(SYSTEM, 33, start=310, first=None), first=5000))
        holes = sensors(sysmon)[("h1", SYSMON.lower())].holes
        self.assertEqual([span(h) for h in holes if h.cuts], [("stopped", 167, 300)])
        self.assertNotIn("down", [h.kind for h in holes])

    def test_a_session_of_minutes_with_no_record_between_two_restarts_is_not_time_off(self):
        """The kernel up for four minutes between two restarts and nothing written: more than a log service trails it."""
        def dark(minutes: float) -> list[dict]:
            back = 172.08 + 0.15 + minutes + 0.15 + 0.22
            marks = [ev(172.08, SYSTEM, 13, **KRN), ev(172.23, SYSTEM, 12, **KRN),
                     ev(172.23 + minutes, SYSTEM, 13, **KRN), ev(172.38 + minutes, SYSTEM, 12, **KRN)]
            return numbered(steady(SYSTEM, 35, first=None) + [ev(172, SYSTEM, 6006, **LOG), ev(back, SYSTEM, 6009, **LOG), ev(back, SYSTEM, 6005, **LOG)]
                            + marks + steady(SYSTEM, 35, start=int(back) + 3, first=None), by_time=False)
        self.assertEqual([h.kind for h in sensors(dark(3.9))[("h1", "system")].holes], ["stopped"])
        self.assertEqual([h.kind for h in sensors(dark(1.5))[("h1", "system")].holes], ["down"], "a minute and a half is a boot and a shutdown")

    def test_an_unclean_boot_that_checks_its_disk_first_still_cuts_the_night(self):
        """An unclean stop from 10:50 to 18:00. The kernel records its start at 17:59:54, Security writes from 18:00:00,
        and the Event Log's own start records come five and a half minutes later."""
        events = (numbered(steady(SYSTEM, 35, first=None) + [ev(605.5, SYSTEM, 6008, **LOG), ev(605.5, SYSTEM, 6009, **LOG),
                                                             ev(605.5, SYSTEM, 6005, **LOG), ev(599.9, SYSTEM, 12, **KRN)]
                           + steady(SYSTEM, 35, start=607, first=None), first=5000, by_time=False)
                  + numbered(steady(SECURITY, 35, eid=4624, first=None) + [ev(600 + 0.1 * i, SECURITY, 4624) for i in range(65)]
                             + steady(SECURITY, 35, start=607, eid=4624, first=None), first=3000, by_time=False))
        row = pair(sil.assess(events), SECURITY_CLEARED)
        self.assertEqual(row["intervals"][0], ["2026-01-05 08:00:00", "2026-01-05 10:50:00"])
        self.assertLess(row["coverage"], 0.45)

    def test_two_sleeps_with_a_wake_a_channel_said_nothing_in_are_two_stretches_off(self):
        """The host sleeps, wakes for two minutes and sleeps again. System writes in those two minutes and Security does
        not: for Security too these are two sleeps, and two quiet minutes with its numbers whole are not a break."""
        system = numbered(steady(SYSTEM, 35, first=None)
                          + [ev(172, SYSTEM, 42, **PWR), ev(172.03, SYSTEM, 107, **PWR), ev(600, SYSTEM, 1, **KRN), ev(600.07, SYSTEM, 1, **WAKE)]
                          + [ev(600.2 + 0.4 * i, SYSTEM, 7036) for i in range(5)]
                          + [ev(602, SYSTEM, 42, **PWR), ev(602.03, SYSTEM, 107, **PWR), ev(840, SYSTEM, 1, **KRN), ev(840.07, SYSTEM, 1, **WAKE)]
                          + steady(SYSTEM, 35, start=842, first=None), first=5000, by_time=False)
        events = system + steady(SECURITY, 35, eid=4624, first=3000) + steady(SECURITY, 35, start=842, first=3035, eid=4624)
        self.assertEqual([span(h) for h in sensors(events)[("h1", "security")].holes], [("down", 172, 600.07), ("down", 602, 840.07)])
        res = sil.assess(events)
        self.assertEqual((res["breaks"], [d["what"] for d in res["down"]], pair(res, SECURITY_CLEARED)["coverage"]), ([], ["asleep", "asleep"], 1.0))

    def test_the_model_check_names_a_channel_no_store_has_and_a_pair_without_its_records(self):
        trace, doc = survivability.load_model(), yaml.safe_load(sil.MODEL.read_text(encoding="utf-8"))
        doc["cuts"][0]["cuts"] = ["Securty"]
        doc["down"].append({"id": "nap", "from": {"EventID": 42}, "to": {"Channel": "System", "EventID": 1}, "basis": "vendor"})
        problems = " | ".join(sil.check(sil.build_model(doc), trace))
        self.assertIn("channel 'securty' is not the channel of a store", problems)
        self.assertIn("down nap: an id and a name are needed", problems)
        self.assertIn("down nap: `from` and `to` must each name at least a Channel and an EventID", problems)
        for bad in (-5, 900, "soon", True):
            doc["down"][0]["lag"] = bad
            self.assertIn("down shutdown: lag must be a whole number of seconds, at most 300", " | ".join(sil.check(sil.build_model(doc), trace)))


class ShippedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = survivability.load_model()
        cls.doc = yaml.safe_load(sil.MODEL.read_text(encoding="utf-8"))

    def problems(self, edit) -> str:
        doc = copy.deepcopy(self.doc)
        edit(doc)
        return " | ".join(sil.check(sil.build_model(doc), self.trace))

    def test_the_model_agrees_with_trace_the_rules_and_the_engine(self):
        self.assertEqual(sil.check(sil.load_model(), self.trace), [])
        self.assertEqual(sil.cut_events_fire(sil.load_model()), [])

    def test_every_record_a_detection_reads_has_a_witness(self):
        model = sil.load_model()
        self.assertEqual({fp.reads for fp in self.trace.footprints.values()} - set(model.witnesses), set())
        self.assertIn("no witness for sysmon_10", self.problems(lambda d: d["witnesses"].pop("sysmon_10")))

    def test_a_witness_must_be_an_artifact_trace_knows_and_a_channel_proof_needs_a_channel(self):
        self.assertIn("witness ghost is not an artifact", self.problems(lambda d: d["witnesses"].update(ghost={"proof": "event"})))
        self.assertIn("a channel proof needs a store with a channel",
                      self.problems(lambda d: d["witnesses"]["dc_4769"].update(proof="channel")))
        self.assertIn("proof must be one of", self.problems(lambda d: d["witnesses"]["sysmon_1"].update(proof="hope")))

    def test_a_cut_is_held_to_the_rule_that_reads_it(self):
        def unread(d):
            next(c for c in d["cuts"] if c["id"] == "security_cleared").pop("detection")

        def wrong(d):
            next(c for c in d["cuts"] if c["id"] == "audit_policy_changed")["detection"] = "T1685.005_security_log_cleared"

        def unlike(d):
            next(c for c in d["cuts"] if c["id"] == "event_log_stopped")["event"]["EventID"] = 6005
        self.assertIn("a rule now reads this record: name it in `detection`", self.problems(unread))
        self.assertIn("the sample event fires no rule, the model says ['T1685.005_security_log_cleared']", self.problems(wrong))
        self.assertIn("the sample event is not a record that `record` describes", self.problems(unlike))
        self.assertIn("erasure vanish is not in dfir/trace/model.yml",
                      self.problems(lambda d: d["cuts"][0].update(erasures=["vanish"])))
        self.assertIn("edge must be one of", self.problems(lambda d: d["cuts"][0].update(edge="maybe")))
        self.assertIn("`record` must name at least a Channel and an EventID", self.problems(lambda d: d["cuts"][0].update(record={})))

    def test_a_start_names_the_stops_it_answers(self):
        """The Event Log's start answers its own stop and Security's; nothing answers a log that was full."""
        answers = {c.id: c.answers for c in sil.load_model().cuts if c.answers}
        self.assertEqual(answers, {"sysmon_state_started": ("sysmon_state_stopped",),
                                   "event_log_started": ("event_log_stopped", "security_logging_stopped")})

        def cut(d, ident):
            return next(c for c in d["cuts"] if c["id"] == ident)
        self.assertIn("cut event_log_stopped: only a start answers a stop",
                      self.problems(lambda d: cut(d, "event_log_stopped").update(answers=["security_log_full"])))
        self.assertIn("cut event_log_started: answers event_log_started, which is not a stop of this file",
                      self.problems(lambda d: cut(d, "event_log_started").update(answers=["event_log_started"])))

    def test_a_certificate_must_say_what_it_does_not_say(self):
        self.assertIn("limits is empty", self.problems(lambda d: d.update(limits=[])))
        self.assertIn("claim is empty", self.problems(lambda d: d.update(claim="")))

    def test_a_yaml_key_read_as_a_boolean_is_not_used(self):
        """`on:` is True in YAML 1.1: a cut that named its record under it would match nothing."""
        self.assertTrue(all(isinstance(k, str) for c in self.doc["cuts"] for k in c))
        self.assertTrue(all(c.record for c in sil.load_model().cuts))

    def test_the_wake_is_not_read_from_the_record_stamped_with_the_old_clock(self):
        sleep = next(d for d in sil.load_model().down if d.id == "sleep")
        self.assertEqual((sleep.start["EventID"], sleep.end["Provider_Name"]), (42, "Microsoft-Windows-Power-Troubleshooter"))

    def test_a_shutdown_is_given_the_seconds_the_log_trails_the_kernel_and_a_sleep_is_not(self):
        """A sleep does not stop the Event Log service: its two records sit at the ends of the stretch."""
        lag = {d.id: d.lag.total_seconds() for d in sil.load_model().down}
        self.assertEqual(lag, {"shutdown": 120.0, "sleep": sil.CLOSE.total_seconds()})


class SampleFleet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = sil.sample_result()

    def test_the_sample_is_what_its_generator_writes(self):
        spec = importlib.util.spec_from_file_location("silence_fleet", sil.SAMPLE / "generate.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        text = "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in gen.build())
        self.assertEqual(text, sil.SAMPLE_EXPORT.read_text(encoding="utf-8"), "run: python samples/silence/generate.py")
        self.assertEqual(text, "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in gen.build()), "the same file twice")

    def test_the_quiet_hosts_are_attested_whole_by_sequence(self):
        for host in ("DC01.corp.lab", "WS01.corp.lab", "WS06.corp.lab"):
            row = pair(self.res, SERVICE, host)
            self.assertEqual((row["verdict"], row["grade"], row["coverage"]), ("attested", "sequence", 1.0), host)
        self.assertEqual(pair(self.res, SERVICE, "SRV-FS01.corp.lab")["grade"], "rhythm", "its pipeline drops the record number")

    def test_the_intrusion_breaks_the_quiet(self):
        fired = sorted((r["detection"], r["host"]) for r in self.res["pairs"] if r["verdict"] == "fired")
        self.assertEqual(fired, [("T1003.001_lsass_memory_access", "WS02.corp.lab"), ("T1059.001_powershell_encoded_command", "WS02.corp.lab"),
                                 ("T1218.011_rundll32_suspicious_execution", "WS02.corp.lab"),
                                 ("T1547.001_registry_run_key_persistence", "WS02.corp.lab"),
                                 ("T1685.005_system_log_cleared", "WS03.corp.lab")])

    def test_each_way_the_quiet_stops_being_evidence_is_found(self):
        by_host = {b["host"]: b for b in self.res["breaks"]}
        self.assertEqual(sorted(by_host), ["WS03.corp.lab", "WS04.corp.lab", "WS05.corp.lab"])
        cleared, cut, blind = by_host["WS03.corp.lab"], by_host["WS04.corp.lab"], by_host["WS05.corp.lab"]
        self.assertEqual((cleared["kind"], cleared["channels"], cleared["cuts"]), ("cleared", [SYSMON], ["channel_cleared"]))
        self.assertGreater(cleared["missing"], 0)
        self.assertEqual((cut["kind"], cut["channels"], cut["cuts"]), ("missing", [SECURITY], []))
        self.assertGreater(cut["missing"], 20)
        self.assertEqual((blind["kind"], sorted(blind["channels"])), ("stopped", [SYSMON, SECURITY, SYSTEM]))
        self.assertIn("no record of a stop before it", blind["detail"])
        self.assertEqual(blind["life"], "DC01.corp.lab recorded 4 events naming it meanwhile")
        self.assertEqual({b["severity"] for b in self.res["breaks"]}, {"high"})
        self.assertLess(pair(self.res, LSASS, "WS05.corp.lab")["coverage"], 0.9)
        self.assertLess(pair(self.res, "T1685.005_security_log_cleared", "WS04.corp.lab")["coverage"], 1.0)

    def test_the_night_off_is_not_held_against_the_host(self):
        self.assertEqual([(d["host"], d["what"]) for d in self.res["down"]], [("WS01.corp.lab", "shut down")])
        row = pair(self.res, LSASS, "WS01.corp.lab")
        self.assertEqual(row["coverage"], 1.0)
        self.assertGreater(row["down_seconds"], 11 * 3600)

    def test_the_blind_spots_say_what_to_turn_on(self):
        row = pair(self.res, LSASS, "WS06.corp.lab")
        self.assertEqual((row["verdict"], row["reason"]), ("unattested", "no_proof"))
        row = pair(self.res, LSASS, "SRV-FS01.corp.lab")
        self.assertEqual((row["verdict"], row["reason"]), ("unattested", "no_record"))
        self.assertIn("ProcessAccess rule for lsass.exe", self.res["detections"][LSASS]["enable"])

    def test_the_counts_add_up(self):
        c = self.res["counts"]
        self.assertEqual(c["pairs"], c["attested"] + c["fired"] + c["unattested"])
        self.assertEqual(c["attested"], c["sequence"] + c["rhythm"])
        self.assertGreater(c["rhythm"], 0)
        self.assertEqual(c["pairs"], len(self.res["pairs"]))
        for r in self.res["pairs"]:
            self.assertLessEqual(r["attested_seconds"], r["watched_seconds"] + 1e-6, r)

    def test_the_results_page_is_current(self):
        page = sil.README.read_text(encoding="utf-8")
        self.assertEqual(sil.with_block(page, sil.render(self.res)), page, "run: rasd build")

    def test_the_page_draws_every_sensor_inside_the_window_and_escapes_what_it_prints(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        res = copy.deepcopy(self.res)
        res["breaks"][0]["detail"] = "<script>alert(1)</script>"
        sil.write_html(str(tmp / "deep" / "page.html"), res, [{"name": "a&b.jsonl", "records": 1, "sha256": "ab" * 32}])
        page = (tmp / "deep" / "page.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertIn("a&amp;b.jsonl", page)
        import re
        lefts = [float(x) for x in re.findall(r'style="left:([0-9.]+)%', page)]
        widths = [float(x) for x in re.findall(r'%;width:([0-9.]+)%', page)]
        self.assertTrue(lefts and all(0 <= x <= 100 for x in lefts))
        self.assertTrue(all(0 <= x <= 100 for x in widths))
        self.assertEqual(page.count('<section class="card">'), len(self.res["hosts"]))

    def test_the_certificate_states_the_claim_the_inputs_and_the_limits(self):
        text = sil.certificate(self.res, [{"name": "fleet.jsonl", "records": self.res["records"], "sha256": "ab" * 32}])
        for part in ("# Certificate of silence", "## The claim", self.res["claim"], "`" + "ab" * 32 + "`", "### The quiet is broken",
                     "### Attested", "### Quiet that proves nothing", "## Breaks in the record",
                     "## Documented variants a quiet rule does not cover", "## What this certificate does not say",
                     "rasd silence fleet.jsonl"):
            self.assertIn(part, text)
        for limit in self.res["limits"]:
            self.assertIn(limit.split(".")[0][:60], text)


class CommandLine(unittest.TestCase):
    def run_rasd(self, *argv: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
        return subprocess.run([*RASD, *argv], cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                              env={**os.environ, "NO_BANNER": "1", "NO_COLOR": "1"})

    def test_an_export_gives_the_report_the_certificate_and_the_json(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        shutil.copy(sil.SAMPLE_EXPORT, tmp / "fleet.jsonl")
        shutil.copy(sil.SAMPLE_ASSETS, tmp / "assets.csv")
        out = self.run_rasd("fleet.jsonl", "--assets", "assets.csv", "--certificate", "out/silence.md", "--json", "out/silence.json",
                            "--html", "out/silence.html", cwd=tmp)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        for part in ("The quiet is broken", "Quiet that is evidence", "Quiet that proves nothing", "Breaks in the record",
                     "not counted: WS01.corp.lab shut down"):
            self.assertIn(part, out.stdout)
        doc = json.loads((tmp / "out" / "silence.json").read_text(encoding="utf-8"))
        self.assertEqual((doc["format"], doc["inputs"][0]["name"], len(doc["inputs"][0]["sha256"])), (1, "fleet.jsonl", 64))
        cert = (tmp / "out" / "silence.md").read_bytes()
        self.assertIn(b"# Certificate of silence", cert)
        self.assertNotIn(b"\r\n", cert)
        self.assertIn("rasd silence fleet.jsonl --assets assets.csv", cert.decode("utf-8"))
        self.assertIn("| `assets.csv` | 8 |", cert.decode("utf-8"), "every input is named with its hash")
        page = (tmp / "out" / "silence.html").read_text(encoding="utf-8")
        for part in ("<title>RASD-Silence</title>", "The record, sensor by sensor", "WS05.corp.lab", 'class="off"', 'class="high"',
                     'class="hit"', "no record of a stop before it", "What this does not say"):
            self.assertIn(part, page)

    def test_check_passes_on_the_shipped_model_and_page(self):
        out = self.run_rasd("--check")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("silence model consistent", out.stdout)

    def test_many_stretches_off_are_one_line_of_the_report(self):
        """A laptop sleeps many times a day. The report counts them; the certificate lists each."""
        events = steady(SYSTEM, 35)
        for i in range(4):
            at = 172 + 90 * i
            events += [ev(at, SYSTEM, 42, **PWR), ev(at + 0.03, SYSTEM, 107, **PWR), ev(at + 60, SYSTEM, 1, **KRN), ev(at + 60.07, SYSTEM, 1, **WAKE)]
            events += steady(SYSTEM, 5, start=at + 62)
        res = sil.assess(numbered(events, by_time=False))
        self.assertEqual([d["what"] for d in res["down"]], ["asleep"] * 4)
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            sil.print_report(res)
        self.assertIn("not counted: H1 asleep 4 times, 3 h 59 min in all (the certificate lists each)", said.getvalue())
        self.assertEqual(sil.certificate(res, []).count("H1 asleep for 59 min"), 4)

    def test_a_missing_export_and_a_bad_time_are_said_plainly(self):
        out = self.run_rasd("nowhere.jsonl")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("nowhere.jsonl: no such file", out.stderr)
        out = self.run_rasd(str(sil.SAMPLE_EXPORT), "--from", "yesterday")
        self.assertIn("--from yesterday: not a time", out.stderr)

    def test_with_no_export_and_no_windows_it_says_what_to_pass(self):
        with mock.patch.object(sil, "wevtutil", return_value=None), mock.patch.object(sys, "argv", ["silence.py"]), \
                self.assertRaises(sil.SilenceError) as caught:
            sil.main()
        self.assertIn("rasd silence EXPORT.jsonl reads an export", str(caught.exception))

    def test_this_host_is_read_through_wevtutil_and_each_channel_says_what_happened(self):
        def record(number: int, minute: int) -> str:
            return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
                    "<Provider Name='Service Control Manager'/><EventID Qualifiers='16384'>7036</EventID>"
                    f"<TimeCreated SystemTime='2026-01-05T08:{minute:02d}:00.0000000Z'/><EventRecordID>{number}</EventRecordID>"
                    "<Channel>System</Channel><Computer>HOME-PC</Computer></System>"
                    "<EventData><Data Name='param1'>Windows Update</Data></EventData></Event>")
        asked = []

        def fake(cmd, stdout, stderr, **_kw):
            channel, query = cmd[2], cmd[-1]
            asked.append((channel, query))
            if channel == "System":
                # the first record of the window by time, then everything from its number on
                rows = [record(500, 0)] if "timediff" in query else [record(500 + i, i) for i in range(40)]
                if "/rd:true" in cmd:
                    rows.reverse()
                stdout.write(("\ufeff" + "".join(rows)).encode("utf-16-le"))
                return SimpleNamespace(returncode=0)
            if channel == "Security":
                stderr.write("Access is denied.".encode("utf-16-le"))
                return SimpleNamespace(returncode=5)
            return SimpleNamespace(returncode=15007)
        with mock.patch.object(sil, "wevtutil", return_value="wevtutil"), mock.patch.object(sil.subprocess, "run", fake):
            events, notes = sil.collect(7)
        self.assertEqual((len(events), events[0]["EventRecordID"], events[0]["Computer"]), (40, 500, "HOME-PC"))
        self.assertIn(("System", "/q:*[System[(EventRecordID >= 500)]]"), asked, "by number, so a record with an old clock is not left out")
        self.assertEqual([e["EventRecordID"] for e in events], list(range(500, 540)), "read newest first, kept in the order written")
        states = {n["channel"]: n["state"] for n in notes}
        self.assertEqual(states["System"], "read")
        self.assertIn("not readable without elevation", states["Security"])
        self.assertIn("does not exist on this host", states[SYSMON])
        res = sil.assess(events)
        row = pair(res, SERVICE, "HOME-PC")
        self.assertEqual((row["verdict"], row["grade"]), ("attested", "sequence"))
        self.assertEqual(pair(res, "T1685.005_security_log_cleared", "HOME-PC")["reason"], "no_record")
        text = sil.certificate(res, [], notes)
        self.assertIn("| Security (this host) | 0 | not readable without elevation", text)
        # told how the records were read, a channel that is there and closed is not a sensor to turn on
        res = sil.assess(events, notes=notes)
        closed, absent = pair(res, SECURITY_CLEARED, "HOME-PC"), pair(res, ENCODED, "HOME-PC")
        self.assertEqual((closed["verdict"], closed["reason"]), ("unattested", "not_read"))
        self.assertEqual(closed["why"], "the Security channel of this host was not read: it needs an elevated prompt")
        self.assertEqual((absent["reason"], absent["fix"]), ("no_record", None), "a host without Sysmon is told what to install")
        said = io.StringIO()
        with contextlib.redirect_stdout(said), tempfile.TemporaryDirectory() as tmp:
            sil.print_report(res, notes)
            sil.write_html(os.path.join(tmp, "page.html"), res, [], notes)
            page = Path(tmp, "page.html").read_text(encoding="utf-8")
        for text in (said.getvalue(), page, sil.certificate(res, [], notes)):
            self.assertIn("Run rasd silence again from an elevated prompt (Run as administrator)", text)
            self.assertIn("Install Sysmon", text)

    def test_reading_this_host_without_wevtutil_is_refused(self):
        with mock.patch.object(sil, "wevtutil", return_value=None), self.assertRaises(sil.SilenceError):
            sil.collect(1)


if __name__ == "__main__":
    unittest.main()

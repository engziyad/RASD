import copy
import functools
import sys
import unittest
from types import SimpleNamespace
from typing import ClassVar
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import blindpath as bp  # noqa: E402
import pathplan as P  # noqa: E402
import silence  # noqa: E402
from common import load_jsonl  # noqa: E402

CTX = P.sample_context()


@functools.lru_cache(maxsize=1)
def mixed_result() -> dict:
    """The sample fleet walked with the library's shadows beside its rules, after the process record of one
    workstation has stopped: its route to the file server is unseen end to end, every other route is seen."""
    beside = bp.shadows_beside()
    assets = P.load_assets(str(silence.SAMPLE_ASSETS))
    quiet = copy.deepcopy(silence.assess(load_jsonl(silence.SAMPLE_EXPORT), assets=assets, extra=beside))
    sysmon = {t.id for t in bp.book().targets.values() if t.artifact == "sysmon_1"}
    for r in quiet["pairs"]:
        parent = r["detection"].rsplit(".", 1)[0] if r.get("shadow") else r["detection"]
        if r["host"] == "WS01.corp.lab" and parent in sysmon:
            r.update(verdict="unattested", reason="no_record", why="no record of it from this host is in the export", fix=None)
    return bp.assess(quiet, bp.load_model(), assets=assets, extra=beside)


class RewalkTests(unittest.TestCase):
    def test_every_reachable_plan_is_proven(self):
        for e in CTX.result["ladder"]:
            if e["reachable"]:
                self.assertTrue(P.rewalk(CTX, e["leg"])["proven"], e["leg"])

    def test_unreachable_leg_is_not_proven(self):
        legs = [e["leg"] for e in CTX.result["ladder"] if not e["reachable"]]
        for leg in legs:
            self.assertFalse(P.rewalk(CTX, leg)["proven"])

    def test_fewer_changes_do_not_prove(self):
        entry = next(e for e in CTX.result["ladder"] if e["reachable"] and e["count"] > 1)
        part = frozenset(list(P.atoms_of(entry))[:-1])
        _c, after = CTX.walk(part)
        self.assertTrue(any(not g["seen_at"] or g["seen_at"] > entry["leg"] for g in after))

    def test_unknown_leg(self):
        with self.assertRaises(P.PlanError):
            P.rewalk(CTX, 99)

    def test_patches_carry_an_event(self):
        leg = next(e["leg"] for e in CTX.result["ladder"] if e["reachable"] and any(c["kind"] == "rule" for c in e["changes"]))
        rule_patches = [p for p in P.patches(CTX, leg) if p["kind"] == "rule"]
        self.assertTrue(rule_patches and all(p["add_to_true_positives"] for p in rule_patches))


class PlanningTests(unittest.TestCase):
    COSTS: ClassVar[dict] = {"change": {"rule": 1, "sensor": 3}, "stage_hours": {"entry": 4, "execution": 1, "credentials": 3, "movement": 6}}

    def test_intel_orders_by_weight(self):
        heavy = P.intel(CTX, {"default": 1, "T1003.001": 100})
        flat = P.intel(CTX, {"default": 1})
        self.assertGreaterEqual(heavy[0]["risk"], flat[0]["risk"])
        self.assertTrue(all(heavy[i]["risk"] >= heavy[i + 1]["risk"] for i in range(len(heavy) - 1)))

    def test_weight_falls_back_to_parent_technique(self):
        self.assertEqual(P.weight_of("T1059.001", {"T1059": 7}), 7)
        self.assertEqual(P.weight_of("T9999", {"default": 2}), 2)

    def test_dwell_end_to_end_is_longest(self):
        """The rules alone leave every route of the sample fleet unseen, and each is walked for the same hours. With
        the shadows beside the rules, and one workstation's process record stopped, one route is unseen end to end
        and eleven are seen at a leg: the unseen one is walked the longest."""
        alone = P.dwell(CTX, self.COSTS)
        self.assertTrue(alone and all(r["end_to_end"] for r in alone))
        self.assertEqual({r["unseen_hours"] for r in alone}, {11.0})
        rows = P.dwell(SimpleNamespace(result=mixed_result()), self.COSTS)
        unseen = [r for r in rows if r["end_to_end"]]
        seen = [r for r in rows if not r["end_to_end"]]
        self.assertEqual((sum(r["count"] for r in unseen), sum(r["count"] for r in seen)), (1, 11))
        self.assertGreaterEqual(min(r["unseen_hours"] for r in unseen), max(r["unseen_hours"] for r in seen))

    def test_frontier_is_non_dominated(self):
        f = P.frontier(CTX, self.COSTS)
        for a in f:
            for b in f:
                if a is not b:
                    self.assertFalse(b["leg"] <= a["leg"] and b["cost"] <= a["cost"])

    def test_budget_picks_best_affordable(self):
        res = P.budget(CTX, self.COSTS, 100)
        self.assertEqual(res["best_leg"]["leg"], min(r["leg"] for r in res["frontier"]))
        self.assertIsNone(P.budget(CTX, self.COSTS, 0)["best_leg"])

    def test_intruders_grow_stronger(self):
        rows = {r["intruder"]: r["unseen"] for r in P.intruders(CTX)}
        self.assertLessEqual(rows["careless"], rows["skilled"])
        self.assertLessEqual(rows["skilled"], rows["skilled-privileged"])
        self.assertLessEqual(rows["skilled-privileged"], rows["patient"])

    def test_pace_matrix(self):
        rows = P.pace_matrix()
        self.assertTrue(rows)
        for r in rows:
            self.assertEqual(r["silent_per_window"], r["counts"] - 1)


class LiveTests(unittest.TestCase):
    def test_agreement_and_optimism(self):
        ways = [w for g in CTX.ways.values() for w in g][:3]
        live = {"ways": {str(ways[0].id): list(ways[0].fired), str(ways[1].id): ["X_rule_the_model_never_predicts"],
                         "9999": []}}
        res = P.live_check(CTX, live)
        self.assertEqual(res["replayed"], 2)
        self.assertEqual(res["agree"], 1)
        self.assertEqual(len(res["pessimistic"]), 1)

    def test_model_called_seen_siem_silent_is_optimistic(self):
        fired = next((w for g in CTX.ways.values() for w in g if w.fired), None)
        if fired is None:
            self.skipTest("no way of the sample fleet is predicted to alert")
        res = P.live_check(CTX, {"ways": {str(fired.id): []}})
        self.assertEqual(len(res["optimistic"]), 1)


class AssetsGateTests(unittest.TestCase):
    def test_roles(self):
        rows = P.import_assets([
            {"dNSHostName": "dc01.x", "operatingSystem": "Windows Server 2022", "distinguishedName": "CN=DC01,OU=Domain Controllers,DC=x", "IPv4Address": "10.0.0.1"},
            {"name": "fs01", "operatingSystem": "Windows Server 2019", "ip": "10.0.0.2"},
            {"name": "pc01", "operatingSystem": "Windows 11 Enterprise", "ip": "10.0.0.3"},
            {"name": ""},
        ])
        self.assertEqual([r["role"] for r in rows], ["domain-controller", "server", "workstation"])

    def test_gate_catches_regression_only(self):
        rec = {"routes_unseen": 6, "open": 25, "routes_seen": 6, "held": 15}
        self.assertEqual(P.gate_errors({"routes_unseen": 6, "open": 20, "routes_seen": 7, "held": 15}, rec), [])
        worse = " ".join(P.gate_errors({"routes_unseen": 7, "open": 25, "routes_seen": 5, "held": 15}, rec))
        self.assertIn("routes_unseen rose", worse)
        self.assertIn("routes_seen fell", worse)

    def test_repository_gate(self):
        self.assertEqual(P.gate_errors(P.snapshot(CTX), __import__("json").loads(P.GATE.read_text())), [])


if __name__ == "__main__":
    unittest.main()

"""No traffic dispatched: regressions for presenter isolation and evidence publication."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from uuid import uuid4

from panel_console import live
from panel_console.scenarios import CATALOG, atomic_json, cards, complete_request, enqueue


class ScenarioControlsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)

    def test_sequential_requests_retries_and_repeat_runs(self):
        first, second = str(uuid4()), str(uuid4())
        self.assertTrue(enqueue(self.folder, "udp-single", first))
        self.assertFalse(enqueue(self.folder, "udp-single", first))
        with self.assertRaises(FileExistsError):
            enqueue(self.folder, "udp-dual", second)
        with self.assertRaises(ValueError):
            enqueue(self.folder, "udp-dual", first)
        complete_request(self.folder, first)
        self.assertFalse(enqueue(self.folder, "udp-single", first))
        self.assertTrue(enqueue(self.folder, "udp-single", second))
        self.assertEqual(len(list((self.folder / "scenario-requests").glob("*.json"))), 1)

    def test_only_six_fixed_scenarios_are_dispatched(self):
        for name, _, _, _ in CATALOG:
            with patch.object(live, "current", return_value=self.folder), patch.object(live, "live_status", return_value={"scenario_enabled":True}):
                token = str(uuid4())
                self.assertTrue(live.scenario_action(name, token)["accepted"])
                self.assertTrue(live.scenario_action(name, token)["accepted"])
                complete_request(self.folder, token)
        self.assertFalse(live.scenario_action("external-target", str(uuid4()))["accepted"])

    def test_not_ready_does_not_queue_traffic(self):
        with patch.object(live, "current", return_value=self.folder), patch.object(live, "live_status", return_value={"scenario_enabled":False,"reason":"Capture unavailable"}):
            self.assertFalse(live.scenario_action("udp-single", str(uuid4()))["accepted"])
        self.assertFalse((self.folder / "panel-request.json").exists())

    def result(self, token):
        proof = dict(passed=True, run_id="controller-a", capture_scope="scope-a")
        return dict(capture_context={"scope":"scope-a"}, runs=[dict(scenario="udp-dual", request_id=token,
            phase="complete", run_id="controller-a", controller={"run_id":"controller-a","capture_scope":"scope-a","status":"completed"},
            module1_packet_proof=dict(proof), module2_packet_proof=dict(proof), detected_live=True,
            observations=[{"alert":{"id":4},"event":{"frames":[7,8],"capture_sha256":"a"*64,"target":"10.77.90.20"}}])])

    def test_detection_needs_both_proofs_and_published_request(self):
        token = str(uuid4()); result = self.result(token)
        def card():
            return next(c for c in cards(self.folder,result,enabled=True,owned=True) if c["id"]=="udp-dual")
        self.assertIsNone(card()["alert_id"])
        atomic_json(self.folder / "panel-clinical.json", {"request_ids":[token]})
        self.assertEqual(card()["outcome"], "Detected")
        result["runs"][0]["module2_packet_proof"]["run_id"] = "other-run"
        self.assertIsNone(card()["alert_id"])
        self.assertEqual(card()["coverage"], "Not verified")

    def test_new_repeat_request_cannot_show_previous_detection(self):
        token = str(uuid4()); result = self.result(token)
        atomic_json(self.folder / "panel-clinical.json", {"request_ids":[token]})
        enqueue(self.folder,"udp-dual",str(uuid4()))
        c = next(c for c in cards(self.folder,result,enabled=False,owned=True) if c["id"]=="udp-dual")
        self.assertEqual(c["progress"], "queued")
        self.assertIsNone(c["alert_id"])
        self.assertEqual(c["controller"], "Not run")

    def test_miss_and_failure_are_not_detection(self):
        token = str(uuid4()); result = self.result(token)
        atomic_json(self.folder / "panel-clinical.json", {"request_ids":[token]})
        result["runs"][0]["detected_live"] = False
        c = next(c for c in cards(self.folder,result,enabled=False,owned=True) if c["id"]=="udp-dual")
        self.assertIn("no matching alert",c["outcome"])
        enqueue(self.folder,"udp-dual",token)
        c = next(c for c in cards(self.folder,result,enabled=False,owned=False,failure="Observer stopped") if c["id"]=="udp-dual")
        self.assertEqual(c["progress"], "interrupted")

    def test_each_index_retains_immutable_results_and_invalidates_cache(self):
        from panel_console.clinical_index import write_index
        from panel_console import evidence
        first = dict(capture_context={"scope":"scope-a"}, runs=[{"request_id":"first"}])
        atomic_json(self.folder / "results.json", first)
        forwarding = SimpleNamespace(exchanges=lambda *a: [], packets=lambda *a: [])
        with patch.dict("sys.modules", {"module4.forwarding_study":forwarding}):
            write_index(self.folder)
            initial = json.loads((self.folder / "panel-clinical.json").read_text())
            self.assertEqual(initial["request_ids"], ["first"])
            before = (self.folder / initial["results_file"]).read_bytes()
            first["runs"].append({"request_id":"second"})
            atomic_json(self.folder / "results.json", first)
            write_index(self.folder)
            latest = json.loads((self.folder / "panel-clinical.json").read_text())
            self.assertNotEqual(initial["results_file"], latest["results_file"])
            self.assertEqual((self.folder / initial["results_file"]).read_bytes(), before)
        key = "clinical-" + "a" * 32
        with patch.object(evidence,"clinical_folders",return_value={key:self.folder}), patch.object(evidence,"hospital",return_value={"id":key}) as build:
            evidence._bundle.cache_clear()
            evidence.bundle(key)
            import os
            stamp = (self.folder / "panel-clinical.json").stat().st_mtime_ns
            os.utime(self.folder / "panel-clinical.json", ns=(stamp+1000000000,stamp+1000000000))
            evidence.bundle(key)
            self.assertEqual(build.call_count, 2)
            evidence._bundle.cache_clear()


if __name__ == "__main__":
    unittest.main()

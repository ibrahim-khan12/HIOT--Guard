import json
from contextlib import ExitStack
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from gns3 import GNS3
from module2.discovery import snapshot
from module2.live import Live
from module2.store import Store as Monitor
from module2.stream_check import check_stream, compare_ids
from module3.input import stage
from module3.store import Store


class RecordingChecks(unittest.TestCase):
    def test_missing_id_despite_equal_totals(self):
        report = compare_ids(["a", "b"], ["a", "b"], ["a", "a"])
        self.assertEqual(report["missing_ids"], ["b"])
        self.assertEqual(report["received_but_missing_from_capture"], ["b"])
        self.assertEqual(report["duplicate_capture_packets"], 1)
        self.assertEqual(report["captured_unique"], 1)

    def test_mixed_recording_rejected(self):
        with self.assertRaisesRegex(ValueError, "matching project"):
            check_stream(None, "sensor", {"scope":"other"},
                         {"run_id":"a"*32, "scenario_id":"udp-single", "status":"completed", "capture_scope":"capture"})

    def test_application_receipt_ids_and_wrong_capture_revision(self):
        scope = "trial"
        source = "sensor"
        context = dict(scope=scope, project_id="p", links={"burst_a":"a", "scenario_service":"b"})
        run = dict(capture_scope=scope, run_id="a"*32, scenario_id="udp-single", status="completed",
                   project_id="p", capture_links=context["links"], start_epoch=10, active_end_epoch=20,
                   expected_sources={"burst_a":"10.77.90.11"},
                   expected_destinations={"scenario_service":{"ip":"10.77.90.20","ports":[19000]}},
                   agents={"burst_a":{"result":{"sent":{"baseline":1,"burst":1},
                                                 "sent_ids":{"baseline":[0],"burst":[0]}}}},
                   receiver={"10.77.90.11":{"baseline":1,"burst":1}},
                   received_ids={"10.77.90.11":{"baseline":[0],"burst":[0]}})
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp)/"inventory.sqlite3")
            pcap = Path(tmp)/"test.pcap"
            # Valid, empty little-endian Ethernet PCAP; intentionally wrong digest.
            pcap.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
            cap = dict(scope=scope, capture_id="c", observation_source="scenario_service", raw_retained=True,
                       first_packet_time=1,last_packet_time=21,sha256="0"*64,raw_capture=str(pcap))
            with store.connect() as db:
                db.execute("INSERT INTO captures VALUES(?,?,?,?)", (source,scope,"c",json.dumps(cap)))
            with self.assertRaisesRegex(ValueError,"changed"):
                check_stream(store,source,context,run)
            with patch("module2.stream_check.packet_ids",return_value=(["burst-000"],"d"*64)):
                report = check_stream(store,source,context,run)
            self.assertEqual(report["received_but_missing_from_capture"],["baseline-000"])
            self.assertEqual(report["reference_capture_hashes"],{})

    def test_controller_to_saved_inventory_including_quiet_node_and_outage(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as cleanup:
            root = Path(tmp)
            monitor = Monitor(root/"monitor.sqlite3")
            cleanup.callback(monitor.close)
            live = Live(monitor,root,lambda:None,root/"manifest.json")
            live.scope,live.recording_instance = "quiet","instance1"
            adapter = GNS3("http://127.0.0.1",root)
            adapter.manifest={"project_id":"p","nodes":{"gateway":"gw","pump":"pump","modality":"missing"}}
            adapter.api=Mock(side_effect=[[dict(project_id="p",node_id="gw",status="started"),
                                           dict(project_id="p",node_id="pump",status="stopped")], OSError()])
            live.adapter=adapter
            def after_sample(seconds):
                if adapter.api.call_count==2:
                    live.stop_event.set()
            with patch.object(live.stop_event,"wait",side_effect=after_sample):
                live.sample_nodes()
            store = Store(root/"inventory.sqlite3")
            for scope in ("quiet","unrelated"):
                with stage(snapshot(monitor,scope)) as (db,header):
                    store.apply(db,header)
            checks = {c["scope"]:c for c in Store(store.path).status()["recording_checks"]}
            self.assertIsNone(checks["unrelated"]["controller"])
            controller = checks["quiet"]["controller"]
            self.assertEqual(controller["error"],"OSError")
            nodes = {n["role"]:n for n in controller["sample"]["nodes"]}
            self.assertEqual(nodes["gateway"]["state"],"started")
            self.assertEqual(nodes["gateway"]["presence"],"no_address_observation")
            self.assertEqual(nodes["pump"]["state"],"stopped")
            self.assertEqual(nodes["modality"]["state"],"unknown")
            self.assertEqual(store.status()["asset_count"],0)

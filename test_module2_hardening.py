"""Storage-pressure, bounded-query and command-lifecycle regression cases."""
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
from contextlib import closing

from module2.live import Live, Spool
from module2.pcap import complete_pcap, packet_fingerprints
from module2.pipeline import Pipeline
from module2.retention import archive_processed, raw_size
from module2.sensor import Sensor
from module2.store import Store
from test_module2 import HEADER, PACKET, capture, fixture, flow
from module2.parsing import normalize
import csv
from module2.sensor import FIELDS
from module2.server import handler
from http.server import ThreadingHTTPServer
import urllib.request
import urllib.error
import tarfile
import struct
from io import BytesIO


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "monitoring.sqlite3")

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def retained(self, scope="live-old", identifier="one"):
        raw = self.root / "artifacts" / identifier / "input.pcap"
        raw.parent.mkdir(parents=True, exist_ok=True)
        raw.write_bytes(HEADER + PACKET)
        record = {**capture(identifier, scope=scope), **complete_pcap(raw.read_bytes())[1],
                  "raw_capture": str(raw), "raw_retained": True, "processed_at": 1}
        self.store.ingest(record, [flow(identifier, scope=scope)], [])
        return raw, record

    def test_archive_frees_working_budget_without_losing_evidence(self):
        raw, record = self.retained()
        pending = self.root / "live" / "live-old" / "pump" / "segment-000001.pcap"
        pending.parent.mkdir(parents=True)
        pending.write_bytes(HEADER + PACKET * 2)
        archive_processed(self.store, self.root, required=10, budget=pending.stat().st_size+10)
        updated = self.store.capture("one")
        self.assertFalse(raw.exists())
        self.assertTrue(updated["raw_retained"] and updated["raw_archived"])
        self.assertEqual(hashlib.sha256(Path(updated["raw_capture"]).read_bytes()).hexdigest(), record["sha256"])
        self.assertEqual(pending.read_bytes(), HEADER + PACKET * 2)
        self.assertEqual(len(self.store.flows()), 1)

    def test_archive_capacity_failure_preserves_original_and_can_retry(self):
        raw, record = self.retained()
        with self.assertRaises(BufferError):
            archive_processed(self.store, self.root, budget=1, archive_budget=1)
        self.assertTrue(raw.exists())
        archive_processed(self.store, self.root, budget=1, archive_budget=1000)
        self.assertTrue(Path(self.store.capture("one")["raw_capture"]).exists())

    def test_archive_never_moves_offline_evidence(self):
        raw, record = self.retained(scope="offline")
        with self.assertRaises(BufferError):
            archive_processed(self.store, self.root, budget=1)
        self.assertTrue(raw.exists())

    def test_archive_hash_failure_does_not_change_reference(self):
        raw, record = self.retained()
        raw.write_bytes(HEADER + PACKET * 2)
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            archive_processed(self.store, self.root, budget=1)
        self.assertEqual(self.store.capture("one")["raw_capture"], str(raw))
        self.assertTrue(raw.exists())

    def test_active_scope_history_is_not_archived(self):
        self.retained(scope="live-current")
        self.store.setting("live", {"enabled": True, "scope": "live-current"})
        result = self.store.archive_history(time.time()+1)
        self.assertEqual(result["archived_scopes"], [])

    def test_history_backup_is_queryable_before_pruning(self):
        raw, _ = self.retained()
        result = self.store.archive_history(time.time()+1)
        self.assertEqual(result["archived_scopes"], ["live-old"])
        with closing(sqlite3.connect(result["backup"])) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM observations").fetchone()[0], 1)
        self.assertEqual(self.store.status()["observations"], 0)
        self.assertTrue(raw.exists())

    def test_history_archive_budget_failure_never_prunes(self):
        self.retained()
        with self.assertRaises(BufferError):
            self.store.archive_history(time.time()+1, archive_budget=1)
        self.assertEqual(self.store.status()["observations"], 1)

    def test_history_archive_aborts_if_another_writer_changes_the_database(self):
        self.retained()
        import os
        original = os.replace
        def publish(source, target):
            original(source, target)
            other = Store(self.store.path)
            try:
                other.ingest(capture("new", scope="live-old"), [flow("new", scope="live-old", ts=200)], [])
            finally:
                other.close()
        with patch("module2.store.os.replace", side_effect=publish):
            with self.assertRaisesRegex(RuntimeError, "no records pruned"):
                self.store.archive_history(time.time()+1)
        self.assertEqual(self.store.status()["observations"], 2)

    def test_keyset_pages_have_no_duplicates_after_new_records(self):
        records = [flow(ts=i, correlation=None) for i in range(100, 130)]
        self.store.ingest(capture(), records, [])
        first = self.store.flows(limit=10)
        cursor = (first[-1]["start_time"], first[-1]["flow_id"])
        self.store.ingest(capture("new"), [flow("new", ts=150, correlation=None)], [])
        second = self.store.flows(limit=10, before=cursor)
        self.assertEqual(len(second), 10)
        self.assertFalse({r["flow_id"] for r in first} & {r["flow_id"] for r in second})
        self.assertEqual(second[0]["start_time"], 119)

    def test_page_does_not_decode_entire_scope(self):
        self.store.ingest(capture(), [flow(ts=i, correlation=None) for i in range(300)], [])
        original = json.loads
        with patch("module2.store.json.loads", wraps=original) as loads:
            self.assertEqual(len(self.store.flows(limit=5)), 5)
            self.assertEqual(loads.call_count, 5)
        self.assertEqual(self.store._cache, {})

    def test_status_capture_page_does_not_change_scope_totals(self):
        for i in range(15):
            self.store.ingest(capture(str(i)), [flow(str(i), ts=i, correlation=None)], [{"kind": "sample"}])
        status = self.store.status(limit=3, offset=3, issue_limit=2)
        self.assertEqual(len(status["captures"]), 3)
        self.assertEqual(status["capture_count"], 15)
        self.assertEqual(status["canonical_flows"], 15)
        self.assertEqual(status["issue_count"], 15)
        self.assertEqual(len(status["issues"]), 2)

    def test_health_transitions_are_persistent_and_bounded(self):
        for i in range(1100):
            self.store.health("pump", state="receiving" if i % 2 else "error", error=None)
        self.assertEqual(len(self.store.events(1000)), 1000)
        self.store.health("pump", state="receiving", last_received=time.time())
        self.assertEqual(len(self.store.events(1000)), 1000)

    def test_time_rotation_preserves_processed_context(self):
        spool = Spool(self.root / "live", "pump", "scope", self.store, window=10)
        spool.feed(HEADER + PACKET)
        first = spool.segments[0]
        spool.processed[first["id"]] = first["bytes"]
        spool.opened_at -= 11
        spool.rotate_due()
        self.assertEqual(len(spool.segments), 2)
        self.assertEqual(first["path"].read_bytes(), HEADER + PACKET)
        self.assertEqual(spool.segments[-1]["bytes"], 24)

    def test_time_rotation_never_discards_unprocessed_tail(self):
        spool = Spool(self.root / "live", "pump", "scope", self.store, limit=50, window=10)
        spool.feed(HEADER + PACKET * 2)
        before = spool.segments[0]["path"].read_bytes()
        spool.opened_at -= 11
        spool.rotate_due()
        self.assertEqual(len(spool.segments), 2)
        self.assertEqual(spool.segments[0]["path"].read_bytes(), before)

    def test_packet_health_writes_are_rate_limited_without_limiting_capture(self):
        live = Live(self.store, self.root, Mock(), "unused")
        live.scope, live.adapter = "scope", Mock()
        spool, calls = Mock(), [0]
        live.spools = {"pump":spool}
        def feed(data):
            calls[0] += 1
            if calls[0] == 100:
                live.stop_event.set()
        spool.feed.side_effect = feed
        live.adapter.stream.return_value.read1.return_value = HEADER+PACKET
        with patch("module2.live.time.monotonic", return_value=10), patch.object(self.store,"health",wraps=self.store.health) as health:
            live.read("pump")
            self.assertEqual(sum(c.kwargs.get("state")=="receiving" for c in health.call_args_list), 1)
        self.assertEqual(calls[0],100)

    def test_spool_resumes_with_own_byte_watermark_not_context_size(self):
        folder = self.root / "live"
        spool = Spool(folder, "pump", "scope", self.store)
        spool.feed(HEADER + PACKET)
        record = {**capture(spool.segments[0]["id"], scope="scope"), "bytes": 1000, "spool_bytes": 24}
        self.store.ingest(record, [], [])
        resumed = Spool(folder, "pump", "scope", self.store)
        self.assertEqual(resumed.processed[record["capture_id"]], 24)

    def test_latest_packet_timestamp_is_not_processing_time(self):
        info = complete_pcap(HEADER + PACKET)[1]
        self.assertEqual(info["first_packet_time"], 100)
        self.assertEqual(info["last_packet_time"], 100)

    def test_truncated_packet_cannot_prove_exact_replay_identity(self):
        path = self.root/"truncated-packet.pcap"
        path.write_bytes(HEADER+struct.pack("<IIII",100,0,4,8)+b"test")
        self.assertEqual(complete_pcap(path.read_bytes())[1]["frames"], 1)
        self.assertEqual(packet_fingerprints(path), {})

    def test_exact_non_syn_replay_is_matched_only_when_packet_set_is_complete(self):
        fixture(self.root, flag="False")
        (self.root/"input.pcap").write_bytes(HEADER+PACKET*2)
        conn = json.loads((self.root/"conn.log").read_text())
        conn.update(proto="icmp", orig_pkts=2, resp_pkts=0)
        (self.root/"conn.log").write_text(json.dumps(conn))
        first = normalize(self.root, "one", "pump", "test")[0]
        second = normalize(self.root, "two", "mirror", "test")[0]
        self.assertEqual(first[0]["correlation_status"], "exact_packet_replay")
        self.store.ingest(capture(), first, [])
        self.store.ingest(capture("two", "mirror"), second, [])
        self.assertEqual(self.store.status()["canonical_flows"], 1)
        conn["orig_pkts"] = 3
        (self.root/"conn.log").write_text(json.dumps(conn))
        self.assertIsNone(normalize(self.root, "three", "mirror", "test")[0][0]["correlation_key"])

    def test_materialized_view_migrates_existing_observations(self):
        self.store.ingest(capture(), [flow()], [])
        with self.store.connect() as db:
            db.execute("DELETE FROM settings WHERE key='canonical_sql_v1'")
            db.execute("DELETE FROM canonical")
        reopened = Store(self.store.path)
        self.assertEqual(reopened.flows()[0]["source_ip"], "10.77.20.20")

    def test_replay_matching_uses_endpoint_time_index_not_quadratic_scan(self):
        count, reads = 1000, [0]
        class CountedRow(dict):
            def __getitem__(self, key):
                if key == "timestamp":
                    reads[0] += 1
                return super().__getitem__(key)
        rows, connections = [], []
        for i in range(count):
            row = CountedRow(dict.fromkeys(FIELDS, ""))
            row.update(source_ip="10.77.20.20", destination_ip="10.77.30.40", source_port=10000+i,
                       destination_port=9000, timestamp=100+i, frame=i+1)
            rows.append(row)
            connections.append({"ts":100+i,"uid":str(i),"id.orig_h":"10.77.20.20","id.orig_p":10000+i,
                                "id.resp_h":"10.77.30.40","id.resp_p":9000,"proto":"udp","duration":0,
                                "orig_pkts":1,"resp_pkts":0})
        (self.root/"input.pcap").write_bytes(HEADER+PACKET*count)
        (self.root/"conn.log").write_text("\n".join(json.dumps(c) for c in connections))
        with patch("module2.parsing.packet_rows", return_value=(rows, [])):
            records = normalize(self.root, "one", "pump", "test")[0]
        self.assertEqual(len(records), count)
        self.assertLess(reads[0], count*20)

    def test_rolling_context_includes_previous_packets_and_uses_own_watermark(self):
        spool = Spool(self.root/"live"/"pump", "pump", "scope", self.store, window=10)
        spool.feed(HEADER+PACKET)
        first = spool.segments[0]
        spool.processed[first["id"]] = first["bytes"]
        spool.opened_at -= 11
        spool.rotate_due()
        spool.feed(PACKET)
        sensor = Mock()
        live = Live(self.store, self.root, lambda: sensor, "unused", interval=.01)
        live.spools, live.scope = {"pump": spool}, "scope"
        observed = []
        def analyze(path, folder):
            observed.append(complete_pcap(Path(path).read_bytes())[1]["frames"])
            fixture(folder)
            live.stop_event.set()
            return {"analysis_seconds": .1}
        sensor.analyze.side_effect = analyze
        live.analyze()
        self.assertEqual(observed, [2])
        record = self.store.capture(spool.segments[-1]["id"])
        self.assertEqual(record["spool_bytes"], 44)
        self.assertTrue(record["rolling_context"])
        self.assertEqual(spool.processed[first["id"]], first["bytes"])
        restored = Spool(spool.root, "pump", "scope", self.store)
        self.assertEqual(restored.processed[first["id"]], first["bytes"])

    def test_empty_rotated_header_does_not_reanalyze_processed_context(self):
        spool = Spool(self.root/"live"/"pump", "pump", "scope", self.store, window=10)
        spool.feed(HEADER+PACKET)
        first = spool.segments[0]
        spool.processed[first["id"]] = first["bytes"]
        spool.opened_at -= 11
        spool.rotate_due()
        sensor = Mock()
        live = Live(self.store, self.root, lambda: sensor, "unused", interval=.01)
        live.spools, live.scope = {"pump": spool}, "scope"
        with patch.object(live.stop_event, "wait", side_effect=lambda _: live.stop_event.set()):
            live.analyze()
        sensor.analyze.assert_not_called()

    def test_quiet_source_gets_new_pending_grace_instead_of_old_analysis_age(self):
        spool = Spool(self.root/"quiet", "quiet", "scope", self.store)
        spool.feed(HEADER)
        self.store.health("quiet", state="receiving", analyzed_at=time.time()-3600)
        live = Live(self.store, self.root, Mock(), "unused")
        live.spools = {"quiet": spool}
        with patch("module2.live.time.monotonic", return_value=100):
            spool.feed(PACKET)
        with patch("module2.live.time.monotonic", return_value=101):
            self.assertEqual(live.status()["stale_sources"], [])
        with patch("module2.live.time.monotonic", return_value=161):
            self.assertEqual(live.status()["stale_sources"], ["quiet"])
        with patch("module2.live.time.monotonic", return_value=162):
            spool.pending_age(progress=True)
            self.assertEqual(live.status()["stale_sources"], [])
        spool.processed.update({s["id"]: s["bytes"] for s in spool.segments})
        self.assertIsNone(spool.pending_age())

    def sensor_channel(self):
        sensor = object.__new__(Sensor)
        sensor.client = Mock()
        sensor.connected = Mock(return_value=True)
        channel = Mock()
        stdout, stderr = Mock(), Mock()
        stdout.channel = channel
        sensor.client.exec_command.return_value = (Mock(), stdout, stderr)
        channel.recv_ready.return_value = False
        channel.recv_stderr_ready.return_value = False
        channel.exit_status_ready.return_value = False
        return sensor, channel, stdout, stderr

    def test_command_timeout_closes_channel_and_streams(self):
        sensor, channel, stdout, stderr = self.sensor_channel()
        with self.assertRaisesRegex(TimeoutError, "exceeded"):
            sensor.run("test", timeout=.02)
        channel.close.assert_called_once()
        stdout.close.assert_called_once()
        stderr.close.assert_called_once()

    def test_command_drains_both_windows_without_reader_threads(self):
        sensor, channel, stdout, stderr = self.sensor_channel()
        channel.recv_ready.side_effect = [True, False]
        channel.recv_stderr_ready.side_effect = [True, False]
        channel.recv.return_value = b"output"
        channel.recv_stderr.return_value = b"warning"
        channel.exit_status_ready.return_value = True
        channel.recv_exit_status.return_value = 0
        before = threading.active_count()
        self.assertEqual(sensor.run("test"), "output")
        self.assertEqual(threading.active_count(), before)

    def test_command_disconnection_is_visible(self):
        sensor, channel, stdout, stderr = self.sensor_channel()
        sensor.connected.return_value = False
        with self.assertRaises(ConnectionError):
            sensor.run("test")
        channel.close.assert_called_once()

    def test_persistent_sensor_reuses_its_container_and_one_bundle_per_job(self):
        sensor = object.__new__(Sensor)
        sensor.root, sensor.uid, sensor.gid = "/home/gns3/hiot-module2", "1000", "1000"
        sensor.container, sensor.persistent, sensor.versions = None, True, None
        sensor.sftp, sensor.client = Mock(), Mock()
        sensor.sftp.stat.return_value.st_size = 10240
        sensor.sftp.listdir.return_value = []
        def get(remote, destination):
            with tarfile.open(destination, "w") as archive:
                for name in ("conn.log", "packets.tsv", "zeek.stderr", "tshark.stderr"):
                    info = tarfile.TarInfo(name)
                    info.size = 0
                    archive.addfile(info, BytesIO(b""))
        sensor.sftp.get.side_effect = get
        sensor.run, sensor.image = Mock(return_value=""), Mock(return_value="sha256:pinned")
        sensor.inspect = Mock(return_value={"zeek": "fixture", "tshark": "fixture"})
        for i in range(2):
            sensor.analyze(self.root/"source.pcap", self.root/str(i))
        commands = [c.args[0] for c in sensor.run.call_args_list]
        self.assertEqual(sum(c.startswith("docker run -d") for c in commands), 1)
        self.assertEqual(sum(c.startswith("docker exec") for c in commands), 2)
        self.assertEqual(sensor.sftp.get.call_count, 2)
        self.assertEqual(sensor.inspect.call_count, 1)
        sensor.close()
        self.assertTrue(sensor.run.call_args.args[0].startswith("docker rm -f hiot-sensor-"))

    def api_server(self, live=None):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.store, live or Mock(), 0))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join()))
        return f"http://127.0.0.1:{server.server_port}"

    def test_http_export_streams_every_match_without_materializing_flows(self):
        self.store.ingest(capture(), [flow(ts=i, correlation=None) for i in range(250)], [])
        url = self.api_server()
        with patch.object(self.store, "flows", side_effect=AssertionError("List-based export forbidden")):
            with urllib.request.urlopen(url+"/api/export.jsonl?transport=tcp&limit=1", timeout=5) as response:
                self.assertIsNone(response.headers.get("Content-Length"))
                rows = [json.loads(line) for line in response]
        self.assertEqual(len(rows), 250)

    def test_http_rejects_nonfinite_cursor(self):
        url = self.api_server()
        with self.assertRaises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(url+"/api/flows?before=%5BNaN,%22x%22%5D")
        self.assertEqual(error.exception.code, 400)

    def test_concurrent_control_returns_conflict(self):
        live, entered, release = Mock(), threading.Event(), threading.Event()
        def start():
            entered.set()
            release.wait(5)
        live.start.side_effect = start
        live.running = True
        url = self.api_server(live)
        results = []
        def post():
            request = urllib.request.Request(url+"/api/live", data=b'{"enabled":true}', headers={"Content-Type":"application/json"})
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    results.append(response.status)
            except urllib.error.HTTPError as error:
                results.append(error.code)
        first = threading.Thread(target=post)
        first.start()
        try:
            self.assertTrue(entered.wait(3))
            post()
            self.assertIn(409, results)
        finally:
            release.set()
            first.join()


if __name__ == "__main__":
    unittest.main()

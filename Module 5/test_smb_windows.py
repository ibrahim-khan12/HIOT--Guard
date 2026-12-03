"""Reconcile offline measurements to a small hand-authored TCP capture."""
import os
import gzip
import socket
import struct
import tempfile
import unittest
from ipaddress import ip_address
from pathlib import Path

from smb_windows import extract, snapshot_capture


def capture(events):
    result = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for second, server, seq, flags, size in events:
        src, dst = ("192.0.2.1", "192.0.2.2") if server else ("192.0.2.2", "192.0.2.1")
        ports = (445, 51000) if server else (51000, 445)
        tcp = struct.pack("!HHIIBBHHH", *ports, seq, 0, 80, flags, 8192, 0, 0)
        ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 40+size, 1, 0, 64, 6, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
        packet = bytes(12) + b"\x08\x00" + ip + tcp + bytes(size)
        result.extend(struct.pack("<IIII", 1000+second, 0, len(packet), len(packet)) + packet)
    return result


EVENTS = [(0,0,100,2,0), (0,1,200,18,0), (0,0,101,16,0), (1,0,101,24,8),
          (2,1,201,24,12), (3,0,109,24,9), (3,0,109,24,9), (4,1,213,24,20),
          (4,1,233,24,30), (5,0,118,24,10), (5,0,128,24,11), (6,1,263,24,7),
          (31,0,139,17,0), (31,1,270,17,0)]


class WindowTest(unittest.TestCase):
    def report(self, events):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "fixture.pcap")
            path.write_bytes(capture(events))
            return extract(path, ip_address("192.0.2.1"), 445, os.environ.get("TSHARK", "tshark"))["streams"][0]

    def test_reconciliation(self):
        report = self.report(EVENTS)
        window, = report["windows"]
        expected = [0]*90
        for index, value in ((6,1),(11,9),(13,50),(17,21),(19,7)):
            expected[index] = value
        self.assertEqual(window["values"], expected)
        self.assertEqual(window["frames_by_second"][2:7], [[4,5],[6],[8,9],[10,11],[12]])
        self.assertEqual(report["duplicate_frames"], [7])

    def test_missing_close(self):
        report = self.report(EVENTS[:-1])
        self.assertIn("unresolved_final_exchange", report["excluded_reasons"])
        self.assertFalse(report["windows"])

    def test_open_connection_keeps_resolved_window(self):
        events = EVENTS[:12] + [(32,0,139,24,8), (33,1,270,24,12)]
        report = self.report(events)
        self.assertEqual(len(report["windows"]), 1)
        self.assertFalse(report["connection_closed"])
        self.assertEqual(report["safe_prefix_seconds"], 32)

    def test_incomplete_exchange_crossing_boundary_excludes_window(self):
        events = EVENTS[:3] + [(29,0,101,24,8), (33,1,201,16,0)]
        self.assertFalse(self.report(events)["windows"])

    def test_gap_after_first_window_preserves_prefix(self):
        events = EVENTS[:12] + [(32,0,139,24,8), (33,1,290,24,12)]
        report = self.report(events)
        self.assertEqual(len(report["windows"]), 1)
        self.assertIn("sequence_gap_overlap_or_reordering", report["excluded_reasons"])

    def test_gzip_integrity_and_plain_capture_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            plain, zipped, output = [Path(temp, name) for name in ("a.pcap", "a.pcap.gz", "out.pcap")]
            data = capture(EVENTS)
            plain.write_bytes(data)
            zipped.write_bytes(gzip.compress(data))
            self.assertEqual(snapshot_capture(plain, output, 10000),
                             snapshot_capture(zipped, output, 10000))
            zipped.write_bytes(zipped.read_bytes()[:-4])
            with self.assertRaises(EOFError):
                snapshot_capture(zipped, output, 10000)

    def test_exchange_across_window_boundary_and_idle_seconds(self):
        events = EVENTS[:3] + [(29,0,101,24,8), (30,1,201,24,12),
                               (61,0,109,17,0), (61,1,213,17,0)]
        first, second = self.report(events)["windows"]
        self.assertEqual(first["values"], [0]*90)
        self.assertEqual(second["values"], [1] + [0]*89)
        self.assertEqual(second["frames_by_second"][0], [4,5])

    def test_missing_segment(self):
        report = self.report(EVENTS[:7] + EVENTS[8:])
        self.assertIn("sequence_gap_overlap_or_reordering", report["excluded_reasons"])
        self.assertFalse(report["windows"])


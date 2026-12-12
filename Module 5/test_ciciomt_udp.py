"""Regressions specific to bounded external UDP replay."""
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from ciciomt_udp import evaluate, frozen
from verify_ciciomt_udp import compare, fixture

TSHARK = shutil.which(os.environ.get("TSHARK","tshark"))


@unittest.skipUnless(TSHARK,"Set TSHARK to the offline decoder")
class ExternalUDPTest(unittest.TestCase):
    def test_shuffled_vlan_evidence_and_chunk_carry(self):
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp)
            path=work/"scope.pcap"
            fixture(path)
            result=compare(path,work,TSHARK,100)
            self.assertEqual(result["duplicate_frames"],2)
            self.assertEqual(result["identical_bins"],45)
            self.assertEqual(result["identical_events"],21)
            self.assertEqual(result["identical_grouped"],{"udp":8,"multi_udp":4})

    def test_incomplete_capture_does_not_publish_partial_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp)
            path=work/"invalid.pcap"
            fixture(path)
            path.write_bytes(path.read_bytes()[:-1])
            with self.assertRaisesRegex(ValueError,"Incomplete PCAP"):
                evaluate(path,work,frozen(),TSHARK)
            self.assertFalse((work/"invalid.sqlite").exists())

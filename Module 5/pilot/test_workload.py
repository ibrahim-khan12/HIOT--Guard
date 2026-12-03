"""Local workload checks, independent of SMB server availability."""
import tempfile
import unittest
from pathlib import Path

from workload import execute


class WorkloadTests(unittest.TestCase):
    def test_all_scenarios_and_file_scope(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            share = root / "share"
            share.mkdir()
            existing = share / "existing.txt"
            existing.write_text("retain")
            result = execute(share, root / "results", 1, 4, 1024)
            self.assertEqual(result["status"], "complete")
            self.assertEqual(len(result["scenarios"]), 5)
            self.assertTrue(all(s["operations"] > 0 for s in result["scenarios"]))
            self.assertTrue(all(result["initial_sha256"][k] != v
                                for k, v in result["final_sha256"].items()))
            self.assertEqual(existing.read_text(), "retain")
            self.assertEqual(result["transport_validation"], "pending")
            with self.assertRaises(FileExistsError):
                execute(share, root / "results", 1, 4, 1024)

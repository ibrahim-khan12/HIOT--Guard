"""Cover empty and legacy context records in the dashboard summary."""
import sqlite3
import unittest

from dashboard import SCHEMA, ingest, summary


class DashboardSummaryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def tearDown(self):
        self.db.close()

    def test_empty_store(self):
        result = summary(self.db,False)
        self.assertEqual(len(result["detectors"]),7)
        self.assertEqual(result["endpoints"],[])
        self.assertEqual(result["events"],0)
        self.assertIsNone(result["latest_processing_epoch"])

    def test_latest_registry_context_and_legacy_assessment(self):
        events = []
        for stamp,critical in ((1000,True),(1001,False)):
            events.append(dict(detector="policy",label="Unexpected device communication",source="192.0.2.10",
                               target="192.0.2.20",vlan="",time=str(stamp),device_context={
                                   "192.0.2.10":dict(registry_name="Test endpoint",critical=critical,
                                                    classification="unassessed")}))
        ingest(self.db,dict(schema="hiot.replay.v1",capture=dict(sha256="a"*64,frames=2),
                            config_sha256="b"*64,segment="test",events=events,processed_host_epoch=None))
        result = summary(self.db,False)
        self.assertEqual(result["statuses"],{"open":1})
        self.assertEqual(result["detectors"]["policy"]["events"],2)
        self.assertEqual(result["detectors"]["policy"]["alerts"],1)
        source = next(e for e in result["endpoints"] if e["ip"]=="192.0.2.10")
        self.assertFalse(source["critical"])
        self.assertEqual(source["classification"],"unassessed")
        self.assertIsNone(result["latest_processing_epoch"])

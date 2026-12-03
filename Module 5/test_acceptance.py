"""Regression checks for clock proof, frozen-tree routing and live evidence."""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from live_capture import open_store, poll
from smb_windows import clock_equivalence
from smb_detector import predict
from test_smb_windows import capture, EVENTS


class AcceptanceTests(unittest.TestCase):
    def test_clock_proof_ignores_only_equivalent_order(self):
        def row(t,host,n):
            return {"frame.time_epoch":t,"tcp.len":str(n),"ip.src":host,"ipv6.src":"","tcp.srcport":"445"}
        rows=[row("0","a",0),row("1.001","a",5),row("1.000","b",0),row("2","b",3)]
        self.assertTrue(clock_equivalence(rows)["equivalent"])
        rows[2]["tcp.len"]="2"
        self.assertFalse(clock_equivalence(rows)["equivalent"])
        rows[2]=row("0.999","b",0)
        self.assertFalse(clock_equivalence(rows)["equivalent"])

    def test_tree_threshold_and_measurement(self):
        model=dict(schema="hiot.smb.decision-tree.v1",left=[1,-1,-1],right=[2,-1,-1],
                   threshold=[4.5,-2,-2],feature=[38,-2,-2],positive=[False,True,False])
        x=[0]*90;x[38]=4
        decision,path=predict(model,x)
        self.assertTrue(decision)
        self.assertEqual((12,"client_bytes"),(path[0]["second"],path[0]["measurement"]))
        x[38]=5
        self.assertFalse(predict(model,x)[0])

    def test_live_revision_keeps_acknowledgement_and_packet_evidence(self):
        def report(path,config,segment,tshark):
            data=path.read_bytes()
            event=dict(label="Unexpected device communication",detector="policy",target="10.77.30.30",
                       source="10.77.20.20",time="1001",vlan="",frames=[2])
            events=[event]
            if len(data)>len(capture(EVENTS[:3])):events.append(dict(event,time="1002",frames=[4]))
            return dict(capture=dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest()),events=events)
        with tempfile.TemporaryDirectory() as tmp, patch("live_capture.run",report):
            root=Path(tmp);pcap=root/"segment.pcap";db=open_store(root/"db.sqlite")
            try:
                for n in (3,4,4):
                    pcap.write_bytes(capture(EVENTS[:n]))
                    poll(db,pcap,root,{},"hospital","tshark","session")
                    if n==3:
                        db.execute("UPDATE alerts SET status='acknowledged'");db.commit()
                self.assertEqual(db.execute("SELECT severity,status FROM alerts").fetchall(),[("critical","acknowledged")])
                events=[json.loads(r[0]) for r in db.execute("SELECT body FROM events")]
                self.assertEqual(len(events),2)
                for e in events:
                    p=root/(e["capture_sha256"]+".pcap")
                    self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),p.stem)
                pcap.write_bytes(capture(EVENTS[:2]))
                with self.assertRaises(ValueError):poll(db,pcap,root,{},"hospital","tshark","session")
            finally:db.close()

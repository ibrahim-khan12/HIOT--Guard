import json
import sqlite3
import unittest
from pathlib import Path

from dashboard import SCHEMA, ingest
from replay import FIELDS, replay

CONFIG = json.loads(Path(__file__).with_name("development.json").read_text())


def packet(frame, stamp, **fields):
    row = dict.fromkeys(FIELDS, "")
    row.update({"frame.number": str(frame), "frame.time_epoch": str(stamp),
                "frame.len": "60", "frame.cap_len": "60", "ip.src": "10.77.20.20",
                "ip.dst": "10.77.30.30"})
    row.update(fields)
    return row


class ReplayTest(unittest.TestCase):
    def test_rates_and_ownership_with_duplicate_messages_in_frame(self):
        rows = [packet(1, 0), packet(8, 3)]
        for i, src in enumerate(["10.77.20.20", "10.77.20.30"], 2):
            rows.append(packet(i, 1, **{"ip.src": src, "udp.dstport": "53"}))
        rows.append(packet(4, 1, **{"mqtt.msgtype": "3|4|3", "tcp.dstport": "1883", "tcp.stream": "1"}))
        for frame, mac in enumerate(["02:00:00:00:00:01", "02:00:00:00:00:02"], 5):
            rows.append(packet(frame, 2, **{"arp.opcode": "2", "arp.src.hw_mac": mac,
                                           "arp.src.proto_ipv4": "10.77.20.20"}))
        config = dict(CONFIG, cusum={"udp": [0, 0, 0], "multi_udp": [0, 0, 1], "mqtt": [0, 0, 1]})
        events, _ = replay(rows, config, "hospital")
        by_kind = {e["detector"]: e for e in events}
        self.assertEqual(set(by_kind), {"udp", "multi_udp", "mqtt", "policy", "arp"})
        self.assertEqual(by_kind["multi_udp"]["frames"], [2, 3])
        self.assertEqual(by_kind["mqtt"]["measurements"]["count"], 2)
        self.assertEqual(by_kind["arp"]["frames"], [5, 6])
        rows[-1]["vlan.id"] = "99"
        self.assertFalse(any(e["detector"] == "arp" for e in replay(rows, config, "hospital")[0]))

    def test_refused_connections_and_grouped_idempotent_import(self):
        rows = []
        for i in range(3):
            rows.extend([packet(i*2+1, i, **{"tcp.flags.syn": "True", "tcp.stream": str(i),
                                           "tcp.dstport": str(100+i)}),
                         packet(i*2+2, i+.1, **{"ip.dst": "10.77.20.20", "ip.src": "10.77.30.30",
                                               "tcp.stream": str(i), "tcp.flags.reset": "1"})])
        events, _ = replay(rows, CONFIG, "hospital")
        self.assertEqual([e["frames"] for e in events if e["detector"] == "recon"], [list(range(1, 7))])
        report = dict(schema="hiot.replay.v1", segment="hospital", config_sha256="config",
                      capture={"sha256": "capture"}, events=events)
        with sqlite3.connect(":memory:") as db:
            db.executescript(SCHEMA)
            ingest(db, report)
            ingest(db, report)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 4)



    def test_repeat_traffic_does_not_extend_recon_memory_forever(self):
        rows = []
        for i, (t, port) in enumerate([(0, 100), (1, 101), (2, 102), (40, 100),
                                        (80, 100), (81, 101), (82, 102)]):
            rows.extend([packet(2*i+1, t, **{"tcp.flags.syn": "True", "tcp.stream": str(i),
                                             "tcp.dstport": str(port)}),
                         packet(2*i+2, t+.1, **{"ip.dst": "10.77.20.20", "ip.src": "10.77.30.30",
                                                "tcp.stream": str(i), "tcp.flags.reset": "True"})])
        events, _ = replay(rows, CONFIG, "hospital")
        self.assertEqual([float(e["time"]) for e in events if e["detector"] == "recon"], [2.1, 82.1])

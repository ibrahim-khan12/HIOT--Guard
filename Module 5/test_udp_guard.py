import json
from contextlib import closing
from pathlib import Path
import sqlite3
import unittest

from guarded_replay import replay
from replay import replay as legacy
from test_replay import packet
from udp_guard import Detector, database_events, row_events, validate


def config():
    base = json.loads(Path(__file__).with_name('development.json').read_text())
    return dict(base, udp_guard=dict(udp_pps=250, multi_udp_pps=500,
        source_pps=50, source_share=0.05, consecutive_seconds=3))


class UDPGuardTest(unittest.TestCase):
    def test_dns_packet_does_not_make_single_flood_distributed(self):
        engine = Detector(config())
        events = [e for sec in range(1, 5) for e in engine.update('', sec, 'target', {'attacker': 22502, 'dns': 1})]
        self.assertTrue(any(e['detector'] == 'udp' for e in events))
        self.assertFalse(any(e['detector'] == 'multi_udp' for e in events))

    def test_sustained_four_sources_exclude_incidental_dns(self):
        engine = Detector(config())
        counts = {'a': 19508, 'b': 21140, 'c': 5793, 'd': 17540, 'dns': 1}
        self.assertEqual(engine.update('', 1, 'target', counts), [])
        self.assertEqual(engine.update('', 2, 'target', counts), [])
        events = engine.update('', 3, 'target', counts)
        event = next(e for e in events if e['detector'] == 'multi_udp')
        self.assertEqual(event['measurements']['sources'], ['a', 'b', 'c', 'd'])
        self.assertEqual(event['measurements']['count'], 63981)
        self.assertEqual(event['measurements']['observed_target_count'], 63982)
        self.assertEqual(event['measurements']['excluded_source_counts'], {'dns': 1})

    def test_short_or_slow_benign_bursts_remain_quiet(self):
        engine = Detector(config())
        self.assertEqual(engine.update('', 1, 'target', {'a': 10000}), [])
        for sec in range(2, 20):
            self.assertEqual(engine.update('', sec, 'target', {'a': 200, 'b': 200}), [])

    def test_each_source_must_contribute_a_material_share(self):
        engine = Detector(config())
        events = [e for sec in range(1, 5) for e in engine.update('', sec, 'target', {'a': 10000, 'b': 50})]
        self.assertFalse(any(e['detector'] == 'multi_udp' for e in events))

    def test_source_churn_cannot_accumulate_distributed_persistence(self):
        engine = Detector(config())
        for sec, sources in enumerate((('a','b'), ('b','c'), ('c','d'), ('d','e')), 1):
            events = engine.update('', sec, 'target', {s:600 for s in sources})
            self.assertFalse(any(e['detector'] == 'multi_udp' for e in events))

    def test_gap_resets_and_scopes_do_not_combine(self):
        engine = Detector(config())
        for vlan, sec in (('', 1), ('', 2), ('7', 3), ('', 4), ('', 5)):
            self.assertEqual(engine.update(vlan, sec, 'target', {'a': 1000}), [])
        self.assertTrue(engine.update('', 6, 'target', {'a':1000}))

    def test_original_profile_preserves_all_existing_rules(self):
        cfg = json.loads(Path(__file__).with_name('development.json').read_text())
        rows = [packet(1, 0), packet(2, 1, **{'udp.dstport':'9'}), packet(3, 3)]
        self.assertEqual(replay(rows, cfg, 'hospital'), legacy(rows, cfg, 'hospital'))

    def test_disk_and_memory_decisions_and_evidence_agree(self):
        rows = [packet(1, 0), packet(2, 7)]
        number = 3
        for sec in range(1, 7):
            for src, count in (('10.0.0.1', 300), ('10.0.0.2', 300), ('8.8.8.8', 1)):
                for index in range(count):
                    rows.append(packet(number, sec+index/1000, **{'udp.dstport':'9','ip.src':src}))
                    number += 1
        actual = row_events(reversed(rows), config(), 'test')
        with closing(sqlite3.connect(':memory:')) as db:
            db.executescript('CREATE TABLE bins(vlan,sec,dst,src,n); CREATE TABLE seconds(vlan,sec,bad); CREATE TABLE bounds(vlan,lo,hi);')
            db.execute('INSERT INTO bounds VALUES(?,?,?)', ('',0,7000000000))
            for sec in range(1, 7):
                db.execute('INSERT INTO seconds VALUES(?,?,0)', ('',sec))
                for src, count in (('10.0.0.1',300), ('10.0.0.2',300), ('8.8.8.8',1)):
                    db.execute('INSERT INTO bins VALUES(?,?,?,?,?)', ('',sec,'10.77.30.30',src,count))
            disk = list(database_events(db,config(),'test'))
        for event in disk:
            s = event.pop('frame_selector')
            event['frames'] = sorted(int(r['frame.number']) for r in rows if r['ip.src'] in s['sources']
                and s['start'] <= float(r['frame.time_epoch']) < s['end_exclusive'] and r['udp.dstport'])
        key = lambda e:(e['time'],e['detector'],e['source'])
        self.assertEqual(sorted(actual,key=key), sorted(disk,key=key))
        self.assertTrue(actual)
        self.assertNotIn('8.8.8.8', [s for e in actual if e['detector']=='multi_udp' for s in e['measurements']['sources']])

    def test_invalid_settings_are_rejected(self):
        for field, value in (('source_share',float('nan')), ('consecutive_seconds',0), ('udp_pps', True)):
            cfg = config()
            cfg['udp_guard'][field] = value
            with self.assertRaises(ValueError):
                validate(cfg)


if __name__ == '__main__':
    unittest.main()

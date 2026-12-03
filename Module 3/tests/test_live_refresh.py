import json
import hashlib
import struct
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from module3.classification import LiveClassification
from module3.input import encode, stage
from module3.store import Store
from test_module3 import flow


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = Store(self.root/'inventory.sqlite3')
        with stage((encode(flow())+'\n',),'sensor','test',True) as (db,header):
            self.store.apply(db,header)
        self.capture={'sha256':'a'*64,'raw_retained':True}
        with self.store.connect() as db:
            db.execute('INSERT INTO captures VALUES(?,?,?,?)',('sensor','test','cap',json.dumps(self.capture)))
        self.live=LiveClassification(self.store,'test',self.root,'unused')
        self.live.load_packets=Mock(return_value=[{'src':'10.77.20.20','dst':'10.77.30.40','time':0}])
        self.asset=next(a for a in self.store.assets()['records'] if a['ip']=='10.77.20.20')

    def tearDown(self): self.tmp.cleanup()

    def row(self,*args):
        return {'category':'unknown','reason':'fixture','schema_version':'fixture','evidence':[]}

    def test_revision_race_retries_and_never_serves_old_capture(self):
        def change(*args):
            with self.store.connect() as db:
                db.execute("UPDATE sync SET revision='new',digest='new' WHERE source='sensor'")
                db.execute('UPDATE captures SET data=?',(json.dumps({**self.capture,'sha256':'b'*64}),))
            return self.row()
        self.live.analyze=Mock(side_effect=change)
        self.live.once()
        self.assertEqual(self.live.for_asset(self.store,self.asset)['state'],'pending')
        self.live.analyze=Mock(side_effect=self.row)
        self.live.once()
        current=self.live.for_asset(self.store,self.asset)
        self.assertEqual(current['state'],'current')
        self.assertEqual(current['capture_sha256'],'b'*64)
        self.live.once()
        self.assertEqual(self.live.analyze.call_count,0)  # Identical packet prefixes reuse analysis.

    def test_expired_capture_is_unavailable_after_revision_change(self):
        self.live.analyze=Mock(side_effect=self.row)
        self.live.once()
        with self.store.connect() as db:
            db.execute("UPDATE sync SET revision='new',digest='new'")
            db.execute('UPDATE captures SET data=?',(json.dumps({**self.capture,'raw_retained':False}),))
        self.assertEqual(self.live.for_asset(self.store,self.asset)['state'],'pending')
        self.live.once()
        self.assertEqual(self.live.for_asset(self.store,self.asset)['state'],'unavailable')

    def test_replaced_file_during_read_retries_missing_endpoints(self):
        def replaced(record):
            with self.store.connect() as db:
                db.execute("UPDATE sync SET revision='new',digest='new'")
                db.execute('UPDATE captures SET data=?',(json.dumps({**self.capture,'sha256':'b'*64}),))
            return []
        self.live.load_packets=Mock(side_effect=replaced)
        self.live.analyze=Mock(side_effect=self.row)
        self.live.once()
        self.assertEqual(self.live.for_asset(self.store,self.asset)['state'],'pending')
        self.live.load_packets=Mock(return_value=[{'src':'10.77.20.20','dst':'10.77.30.40','time':0}])
        self.live.once()
        self.assertEqual(self.live.for_asset(self.store,self.asset)['state'],'current')

    def test_model_cannot_use_short_demo_window(self):
        with self.assertRaisesRegex(ValueError,'120-second'):
            LiveClassification(self.store,'test',self.root,'unused',window=10,model_root=self.root)

    def test_prefix_cache_rebinds_digest_without_using_future_packets(self):
        rows=[{'src':'10.77.20.20','dst':'10.77.30.40','time':0,'frame':1}]
        self.live.analyze=Mock(return_value={
            'category':'unknown','evidence':[{'capture_sha256':'','frames':[1]}]})
        first=self.live.analyze_prefix(rows,'10.77.20.20',130,'a'*64)
        second=self.live.analyze_prefix(rows+[{'src':'10.77.20.20','dst':'10.77.30.40','time':140,'frame':2}],
                                        '10.77.20.20',150,'b'*64)
        self.assertEqual(self.live.analyze.call_count,1)
        self.assertEqual(first['evidence'][0]['capture_sha256'],'a'*64)
        self.assertEqual(second['evidence'][0]['capture_sha256'],'b'*64)
        self.live.analyze_prefix(rows,'10.77.20.20',60,'c'*64)
        self.assertEqual(self.live.analyze.call_count,2)

    def test_verified_snapshot_survives_raw_replacement_but_not_expiry(self):
        raw=bytes.fromhex('d4c3b2a1')+struct.pack('<HHIIII',2,4,0,0,65535,1)
        path=self.root/'input.pcap';path.write_bytes(raw)
        digest=hashlib.sha256(raw).hexdigest()
        record={'raw_retained':True,'sha256':digest,'raw_capture':str(path)}
        live=LiveClassification(self.store,'test',self.root,'unused')
        live.packets=Mock(return_value=[{'frame':1,'payload':b''}])
        self.assertTrue(live.load_packets(record))
        path.unlink()
        self.assertTrue(live.load_packets(record))
        self.assertEqual(live.load_packets({**record,'raw_retained':False}),[])
        self.assertEqual(live.packets.call_count,1)
        self.assertEqual((live.evidence_root/(digest+'.pcap')).read_bytes(),raw)

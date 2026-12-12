import hashlib
import json
from pathlib import Path
import struct
import tempfile
from threading import Lock
import unittest
from unittest.mock import patch

from classification_context import ClinicalContext
from module3.input import stage, encode


class ClinicalContextTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.capture = self.root / 'alert.pcap'
        self.capture.write_bytes(bytes.fromhex('d4c3b2a1') + struct.pack('<HHIIII', 2, 4, 0, 0, 65535, 1))
        self.digest = hashlib.sha256(self.capture.read_bytes()).hexdigest()
        self.reader = ClinicalContext.__new__(ClinicalContext)
        self.reader.scope, self.reader.max_age = 'session', 300
        self.reader.source_id = 'sensor'
        self.reader.evidence_root = self.root
        self.reader.lock = Lock()
        clinical = bytes.fromhex('d4c3b2a1') + struct.pack('<HHIIII', 2, 4, 0, 0, 131072, 1)
        self.clinical_digest = hashlib.sha256(clinical).hexdigest()
        (self.root / (self.clinical_digest + '.pcap')).write_bytes(clinical)
        self.old = dict(endpoint='a', category='infusion_pump', observation_end=120,
                        capture_sha256=self.clinical_digest, assessment_state='current')
        self.reader.history = {('sensor', 'session', 'a'): [self.old]}

    def tearDown(self):
        self.tmp.cleanup()

    def read(self, time):
        return self.reader.for_events(self.capture, [dict(time=time, source='a', target='b')], self.digest)

    def test_prior_context_retained_without_relabeling_its_capture(self):
        result = self.read(180)
        self.assertEqual(result['a']['category'], 'infusion_pump')
        self.assertEqual(result['a']['assessment_state'], 'historical')
        self.assertEqual(result['a']['context_age_seconds'], 60)
        self.assertEqual(result['a']['capture_sha256'], self.clinical_digest)
        self.assertEqual(result['a']['alert_capture_sha256'], self.digest)
        self.assertEqual(result['b']['category'], 'unknown')
        self.assertEqual(self.old['assessment_state'], 'current')

    def test_no_future_expired_or_cross_session_context(self):
        for stamp in (119, 421):
            self.assertEqual(self.read(stamp)['a']['category'], 'unknown')
        self.reader.scope = 'other-session'
        self.assertEqual(self.read(180)['a']['category'], 'unknown')
        self.reader.scope, self.reader.source_id = 'session', 'replacement-sensor'
        self.assertEqual(self.read(180)['a']['category'], 'unknown')

    def test_later_qualified_conflicting_evidence_supersedes_known_category(self):
        self.reader.history[('sensor', 'session', 'a')].append(
            dict(self.old, category='unknown', observation_end=170, reason='conflicting_acknowledged_workflows'))
        self.assertEqual(self.read(180)['a']['category'], 'unknown')
        self.assertEqual(self.read(160)['a']['category'], 'infusion_pump')

    def test_batch_uses_earliest_alert_and_rejects_wrong_digest(self):
        events = [dict(time=t, source='a', target='b') for t in (119, 180)]
        self.assertEqual(self.reader.for_events(self.capture, events, self.digest)['a']['category'], 'unknown')
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.reader.for_events(self.capture, events, 'wrong')

    def test_missing_or_changed_evidence_returns_unknown(self):
        path = self.root / (self.clinical_digest + '.pcap')
        path.write_bytes(b'changed')
        self.assertEqual(self.read(180)['a']['reason'], 'classification_evidence_unavailable')
        path.unlink()
        self.assertEqual(self.read(180)['a']['category'], 'unknown')


class ClinicalRegistryTests(unittest.TestCase):
    def test_explicit_registry_names_known_devices_without_registering_other_addresses(self):
        with tempfile.TemporaryDirectory() as tmp, patch('classification_context.LiveClassification'):
            root=Path(tmp)
            # A misleading name must remain configured context, not a category.
            mapping={'10.77.20.20':{'name':'Configured MRI name','role':'mri'}}
            reader=ClinicalContext(root/'context','http://127.0.0.1:8891','test',root,'tshark',root,
                                   root/'evidence',registry=mapping)
            flow=dict(schema_version='hiot.monitoring.v1',flow_id='a',observation_id='a',capture_id='cap',
                      scope='test',source_ip='10.77.20.20',destination_ip='10.77.10.90',source_port=40000,
                      destination_port=2575,transport='tcp',start_time=100.,duration=1.,origin_packets=4,
                      response_packets=3,evidence=[],observation_source='pump',connection_state='SF',
                      correlation_status='syn_fingerprint')
            with stage((encode(flow)+'\n',),'sensor','test',True) as (db,header):
                reader.store.apply(db,header)
            assets={a['ip']:a for a in reader.store.assets()['records']}
            self.assertEqual(assets['10.77.20.20']['configured']['records'],[mapping['10.77.20.20']])
            self.assertEqual(assets['10.77.20.20']['configured']['match'],'ip_based_registry')
            self.assertEqual(assets['10.77.10.90']['configured']['match'],'unregistered')
            self.assertEqual(assets['10.77.10.90']['configured']['records'],[])
            self.assertNotIn('classification',assets['10.77.20.20'])
            self.assertIn('device_category',assets['10.77.20.20']['unknown'])

    def test_omitted_registry_keeps_the_explicit_unregistered_control(self):
        with tempfile.TemporaryDirectory() as tmp, patch('classification_context.LiveClassification'):
            root=Path(tmp)
            reader=ClinicalContext(root/'context','http://127.0.0.1:8891','test',root,'tshark',root,root/'evidence')
            self.assertEqual(reader.store.registry,{})

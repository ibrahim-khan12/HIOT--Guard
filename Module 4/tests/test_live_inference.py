import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
from joblib import dump
from sklearn import __version__

from module4.evidence_v2 import analyze
from module4.final_study import source_digest
from module4.forwarding_study import Transaction
from module4.live_inference import FrozenPredictor
from test_evidence_v2 import exchange, message, packet


class FixedEstimator:
    classes_ = np.array(['infusion_pump', 'other'])

    def predict_proba(self, rows):
        return np.array([[.99, .01] for _ in rows])


class LiveInferenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        path = self.root / 'models.joblib'
        dump({'fixture': {'estimator': FixedEstimator(), 'family': 'semantics'}}, path)
        self.meta = {'version': 'module4-final-v1', 'sklearn_version': __version__,
                     'artifact_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                     'inference_source_sha256': source_digest(),
                     'selected': {'candidate': 'fixture', 'temperature': 1., 'threshold': .995}}
        self.write_metadata()

    def tearDown(self):
        self.tmp.cleanup()

    def write_metadata(self):
        (self.root / 'selection.json').write_text(json.dumps(self.meta))

    def score(self, rows, end=130, **kwargs):
        return FrozenPredictor(self.root).predict(analyze(rows, 'a', 120, end, 'f'*64), rows, 'a', 'f'*64, **kwargs)

    def two_exchanges(self):
        rows = exchange()
        second = exchange(ack_control='two')
        second[2]['payload'] = message('two')
        for p in second:
            p['stream'] = '1'
            p['frame'] += 4
            p['time'] += 4
        return rows + second

    def test_rules_model_and_packet_references_are_separate(self):
        result = self.score(self.two_exchanges())
        self.assertEqual(result['category'], 'infusion_pump')
        self.assertEqual(result['decision_basis'], 'evidence_rules')
        self.assertEqual(result['model_decision'], 'unknown')
        self.assertEqual(result['model_reason'], 'below_validation_threshold')
        self.assertEqual(result['model_score'], .99)
        self.assertEqual(result['features']['accepted_flow_rate'], 2)
        self.assertTrue(all(e['frames'] and e['capture_sha256'] == 'f'*64 for e in result['evidence']))

    def test_sparse_missing_ack_and_short_window_abstain(self):
        for rows, end in ((exchange(),130), (exchange()[:-1],130), (self.two_exchanges(),60)):
            self.assertEqual(self.score(rows,end)['category'], 'unknown')

    def test_shared_heart_rate_and_conflicting_workflows_abstain(self):
        rows = self.two_exchanges()
        for p in rows:
            p['payload'] = p['payload'].replace(b'LAB_RATE', b'HEART_RATE')
        self.assertEqual(self.score(rows)['reason'], 'shared_heart_rate_evidence')
        mixed = self.two_exchanges()
        mixed[6]['payload'] = mixed[6]['payload'].replace(b'LAB_RATE', b'GLUCOSE')
        self.assertEqual(self.score(mixed)['reason'], 'conflicting_acknowledged_workflows')

    def test_supporting_recipient_and_forwarded_workflow_abstain(self):
        rows = self.two_exchanges()
        model = FrozenPredictor(self.root)
        result = model.predict(analyze(rows,'b',120,130),rows,'b','f'*64)
        self.assertEqual(result['category'],'unknown')
        self.assertEqual(self.score(rows,forwarded=['flow_rate'])['reason'],'observed_cross_link_forwarding')

    def test_frozen_metadata_checked_before_loading_pickle(self):
        self.meta['artifact_sha256'] = '0'*64
        self.write_metadata()
        with patch('joblib.load') as load, self.assertRaises(ValueError):
            FrozenPredictor(self.root)
        load.assert_not_called()

    def test_health_check_role_requires_repeated_completed_client_exchanges(self):
        rows = self.two_exchanges()
        for offset in (0, 4):
            rows[offset + 2]['payload'] = b'GET /health HTTP/1.0\r\n\r\n'
            rows[offset + 3]['payload'] = b'HTTP/1.0 200 OK\r\n\r\n'
        # A retransmission in one stream cannot establish repetition.
        self.assertEqual(self.score(rows[:4] + rows[2:4])['observed_roles'], [])
        result = self.score(rows)
        self.assertEqual(result['category'], 'unknown')
        self.assertEqual(result['observed_roles'], ['http_health_check_client'])
        self.assertEqual([e['frames'] for e in result['evidence'] if e['protocol'] == 'HTTP'],
                         [[3, 4], [7, 8]])
        model = FrozenPredictor(self.root)
        self.assertEqual(model.predict(analyze(rows, 'b', 120, 130), rows, 'b', 'f'*64)['observed_roles'], [])
        self.assertEqual(self.score(rows, end=90)['observed_roles'], [])
        for index, changes in ((7, {'payload': b'HTTP/1.0 403 Forbidden\r\n\r\n'}),
                               (7, {'time': 131}), (7, {'time': 1}),
                               (6, {'captured': 1}), (6, {'payload': b'GET / HTTP/1.0\r\n\r\n'})):
            invalid = copy.deepcopy(rows)
            invalid[index].update(changes)
            self.assertEqual(self.score(invalid)['observed_roles'], [])

    def test_dx_role_is_directional_and_preserves_portability_abstention(self):
        rows = [packet(1, 0, 100, syn=True), packet(2, 1, 200, reverse=True, syn=True)]
        transfers = [Transaction('a', 'b', 'DICOM', ('dx_storage',), bytes([i]), 'f'*64,
                                 {'frames': [i+3], 'completed_at': 2+i},
                                 {'frames': [i+5], 'completed_at': 4+i}) for i in range(2)]
        predictor = FrozenPredictor(self.root)
        for endpoint, paired, forwarded, roles in (
                ('a', transfers, [], ['digital_xray_storage_sender']), ('b', transfers, [], []),
                ('a', transfers[:1], [], []), ('a', transfers, ['dx_storage'], [])):
            result = predictor.predict(analyze(rows, endpoint, 120, 130), rows, endpoint, 'f'*64,
                                       paired=paired, forwarded=forwarded)
            self.assertEqual(result['category'], 'unknown')
            self.assertEqual(result['observed_roles'], roles)

    def test_identifiers_do_not_change_model_features_or_decision(self):
        original = self.two_exchanges()
        renamed = copy.deepcopy(original)
        for p in renamed:
            p['src'] = {'a':'10.3.4.5','b':'10.3.4.6'}[p['src']]
            p['dst'] = {'a':'10.3.4.5','b':'10.3.4.6'}[p['dst']]
        model = FrozenPredictor(self.root)
        before = self.score(original)
        after = model.predict(analyze(renamed,'10.3.4.5',120,130),renamed,'10.3.4.5','f'*64)
        for name in ('category','features','model_candidate','model_score','model_decision'):
            self.assertEqual(before[name], after[name])

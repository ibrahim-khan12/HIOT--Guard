"""Frozen final-study inference for verified, explicitly scoped lab captures.

Workflow extraction remains unchanged. This adapter supplies no registry fields
or endpoint identifiers to the estimator and never fits or adjusts a model.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path

from . import UNKNOWN
from .final_study import (argmax, evidence, matrix, model_decision, probabilities,
                          rule_decision, source_digest, temperature_scale)
from .forwarding_study import exchanges
from .observed_roles import health_check_references


VERSION = 'hiot.lab-category.v1'


class FrozenPredictor:
    def __init__(self, folder):
        from joblib import load
        from sklearn import __version__

        folder = Path(folder)
        metadata = json.loads((folder / 'selection.json').read_text(encoding='utf8'))
        artifact = folder / 'models.joblib'
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        if (metadata['version'] != 'module4-final-v1'
                or digest != metadata['artifact_sha256']
                or source_digest() != metadata['inference_source_sha256']
                or metadata['sklearn_version'] != __version__):
            raise ValueError('Frozen classification model, inference source or environment changed')
        self.selection = metadata['selected']
        self.artifact = load(artifact)[self.selection['candidate']]
        self.digest = digest

    def predict(self, row, items, endpoint, capture_sha256, *, forwarded=(), paired=None):
        if not items:
            return row
        start = min(p['time'] for p in items if endpoint in (p['src'], p['dst']))
        prefix = [p for p in items if endpoint in (p['src'], p['dst'])
                  and p['time'] <= start + row['window_seconds']]
        paired = exchanges(prefix, capture_sha256) if paired is None else paired
        transactions = [t for t in paired if t.sender == endpoint]
        received = [t for t in paired if t.receiver == endpoint]
        features = dict(row['features'])
        features.update(Counter('accepted_' + name for t in transactions for name in t.workflows))
        features.update(Counter('forwarded_' + name for name in forwarded))
        candidate = evidence({'features': features})
        rule = rule_decision(candidate)
        estimator = self.artifact['estimator']
        probability = probabilities(estimator, matrix([{'features': features}], self.artifact['family']))
        calibrated = temperature_scale(probability, self.selection['temperature'])
        label, confidence = argmax(calibrated, estimator.classes_)[0]
        prediction, model_reason = model_decision(candidate, label, float(confidence), self.selection['threshold'])
        category = rule if rule != UNKNOWN else prediction
        reason = ('two_accepted_exchanges' if rule != UNKNOWN else model_reason)
        refs = [{'protocol': t.protocol, 'event': 'acknowledged_workflow',
                 'workflows': list(t.workflows), 'capture_sha256': capture_sha256,
                 'frames': sorted(set(t.request['frames'] + t.reply['frames'])),
                 'completed_at': t.reply['completed_at']} for t in paired]
        roles = []
        if row['features'].get('coverage_sufficient') == 1:
            if candidate[2] == 'shared_digital_xray_evidence' and features['accepted_dx_storage'] >= 2:
                roles.append('digital_xray_storage_sender')
            health_refs = health_check_references(prefix, endpoint, capture_sha256)
            if health_refs:
                roles.append('http_health_check_client')
                refs.extend(health_refs)
        return {**row, 'schema_version': VERSION, 'category': category, 'reason': reason,
                'observed_roles': roles,
                'workflow_reason': row['reason'], 'features': features,
                'method': 'final_study_selected_fallback', 'decision_basis': 'evidence_rules' if rule != UNKNOWN else 'guarded_model',
                'model_score': float(confidence), 'model_candidate': str(label),
                'model_decision': prediction, 'model_reason': model_reason,
                'model_version': 'module4-final-v1', 'model_sha256': self.digest,
                'selected_candidate': self.selection['candidate'],
                'threshold': self.selection['threshold'], 'temperature': self.selection['temperature'],
                'category_scope': 'inferred_lab_category; physical_device_unverified',
                'observed_services': sorted({'receives_hl7_observations' if t.protocol == 'HL7/MLLP'
                                             else 'receives_dicom_workflow' for t in received}),
                'evidence': row['evidence'] + refs}

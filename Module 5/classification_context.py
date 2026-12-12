"""Packet-backed device history for alerts from short or non-clinical captures."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from threading import Lock

from module3.classification import LiveClassification, handoff, inventory_version
from module3.store import Store
from module3.sync import Worker


class ClinicalContext:
    def __init__(self, folder, upstream, scope, capture_root, tshark, model_root,
                 evidence_root, direct_links=None, max_age=300, *, registry=None):
        # Registry associations are inventory context, never category evidence.
        self.store = Store(Path(folder) / 'inventory.sqlite3', registry=registry,
                           direct_links=direct_links)
        self.worker = Worker(self.store, upstream, [scope])
        self.assessment = LiveClassification(self.store, scope, capture_root, tshark,
                                             window=120, model_root=model_root)
        self.evidence_root = Path(evidence_root)
        self.evidence_root.mkdir(parents=True, exist_ok=True)
        self.scope, self.max_age = scope, max_age
        self.history, self.lock = {}, Lock()
        self.source_id = None

    def refresh(self):
        self.worker.once()
        self.assessment.once()
        rows = {}
        for asset in self.store.assets(scope=self.scope, limit=500)['records']:
            asset['classification'] = self.assessment.for_asset(self.store, asset)
            with self.store.connect() as db:
                value = handoff(asset, inventory_version(db, asset['source_id'], self.scope))
            rows[asset['ip']] = value
            with self.lock:
                if self.source_id != value['source_id']:
                    self.history.clear()
                    self.source_id = value['source_id']
            if value['assessment_state'] != 'current' or value.get('observed_seconds', 0) < 120:
                continue
            capture = Path(value['assessment_capture'])
            raw = capture.read_bytes()
            digest = value['capture_sha256']
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError('Classification evidence changed before retention')
            destination = self.evidence_root / (digest + '.pcap')
            if not destination.exists():
                pending = destination.with_suffix('.pending')
                pending.write_bytes(raw)
                pending.replace(destination)
            # The immutable prefix ends before the alert. Later bytes in the
            # retained recording cannot contribute features to that decision.
            with self.lock:
                key = (value['source_id'], value['scope'], asset['ip'])
                history = self.history.setdefault(key, [])
                history[:] = [v for v in history if v['observation_end'] != value['observation_end']]
                history.append(value)
                history.sort(key=lambda v: v['observation_end'])
                del history[:-16]
        return rows

    def for_events(self, pcap, events, digest):
        from module2.pcap import complete_pcap
        _, facts = complete_pcap(Path(pcap).read_bytes())
        if facts['sha256'] != digest:
            raise ValueError('Alert capture digest mismatch')
        # One callback serves a batch of events. Use its earliest timestamp so
        # every attached decision was already supported for every event.
        as_of = min(float(e['time']) for e in events)
        peers = {ip for e in events for ip in (*e['source'].split(', '), e['target'])}
        result = {}
        with self.lock:
            for ip in peers:
                eligible = [v for (source, scope, endpoint), history in self.history.items()
                            if source == self.source_id and scope == self.scope and endpoint == ip for v in history
                            if 0 <= as_of - v['observation_end'] <= self.max_age]
                if eligible:
                    value = deepcopy(max(eligible, key=lambda v: v['observation_end']))
                    value.update(assessment_state='historical', context_relation='prior_observation',
                                 context_age_seconds=as_of-value['observation_end'],
                                 context_max_age_seconds=self.max_age)
                    try:
                        path = self.evidence_root / (value['capture_sha256'] + '.pcap')
                        if path.stat().st_size > 32 * 1024 * 1024:
                            raise ValueError('Classification evidence exceeds its bound')
                        if hashlib.sha256(path.read_bytes()).hexdigest() != value['capture_sha256']:
                            raise ValueError('Classification evidence hash mismatch')
                    except (OSError, ValueError):
                        value = dict(endpoint=ip, scope=self.scope, category='unknown',
                                     assessment_state='unavailable', reason='classification_evidence_unavailable', evidence=[])
                else:
                    value = dict(schema_version='hiot.module4.endpoint-context.v1', endpoint=ip,
                                 scope=self.scope, assessment_state='unavailable', category='unknown',
                                 reason='no_prior_qualified_clinical_observation', evidence=[])
                value['alert_capture_sha256'] = digest
                result[ip] = value
        (self.evidence_root / (digest + '.context.json')).write_text(json.dumps(result, indent=2))
        return result

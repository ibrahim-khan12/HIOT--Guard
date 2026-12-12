"""Read-only, revision-bound Module 4 result attachment; never registry facts."""
from contextlib import nullcontext
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread


ASSESSMENT_SCOPE = "observed_workflow; physical_device_unverified"
HANDOFF_SCHEMA = "hiot.module4.endpoint-context.v1"
CAPTURE_LIMIT = 32 * 1024 * 1024
MAX_CAPTURES = 32


def inventory_version(db, source, scope):
    row = db.execute("SELECT revision,digest FROM sync WHERE source=? AND scope=?", (source, scope)).fetchone()
    return tuple(row) if row else None


def current_assessment(row):
    return {**row, "state": "current", "assessment_scope": ASSESSMENT_SCOPE}


class Classification:
    def __init__(self, path):
        path = Path(path)
        if path.stat().st_size > 16*1024*1024:
            raise ValueError("Classification projection exceeds 16 MiB")
        self.data = json.loads(path.read_text(encoding="utf-8"))
        if self.data.get("schema_version") != "hiot.classification.projection.v1":
            raise ValueError("Unsupported classification projection")
        for key in ("source_id", "scope", "inventory_revision", "inventory_digest", "capture_sha256", "records"):
            if key not in self.data:
                raise ValueError("Missing classification provenance: " + key)
        self.rows = {}
        for row in self.data["records"]:
            endpoint = row["endpoint"]
            if endpoint in self.rows:
                raise ValueError("Duplicate endpoint in classification projection")
            if row.get("schema_version") != "hiot.workflow-evidence.v2.0" or row.get("category") != "unknown":
                raise ValueError("Only the reviewed conservative workflow projection is supported")
            if not isinstance(row.get("evidence"), list) or not isinstance(row.get("workflows"), list):
                raise ValueError("Missing workflow evidence")
            self.rows[endpoint] = row

    def for_asset(self, store, asset, db=None):
        data = self.data
        if (asset["source_id"], asset["scope"]) != (data["source_id"], data["scope"]):
            return None
        row = self.rows.get(asset["ip"])
        if row is None:
            return None
        with (nullcontext(db) if db is not None else store.connect()) as reader:
            if inventory_version(reader, data["source_id"], data["scope"]) != (data["inventory_revision"], data["inventory_digest"]):
                return {"state": "stale", "reason": "inventory_changed_since_classification"}
            hashes = {json.loads(r[0]).get("sha256") for r in reader.execute("SELECT data FROM captures WHERE source=? AND scope=?", (data["source_id"], data["scope"]))}
        if data["capture_sha256"] not in hashes or any(e.get("capture_sha256") != data["capture_sha256"] for e in row["evidence"]):
            return {"state": "unverified", "reason": "capture_provenance_mismatch"}
        return current_assessment(row)


def handoff(asset, version):
    """Stable Module 4 context for a downstream detector, without registry fields."""
    assessment = asset.get("classification") or {"state": "unavailable", "reason": "assessment_unavailable"}
    state = assessment["state"]
    context = {
        "schema_version": HANDOFF_SCHEMA,
        "asset_id": asset["asset_id"],
        "source_id": asset["source_id"],
        "scope": asset["scope"],
        "endpoint": asset["ip"],
        "inventory_revision": version[0] if version else None,
        "inventory_digest": version[1] if version else None,
        "assessment_state": state,
        "reason": assessment.get("reason", "assessment_reason_unavailable"),
        "category": None,
        "workflows": [],
        "evidence": [],
    }
    if state == "current":
        for key in ("assessment_scope", "category", "workflows", "evidence", "method", "model_score",
                    "window_seconds", "observed_seconds", "capture_id", "capture_sha256", "workflow_reason",
                    "decision_basis", "model_candidate", "model_decision", "model_reason", "model_version",
                    "model_sha256", "selected_candidate", "threshold", "temperature", "category_scope", "observed_services", "assessment_capture",
                    "observation_start", "observation_end", "observed_roles"):
            if key in assessment:
                context[key] = assessment[key]
        context["assessment_version"] = assessment["schema_version"]
    return context


class LiveClassification:
    """Refresh one scope away from the HTTP and inventory synchronization threads."""

    def __init__(self, store, scope, capture_root, tshark, window=120, interval=5, model_root=None,
                 *, replay_cache=None):
        from module4.evidence_v2 import analyze, packets

        self.store = store
        self.scope = scope
        self.capture_root = Path(capture_root).resolve(strict=True)
        if not self.capture_root.is_dir():
            raise ValueError("Assessment capture root must be a directory")
        self.tshark = tshark
        self.window = window
        self.interval = interval
        self.analyze = analyze
        self.packets = packets
        self.lock = Lock()
        self.stop_event = Event()
        self.thread = None
        self.latest = None
        self.needs_refresh = False
        self.packet_cache = OrderedDict()
        self.packet_cache_sizes = {}
        self.cache_lock = Lock()
        self.prefix_cache = OrderedDict()
        self.analysis_cache = OrderedDict()
        self.retained_root = (self.capture_root / '.module4-evidence').resolve()
        if not self.retained_root.is_relative_to(self.capture_root):
            raise ValueError('Assessment evidence directory must stay within the capture root')
        self.evidence_root = Path(replay_cache).resolve() if replay_cache else self.retained_root
        self.evidence_root.mkdir(exist_ok=True)
        self.predictor = None
        if model_root is not None:
            from module4.live_inference import FrozenPredictor
            if window != 120:
                raise ValueError('Frozen live category inference requires the evaluated 120-second window')
            self.predictor = FrozenPredictor(model_root)

    def for_asset(self, store, asset, db=None):
        if asset["scope"] != self.scope or not asset["current"] or asset["address_kind"] != "unicast_address":
            return None
        with (nullcontext(db) if db is not None else store.connect()) as reader:
            version = inventory_version(reader, asset["source_id"], self.scope)
        with self.lock:
            current = self.latest
        if current is None or current[:2] != (asset["source_id"], version):
            return {"state": "pending", "reason": "awaiting_current_assessment"}
        return current[2].get(asset["ip"], {"state": "unavailable", "reason": "no_verified_capture_for_endpoint"})

    def load_packets(self, record):
        from module2.pcap import complete_pcap

        digest = record.get("sha256", "")
        if record.get("raw_retained") is not True or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            return []
        location = record.get("raw_capture")
        if not isinstance(location, str) or not Path(location).is_absolute():
            return []
        path = Path(location).resolve()
        if not path.is_relative_to(self.capture_root):
            return []
        pinned = self.evidence_root / (digest + '.pcap')
        # Module 2 retires replaced raw revisions while Module 3 can still be
        # displaying the previous committed inventory snapshot. Retain a bounded
        # verified copy for that snapshot; explicit raw expiry still fails closed.
        selected = path if path.is_file() else pinned
        if not selected.is_file() and self.evidence_root != self.retained_root:
            selected = self.retained_root / pinned.name
        with selected.open("rb") as stream:
            data = stream.read(CAPTURE_LIMIT + 1)
        if len(data) > CAPTURE_LIMIT or hashlib.sha256(data).hexdigest() != digest:
            return []
        if len(complete_pcap(data)[0]) != len(data):
            return []
        with self.cache_lock:
            valid_pin = (pinned.exists() and pinned.stat().st_size == len(data)
                         and hashlib.sha256(pinned.read_bytes()).hexdigest() == digest)
            if not valid_pin:
                with TemporaryDirectory(prefix='pin-',dir=self.evidence_root) as folder:
                    temporary = Path(folder)/'capture.pcap'
                    temporary.write_bytes(data)
                    temporary.replace(pinned)
            pinned.touch()
            retained = sorted(self.evidence_root.glob('*.pcap'), key=lambda p:p.stat().st_mtime)
            size = sum(p.stat().st_size for p in retained)
            while size > 64*1024*1024 and len(retained)>1:
                retired = retained.pop(0)
                size -= retired.stat().st_size
                retired.unlink()
        with self.cache_lock:
            if digest in self.packet_cache:
                self.packet_cache.move_to_end(digest)
                return self.packet_cache[digest]
        # Decode the verified bytes. Module 2 can replace the original file during rotation.
        with TemporaryDirectory(prefix="hiot-assessment-") as folder:
            pinned = Path(folder) / "capture.pcap"
            pinned.write_bytes(data)
            items = self.packets(pinned, self.tshark)
        with self.cache_lock:
            self.packet_cache[digest] = items
            self.packet_cache_sizes[digest] = sum(len(p['payload'])+512 for p in items)
            while len(self.packet_cache) > MAX_CAPTURES or sum(self.packet_cache_sizes.values()) > 64*1024*1024:
                retired, _ = self.packet_cache.popitem(last=False)
                self.packet_cache_sizes.pop(retired)
        return items

    @staticmethod
    def prefix_key(items):
        return hashlib.sha256(repr(items).encode()).hexdigest()

    def paired_prefix(self, items, digest):
        from dataclasses import replace
        from module4.forwarding_study import exchanges
        key = self.prefix_key(items)
        if key not in self.prefix_cache:
            self.prefix_cache[key] = exchanges(items, '')
            while len(self.prefix_cache) > 256:
                self.prefix_cache.popitem(last=False)
        self.prefix_cache.move_to_end(key)
        return [replace(event, capture_sha256=digest) for event in self.prefix_cache[key]]

    def analyze_prefix(self, items, endpoint, capture_end, digest):
        selected = [p for p in items if endpoint in (p['src'], p['dst'])]
        start = min(p['time'] for p in selected)
        prefix = [p for p in selected if p['time'] <= start+self.window]
        key = (endpoint, self.window, capture_end >= start+self.window, self.prefix_key(prefix))
        if key not in self.analysis_cache:
            self.analysis_cache[key] = self.analyze(items, endpoint, self.window, capture_end, '')
            while len(self.analysis_cache) > 64:
                self.analysis_cache.popitem(last=False)
        self.analysis_cache.move_to_end(key)
        row = deepcopy(self.analysis_cache[key])
        row['observed_seconds'] = min(self.window, max(0, capture_end-start))
        for event in row['evidence']:
            event['capture_sha256'] = digest
        return row

    def once(self):
        with self.store.connect() as db:
            db.execute("BEGIN")
            versions = db.execute("SELECT source,revision,digest FROM sync WHERE scope=?", (self.scope,)).fetchall()
            if len(versions) != 1:
                with self.lock:
                    self.latest = None
                return
            source, revision, digest = versions[0]
            version = (revision, digest)
            with self.lock:
                if self.latest is not None and self.latest[:2] == (source, version) and not self.needs_refresh:
                    return
            captures = []
            for capture_id, data in db.execute("SELECT id,data FROM captures WHERE source=? AND scope=?", (source, self.scope)):
                record = json.loads(data)
                if record.get("raw_retained") is True:
                    captures.append((capture_id, record))
            ips = {row[0] for row in db.execute("SELECT ip FROM assets WHERE source=? AND scope=? AND active=1", (source, self.scope))}
            endpoints = {ip for ip in ips if ipaddress.ip_address(ip).version == 4 and not ipaddress.ip_address(ip).is_multicast}

        def last_observed(item):
            stamp = item[1].get("last_packet_time")
            return (stamp if type(stamp) in (int, float) else 0, item[0])

        rows, views = {}, []
        selected_captures = sorted(captures, key=last_observed, reverse=True)[:MAX_CAPTURES]
        def decode(view):
            capture_id, record = view
            try:
                return capture_id, record, self.load_packets(record)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                return capture_id, record, []
        with ThreadPoolExecutor(max_workers=4) as decoders:
            views = [view for view in decoders.map(decode, selected_captures) if view[2]]
        for endpoint in sorted(endpoints):
            candidates = [view for view in views if any(endpoint in (p['src'], p['dst']) for p in view[2])]
            # Prefer the topology's directly attached capture. This selects the
            # observation view only; the mapping never enters model features.
            candidates.sort(key=lambda v: self.store.direct_links.get(v[1].get('observation_source')) == endpoint,
                            reverse=True)
            if not candidates:
                continue
            capture_id, record, items = candidates[0]
            capture_end = max(p["time"] for p in items)
            row = self.analyze_prefix(items, endpoint, capture_end, record["sha256"])
            if self.predictor:
                from module4.forwarding_study import attribute
                start = min(p['time'] for p in items if endpoint in (p['src'], p['dst']))
                cutoff = start + self.window
                paired = self.paired_prefix([p for p in items if endpoint in (p['src'],p['dst']) and p['time'] <= cutoff], record['sha256'])
                downstream = [t for t in paired
                              if t.sender == endpoint]
                upstream = [t for _, other, packets in views if other['sha256'] != record['sha256']
                            for t in self.paired_prefix([p for p in packets if p['time'] <= cutoff], other['sha256'])
                            if t.sender != endpoint]
                forwarded = [w for match in attribute(upstream, downstream) if match['upstream_sender'] is not None
                             for w in match['downstream']['workflows']]
                row = self.predictor.predict(row, items, endpoint, record['sha256'], forwarded=forwarded, paired=paired)
            observation_start = min(p['time'] for p in items if endpoint in (p['src'], p['dst']))
            rows[endpoint] = current_assessment({**row, "observation_start": observation_start,
                                                "observation_end": observation_start + row['observed_seconds'],
                                                "capture_id": capture_id, "capture_sha256": record["sha256"],
                                                "assessment_capture": str(self.evidence_root / (record['sha256']+'.pcap'))})
        # The HTTP reader compares the revision again inside its inventory read snapshot.
        # Revalidate provenance against the latest committed inventory snapshot.
        with self.store.connect() as db:
            db.execute('BEGIN')
            current_version = inventory_version(db, source, self.scope)
            if current_version != version:
                # Reuse only results whose exact capture still belongs to this
                # revision. Other endpoints remain pending for the next pass.
                current_captures = {key: json.loads(data) for key, data in db.execute(
                    'SELECT id,data FROM captures WHERE source=? AND scope=?', (source, self.scope))}
                dependencies_changed = self.predictor is not None and any(
                    current_captures.get(key, {}).get('sha256') != rec['sha256']
                    or current_captures.get(key, {}).get('raw_retained') is not True for key, rec, _ in views)
                for endpoint, row in list(rows.items()):
                    retained = current_captures.get(row['capture_id'], {})
                    if dependencies_changed or retained.get('sha256') != row['capture_sha256'] or retained.get('raw_retained') is not True:
                        rows[endpoint] = {'state': 'pending', 'reason': 'awaiting_current_assessment'}
                current_endpoints = {r[0] for r in db.execute(
                    'SELECT ip FROM assets WHERE source=? AND scope=? AND active=1', (source, self.scope))
                    if ipaddress.ip_address(r[0]).version == 4 and not ipaddress.ip_address(r[0]).is_multicast}
                for endpoint in current_endpoints - rows.keys():
                    rows[endpoint] = {'state': 'pending', 'reason': 'awaiting_current_assessment'}
            if current_version is not None and not self.stop_event.is_set():
                with self.lock:
                    # A partially refreshed snapshot must be retried even when
                    # no further inventory update occurs.
                    self.needs_refresh = any(r.get('state') == 'pending' for r in rows.values())
                    self.latest = (source, current_version, rows)

    def start(self):
        def run():
            while not self.stop_event.is_set():
                try:
                    self.once()
                except (OSError, sqlite3.Error, ValueError):
                    with self.lock:
                        self.latest = None
                self.stop_event.wait(self.interval)

        self.thread = Thread(target=run, name="module4-live-assessment", daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=1)

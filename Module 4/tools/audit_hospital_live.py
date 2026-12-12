"""Capture fresh hospital traffic and compare live workflows with category rules."""
import concurrent.futures
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from config import ROLES, NORMAL_ROLES, CAPTURE_ROLES, address
from gns3 import GNS3
from module4.evidence_v2 import packets, analyze
from module4.forwarding_study import exchanges
from module4.final_study import evidence, rule_decision
from module4.classifier import endpoint_rows, rule
from module4.replay import project
from module4.gns3_pilot_sensor import PilotSensor
from module2.pipeline import Pipeline
from module2.store import Store

OUT = ROOT / 'runs' / ('module4-live-audit-' + time.strftime('%Y%m%d-%H%M%S'))
TSHARK = r'C:\Program Files\Wireshark\tshark.exe'


def save(path, data):
    path.write_text(json.dumps(data, indent=2), encoding='utf8')


def main():
    OUT.mkdir()
    print(str(OUT), flush=True)
    m = json.loads((ROOT / 'runs/gns3-hospital-v2-manifest.json').read_text())
    lab = GNS3(m['server'], ROOT / 'runs')
    lab.manifest = m
    base = '/projects/' + m['project_id']
    closed = lab.api(base)['status'] != 'opened'
    if closed:
        lab.api(base + '/open', {})
    before = lab.api(base + '/nodes')
    started = [n['node_id'] for n in before if n['status'] != 'started' and n['node_id'] in m['nodes'].values()]
    active = []
    states = {}
    receipts = []
    captures = {}
    try:
        lab.start()
        for role in ROLES:
            states[role] = lab.agent(role, '/state')
        save(OUT / 'initial-states.json', states)
        for role in NORMAL_ROLES:
            lab.agent(role, '/action', {'action': 'stop'})
        for role in CAPTURE_ROLES:
            link = base + '/links/' + m['links'][role]
            if lab.api(link).get('capturing'):
                raise RuntimeError('Capture already occupied: ' + role)
            name = OUT.name + '-' + role + '.pcap'
            lab.api(link + '/start_capture', {'capture_file_name': name, 'data_link_type': 'DLT_EN10MB'})
            captures[role] = name
            active.append(link)
        start = time.monotonic()
        while time.monotonic() - start < 130:
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                futures = {role: pool.submit(lab.agent, role, '/action', {'action': 'probe'}) for role in NORMAL_ROLES}
                batch = {role: future.result() for role, future in futures.items()}
            receipts.append({'host_epoch': time.time(), 'replies': batch})
            print('probe round', len(receipts), 'success', sum(r.get('success', False) for r in batch.values()), flush=True)
            time.sleep(4)
    finally:
        for link in active:
            lab.api(link + '/stop_capture', {})
        save(OUT / 'receipts.json', receipts)
        for role, name in captures.items():
            url = lab.url + '/v2' + base + '/files/project-files/captures/' + name
            with urllib.request.urlopen(url, timeout=60) as source:
                (OUT / (role + '.pcap')).write_bytes(source.read(32*1024*1024))
        for role, state in states.items():
            if state.get('running') and role in NORMAL_ROLES:
                lab.agent(role, '/action', {'action': 'start'})
        for node in reversed(started):
            lab.api(base + '/nodes/' + node + '/stop', {})
        if closed:
            lab.api(base + '/close', {})
    # Use the existing independent analysis project for real Zeek processing.
    sensor_manifest = ROOT / 'runs/module4-stage2-pilot-20261124/pilot-manifest.json'
    sm = json.loads(sensor_manifest.read_text())
    sensor_base = '/projects/' + sm['project_id']
    sensor_closed = lab.api(sensor_base)['status'] != 'opened'
    if sensor_closed:
        lab.api(sensor_base + '/open', {})
    sensor = PilotSensor(sensor_manifest, TSHARK)
    monitor = Store(OUT / 'module2/monitoring.sqlite3')
    scope = OUT.name
    results = []
    for role in CAPTURE_ROLES:
        path = OUT / (role + '.pcap')
        print('analyzing', role, flush=True)
        Pipeline(monitor, OUT / 'module2', sensor).import_file(path, role, scope)
        items = packets(path, TSHARK)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        peers = {'pump': ['ehr'], 'modality': ['pacs'], 'workstation': [], 'vendor': []}
        for endpoint_role in [role, *peers.get(role, [])]:
            ip = address(endpoint_role, 'gns3')
            if not any(ip in (p['src'], p['dst']) for p in items):
                continue
            row = analyze(items, ip, 120, max(p['time'] for p in items), digest)
            own = [p for p in items if ip in (p['src'], p['dst'])]
            deadline = min(p['time'] for p in own) + 120
            events = [e for e in exchanges([p for p in own if p['time'] <= deadline], digest) if e.sender == ip]
            row['features'].update(Counter('accepted_' + w for e in events for w in e.workflows))
            candidate = evidence(row)
            results.append({'role': endpoint_role, 'endpoint': ip, 'capture': path.name,
                            'live_assessment': row, 'study_candidate': candidate,
                            'study_rule_category': rule_decision(candidate)})
    rec = project(monitor, scope, OUT)
    save(OUT / 'module3-recording.json', rec)
    save(OUT / 'original-category-rules.json', [{'ip': r['ip'], 'decision': rule(r), 'features': r['features']} for r in endpoint_rows(rec)])
    save(OUT / 'device-audit.json', results)
    monitor.close()
    if sensor_closed:
        lab.api(sensor_base + '/close', {})
    print('DONE', OUT, flush=True)


if __name__ == '__main__':
    main()

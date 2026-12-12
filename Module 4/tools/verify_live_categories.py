"""Fresh GNS3 -> live Module 2 -> Module 3 HTTP -> frozen Module 4 acceptance."""
import argparse
import concurrent.futures
import hashlib
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from config import CAPTURE_ROLES, NORMAL_ROLES, ROLES, address, registry
from gns3 import GNS3
from module2.live import Live
from module2.store import Store as Monitor
from module2.server import handler as monitor_handler
from module3.store import Store, recording
from module3.sync import Worker
from module3.classification import LiveClassification
from module3.server import handler as inventory_handler
from module4 import ROLE_LABELS
from module4.gns3_pilot_sensor import PilotSensor


def write(path, data):
    path.write_text(json.dumps(data, indent=2), encoding='utf8')


def read(url):
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.load(response)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seconds', type=int, default=300)
    parser.add_argument('--port', type=int, default=8904)
    parser.add_argument('--hold', type=int, default=180)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    manifest_path = ROOT / 'runs/gns3-hospital-v2-manifest.json'
    m = json.loads(manifest_path.read_text())
    lab = GNS3(m['server'], ROOT / 'runs'); lab.manifest = m
    base = '/projects/' + m['project_id']
    closed = lab.api(base)['status'] != 'opened'
    if closed:
        lab.api(base + '/open', {})
    before = {n['node_id']: n for n in lab.api(base + '/nodes')}
    if any(link.get('capturing') for link in lab.api(base + '/links')):
        if closed: lab.api(base + '/close', {})
        raise ValueError('Hospital capture already occupied')
    started = [nid for nid in m['nodes'].values() if before[nid].get('status') != 'started']
    write(out / 'prior-lab-state.json', {'closed':closed,'started_by_test':started})
    capture_names, states, servers, threads = {}, {}, [], []
    live = worker = assessment = monitor = None
    sensor_base = None
    sensor_closed = False
    receipts, samples = [], []
    try:
        lab.start()
        expected_digest = hashlib.sha256((ROOT / 'agent.py').read_bytes()).hexdigest()
        states = {role: lab.agent(role, '/state') for role in ROLES}
        write(out / 'actor-states.json', states)
        if any(s.get('agent_sha256') != expected_digest for s in states.values()):
            raise ValueError('A running actor does not match the reviewed source')
        for role in NORMAL_ROLES:
            lab.agent(role,'/action',{'action':'stop'})
        for role in CAPTURE_ROLES:
            name = out.name + '-' + role + '.pcap'
            lab.api(base+'/links/'+m['links'][role]+'/start_capture',
                    {'capture_file_name':name,'data_link_type':'DLT_EN10MB'})
            capture_names[role] = name
        sensor_manifest = ROOT / 'runs/module4-stage2-pilot-20261124/pilot-manifest.json'
        sm = json.loads(sensor_manifest.read_text())
        sensor_base = '/projects/' + sm['project_id']
        sensor_closed = lab.api(sensor_base)['status'] != 'opened'
        if sensor_closed: lab.api(sensor_base+'/open',{})
        transport = PilotSensor(sensor_manifest, r'C:\Program Files\Wireshark\tshark.exe')
        class Sensor:
            def analyze(self, *args): return transport.analyze(*args)
            def connected(self): return True
            def close(self): pass
        monitor = Monitor(out/'module2/monitoring.sqlite3')
        live = Live(monitor, out/'module2', Sensor, manifest_path, interval=12, workers=2, window=180)
        live.start()
        inventory = Store(out/'module3/inventory.sqlite3', registry('gns3'),
                          {role:address(role,'gns3') for role in CAPTURE_ROLES})
        assessment = LiveClassification(inventory, live.scope, out/'module2',
                        r'C:\Program Files\Wireshark\tshark.exe', window=120, interval=1,
                        model_root=ROOT/'runs/module4-final-20261126/fitted')
        upstream = ThreadingHTTPServer(('127.0.0.1',0), monitor_handler(monitor,live,0))
        dashboard = ThreadingHTTPServer(('127.0.0.1',args.port), inventory_handler(inventory,assessment))
        servers = [upstream,dashboard]
        for server in servers:
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();threads.append(thread)
        origin='http://127.0.0.1:'+str(args.port)
        worker=Worker(inventory,'http://127.0.0.1:'+str(upstream.server_port),[live.scope],interval=15)
        worker.start();assessment.start()
        print('Dashboard',origin,'scope',live.scope,flush=True)
        for role in NORMAL_ROLES:
            lab.agent(role,'/action',{'action':'start'})
        began=time.monotonic();last_probe=-30;last_sample=-10
        while time.monotonic()-began < args.seconds:
            elapsed=time.monotonic()-began
            if elapsed-last_probe>=30:
                roles=(*NORMAL_ROLES,'unregistered')
                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    tasks={role:pool.submit(lab.agent,role,'/action',{'action':'probe'}) for role in roles}
                    replies={role:f.result() for role,f in tasks.items()}
                receipts.append({'elapsed':elapsed,'replies':replies})
                write(out/'receipts.json',receipts)
                last_probe=elapsed
            if elapsed-last_sample>=10:
                listing=read(origin+'/api/assets?limit=200')
                assets={a['ip']:a for a in listing['records'] if a['ip'] in registry('gns3') or a['ip']==address('unregistered','gns3')}
                details={ip:read(origin+'/api/assets/'+a['asset_id']) for ip,a in assets.items()}
                sample={'elapsed':elapsed,'collector':live.status(),
                        'assessments':{ip:d.get('classification') for ip,d in details.items()}}
                samples.append(sample);write(out/'sustained-samples.json',samples)
                counts={}
                for d in details.values():
                    c=d.get('classification') or {};key=c.get('state','none')+':'+str(c.get('category',''))
                    counts[key]=counts.get(key,0)+1
                print(round(elapsed),'seconds',sample['collector']['state'],counts,flush=True)
                last_sample=elapsed
            time.sleep(1)
        for role in NORMAL_ROLES: lab.agent(role,'/action',{'action':'stop'})
        # Seal the live reader snapshot so a completed demonstration can be
        # inspected consistently while GNS3 links continue emitting background traffic.
        live.stop()
        worker.once()
        # Let the final captured bytes flow through the real monitoring snapshot.
        deadline=time.monotonic()+90
        details={}
        while time.monotonic()<deadline:
            listing=read(origin+'/api/assets?limit=200')
            assets={a['ip']:a for a in listing['records']}
            details={role:read(origin+'/api/assets/'+assets[address(role,'gns3')]['asset_id'])
                     for role in (*NORMAL_ROLES,'pacs','ehr','unregistered') if address(role,'gns3') in assets}
            if len(details)==15 and all((d.get('classification') or {}).get('state')=='current' for d in details.values()):
                break
            time.sleep(3)
        write(out/'dashboard-endpoints.json',details)
        source=inventory.status()['synchronizations'][0]['source']
        write(out/'module3-recording.json',recording(inventory.path,source,live.scope))
        handoffs={role:read(origin+'/api/assets/'+d['asset_id']+'/module4-handoff') for role,d in details.items()}
        write(out/'handoffs.json',handoffs)
        write(out/'health.json',monitor.health_records())
        known={role:(details.get(role,{}).get('classification') or {}).get('category') for role in ROLE_LABELS}
        result={'dashboard':origin,'scope':live.scope,'categories':known,
                'probe_successes':sum(bool(r.get('success')) for batch in receipts for r in batch['replies'].values()),
                'probe_attempts':sum(len(batch['replies']) for batch in receipts),
                'normal_source_receipts':{r:lab.agent(r,'/state') for r in ROLES},
                'current_endpoints':sum((d.get('classification') or {}).get('state')=='current' for d in details.values())}
        distinguishable = {role: label for role,label in ROLE_LABELS.items() if role not in ('monitor','ecg','xray')}
        result['category_gate'] = all(known[role] == label for role,label in distinguishable.items())
        result['abstention_gate'] = all(known[role] == 'unknown' for role in ('monitor','ecg','xray'))
        result['acceptance_passed'] = (result['category_gate'] and result['abstention_gate']
                                       and result['current_endpoints']==15
                                       and result['probe_successes']==result['probe_attempts'])
        write(out/'ready.json',result)
        print('READY',json.dumps(known),flush=True)
        until=time.monotonic()+args.hold
        while time.monotonic()<until and not (out/'finish').exists(): time.sleep(1)
    finally:
        if assessment: assessment.stop()
        if worker: worker.stop()
        if live: live.stop()
        for server in servers: server.shutdown();server.server_close()
        for role,name in capture_names.items():
            link=base+'/links/'+m['links'][role]
            try:
                lab.api(link+'/stop_capture',{})
                url=lab.url+'/v2'+base+'/files/project-files/captures/'+name
                with urllib.request.urlopen(url,timeout=60) as response:
                    raw=response.read(32*1024*1024+1)
                    if len(raw)>32*1024*1024:raise ValueError('Capture exceeds verification bound')
                    (out/(role+'.pcap')).write_bytes(raw)
            except Exception as e: print('capture cleanup',role,str(e),flush=True)
        for role,state in states.items():
            if role in NORMAL_ROLES:
                lab.agent(role,'/action',{'action':'start' if state['running'] else 'stop'})
        for nid in reversed(started): lab.api(base+'/nodes/'+nid+'/stop',{})
        if closed: lab.api(base+'/close',{})
        if sensor_closed and sensor_base: lab.api(sensor_base+'/close',{})
        if monitor: monitor.close()
        write(out/'cleanup.json',{'completed':True,'restored_project_closed':closed})
        print('Restored prior lab runtime state',flush=True)


if __name__=='__main__':main()

"""Fresh isolated GNS3 clinical continuity and frozen UDP rate-response study."""
import argparse
from collections import Counter
from contextlib import ExitStack
import base64
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from urllib.parse import urlparse
from uuid import uuid4

from gns3 import GNS3, request_json
from guarded_replay import run
from live_capture import open_store, poll
from module2.live import Spool
from module2.store import Store
from module4.evidence_v2 import packets
from module4.forwarding_study import exchanges
from udp_guard import config_digest, grouped

HERE = Path(__file__).resolve().parent
ROLES = ('primary','secondary','receiver')


def save(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value,indent=2),encoding='utf8')
    temporary.replace(path)


def record(lab, worker, config, folder, case, tshark):
    folder.mkdir()
    evidence = folder/'evidence'
    evidence.mkdir()
    database = folder/'alerts.sqlite'
    open_store(database).close()
    spool = Spool(folder/'spool','receiver',folder.name,Store(folder/'spool.sqlite'),limit=8*1024**2,window=600)
    link = '/projects/'+lab.manifest['project_id']+'/links/'+lab.manifest['links']['receiver']
    stop = threading.Event()
    errors, observed = [], {}
    result = dict(case, capture_group=lab.manifest['project_id'], status='running')
    save(folder/'result.json',result)
    clinical_before = worker('primary')['clinical_count']
    with ExitStack() as cleanup:
        lab.api(link+'/start_capture',{'capture_file_name':folder.name+'.pcap','data_link_type':'DLT_EN10MB'})
        cleanup.callback(lab.api,link+'/stop_capture',{})
        stream = lab.stream('receiver')
        def read():
            try:
                while not stop.is_set():
                    chunk = stream.read1(65536)
                    if not chunk:
                        break
                    spool.feed(chunk)
            except Exception as error:
                if not stop.is_set():
                    errors.append(repr(error))
        def observe():
            db = open_store(database)
            try:
                while not stop.is_set():
                    for path in spool.root.glob('segment-*.pcap'):
                        poll(db,path,evidence,config,'guard-gns3',tshark,folder.name)
                    for row in db.execute('SELECT body FROM events'):
                        event = json.loads(row[0])
                        key = (event['detector'], event['source'], event['target'], event['time'])
                        observed.setdefault(key,dict(event=event,observed_host_epoch=time.time()))
                    stop.wait(.5)
            except Exception as error:
                errors.append(repr(error))
            finally:
                db.close()
        threads = [threading.Thread(target=fn,daemon=True) for fn in (read,observe)]
        for thread in threads:
            thread.start()
        def close_threads():
            stop.set()
            stream.close()
            for thread in threads:
                thread.join(30)
            if any(t.is_alive() for t in threads):
                raise RuntimeError('Capture observer did not stop')
        cleanup.callback(close_threads)
        time.sleep(3)
        if case['kind'] != 'normal':
            start = worker('primary')['epoch']+2
            senders = ('primary',) if case['kind']=='single' else ('primary','secondary')
            for role in senders:
                worker(role,dict(action='send',run=case['run'],rate=case['pps_per_source'],seconds=8,start=start))
            deadline = time.monotonic()+20
            while time.monotonic()<deadline:
                receipts = [r for role in senders for r in worker(role)['receipts'] if r['run']==case['run']]
                if len(receipts)==len(senders):
                    result['sender_receipts'] = receipts
                    break
                time.sleep(.5)
            else:
                raise TimeoutError('Sender receipts incomplete')
            time.sleep(5)
        else:
            time.sleep(60)
        if errors:
            raise RuntimeError(str(errors))
    files = sorted(spool.root.glob('segment-*.pcap'))
    if len(files)!=1:
        raise ValueError('Expected one complete capture per case')
    path = files[0]
    report = run(path,config,'guard-gns3',tshark)
    save(folder/'replay.json',report)
    result.update(capture=report['capture'], health=report['health'], grouped=grouped(report),
                  live_events=list(observed.values()))
    clinical, cursor = [], clinical_before
    end = worker('primary')['clinical_count']
    while cursor < end:
        page = worker('primary',path='/clinical?start='+str(cursor)+'&end='+str(end))
        if page['next'] <= cursor:
            raise ValueError('Clinical receipt pagination did not progress')
        clinical.extend(page['receipts'])
        cursor = page['next']
    result['clinical_receipts'] = clinical
    rows = packets(path,tshark)
    paired = exchanges(rows,report['capture']['sha256'])
    result['accepted_clinical_exchanges'] = dict(Counter(t.protocol for t in paired))
    result['clinical_packet_examples'] = []
    for protocol in ('HL7/MLLP','DICOM'):
        example = next((t for t in paired if t.protocol==protocol),None)
        if example:
            result['clinical_packet_examples'].append(example.evidence() | {'digest':example.digest.hex()})
    if case['kind'] == 'normal':
        result['false_alerts'] = sum(g['groups'] for g in result['grouped'])
        result['reviewed_seconds'] = max(0,float(report['capture']['last_epoch'])-float(report['capture']['first_epoch']))
    else:
        # Use the independent UDP decoder for onset. The clinical extractor
        # supplies TCP payloads only and cannot attribute UDP sequence IDs.
        import csv
        import io
        import subprocess
        fields = 'frame.number frame.time_epoch ip.src ip.dst udp.dstport udp.payload'.split()
        command = [tshark,'-n','-r',str(path),'-Y','udp.dstport==19000','-T','fields']
        for field in fields:
            command.extend(('-e',field))
        output = subprocess.check_output(command,text=True)
        datagrams = []
        for values in csv.reader(io.StringIO(output),delimiter='\t'):
            r = dict(zip(fields,values,strict=True))
            if bytes.fromhex(r['udp.payload'].replace(':','')).startswith(('GUARD|'+case['run']+'|').encode()):
                datagrams.append(r)
        if not datagrams:
            raise ValueError('No matching UDP run payloads in capture')
        onset = min(float(r['frame.time_epoch']) for r in datagrams)
        finish = max(float(r['frame.time_epoch']) for r in datagrams)
        result['packet_onset_epoch'] = onset
        result['observed_udp_packets'] = dict(Counter(r['ip.src'] for r in datagrams))
        kind = 'udp' if case['kind']=='single' else 'multi_udp'
        matching = [e for e in report['events'] if e['detector']==kind and e['target']=='192.0.2.30']
        result['detected'] = bool(matching)
        result['packet_clock_delay_seconds'] = min(float(e['time']) for e in matching)-onset if matching else None
        result['delivered_live'] = any(v['event']['detector']==kind and v['event']['target']=='192.0.2.30' for v in observed.values())
        result['during_burst_clinical_exchanges'] = dict(Counter(t.protocol for t in paired
            if onset <= t.reply['completed_at'] <= finish))
    result['status'] = 'completed'
    save(folder/'result.json',result)
    print(json.dumps({k:result[k] for k in ('kind','pps_per_source','status','accepted_clinical_exchanges','detected','delivered_live','packet_clock_delay_seconds','false_alerts') if k in result}),flush=True)
    return result


def study(args):
    args.out.mkdir(parents=True,exist_ok=False)
    config = json.loads(args.profile.read_text())
    profile_hash = config_digest(config)
    source = (HERE/'pilot/udp_guard_worker.py').read_bytes()
    plan = dict(profile=config,config_sha256=profile_hash,worker_sha256=hashlib.sha256(source).hexdigest(),
        scope='One fresh isolated three-node GNS3 capture group with concurrent synthetic HL7 and DICOM',
        cases=[dict(kind='normal',pps_per_source=0,run=uuid4().hex)]+
            [dict(kind=kind,pps_per_source=rate,run=uuid4().hex) for kind in ('single','multi') for rate in (25,100,300,600)])
    save(args.out/'plan.json',plan)
    lab = GNS3(args.server,args.out)
    token = secrets.token_hex(24)
    project = lab.api('/projects',dict(name='UDP guard fresh validation '+uuid4().hex[:8]))['project_id']
    manifest = dict(server=args.server,project_id=project,nodes={},links={})
    lab.manifest = manifest
    save(args.out/'manifest.json',manifest)
    results = dict(plan=plan,cases=[],errors=[])
    def worker(role,data=None,path='/state'):
        node = lab.api('/projects/'+project+'/nodes/'+manifest['nodes'][role])
        return request_json('http://'+urlparse(args.server).hostname+':'+str(node['console'])+path,
            data,{'Authorization':'Bearer '+token},timeout=10)
    with ExitStack() as cleanup:
        def restore():
            for node in lab.api('/projects/'+project+'/nodes'):
                if node.get('status')=='started':
                    lab.api('/projects/'+project+'/nodes/'+node['node_id']+'/stop',{})
            lab.api('/projects/'+project+'/close',{})
        cleanup.callback(restore)
        try:
            base = '/projects/'+project
            switch = lab.api(base+'/nodes',dict(compute_id='local',node_type='ethernet_switch',name='guard-switch'))
            encoded = base64.b64encode(source).decode()
            command = 'python -u -c "import base64;exec(base64.b64decode(\''+encoded+'\'))"'
            for index, role in enumerate(ROLES):
                node = lab.api(base+'/nodes',dict(compute_id='local',node_type='docker',console_type='http',name=role,
                    properties=dict(image='iomt-hospital:2',adapters=1,console_http_port=8080,start_command=command,
                                    environment='GUARD_ROLE='+role+'\nGUARD_TOKEN='+token)))
                manifest['nodes'][role] = node['node_id']
                link = lab.api(base+'/links',dict(nodes=[dict(node_id=node['node_id'],adapter_number=0,port_number=0),
                    dict(node_id=switch['node_id'],adapter_number=0,port_number=index)]))
                manifest['links'][role] = link['link_id']
                save(args.out/'manifest.json',manifest)
                lab.api(base+'/nodes/'+node['node_id']+'/start',{})
            for role in ROLES:
                deadline = time.monotonic()+60
                while time.monotonic()<deadline:
                    try:
                        state = worker(role)
                        if state['error']:
                            raise ValueError(state['error'])
                        if state['ready']:
                            break
                    except (OSError,RuntimeError):
                        pass
                    time.sleep(.5)
                else:
                    raise TimeoutError('Worker unavailable: '+role)
            worker('primary',dict(action='clinical',enabled=True))
            time.sleep(4)
            for index, case in enumerate(plan['cases']):
                result = record(lab,worker,config,args.out/f'case-{index:02d}',case,args.tshark)
                results['cases'].append(result)
                save(args.out/'results.json',results)
            if profile_hash != config_digest(json.loads(args.profile.read_text())):
                raise ValueError('Profile changed during study')
        except Exception as error:
            results['errors'].append(repr(error))
            save(args.out/'results.json',results)
            raise
    save(args.out/'results.json',results)


def summarize(folder):
    results = json.loads((folder/'results.json').read_text())
    if results['errors'] or len(results['cases']) != len(results['plan']['cases']):
        raise ValueError('Study incomplete; inspect results and retained captures')
    scorecard = dict(schema='hiot.udp-guard-gns3.v1', scope=results['plan']['scope'],
        config_sha256=results['plan']['config_sha256'], profile=results['plan']['profile']['udp_guard'],
        capture_groups=1, cases=[], limitations=[
            'One isolated synthetic GNS3 group with the same three nodes across cases.',
            'Live delivery means persistence by the polling observer; dashboard HTTP latency was not measured.',
            'Packet-clock delay begins at the first captured datagram carrying the independently generated run ID.',
            'Short clinical control exposure cannot establish a deployment-wide false-alert rate.'])
    for index, row in enumerate(results['cases']):
        if row['status'] != 'completed':
            raise ValueError('Incomplete case')
        receipts = row['clinical_receipts']
        value = dict(kind=row['kind'],pps_per_source=row['pps_per_source'],
            capture_sha256=row['capture']['sha256'], case_folder=f'case-{index:02d}',
            accepted_clinical_exchanges=row['accepted_clinical_exchanges'],
            completed_clinical_receipts=len(receipts),
            failed_clinical_receipts=sum(not(r['hl7'] and r['dicom']) for r in receipts),
            health=row['health'])
        for name in ('false_alerts','reviewed_seconds','detected','delivered_live','packet_clock_delay_seconds',
                     'observed_udp_packets','during_burst_clinical_exchanges'):
            if name in row:
                value[name] = row[name]
        if 'sender_receipts' in row:
            value['sent_packets'] = sum(r['sent'] for r in row['sender_receipts'])
            value['captured_packets'] = sum(row['observed_udp_packets'].values())
            value['sent_capture_counts_match'] = value['sent_packets'] == value['captured_packets']
        scorecard['cases'].append(value)
    save(folder/'scorecard.json',scorecard)
    print(json.dumps(scorecard,indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server',default='http://192.168.209.142')
    parser.add_argument('--profile',type=Path,default=HERE/'results/udp-guard-profile.json')
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--tshark',default='C:/Program Files/Wireshark/tshark.exe')
    parser.add_argument('--summarize',action='store_true',help='Summarize the completed run without contacting GNS3')
    args = parser.parse_args()
    if args.summarize:
        summarize(args.out)
    else:
        study(args)

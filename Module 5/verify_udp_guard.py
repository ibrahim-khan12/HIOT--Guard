"""Exercise the frozen guard through decoded PCAPs and the live alert store."""
import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import random
import sqlite3
import struct

from ciciomt_udp import evaluate, frozen
from guarded_replay import run
from live_capture import open_store, poll
from udp_guard import database_events, grouped


def capture(path, scenario, seed):
    generator = random.Random(seed)
    packets = []

    def add(second, source, index):
        data = (bytes(12)+bytes.fromhex('08004500002400014000401100000a0000')+bytes([source])
                +bytes.fromhex('0a0000fa')+struct.pack('>HHHHII',40000,9999,16,0,0,index))
        data = data.ljust(60,b'\0')
        packets.append(struct.pack('<IIII',second,index,len(data),len(data))+data)

    add(0, 1, 0)
    add(8, 1, 0)
    for second in range(1, 7):
        if scenario == 'benign':
            counts = {1: 120, 2: 80}
        elif scenario == 'short_burst':
            counts = {1: 5000 if second == 3 else 20}
        elif scenario == 'single_with_incidental_sender':
            counts = {1: 5000, 2: 1}
        else:
            counts = {1: 2000, 2: 2000, 3: 2000, 4: 1}
        for source, n in counts.items():
            for index in range(1, n+1):
                add(second, source, index)
    packets.append(packets[len(packets)//2])
    generator.shuffle(packets)
    with path.open('xb') as output:
        output.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        output.writelines(packets)


def verify(profile_path, out, tshark):
    config = json.loads(profile_path.read_text())
    out.mkdir(parents=True, exist_ok=False)
    result = dict(purpose='fresh generated PCAP software verification; no real-world accuracy claim', cases=[])
    for seed, scenario in enumerate(('benign','short_burst','single_with_incidental_sender','distributed_with_incidental_sender'),20261207):
        path = out/(scenario+'.pcap')
        capture(path,scenario,seed)
        memory = run(path, config, 'test', tshark)
        evaluate(path,out,frozen(),tshark,block=20000)
        database = out/(path.stem+'.sqlite')
        with closing(sqlite3.connect(database.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            disk = list(database_events(db,config,'test'))
            for event in disk:
                s = event.pop('frame_selector')
                placeholders = ','.join('?' for _ in s['sources'])
                event['frames'] = [r[0] for r in db.execute(f'''SELECT p.frame FROM p JOIN flows f ON f.id=p.flow
                    WHERE p.t>=? AND p.t<? AND f.vlan=? AND f.dst=? AND f.src IN ({placeholders}) ORDER BY p.frame''',
                    (s['start']*10**9,s['end_exclusive']*10**9,s['vlan'],s['target'],*s['sources']))]
        key = lambda e:(e['time'],e['detector'],e['source'])
        expected = sorted((e for e in memory['events'] if e['detector'] in ('udp','multi_udp')),key=key)
        if expected != sorted(disk,key=key):
            raise ValueError('Memory/disk evidence disagreement: '+scenario)
        kinds = {e['detector'] for e in expected}
        want = (set() if scenario in ('benign','short_burst') else {'udp'} if scenario.startswith('single') else {'udp','multi_udp'})
        if kinds != want:
            raise ValueError('Unexpected detector result: '+scenario)
        if any('10.0.0.4' in e['measurements']['sources'] for e in expected if e['detector']=='multi_udp'):
            raise ValueError('Incidental sender became a distributed contributor')
        live = out/(scenario+'-live.sqlite')
        evidence = out/(scenario+'-evidence')
        evidence.mkdir()
        db = open_store(live)
        try:
            poll(db,path,evidence,config,'test',tshark,scenario)
            stored = [json.loads(r[0]) for r in db.execute('SELECT body FROM events')]
            projected = [{k:v for k,v in event.items()
                          if k not in ('device_context','capture_sha256','severity_reason')}
                         for event in stored]
            if sorted(projected,key=key) != sorted(memory['events'],key=key):
                raise ValueError('Live event store differs from replay')
            if any(event['capture_sha256'] != memory['capture']['sha256'] for event in stored):
                raise ValueError('Live capture reference differs from replay')
            before = db.execute('SELECT count(*) FROM events').fetchone()[0]
            poll(db,path,evidence,config,'test',tshark,scenario)
            if db.execute('SELECT count(*) FROM events').fetchone()[0] != before:
                raise ValueError('Repeated poll duplicated events')
        finally:
            db.close()
        result['cases'].append(dict(scenario=scenario, seed=seed, capture_sha256=memory['capture']['sha256'],
            duplicate_frames=memory['duplicate_frames'], event_counts=dict(Counter(e['detector'] for e in expected)),
            grouped=grouped(memory), disk_evidence_equal=True, live_store_equal=True, repeat_poll_idempotent=True))
    (out/'verification.json').write_text(json.dumps(result,indent=2))
    print(json.dumps(result))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--tshark',default='C:/Program Files/Wireshark/tshark.exe')
    args=parser.parse_args()
    verify(args.profile,args.out,args.tshark)

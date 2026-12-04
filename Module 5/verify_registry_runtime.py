"""Verify live inventory names, alert names and registry-independent predictions."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3

from config import NORMAL_ROLES, address, registry
from module3.classification import LiveClassification
from module3.store import Store
from module4.evidence_v2 import packets


def verify(folder, model, tshark):
    data=json.loads((folder/'results.json').read_text())
    classification=json.loads((folder/'classification-verification.json').read_text())
    if not classification['passed']:
        raise ValueError('Independent packet/classification verification did not pass')
    mapping=registry('gns3')
    report={'inventory':{},'alerts':[]}
    for phase in ('normal_inventory','final_inventory'):
        assets={a['ip']:a for a in data[phase]['records']}
        expected={address(role,'gns3') for role in (*NORMAL_ROLES,'pacs','ehr')}
        for ip in expected:
            value=assets[ip]['configured']
            if value['match']!='ip_based_registry' or value['records']!=[mapping[ip]]:
                raise ValueError('Wrong inventory registry context: '+ip)
        unknown=[a for ip,a in assets.items() if ip not in mapping]
        if not unknown or any(a['configured']['records'] or a['configured']['match']!='unregistered' for a in unknown):
            raise ValueError('Unconfigured endpoints were not retained as unregistered')
        report['inventory'][phase]={'matched':{ip:mapping[ip]['name'] for ip in sorted(expected)},
                                    'unregistered_endpoints':[a['ip'] for a in unknown]}
    for item in data['runs']:
        event=item['observations'][0]['event']
        names={}
        for ip,value in event['device_context'].items():
            expected=mapping.get(ip)
            if value.get('registry_name') != (expected['name'] if expected else None):
                raise ValueError('Incorrect alert registry name: '+ip)
            if expected:
                names[ip]=value['registry_name']
        peers=set(event['source'].split(', ')+[event['target']])
        if peers & mapping.keys() != names.keys():
            raise ValueError('Missing known endpoint name in alert')
        report['alerts'].append({'scenario':item['scenario'],'names':names})
    # The live spool can advance after the final assessment. Compare controls
    # using the ten medical decisions' retained clinical views, not later tails.
    control=folder/'registry-independence'
    control.mkdir(exist_ok=True)
    original=folder/'clinical-context/inventory.sqlite3'
    saved=sqlite3.connect(original.resolve().as_uri()+'?mode=ro',uri=True)
    with closing(saved):
        source,scope,revision,digest=saved.execute('SELECT source,scope,revision,digest FROM sync').fetchone()
        config=json.loads(saved.execute('SELECT data FROM settings WHERE key=?',
                                       (f'config:{source}:{scope}',)).fetchone()[0])
        metadata={cid:json.loads(raw) for cid,raw in saved.execute('SELECT id,data FROM captures')}
        captures={}
        for ip,value in data['final_classification'].items():
            if not ip.startswith('10.77.20.'):
                continue
            cid,checksum=value['capture_id'],value['capture_sha256']
            location=folder/'evidence'/(checksum+'.pcap')
            if hashlib.sha256(location.read_bytes()).hexdigest()!=checksum:
                raise ValueError('Clinical comparison capture mismatch: '+checksum)
            pinned=control/(checksum+'.pcap')
            shutil.copyfile(location,pinned)
            items=packets(pinned,tshark)
            record={**metadata[cid],'sha256':checksum,'raw_capture':str(pinned.resolve()),
                    'raw_retained':True,'first_packet_time':min(p['time'] for p in items),
                    'last_packet_time':max(p['time'] for p in items)}
            captures[cid]=json.dumps(record)
        report['independence_capture_views']=len(captures)
        decisions=[]
        misleading={ip:{**v,'name':'Deliberately conflicting configured name','role':'unrelated'} for ip,v in mapping.items()}
        for name,records in [('without_registry',{}),('misleading_registry',misleading)]:
            output=control/name
            output.mkdir(exist_ok=True)
            path=output/'inventory.sqlite3'
            with closing(sqlite3.connect(path)) as db:
                saved.backup(db)
                db.execute('DELETE FROM captures')
                db.executemany('INSERT INTO captures VALUES(?,?,?,?)',
                               [(source,scope,cid,raw) for cid,raw in captures.items()])
                db.commit()
            store=Store(path,records,config['direct_links'])
            with store.connect() as staged:
                store.apply(staged,dict(source_id=source,scope=scope,revision=revision,digest=digest,mode='imported_snapshot'))
            assessment=LiveClassification(store,scope,control,tshark,model_root=model,replay_cache=output/'evidence')
            assessment.once()
            values={a['ip']:assessment.for_asset(store,a) for a in store.assets(scope=scope,limit=500)['records']}
            for value in values.values():
                if value:
                    # Each control retains its own verified copy of identical bytes.
                    value.pop('assessment_capture',None)
            # Registry metadata is excluded; compare the complete inference outputs.
            decisions.append(values)
        if decisions[0]!=decisions[1]:
            raise ValueError('Registry metadata altered category inference')
        for ip,value in data['final_classification'].items():
            if ip.startswith('10.77.20.') and decisions[0][ip]['category']!=value['category']:
                raise ValueError('Final category did not reproduce from the same captures: '+ip)
    report['classification_registry_independence']=True
    report['passed']=len(report['alerts'])==6 and data['passed']
    (folder/'registry-verification.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('--model',type=Path,default=Path('runs/module4-final-20261126/fitted'))
    parser.add_argument('--tshark',default='C:/Program Files/Wireshark/tshark.exe')
    args=parser.parse_args()
    print(json.dumps(verify(args.folder,args.model,args.tshark),indent=2))

"""Reconcile saved live dashboard decisions with inventory and packet bytes."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from config import ROLES,address
from module2.sensor import tshark_fields
from module4 import ROLE_LABELS


def load(path):return json.loads(path.read_text(encoding='utf8'))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    args=parser.parse_args();folder=args.folder
    endpoints=load(folder/'dashboard-endpoints.json')
    rec=load(folder/'module3-recording.json');handoffs=load(folder/'handoffs.json')
    ready=load(folder/'ready.json');samples=load(folder/'sustained-samples.json')
    db=sqlite3.connect(folder/'module3/inventory.sqlite3')
    captures={key:json.loads(raw) for key,raw in db.execute('SELECT id,data FROM captures')};db.close()
    proof=[];wire={}
    for role,detail in endpoints.items():
        c=detail.get('classification') or {}
        if c.get('state')!='current':raise ValueError(role+' is not current')
        cap=captures[c['capture_id']];path=Path(c.get('assessment_capture',cap['raw_capture']))
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        if digest!=c['capture_sha256'] or digest!=cap['sha256']:raise ValueError('Capture mismatch: '+role)
        if handoffs[role]['inventory_revision']!=rec['revision'] or handoffs[role]['capture_sha256']!=digest:
            raise ValueError('Handoff revision mismatch: '+role)
        if digest not in wire:
            fields=('frame.number','tcp.stream','ip.src','ip.dst','tcp.payload')
            output=subprocess.run([r'C:\Program Files\Wireshark\tshark.exe',*tshark_fields(path,fields)],
                                  capture_output=True,text=True,check=True).stdout
            wire[digest]=[{**dict(zip(fields,row)), 'payload':bytes.fromhex(row[4].replace(':',''))}
                          for row in csv.reader(io.StringIO(output),delimiter='\t') if len(row)==len(fields)]
        frames={int(p['frame.number']) for p in wire[digest]}
        cited={frame for event in c['evidence'] for frame in event['frames']}
        if any(e['capture_sha256']!=digest or not set(e['frames']).issubset(frames) for e in c['evidence']):
            raise ValueError('Invalid frame references: '+role)
        ip=address(role,'gns3')
        measurement={
            'pump':('LAB_RATE','flow_rate'),'monitor':('HEART_RATE','heart_rate'),
            'ecg':('ECG_HEART_RATE','heart_rate'),'lab_analyzer':('GLUCOSE','glucose'),
            'ventilator':('RESPIRATORY_RATE','respiratory_rate'),'dialysis':('BLOOD_FLOW','blood_flow')}.get(role)
        pairs=[]
        if measurement:
            code,kind=measurement
            for p in wire[digest]:
                if p['ip.src']!=ip or (code+'^Measurement^99HIOT').encode() not in p['payload']:continue
                match=re.search(rb'\|ORU\^R01\|([^|\r]+)\|P\|',p['payload'])
                if not match:continue
                reply=next((q for q in wire[digest] if q['tcp.stream']==p['tcp.stream'] and q['ip.dst']==ip
                            and b'MSA|AA|'+match[1]+b'\r' in q['payload']),None)
                if reply and {int(p['frame.number']),int(reply['frame.number'])}.issubset(cited):
                    pairs.append({'request_frame':int(p['frame.number']),'ack_frame':int(reply['frame.number'])})
            if len(pairs)<2:raise ValueError('Insufficient independently checked HL7 exchanges: '+role)
            kinds={k for flow in rec['flows'] if flow['source_ip']==ip for e in flow['evidence']
                   for k in e.get('metadata',{}).get('measurement_kinds',[])}
            if kind not in kinds:raise ValueError('Module 3 measurement missing: '+role)
            if c['features'].get('unmapped_observations',0):raise ValueError('Unmapped observation remains: '+role)
        dicom_uid={'modality':'1.2.840.10008.5.1.4.1.1.2','mri':'1.2.840.10008.5.1.4.1.1.4',
                   'ultrasound':'1.2.840.10008.5.1.4.1.1.6.1','xray':'1.2.840.10008.5.1.4.1.1.1.1'}.get(role)
        dicom_pairs=[]
        if dicom_uid:
            fields=('frame.number','tcp.stream','ip.src','_ws.col.Info','dicom.pctx.abss.syntax')
            output=subprocess.run([r'C:\Program Files\Wireshark\tshark.exe',*tshark_fields(path,fields,all_occurrences=True,display_filter='dicom')],
                                  capture_output=True,text=True,check=True).stdout
            decoded=[dict(zip(fields,row)) for row in csv.reader(io.StringIO(output),delimiter='\t') if len(row)==len(fields)]
            for p in decoded:
                rq=re.search(r'C-STORE-RQ ID=(\d+)',p['_ws.col.Info'])
                if p['ip.src']!=ip or not rq or int(p['frame.number']) not in cited:continue
                proposal=next((q for q in decoded if q['tcp.stream']==p['tcp.stream'] and q['ip.src']==ip
                               and dicom_uid in q['dicom.pctx.abss.syntax']),None)
                reply=next((q for q in decoded if q['tcp.stream']==p['tcp.stream'] and q['ip.src']!=ip
                            and 'C-STORE-RSP ID='+rq[1]+' (Success)' in q['_ws.col.Info']
                            and int(q['frame.number']) in cited),None)
                if proposal and reply:dicom_pairs.append({'proposal_frame':int(proposal['frame.number']),
                    'request_frame':int(p['frame.number']),'success_frame':int(reply['frame.number'])})
            if len(dicom_pairs)<2:raise ValueError('Insufficient independently decoded DICOM stores: '+role)
            offered={uid for f in rec['flows'] if f['source_ip']==ip for e in f['evidence']
                     for uid in e.get('metadata',{}).get('requested_abstract_syntax_uids',[])}
            if dicom_uid not in offered:raise ValueError('Module 3 storage class missing: '+role)
        proof.append({'role':role,'ip':ip,'category':c['category'],'reason':c['reason'],'method':c['method'],
                      'model_score':c['model_score'],'model_decision':c['model_decision'],
                      'workflows':c['workflows'],'observed_services':c.get('observed_services',[]),
                      'capture_sha256':digest,'capture_id':c['capture_id'],
                      'frame_reference_count':sum(len(e['frames']) for e in c['evidence']),
                      'hl7_checked_exchange_count':len(pairs),'hl7_example_pairs':pairs[:2],
                      'dicom_checked_store_count':len(dicom_pairs),'dicom_example_pairs':dicom_pairs[:2],
                      'revision':rec['revision'],'category_scope':c['category_scope']})
    expected={role:(label if role not in ('monitor','ecg','xray') else 'unknown') for role,label in ROLE_LABELS.items()}
    if any(next(p['category'] for p in proof if p['role']==role)!=category for role,category in expected.items()):
        raise ValueError('Unexpected category result')
    sustained={}
    for role,category in expected.items():
        eligible=[s for s in samples if s['elapsed']>=120]
        current=[s for s in eligible if (s['assessments'].get(address(role,'gns3')) or {}).get('state')=='current'
                 and (s['assessments'].get(address(role,'gns3')) or {}).get('category')==category]
        sustained[role]={'after_warmup_samples':len(eligible),'expected_current_samples':len(current),
                         'first_expected_current_elapsed':current[0]['elapsed'] if current else None}
    result={'packet_inventory_handoff_checks_passed':True,'endpoints':proof,'sustained_by_role':sustained,
            'collector_samples':len(samples),'collector_running_samples':sum(s['collector']['state']=='running' for s in samples),
            'probe_successes':ready['probe_successes'],'probe_attempts':ready['probe_attempts'],
            'final_categories_expected':True,'scope':ready['scope'],'revision':rec['revision']}
    (folder/'packet-reconciliation.json').write_text(json.dumps(result,indent=2),encoding='utf8')
    print(json.dumps({k:v for k,v in result.items() if k not in ('endpoints','sustained_by_role')},indent=2))


if __name__=='__main__':main()

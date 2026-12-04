"""Verify category decisions and earlier clinical evidence independently of alert capture."""
import argparse,hashlib,json,sys
from pathlib import Path
from module2.pcap import complete_pcap
from module4.evidence_v2 import packets,analyze
from module4.live_inference import FrozenPredictor
from config import address
from classification_context import ClinicalContext
from threading import Lock
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('folder',type=Path)
p.add_argument('--model',type=Path,default=Path('runs/module4-final-20261126/fitted'))
p.add_argument('--tshark',default='C:/Program Files/Wireshark/tshark.exe')
args=p.parse_args()
folder=args.folder
data=json.loads((folder/'results.json').read_text())
predictor=FrozenPredictor(args.model)
expected=dict(pump='infusion_pump',modality='ct',ultrasound='ultrasound',mri='mri',
              lab_analyzer='lab_analyzer',ventilator='ventilator',dialysis='dialysis_machine',
              monitor='unknown',ecg='unknown',xray='unknown')
cache={}
def recheck(ip,value):
    digest=value['capture_sha256']
    path=folder/'evidence'/(digest+'.pcap')
    raw=path.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==digest
    if digest not in cache:cache[digest]=packets(path,args.tshark)
    rows=cache[digest]
    assert all(ref['capture_sha256']==digest and ref['frames'] and
               set(ref['frames']) <= {r['frame'] for r in rows} for ref in value['evidence'])
    end=max(r['time'] for r in rows)
    row=predictor.predict(analyze(rows,ip,120,end,digest),rows,ip,digest)
    assert row['category']==value['category'], (ip,row['category'],value['category'])
    assert row['model_sha256']==value['model_sha256']==predictor.digest
    return dict(category=row['category'],reason=row['reason'],capture=digest,
                references=len(value['evidence']),accepted={k:v for k,v in row['features'].items() if k.startswith('accepted_')})
report=dict(normal={},scenarios=[],model=predictor.digest,errors=data['errors'])
for role,label in expected.items():
    ip=address(role,'gns3')
    value=data['normal_classification'][ip]
    assert value['category']==label and value['observed_seconds']==120
    report['normal'][role]=recheck(ip,value)
report['after_attacks']={}
for role,label in expected.items():
    ip=address(role,'gns3')
    value=data['final_classification'][ip]
    assert value['category']==label and value['assessment_state']=='current'
    report['after_attacks'][role]=recheck(ip,value)
for item in data['runs']:
    assert item['detected_live'] and item['controller']['status']=='completed'
    assert item['module1_packet_proof']['passed'] and item['module2_packet_proof']['passed']
    obs=item['observations'][0];event=obs['event'];digest=event['capture_sha256']
    raw=(folder/'evidence'/(digest+'.pcap')).read_bytes()
    _,facts=complete_pcap(raw)
    assert facts['sha256']==digest and all(0<n<=facts['frames'] for n in event['frames'])
    contexts={}
    for ip,value in obs['assessments'].items():
        assert value and value['alert_capture_sha256']==digest
        if value['assessment_state']=='historical':
            assert value['context_relation']=='prior_observation'
            age=float(event['time'])-value['observation_end']
            assert 0<=age<=value['context_max_age_seconds']
            check=recheck(ip,value)
            check['age_seconds']=age
            contexts[ip]=check
        else:
            assert value['category']=='unknown'
            contexts[ip]=dict(category='unknown',reason=value['reason'])
    if item['scenario']=='pump-to-pacs':assert contexts['10.77.20.20']['category']=='infusion_pump'
    report['scenarios'].append(dict(scenario=item['scenario'],contexts=contexts,
        module1_packets=True,module2_packets=True,alert_capture=digest,frames=event['frames']))
clinical=data['clinical_after']['result']
assert len(clinical)==12 and all(v['success'] for v in clinical.values())
samples=json.loads((folder/'clinical-samples.json').read_text())
history=ClinicalContext.__new__(ClinicalContext)
history.scope=data['capture_context']['scope']
history.source_id=data['normal_classification']['10.77.20.20']['source_id']
history.max_age=300
history.evidence_root=folder/'evidence'
history.lock=Lock()
history.history={}
for sample in samples:
    for ip,value in sample['endpoints'].items():
        if value['assessment_state']=='current' and value.get('observed_seconds',0)>=120:
            key=(value['source_id'],value['scope'],ip)
            values=history.history.setdefault(key,[])
            values[:]=[v for v in values if v['observation_end']!=value['observation_end']]
            values.append(value)
for item in data['runs']:
    event=item['observations'][0]['event']
    digest=event['capture_sha256']
    attached=history.for_events(folder/'evidence'/(digest+'.pcap'),[event],digest)
    for ip,value in item['observations'][0]['assessments'].items():
        assert attached[ip]['category']==value['category']
report['latest_context_code_replay_passed']=True
intervals=[]
for item in data['runs']:
    a,b=item['controller']['active_epoch'],item['controller']['active_end_epoch']
    covered=[s for s in samples if a<=s['host_epoch']<=b]
    intervals.append(dict(scenario=item['scenario'],samples=len(covered),
                         healthy=sum(s['collector']['state']=='running' for s in covered)))
report.update(continuous_samples=intervals,clinical_path_checks=12,passed=len(report['scenarios'])==6 and not report['errors'])
(folder/'classification-verification.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))

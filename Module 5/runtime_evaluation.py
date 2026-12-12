"""Package verified runtime results for the dashboard without inventing accuracy metrics."""
import argparse
import hashlib
import json
from pathlib import Path

from config import NORMAL_ROLES, address, registry


def build(folder):
    def load(name):
        return json.loads((folder / name).read_text(encoding='utf-8-sig'))
    data = load('results.json')
    checks = load('registry-verification.json')
    classification = load('classification-verification.json')
    if checks['recording'] != folder.name:
        raise ValueError('Verification belongs to another recording')
    scenarios = []
    scenario_endpoints = {}
    actor_names = {'burst_a':'Burst sender A','burst_b':'Burst sender B',
                   'scenario_service':'UDP/MQTT test service','arp_observer':'ARP test observer'}
    for row in data['runs']:
        control = row['controller']
        configured = {**control['expected_sources'],
                      **{role:value['ip'] for role,value in control['expected_destinations'].items()}}
        for role, ip in configured.items():
            if role in actor_names:
                scenario_endpoints[ip] = dict(name=actor_names[role],role=role,
                    provenance='Original Module 1 scenario controller configuration')
        observed = row['observations'][0] if row['observations'] else None
        passed = (control['status'] == 'completed' and row['detected_live']
                  and row['module1_packet_proof']['passed'] and row['module2_packet_proof']['passed'])
        scenarios.append(dict(name=row['scenario'],passed=passed,
            module1_packets=row['module1_packet_proof']['passed'],
            module2_packets=row['module2_packet_proof']['passed'],
            api_delay_seconds=observed['api_observed_host']-control['active_epoch'] if observed else None,
            frames=len(observed['event']['frames']) if observed else 0,
            capture_sha256=observed['event']['capture_sha256'] if observed else None))
    if len(scenarios) != 6 or len({r['name'] for r in scenarios}) != 6:
        raise ValueError('Six distinct original scenarios are required')
    mapping = registry('gns3')
    inventories = {phase:{a['ip']:a for a in data[phase]['records']}
                   for phase in ('normal_inventory','final_inventory')}
    names = []
    for role in (*NORMAL_ROLES,'pacs','ehr'):
        ip = address(role,'gns3')
        matches = [inventories[p][ip]['configured'] for p in inventories]
        names.append(dict(ip=ip,name=mapping[ip]['name'],
            before=matches[0]['match']=='ip_based_registry' and matches[0]['records']==[mapping[ip]],
            after=matches[1]['match']=='ip_based_registry' and matches[1]['records']==[mapping[ip]]))
    categories = []
    for role in ('pump','modality','ultrasound','mri','lab_analyzer','ventilator','dialysis','monitor','ecg','xray'):
        ip = address(role,'gns3')
        before, after = (data[p][ip] for p in ('normal_classification','final_classification'))
        categories.append(dict(ip=ip,name=mapping[ip]['name'],before=before.get('category'),
            before_state=before['assessment_state'],after=after.get('category'),
            after_state=after['assessment_state'],reason=after['reason']))
    clinical = data['clinical_after']['result']
    sources = ('results.json','classification-verification.json','registry-verification.json')
    return dict(schema='hiot.runtime-evaluation.v1',recording=folder.name,date='2026-12-05',
        status='Partial pass: ECG assessment unavailable',
        scenarios=scenarios,scenario_endpoints=scenario_endpoints,inventory=names,categories=categories,
        detection_passed=all(r['passed'] for r in scenarios) and not data['errors'],
        registry_passed=checks['registry_checks_passed'] and all(r['before'] and r['after'] for r in names),
        classification_availability_passed=classification['all_post_attack_assessments_current'],
        clinical_checks=dict(passed=sum(bool(v['success']) for v in clinical.values()),total=len(clinical)),
        evidence_checksums_passed=all(checks['evidence_checksums'].values()),
        evidence_captures=len(checks['evidence_checksums']),
        unavailable=sum(r['after_state']!='current' for r in categories),
        supported_categories=sum(r['after_state']=='current' and r['after'] not in (None,'unknown') for r in categories),
        source_sha256={name:hashlib.sha256((folder/name).read_bytes()).hexdigest() for name in sources},
        limitations=[
            'One fresh lab session; the original controller ran six scenarios sequentially with normal hospital traffic.',
            'API delivery is measured from scheduled active start to first observed alert, not browser rendering time.',
            'Precision, F1 and false alerts per benign hour were not independently scored for this runtime session.',
            'The final ECG assessment was unavailable: no_verified_capture_for_endpoint. Earlier samples were unknown for shared heart-rate evidence.',
            'Bedside monitor and portable X-ray retain unknown under the evaluated policy.',
            'Registry device names are IP-based operator context; categories come from clinical packet evidence.',
            'Alert context may use explicitly historical clinical evidence from this session, bounded to five minutes.',
            'Encrypted-SMB and IoT-DIAD evaluation are separate and are not established by these results.',
            'Earlier incomplete and startup-failed attempts are preserved; this report covers the named completed session.'
        ])


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    output=args.output or args.folder/'evaluation.json'
    output.write_text(json.dumps(build(args.folder),indent=2)+'\n',encoding='utf-8')
    print(output)

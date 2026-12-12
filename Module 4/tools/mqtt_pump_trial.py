"""Offline experimental fallback for an explicitly scoped lab MQTT JSON schema."""
import argparse
import json
import math
from pathlib import Path

from module4.evidence_v2 import analyze, packets
from module4.live_inference import FrozenPredictor
from module4.mqtt_evidence import assess, digest, scan


def infusion_settings(encoded):
    try:
        data = json.loads(bytes.fromhex(encoded.replace(':', '')).decode())
        rate = data['infusion_rate']
        remaining = data['volume_to_be_infused']
        return all(item['unit'] == unit and type(item['value']) in (float, int)
                   and math.isfinite(item['value']) and item['value'] > 0
                   for item, unit in ((rate, 'mL/h'), (remaining, 'mL')))
    except (TypeError, KeyError, ValueError, OverflowError):
        return False


def vital_category(encoded):
    """Interpret the two local measurement schemas without using topics or identities."""
    try:
        data = json.loads(bytes.fromhex(encoded.replace(':', '')).decode())
    except (ValueError, UnicodeError):
        return None
    if not isinstance(data, dict):
        return None

    def positive(key):
        value = data.get(key)
        return type(value) in (int, float) and 0 < value < math.inf

    if (data.get('unit') == 'mmHg' and positive('systolic') and positive('diastolic')
            and data['systolic'] > data['diastolic']):
        return 'blood_pressure_monitor'
    if data.get('unit') == 'kg' and positive('body_mass') and data.get('stable') is True:
        return 'weighing_scale'
    return None


def evaluate(path, model, tshark, vital_signs=False, configured_brokers=()):
    sha = digest(path)
    decoded = list(scan(path, tshark))
    frames = {(int(r['frame.number']), r.get('pdu_index', 1)): r for r in decoded if r['mqtt.msgtype']=='3'}
    activities = assess(decoded, sha, (120,), configured_brokers=configured_brokers,
                        evidence_limit=None)['windows'][0]['endpoints']
    by_ip = {a['endpoint']: a for a in activities}
    data = packets(path, tshark)
    predictor = FrozenPredictor(model)
    end = max(p['time'] for p in data)
    results = {}
    for ip in sorted({p[k] for p in data for k in ('src', 'dst')}):
        initial = analyze(data, ip, 120, end, sha)
        base = predictor.predict(initial, data, ip, sha)
        activity = by_ip.get(ip, {})
        support = [e['dissection_frame'] for e in activity.get('evidence', [])
                   if e['role'] == 'mqtt_client_publisher'
                   and infusion_settings(frames[e['dissection_frame'],e['pdu_index']]['mqtt.msg'])]
        support = sorted(set(support))
        category = base['category']
        if (base['reason'] == 'no_supported_acknowledged_workflow'
                and activity.get('roles') == ['mqtt_client_publisher'] and len(support) >= 2):
            category = 'infusion_pump'
        if vital_signs and category == 'unknown':
            labels = {}
            for e in activity.get('evidence', []):
                if e['role'] == 'mqtt_client_publisher':
                    n = e['dissection_frame']
                    labels[n, e['pdu_index']] = vital_category(frames[n, e['pdu_index']]['mqtt.msg'])
            unique = set(labels.values())
            if (base['reason'] == 'no_supported_acknowledged_workflow'
                    and activity.get('roles') == ['mqtt_client_publisher']
                    and len({n for n, _ in labels}) >= 2 and len(unique) == 1 and None not in unique):
                category = unique.pop()
                support = sorted({n for n, _ in labels})
        results[ip] = dict(baseline=base['category'], experimental=category, frames=support,
                           mqtt_roles=activity.get('roles', []), mqtt_evidence=activity.get('evidence', [])[:3],
                           mqtt_publications=activity.get('publications', 0), base_reason=base['reason'])
    return dict(capture=sha, model=predictor.digest, configured_brokers=sorted(configured_brokers),
                results=results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pcap', type=Path)
    parser.add_argument('--model', default='runs/module4-final-20261126/fitted')
    parser.add_argument('--vital-signs', action='store_true')
    parser.add_argument('--broker', nargs=2, metavar=('IP','PORT'), action='append', default=[],
                        help='Known broker from deployment configuration; used only for role attribution')
    parser.add_argument('--tshark', default='C:/Program Files/Wireshark/tshark.exe')
    parser.add_argument('--check-trial', type=Path, help='Score this fixture after inference using its separate truth.json')
    args = parser.parse_args()
    report = evaluate(args.pcap, args.model, args.tshark, args.vital_signs, set(map(tuple,args.broker)))
    if args.check_trial:
        truth = json.loads(args.check_trial.read_text())
        expected = {'structured_pump':'infusion_pump', 'scalar_pump':'unknown',
                    'ordinary_flow_sensor':'unknown', 'tablet':'unknown', 'broker':'unknown'}
        if args.vital_signs:
            expected = dict(bp_monitor='blood_pressure_monitor', scale='weighing_scale',
                            pressure_sensor='unknown', cargo_sensor='unknown', tablet='unknown', broker='unknown')
        if set(truth) != set(expected) or set(truth.values()) != set(report['results']):
            raise ValueError('Recorded endpoints differ from experiment manifest')
        for role, label in expected.items():
            result = report['results'][truth[role]]
            if result['baseline'] != 'unknown' or result['experimental'] != label:
                raise ValueError(f'Unexpected {role} classification: {result}')
        report['checked_roles'] = truth
    print(json.dumps(report, indent=2))

"""Reproduce the frozen endpoint audit of the reviewed CICIoMT2024 benign capture."""
import argparse
from collections import Counter, defaultdict
import hashlib
import ipaddress
import json
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryFile

from .evidence_v2 import analyze, packets
from .external_pilot import verify_binding
from .live_inference import FrozenPredictor

CAPTURE = '711da100d96633d18d3d94aec074026bde88a3773e27b291ec81960c0b4aa99a'
SOURCE = 'https://doi.org/10.20944/preprints202402.0898.v1'
# Table 2 IP suffix order. Topic is a corroborating observation in this capture.
SIM = [
    ('Withings BPM Connect', 'blood_pressure_data', 30),
    ('Withings Thermometer', 'temperature_data', 4),
    ('Nasal/Mouth Air Flow Sensor', 'airflow_data', 1),
    ('Wellue EKG', 'EKG_data', 30),
    ('Fall Detector', 'fall_data', 180),
    ('UASure II Meter', 'uric_data', 10),
    ('Lookee Ring-Pro Sleep Monitor', 'heart_rate_data', 1),
    ('Qardio Base 2', 'weight_data', 5),
    ('iHealth Gluco-Monitoring System', 'blood_glucose_data', 5),
    ('EMG sensor', 'EMG_data', 60),
    ('GSR sensor', 'GSR_data', 120),
    ('Wellue Visual Oxy', 'pulse_ox_data', 1),
    ('Infusion Pump', 'infusion_data', 240),
    ('Spirometer', 'spirometer_data', 3),
    ('SenseU Baby position simulator', 'baby_position_data', 240),
]
PHYSICAL = {
    '34:94:54:f0:db:f0': 'Sense-U Baby Monitor', 'fc:67:1f:e1:9e:58': 'SOS Multifunctional Pager',
    '1c:90:ff:e6:e2:4b': 'Singcall SOS Button', '44:61:32:e8:88:2f': 'Ecobee Camera',
    '90:11:95:16:40:3b': 'Blink Mini', 'f4:b1:9c:c9:79:ff': 'M1T Laxihub',
    'fc:67:1f:f7:cb:07': 'Owltron camera', 'e6:aa:e4:09:fc:8a': 'iPad',
    'dc:a6:32:dc:27:d5': 'Raspberry Pi 1', 'dc:a6:32:c9:e5:a4': 'Raspberry Pi 4',
    'dc:a6:32:c9:e4:d5': 'Raspberry Pi 9', 'dc:a6:32:c9:e4:ab': 'Raspberry Pi 7',
}
FIELDS = ('frame.number frame.time_epoch frame.protocols eth.src eth.dst ip.src ip.dst ipv6.src ipv6.dst '
          'arp.src.proto_ipv4 arp.src.hw_mac tcp.srcport tcp.dstport tcp.stream mqtt.msgtype mqtt.topic').split()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scan(path, tshark):
    command = [tshark, '-n', '-r', str(path), '-T', 'fields']
    for field in FIELDS:
        command.extend(('-e', field))
    with TemporaryFile() as output:
        subprocess.run(command, stdout=output, check=True)
        output.seek(0)
        for line in output:
            yield dict(zip(FIELDS, line.decode().rstrip('\r\n').split('\t'), strict=True))


def endpoint(ip):
    addr = ipaddress.ip_address(ip)
    broadcasts = {'255.255.255.255', '192.168.137.255', '169.254.255.255'}
    return not (addr.is_multicast or addr.is_unspecified or ip in broadcasts)


def published_topics(types, topics):
    # TShark may decode several PDUs in one frame. Count each topic once
    # per frame for cadence, and exclude mixed control/subscribe frames.
    if set(types.split(',')) == {'3'}:
        return set(topics.split(',')) - {''}
    return set()


def audit(path, tshark):
    addresses, protocols, traffic = set(), Counter(), {}
    ethernet, first_seen = {}, {}
    bindings, arp, publishers = defaultdict(list), defaultdict(dict), defaultdict(list)
    for r in scan(path, tshark):
        frame = int(r['frame.number'])
        protocols.update(set(r['frame.protocols'].split(':')))
        src, dst = r['ip.src'], r['ip.dst']
        addresses.update(ip for field in ('ip.src','ip.dst','ipv6.src','ipv6.dst')
                         for ip in r[field].split(',') if ip)
        for side in ('src','dst'):
            mac = r['eth.'+side]
            if mac:
                ethernet.setdefault(mac,dict(frame=frame,direction=side))
            for family in ('ip','ipv6'):
                for ip in r[family+'.'+side].split(','):
                    if ip:
                        first_seen.setdefault(ip,dict(frame=frame,side=side,src=r[family+'.src'],dst=r[family+'.dst']))
        # Restrict physical identity joins to the documented local subnet.
        for ip in {src, dst}:
            if ip.startswith('192.168.137.') and ',' not in ip:
                bindings[ip].append({f:r[f] for f in ('eth.src','eth.dst','ip.src','ip.dst','ipv6.src','ipv6.dst','frame.number')})
        if r['arp.src.hw_mac'] == r['eth.src']:
            arp[r['arp.src.proto_ipv4']].setdefault(r['eth.src'], frame)
        if r['mqtt.msgtype']:
            key = (src,dst,r['tcp.srcport'],r['tcp.dstport'],r['mqtt.msgtype'],r['mqtt.topic'])
            item = traffic.setdefault(key, {'frames':0, 'examples':[]})
            item['frames'] += 1
            if len(item['examples']) < 3:
                item['examples'].append(frame)
            if r['tcp.dstport'] == '1883':
                for topic in published_topics(r['mqtt.msgtype'], r['mqtt.topic']):
                    publishers[src,dst,topic,r['tcp.stream']].append((float(r['frame.time_epoch']),frame))
    truth = {}
    for suffix, (name, topic, period) in enumerate(SIM, 1):
        ip = f'10.0.0.{suffix}'
        for (src,dst,t,_), samples in publishers.items():
            if (src,dst,t) != (ip,'10.0.0.254',topic) or len(samples)<3:
                continue
            gap = median(b[0]-a[0] for a,b in zip(samples,samples[1:]))
            if abs(gap-period) <= 0.1*period:
                truth[ip] = dict(name=name, label={4:'ecg_monitor',13:'infusion_pump'}.get(suffix,'other'),
                                 source='Table 2', reason='simulated client publishes matching measurement to broker at documented cadence',
                                 broker=dst,topic=topic,median_seconds=gap,frames=[n for _,n in samples[:3]])
                break
    for ip, rows in bindings.items():
        for mac,name in PHYSICAL.items():
            sources = {r['eth.src'] for r in rows if r['ip.src']==ip}
            if sources == {mac}:
                proof = verify_binding(rows,mac,ip)
                frames = proof['supporting_source_frames']
                reason = 'unique observed source MAC matches publisher inventory'
            elif (not sources and set(arp[ip]) == {mac}
                  and {r['eth.dst'] for r in rows if r['ip.dst']==ip} == {mac}):
                frames = [arp[ip][mac],int(next(r['frame.number'] for r in rows if r['ip.dst']==ip))]
                reason = 'publisher MAC claims address in ARP and receives IPv4 traffic for it'
            else:
                continue
            truth[ip] = dict(name=name,label='other',source='Table 3',mac=mac,reason=reason,frames=frames)
    return addresses, truth, dict(frames=frame,protocol_frames=protocols,ethernet=ethernet,first_seen=first_seen,
                                  mqtt_directions=[dict(route=k,**v) for k,v in sorted(traffic.items())])


def run(args):
    if digest(args.pcap) != CAPTURE:
        raise ValueError('This identity review applies only to the documented capture')
    scored = args.model.parent/'scored'
    def scores():
        return {f.name:digest(f) for f in (scored/'report.json',scored/'predictions.json')}
    before = scores()
    addresses, truth, inventory = audit(args.pcap,args.tshark)
    predictor = FrozenPredictor(args.model)
    rows = packets(args.pcap,args.tshark)
    horizon = max(p['time'] for p in rows)
    groups = defaultdict(list)
    for p in rows:
        for ip in {p['src'],p['dst']}:
            groups[ip].append(p)
    records = []
    for ip in sorted(addresses):
        record = dict(ip=ip,identity=truth.get(ip))
        if not endpoint(ip):
            record['excluded'] = 'group, broadcast or unspecified address'
        elif ip not in groups:
            record['excluded'] = 'outside IPv4 classifier input'
        else:
            data = groups[ip]
            row = analyze(data,ip,120,horizon,CAPTURE)
            result = predictor.predict(row,data,ip,CAPTURE)
            record.update({k:result[k] for k in ('category','reason','method','decision_basis','model_candidate',
                         'model_score','evidence','observed_seconds','observed_roles','workflows')})
            record.update(first_frame=data[0]['frame'],first_src=data[0]['src'],first_dst=data[0]['dst'])
            if ip not in truth:
                record['excluded'] = 'no corroborated publisher identity'
        records.append(record)
    totals = Counter()
    seen = set()
    for r in records:
        if 'excluded' in r:
            totals[r['excluded']] += 1
            continue
        identity = r['identity']
        if identity['name'] in seen:
            raise ValueError('Multiple scored addresses for one device require review')
        seen.add(identity['name'])
        label, pred = identity['label'], r['category']
        if label == 'other':
            totals['correct_rejection' if pred=='unknown' else 'false_assignment'] += 1
        else:
            totals['correct' if label==pred else 'abstained' if pred=='unknown' else 'incorrect'] += 1
    if before != scores():
        raise ValueError('GNS3 scorecard changed during evaluation')
    report = dict(source=SOURCE, capture=CAPTURE,window_seconds=120,model=predictor.digest,
                  tshark_version=subprocess.check_output([args.tshark,'--version'],text=True).splitlines()[0],
                  version='module4-final-v1',selection=predictor.selection,gns3_scores=before,
                  inventory=inventory,endpoints=records,totals=totals)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x',encoding='utf8') as f:
        json.dump(report,f,indent=2)
    print(json.dumps(totals))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pcap',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--model',type=Path,default=Path('runs/module4-final-20261126/fitted'))
    parser.add_argument('--tshark',default='C:/Program Files/Wireshark/tshark.exe')
    run(parser.parse_args())

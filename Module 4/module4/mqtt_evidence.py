"""Audit decoded MQTT evidence without treating topic names as device labels.

TShark supplies complete decoded PDUs. Frame references identify the frame where
dissection completed, including TCP-reassembled PDUs. No payloads are retained.
"""
import argparse
from collections import Counter, defaultdict
import csv
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryFile
import xml.etree.ElementTree as ET


VERSION = 'hiot.mqtt-evidence.v2'
FIELDS = ('frame.number frame.time_epoch frame.len frame.cap_len ip.src ip.dst '
          'tcp.srcport tcp.dstport tcp.stream tcp.analysis.lost_segment '
          'mqtt.msgtype mqtt.topic mqtt.msg mqtt.dupflag mqtt.conack.val').split()


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def pdml_messages(packet):
    for index, proto in enumerate(packet.findall("proto[@name='mqtt']"), 1):
        message = dict.fromkeys((f for f in FIELDS if f.startswith('mqtt.')), '')
        for field in proto.iter('field'):
            key = field.get('name')
            if key in message:
                message[key] = field.get('value' if key == 'mqtt.msg' else 'show', '')
        yield message | {'pdu_index': index}


def coalesced(path, tshark):
    command = [tshark, '-n', '-r', str(path), '-Y', 'count(mqtt.msgtype)>1', '-T', 'pdml', '-J', 'mqtt']
    with TemporaryFile() as xml:
        subprocess.run(command, stdout=xml, check=True)
        xml.seek(0)
        events = ET.iterparse(xml, events=('start', 'end'))
        _, root = next(events)
        for event, element in events:
            if event == 'end' and element.tag == 'packet':
                number = element.find("proto[@name='geninfo']/field[@name='num']").attrib['show']
                yield number, list(pdml_messages(element))
                root.remove(element)


def scan(path, tshark):
    command = [tshark, '-n', '-r', str(path), '-T', 'fields']
    for field in FIELDS:
        command.extend(('-e', field))
    with TemporaryFile() as output:
        subprocess.run(command, stdout=output, check=True)
        output.seek(0)
        details = coalesced(path, tshark)
        try:
            for values in csv.reader((line.decode('utf8') for line in output), delimiter='\t'):
                row = dict(zip(FIELDS, values, strict=True))
                if ',' not in row['mqtt.msgtype']:
                    yield row
                    continue
                number, messages = next(details, (None, []))
                if number != row['frame.number'] or [m['mqtt.msgtype'] for m in messages] != row['mqtt.msgtype'].split(','):
                    raise ValueError('MQTT PDU dissection mismatch at frame ' + row['frame.number'])
                for message in messages:
                    yield row | message
        finally:
            details.close()


def payload_shape(encoded):
    try:
        value = bytes.fromhex(encoded.replace(':', '')).decode('utf8').strip()
    except (ValueError, UnicodeDecodeError):
        return 'binary_or_invalid'
    if not value:
        return 'empty'
    try:
        if Decimal(value).is_finite():
            return 'numeric_scalar'
    except InvalidOperation:
        pass
    try:
        parsed = json.loads(value)
    except ValueError:
        return 'text'
    return 'structured_json' if isinstance(parsed, (dict, list)) else 'json_scalar'


def assess(rows, capture_sha256, windows=(120, 600), *, configured_brokers=(), evidence_limit=3):
    starts, groups, bad = {}, defaultdict(list), set()
    exclusions = Counter()
    horizon = None
    for row in rows:
        time = Decimal(row['frame.time_epoch'])
        horizon = time if horizon is None else max(horizon, time)
        src, dst = row['ip.src'], row['ip.dst']
        if not src or not dst or ',' in src + dst:
            continue
        for ip in (src, dst):
            starts[ip] = min(starts.get(ip, time), time)
        stream = row['tcp.stream']
        if not stream:
            continue
        if (int(row['frame.cap_len']) < int(row['frame.len'])
                or row['tcp.analysis.lost_segment']):
            bad.add(stream)
        types = row['mqtt.msgtype']
        if not types:
            continue
        # Field occurrence alignment across mixed/coalesced PDUs is ambiguous.
        if ',' in types:
            exclusions['coalesced_pdu_frames'] += 1
            continue
        groups[stream].append((time, int(row['frame.number']), row))
    results = []
    for seconds in windows:
        endpoints = {}
        for stream, events in groups.items():
            if stream in bad:
                continue
            client = broker = None
            accepted = False
            for time, frame, row in sorted(events, key=lambda e: (e[0], e[1], e[2].get('pdu_index', 1))):
                route = (row['ip.src'], row['tcp.srcport'], row['ip.dst'], row['tcp.dstport'])
                kind = row['mqtt.msgtype']
                if kind == '1':
                    client, broker = route[:2], route[2:]
                    accepted = False
                elif (kind == '2' and client and route[:2] == broker
                      and route[2:] == client and row['mqtt.conack.val'] == '0'):
                    accepted = True
                elif kind == '3' and row['mqtt.dupflag'] not in ('1', 'True', 'true'):
                    if client is None:
                        role = 'mqtt_publisher_direction_unverified'
                        if route[2:] in configured_brokers and route[:2] not in configured_brokers:
                            role = 'mqtt_client_publisher'
                        elif route[:2] in configured_brokers and route[2:] not in configured_brokers:
                            role = 'mqtt_broker_delivery'
                    elif not accepted:
                        continue
                    elif (route[:2], route[2:]) == (client, broker):
                        role = 'mqtt_client_publisher'
                    elif (route[:2], route[2:]) == (broker, client):
                        role = 'mqtt_broker_delivery'
                    else:
                        continue
                    ip = row['ip.src']
                    if time > starts[ip] + seconds:
                        continue
                    item = endpoints.setdefault(ip, {'endpoint': ip, 'category': 'unknown',
                        'reason': 'mqtt_payload_has_no_supported_device_semantics',
                        'roles': set(), 'publications': 0, 'payload_shapes': Counter(),
                        'evidence': [], 'observed_seconds': float(min(Decimal(seconds), horizon-starts[ip]))})
                    item['roles'].add(role)
                    item['publications'] += 1
                    item['payload_shapes'][payload_shape(row['mqtt.msg'])] += 1
                    if evidence_limit is None or len(item['evidence']) < evidence_limit:
                        item['evidence'].append({'capture_sha256': capture_sha256,
                            'dissection_frame': frame, 'pdu_index': row.get('pdu_index', 1),
                            'direction_basis': ('observed_connection' if client else 'configured_broker'
                                                if role != 'mqtt_publisher_direction_unverified' else 'unverified'),
                            'stream': stream, 'time': str(time),
                            'role': role, 'topic': row['mqtt.topic']})
        for item in endpoints.values():
            item['roles'] = sorted(item['roles'])
        results.append({'window_seconds': seconds, 'endpoints': sorted(endpoints.values(), key=lambda item: item['endpoint'])})
    return {'version': VERSION, 'capture_sha256': capture_sha256,
            'purpose': 'mqtt_coverage_audit', 'windows': results,
            'excluded_streams_with_capture_issues': len(bad), 'excluded_frames': dict(exclusions),
            'limitations': ['Each decoded PDU is evaluated separately. Missing setup requires configured broker evidence to establish direction.',
                'Topics provide observation context. No topic or identifier assigns a medical category.',
                'Structured payloads require a reviewed measurement schema before classification.',
                'TShark reassembly references identify dissection completion frames.']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pcap', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, help='Saved endpoint audit for an identity-reviewed comparison')
    parser.add_argument('--tshark', default='C:/Program Files/Wireshark/tshark.exe')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('Choose a fresh output path')
    capture = digest(args.pcap)
    report = assess(scan(args.pcap, args.tshark), capture)
    if capture != digest(args.pcap):
        raise ValueError('Capture changed during audit')
    if args.baseline:
        baseline = json.loads(args.baseline.read_text(encoding='utf8'))
        if baseline['capture'] != capture:
            raise ValueError('Baseline belongs to another capture')
        report['baseline_totals'] = baseline['totals']
        report['reviewed_comparison'] = []
        for record in baseline['endpoints']:
            if 'excluded' in record or 'identity' not in record:
                continue
            ip = record['ip']
            report['reviewed_comparison'].append({'endpoint': ip, 'identity': record['identity'],
                'baseline_category': record['category'], 'mqtt_category': 'unknown',
                'windows': [{'window_seconds': w['window_seconds'],
                             'observation': next((r for r in w['endpoints'] if r['endpoint'] == ip), None)}
                            for w in report['windows']]})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf8') as output:
        json.dump(report, output, indent=2)
    print(json.dumps({'capture_sha256': capture, 'windows': [
        {'seconds': w['window_seconds'], 'observed_endpoints': len(w['endpoints'])} for w in report['windows']]}))


if __name__ == '__main__':
    main()

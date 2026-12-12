import unittest
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from module4.mqtt_evidence import FIELDS, assess, digest, main, payload_shape, pdml_messages


def message(frame, time, kind, reverse=False, **extra):
    src, dst, sport, dport = ('client', 'broker', '4000', '1883')
    if reverse:
        src, dst, sport, dport = dst, src, dport, sport
    return dict.fromkeys(FIELDS, '') | {'frame.number': str(frame), 'frame.time_epoch': str(time),
        'frame.len': '100', 'frame.cap_len': '100', 'ip.src': src, 'ip.dst': dst,
        'tcp.srcport': sport, 'tcp.dstport': dport, 'tcp.stream': '1',
        'mqtt.msgtype': kind, 'mqtt.msg': '3639', 'mqtt.topic': 'infusion_data'} | extra


class MqttEvidenceTests(unittest.TestCase):
    def test_coalesced_pdus_preserve_individual_fields_and_order(self):
        packet = ET.fromstring('''<packet>
            <proto name="mqtt"><field name="mqtt.msgtype" show="3"/>
              <field name="mqtt.topic" show="a,b"/><field name="mqtt.msg" value="3731"/></proto>
            <proto name="mqtt"><field name="mqtt.msgtype" show="3"/>
              <field name="mqtt.topic" show="a,b"/><field name="mqtt.msg" value="313337"/></proto>
            <proto name="mqtt"><field name="mqtt.msgtype" show="12"/></proto></packet>''')
        messages = list(pdml_messages(packet))
        self.assertEqual([(m['pdu_index'],m['mqtt.msg']) for m in messages],
                         [(1,'3731'),(2,'313337'),(3,'')])
        rows = [message(17,1,'3') | m for m in reversed(messages)]
        item, = assess(rows,'sha')['windows'][0]['endpoints']
        self.assertEqual(item['publications'],2)
        self.assertEqual([(e['dissection_frame'],e['pdu_index'],e['topic']) for e in item['evidence']],
                         [(17,1,'a,b'),(17,2,'a,b')])

    def test_configured_midstream_direction_does_not_label_device(self):
        rows = [message(1,0,'3'), message(2,1,'3',True)]
        def observations(records):
            return assess(records,'sha',configured_brokers={('broker','1883')})['windows'][0]['endpoints']
        broker, client = observations(rows)
        self.assertEqual(broker['roles'],['mqtt_broker_delivery'])
        self.assertEqual(client['roles'],['mqtt_client_publisher'])
        self.assertTrue(all(x['category']=='unknown' and x['evidence'][0]['direction_basis']=='configured_broker'
                            for x in (broker,client)))
        self.assertEqual(observations([message(0,0,'1'),*rows]),[])

    def test_saved_audit_identity_join_uses_original_ip_field(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            capture, baseline, output = (root / name for name in ('capture', 'baseline.json', 'report.json'))
            capture.write_bytes(b'fixture')
            baseline.write_text(json.dumps({'capture': digest(capture), 'totals': {'abstained': 1},
                'endpoints': [{'ip': 'client', 'identity': {'label': 'infusion_pump'}, 'category': 'unknown'}]}))
            argv = ['audit', '--pcap', str(capture), '--baseline', str(baseline), '--output', str(output)]
            with patch('sys.argv', argv), patch('module4.mqtt_evidence.scan', return_value=[]):
                main()
            report = json.loads(output.read_text())
            self.assertEqual(report['reviewed_comparison'][0]['endpoint'], 'client')
            self.assertEqual(report['baseline_totals'], {'abstained': 1})

    def test_scalar_and_structured_payloads(self):
        self.assertEqual(payload_shape('3639'), 'numeric_scalar')
        self.assertEqual(payload_shape(b'{"flow": 69}'.hex()), 'structured_json')
        self.assertEqual(payload_shape('ff'), 'binary_or_invalid')
        self.assertEqual(payload_shape(''), 'empty')

    def test_direction_and_topic_renaming_do_not_assign_medical_labels(self):
        rows = [message(1, 0, '1'), message(2, 1, '2', True, **{'mqtt.conack.val': '0'}),
                message(3, 2, '3'), message(4, 3, '3', True)]
        first = assess(reversed(rows), 'hash')['windows'][0]['endpoints']
        self.assertEqual(first[0]['roles'], ['mqtt_broker_delivery'])
        self.assertEqual(first[1]['roles'], ['mqtt_client_publisher'])
        self.assertTrue(all(r['category'] == 'unknown' for r in first))
        renamed = [r | {'mqtt.topic': 'EKG_data'} for r in rows]
        second = assess(renamed, 'hash')['windows'][0]['endpoints']
        self.assertEqual([r['category'] for r in first], [r['category'] for r in second])

    def test_missing_or_failed_connection_excludes_publications(self):
        missing = assess([message(3, 2, '3')], 'hash')['windows'][0]['endpoints']
        self.assertEqual(missing[0]['roles'], ['mqtt_publisher_direction_unverified'])
        self.assertEqual(missing[0]['category'], 'unknown')
        rows = [message(1, 0, '1'), message(2, 1, '2', True, **{'mqtt.conack.val': '5'}), message(3, 2, '3')]
        self.assertEqual(assess(rows, 'hash')['windows'][0]['endpoints'], [])

    def test_windows_and_duplicate_publish_flag(self):
        rows = [message(1, 0, '1'), message(2, 1, '2', True, **{'mqtt.conack.val': '0'}),
                message(3, 2, '3'), message(4, 240, '3'),
                message(5, 241, '3', **{'mqtt.dupflag': '1'})]
        windows = assess(rows, 'hash')['windows']
        self.assertEqual(windows[0]['endpoints'][0]['publications'], 1)
        self.assertEqual(windows[1]['endpoints'][0]['publications'], 2)

    def test_capture_gap_or_truncation_excludes_stream(self):
        rows = [message(1, 0, '1'), message(2, 1, '2', True, **{'mqtt.conack.val': '0'}), message(3, 2, '3')]
        for issue in ({'tcp.analysis.lost_segment': '1'}, {'frame.cap_len': '50'}):
            result = assess(rows + [message(4, 3, '3', **issue)], 'hash')
            self.assertEqual(result['excluded_streams_with_capture_issues'], 1)
            self.assertEqual(result['windows'][0]['endpoints'], [])


if __name__ == '__main__':
    unittest.main()

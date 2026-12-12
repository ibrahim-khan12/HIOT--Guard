import unittest
from unittest.mock import patch

from module4.ciciomt_benign import FIELDS, audit, endpoint, published_topics


class BenignAuditTests(unittest.TestCase):
    def test_coalesced_messages_and_broadcasts(self):
        self.assertEqual(published_topics('3,3', 'heart_rate_data,oxygen_level_data'),
                         {'heart_rate_data', 'oxygen_level_data'})
        self.assertFalse(published_topics('8', 'infusion_data'))
        self.assertFalse(published_topics('8,3', 'infusion_data,other'))
        self.assertFalse(endpoint('169.254.255.255'))

    def test_pump_requires_origin_and_published_cadence(self):
        for reverse, period, accepted in ((False,240,True),(True,240,False),(False,1,False)):
            src, dst = '10.0.0.13', '10.0.0.254'
            if reverse:
                src, dst = dst, src
            frames = [dict.fromkeys(FIELDS,'') | {
                'frame.number':str(i+1), 'frame.time_epoch':str(i*period), 'ip.src':src, 'ip.dst':dst,
                'mqtt.msgtype':'3','mqtt.topic':'infusion_data','tcp.dstport':'1883','tcp.stream':'0'}
                for i in range(4)]
            with patch('module4.ciciomt_benign.scan', return_value=frames):
                _, truth, _ = audit(None,None)
            self.assertEqual('10.0.0.13' in truth,accepted)
            self.assertNotIn('10.0.0.254',truth)

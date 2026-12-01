import gzip
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from module4.gns3_pilot_sensor import PilotSensor


class Response:
    def __init__(self,data,declared=None):
        self.data=data
        self.headers={'Content-Length':str(len(data) if declared is None else declared),'Content-Type':'application/gzip'}
    def __enter__(self): return self
    def __exit__(self,*args): pass
    def read(self): return self.data


class TransportTests(unittest.TestCase):
    def test_compressed_response_is_decoded_and_tools_use_verified_input(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);cap=root/'input.pcap';cap.write_bytes(b'fixture')
            sensor=PilotSensor.__new__(PilotSensor)
            sensor.url='http://127.0.0.1:1';sensor.manifest={'token':'fixture'};sensor.tshark='tshark';sensor.versions={}
            output={'returncode':0,'stderr':'','version':'zeek fixture','files':{'conn.log':'{"test":true}\n'}}
            data=gzip.compress(json.dumps(output).encode())
            with patch('urllib.request.urlopen',return_value=Response(data)),patch('subprocess.run') as run:
                sensor.analyze(cap,root)
            self.assertEqual((root/'conn.log').read_text(),'{"test":true}\n')
            self.assertEqual(run.call_count,2)
            with patch('urllib.request.urlopen',return_value=Response(data,declared=len(data)+1)),self.assertRaises(ValueError):
                sensor.analyze(cap,root)

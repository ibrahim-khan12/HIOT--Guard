"""Bounded synthetic clinical and UDP traffic on an isolated GNS3 LAN."""
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import socketserver
import subprocess
import threading
import time
import uuid
from urllib.parse import parse_qs, urlparse

ROLE = os.environ['GUARD_ROLE']
TOKEN = os.environ['GUARD_TOKEN']
ADDRESSES = {'primary': '192.0.2.10', 'secondary': '192.0.2.20', 'receiver': '192.0.2.30'}
STATE = {'ready': False, 'error': None, 'clinical': False, 'receipts': [], 'clinical_receipts': []}
LOCK = threading.Lock()


def mllp_read(conn):
    result = b''
    while not result.endswith(b'\x1c\r'):
        part = conn.recv(4096)
        if not part:
            raise EOFError('Incomplete MLLP exchange')
        result += part
        if len(result) > 65536:
            raise ValueError('MLLP limit')
    return result


def clinical_once():
    from pydicom.dataset import Dataset, FileMetaDataset
    from pydicom.uid import ExplicitVRLittleEndian
    from pynetdicom import AE
    from pynetdicom.sop_class import CTImageStorage
    receipt = {'id': uuid.uuid4().hex, 'start': time.time(), 'hl7': False, 'dicom': False}
    try:
        control = receipt['id']
        message = (f'\x0bMSH|^~\\&|PUMP||EHR||20261207000000||ORU^R01|{control}|P|2.5\r'
                   'PID|1||SYNTHETIC\rOBR|1\rOBX|1|NM|LAB_RATE^Flow^99HIOT||10|mL/h|||||F\r\x1c\r')
        with socket.create_connection((ADDRESSES['receiver'], 2575), timeout=3) as conn:
            conn.settimeout(3)
            conn.sendall(message.encode('ascii'))
            receipt['hl7'] = ('MSA|AA|'+control).encode() in mllp_read(conn)
        ae = AE(ae_title='GUARD_CLIENT')
        ae.add_requested_context(CTImageStorage, ExplicitVRLittleEndian)
        ae.acse_timeout = ae.dimse_timeout = ae.network_timeout = 3
        assoc = ae.associate(ADDRESSES['receiver'],11112)
        if not assoc.is_established:
            raise RuntimeError('DICOM association failed')
        try:
            dataset = Dataset()
            dataset.SOPClassUID = CTImageStorage
            dataset.SOPInstanceUID = '2.25.'+str(uuid.uuid4().int)
            dataset.PatientName = 'SYNTHETIC'
            dataset.PatientID = 'GUARD'
            dataset.Modality = 'CT'
            dataset.Rows = dataset.Columns = 2
            dataset.SamplesPerPixel = 1
            dataset.PhotometricInterpretation = 'MONOCHROME2'
            dataset.BitsAllocated = dataset.BitsStored = 16
            dataset.HighBit = 15
            dataset.PixelRepresentation = 0
            dataset.PixelData = bytes(8)
            dataset.file_meta = FileMetaDataset()
            dataset.file_meta.TransferSyntaxUID = ExplicitVRLittleEndian
            status = assoc.send_c_store(dataset)
            receipt['dicom'] = bool(status and status.Status == 0)
        finally:
            assoc.release()
    except Exception as error:
        receipt['error'] = str(error)
    receipt['end'] = time.time()
    STATE['clinical_receipts'].append(receipt)


def clinical_loop():
    while True:
        if STATE['clinical']:
            clinical_once()
        time.sleep(1)


def send(data):
    receipt = dict(run=data['run'], rate=data['rate'], duration=data['seconds'], sent=0)
    until = time.monotonic()+max(0, data['start']-time.time())
    time.sleep(max(0, until-time.monotonic()))
    receipt['first_send'] = time.time()
    end, next_send = until+data['seconds'], until
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((ADDRESSES[ROLE],0))
        for sequence in range(data['rate']*data['seconds']):
            delay = next_send-time.monotonic()
            if delay > 0:
                time.sleep(delay)
            if time.monotonic() >= end:
                break
            raw = f"GUARD|{data['run']}|{sequence}".encode().ljust(128,b'.')
            sock.sendto(raw,(ADDRESSES['receiver'],19000))
            receipt['sent'] += 1
            next_send = max(next_send+1/data['rate'], time.monotonic())
    receipt['last_send'] = time.time()
    STATE['receipts'].append(receipt)
    with LOCK:
        STATE['busy'] = False


def services():
    from pynetdicom import AE, evt
    from pynetdicom.sop_class import CTImageStorage
    class MLLP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            message = mllp_read(self.request)
            control = message.split(b'\r')[0].split(b'|')[9]
            self.request.sendall(b'\x0bMSH|^~\\&|EHR||PUMP||20261207000000||ACK|ACK|P|2.5\rMSA|AA|'+control+b'\r\x1c\r')
    server = socketserver.ThreadingTCPServer((ADDRESSES[ROLE],2575),MLLP)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    ae = AE(ae_title='GUARD_SINK')
    ae.add_supported_context(CTImageStorage)
    ae.start_server((ADDRESSES[ROLE],11112),block=False,evt_handlers=[(evt.EVT_C_STORE,lambda event:0)])
    def receive():
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.bind((ADDRESSES[ROLE],19000))
            while True:
                raw, peer = sock.recvfrom(512)
    threading.Thread(target=receive,daemon=True).start()


def setup():
    try:
        for _ in range(40):
            if subprocess.run(['ip','link','show','eth0'],capture_output=True).returncode == 0:
                break
            time.sleep(.25)
        subprocess.run(['ip','addr','replace',ADDRESSES[ROLE]+'/24','dev','eth0'],check=True,capture_output=True)
        subprocess.run(['ip','link','set','eth0','up'],check=True,capture_output=True)
        if ROLE == 'receiver':
            services()
        elif ROLE == 'primary':
            threading.Thread(target=clinical_loop,daemon=True).start()
        STATE['ready'] = True
    except Exception as error:
        STATE['error'] = str(error)


class API(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def respond(self,status,body):
        encoded = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        if self.headers.get('Authorization') != 'Bearer '+TOKEN:
            return self.respond(403,{})
        query = urlparse(self.path)
        if query.path == '/clinical':
            parameters = parse_qs(query.query)
            start = max(0,int(parameters.get('start',['0'])[0]))
            end = min(len(STATE['clinical_receipts']),int(parameters.get('end',[str(start+20)])[0]),start+20)
            return self.respond(200,{'receipts':STATE['clinical_receipts'][start:end], 'next':end})
        public = {k:v for k,v in STATE.items() if k != 'clinical_receipts'}
        self.respond(200,{**public, 'epoch':time.time(), 'clinical_count':len(STATE['clinical_receipts']),
                          'clinical_latest':STATE['clinical_receipts'][-2:]})

    def do_POST(self):
        if self.headers.get('Authorization') != 'Bearer '+TOKEN:
            return self.respond(403,{})
        try:
            length = int(self.headers.get('Content-Length','0'))
            if not 0 < length < 4096:
                raise ValueError('Request size')
            data = json.loads(self.rfile.read(length))
            if data['action'] == 'clinical' and ROLE == 'primary':
                STATE['clinical'] = bool(data['enabled'])
            elif data['action'] == 'send' and ROLE in ('primary','secondary'):
                if (type(data['rate']) is not int or not 1 <= data['rate'] <= 2000
                        or type(data['seconds']) is not int or not 1 <= data['seconds'] <= 30
                        or not 0 < data['start']-time.time() <= 10
                        or len(data['run']) != 32):
                    raise ValueError('Bounded UDP parameters required')
                with LOCK:
                    if STATE.get('busy'):
                        raise ValueError('Sender busy')
                    STATE['busy'] = True
                threading.Thread(target=send,args=(data,),daemon=True).start()
            else:
                raise ValueError('Unsupported action')
            self.respond(200,{'accepted':True})
        except Exception as error:
            self.respond(400,{'error':str(error)})


threading.Thread(target=setup,daemon=True).start()
ThreadingHTTPServer(('0.0.0.0',8080),API).serve_forever()

"""Capture a synthetic MQTT 3.1.1 pump experiment on Windows loopback."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import secrets
import socket
import subprocess
import time


def string(value):
    return len(value).to_bytes(2, 'big') + value


def transfer(src, dst, header, payload):
    assert len(payload) < 128
    raw = bytes((header, len(payload))) + payload
    src.sendall(raw)
    received = bytearray()
    while len(received) < len(raw):
        part = dst.recv(len(raw) - len(received))
        if not part:
            raise ConnectionError('Premature MQTT stream close')
        received.extend(part)
    assert received == raw
    time.sleep(.03)


def measurements(i, vital_signs):
    if vital_signs:
        return dict(bp_monitor={'systolic':120+i,'diastolic':78+i,'unit':'mmHg'},
                    scale={'body_mass':72+i/10,'unit':'kg','stable':True},
                    pressure_sensor={'pressure':120+i,'unit':'mmHg'},
                    cargo_sensor={'cargo_mass':72+i/10,'unit':'kg','stable':True})
    return dict(structured_pump={'infusion_rate':{'value':25,'unit':'mL/h'},
                                 'volume_to_be_infused':{'value':100-i,'unit':'mL'}},
                scalar_pump=69-i, ordinary_flow_sensor={'rate':{'value':25,'unit':'mL/h'}})


def record(folder, vital_signs=False):
    folder.mkdir(parents=True, exist_ok=False)
    roles = ['broker', 'tablet', *measurements(0, vital_signs)]
    hosts = dict(zip(roles, ['127.77.0.' + str(n) for n in
                            secrets.SystemRandom().sample(range(2, 250), len(roles))]))
    topic = string(('lab/' + secrets.token_hex(4)).encode())
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind((hosts['broker'], 1883))
        listener.listen()
        command = ['C:/Program Files/Wireshark/dumpcap.exe', '-q', '-i', '\\Device\\NPF_Loopback',
                   '-f', f"host {hosts['broker']} and tcp port 1883", '-a', 'duration:136',
                   '-w', str(folder/'trial.pcapng')]
        capture = subprocess.Popen(command)
        try:
            time.sleep(2)
            pairs = {}
            for role in roles[1:]:
                client = stack.enter_context(socket.socket())
                client.bind((hosts[role], 0))
                client.connect(listener.getsockname())
                peer = stack.enter_context(listener.accept()[0])
                pairs[role] = client, peer
                transfer(client, peer, 0x10, string(b'MQTT') + b'\x04\x02\x00\xb4' + string(secrets.token_hex(4).encode()))
                transfer(peer, client, 0x20, b'\0\0')
            tablet, broker = pairs['tablet']
            transfer(tablet, broker, 0x82, b'\0\1' + topic + b'\0')
            transfer(broker, tablet, 0x90, b'\0\1\0')
            for i in range(3):
                values = measurements(i, vital_signs)
                for role, value in values.items():
                    payload = topic + json.dumps(value, separators=(',', ':')).encode()
                    transfer(*pairs[role], 0x30, payload)
                    transfer(broker, tablet, 0x30, payload)
            # Preserve the production observation window and a real final packet.
            time.sleep(121)
            transfer(tablet, broker, 0xc0, b'')
            transfer(broker, tablet, 0xd0, b'')
            if capture.wait(timeout=20):
                raise RuntimeError('Loopback capture failed')
        finally:
            if capture.poll() is None:
                capture.terminate()
                capture.wait()
    (folder/'truth.json').write_text(json.dumps(hosts, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--vital-signs', action='store_true')
    args = parser.parse_args()
    record(args.folder, args.vital_signs)

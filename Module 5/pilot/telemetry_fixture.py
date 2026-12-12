"""Ordinary service traffic on the dedicated three-node evaluation LAN."""
import json
import socket
import sys
import threading
import time


SINK = "192.0.2.30"


def receive_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError("Peer closed during a message")
        data.extend(chunk)
    return bytes(data)


def serve_udp():
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((SINK, 5010))
        counts = {}
        while True:
            data, peer = sock.recvfrom(128)
            if data == b"end":
                sock.sendto(str(counts.pop(peer, 0)).encode(), peer)
            else:
                counts[peer] = counts.get(peer, 0) + 1


def serve_mqtt():
    with socket.socket() as sock:
        sock.bind((SINK, 1883))
        sock.listen()
        while True:
            conn, _ = sock.accept()
            with conn:
                try:
                    while True:
                        kind, length = receive_exact(conn, 2)
                        receive_exact(conn, length)
                        if kind == 16:
                            conn.sendall(b"\x20\x02\x00\x00")
                        elif kind == 192:
                            conn.sendall(b"\xd0\x00")
                        elif kind == 224:
                            break
                except EOFError:
                    pass


def publish():
    with socket.create_connection((SINK, 1883), timeout=3) as conn:
        connect = b"\x00\x04MQTT\x04\x02\x00\x3c\x00\x04demo"
        conn.sendall(bytes([16, len(connect)]) + connect)
        if receive_exact(conn, 4) != b"\x20\x02\x00\x00":
            raise ValueError("MQTT session rejected")
        for _ in range(80):
            conn.sendall(b"\x30\x09\x00\x04rate123")
            time.sleep(.06)
        conn.sendall(b"\xc0\x00")
        if receive_exact(conn, 2) != b"\xd0\x00":
            raise ValueError("Missing MQTT response")
        conn.sendall(b"\xe0\x00")
    return 80


def readings(count, pause):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        for n in range(count):
            data = str(n).encode()
            sock.sendto(data, (SINK, 5010))
            time.sleep(pause)
        sock.sendto(b"end", (SINK, 5010))
        if int(sock.recvfrom(128)[0]) != count:
            raise ValueError("Telemetry receipt mismatch")
    return count


def workload(kind):
    if kind == "mqtt":
        return publish()
    if kind == "recon":
        # These four application dependencies are deliberately offline on our receiver.
        for port in (8101, 8102, 8103, 8104):
            try:
                with socket.create_connection((SINK, port), timeout=2):
                    raise ValueError("Expected the fixture service to be offline")
            except ConnectionRefusedError:
                pass
            time.sleep(.25)
        return 4
    if kind == "warmup":
        return readings(3, .2)
    if kind == "normal":
        return readings(40, .65)
    if kind == "telemetry":
        return readings(150, .035)
    raise ValueError("Unknown fixture operation")


if __name__ == "__main__":
    kind = sys.argv[1]
    if kind == "serve":
        threading.Thread(target=serve_udp, daemon=True).start()
        serve_mqtt()
    else:
        start = time.time()
        count = workload(kind)
        print(json.dumps(dict(kind=kind, start=start, end=time.time(), count=count)))

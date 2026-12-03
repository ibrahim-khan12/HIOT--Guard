"""Bounded loopback-only telemetry and dependency-failure acceptance recordings."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
import time

from evaluate_core import load
from replay import run


def record(kind, folder, dumpcap, tshark, config):
    target="127.77.91.20"
    peers=["127.77.91.11","127.77.91.12"] if kind=="multi_udp" else ["127.77.91.11"]
    out=folder/kind
    out.mkdir(parents=True,exist_ok=False)
    with ExitStack() as stack:
        def sock(ip, mode, port=0):
            s=stack.enter_context(socket.socket(socket.AF_INET,mode))
            s.bind((ip,port));s.settimeout(3)
            return s
        mode=socket.SOCK_DGRAM if kind in ("udp","multi_udp") else socket.SOCK_STREAM
        sink=sock(target,mode,1883 if kind=="mqtt" else 0)
        clients=[sock(ip,mode) for ip in peers]
        # Reserve closed listeners owned by this test for dependency failure observations.
        reserved=[sock(target,mode) for _ in range(4)] if kind=="recon" else []
        pcap=out/"traffic.pcap"
        cap=subprocess.Popen([dumpcap,"-q","-i",r"\Device\NPF_Loopback","-f",
            "host "+target+" and ("+" or ".join("host "+ip for ip in peers)+")","-F","pcap",
            "-a","duration:15" if kind=="recon" else "duration:11","-w",str(pcap)],stderr=subprocess.PIPE)
        try:
            time.sleep(1.4)
            if cap.poll() is not None:raise RuntimeError(cap.stderr.read().decode(errors="replace"))
            if kind=="mqtt":
                sink.listen(1)
                clients[0].connect(sink.getsockname())
                server=stack.enter_context(sink.accept()[0]);server.settimeout(3)
                payload=b"\x00\x04MQTT\x04\x02\x00\x3c\x00\x04demo"
                clients[0].sendall(bytes([16,len(payload)])+payload)
                assert server.recv(64).endswith(b"demo")
                server.sendall(b"\x20\x02\x00\x00");assert len(clients[0].recv(4))==4
            elif kind!="recon":
                clients[0].sendto(b"warmup",sink.getsockname());sink.recvfrom(64)
            else:
                sink.listen(1)
                clients[0].connect(sink.getsockname());stack.enter_context(sink.accept()[0])
            time.sleep(1.1)
            start=time.time()
            received=0
            if kind=="recon":
                for service in reserved:
                    with socket.socket() as client:
                        client.bind((peers[0],0));client.settimeout(1)
                        try:client.connect(service.getsockname())
                        except (ConnectionRefusedError, TimeoutError):received+=1
                        else:raise RuntimeError("Expected an unavailable reserved listener")
            elif kind=="mqtt":
                message=b"\x30\x09\x00\x04rate123"
                for _ in range(70):
                    clients[0].sendall(message)
                    if server.recv(32)!=message:raise ValueError("Incomplete receipt")
                    received+=1;time.sleep(.04)
            else:
                for _ in range(100):
                    for client in clients:
                        client.sendto(b"lab reading",sink.getsockname())
                        if sink.recvfrom(64)[0]!=b"lab reading":raise ValueError("Receipt mismatch")
                        received+=1
                    time.sleep(.035)
            # Allow the final complete one-second count to be emitted.
            time.sleep(1.2)
            if mode==socket.SOCK_DGRAM:
                clients[0].sendto(b"end",sink.getsockname());sink.recvfrom(64)
            elif kind=="mqtt":
                clients[0].sendall(b"\xc0\x00");server.recv(2);server.sendall(b"\xd0\x00");clients[0].recv(2)
            end=time.time()
            time.sleep(.1)
            if mode==socket.SOCK_DGRAM:clients[0].sendto(b"boundary",sink.getsockname());sink.recvfrom(64)
            else:clients[0].close()
            if cap.wait(timeout=15):raise RuntimeError(cap.stderr.read().decode(errors="replace"))
        finally:
            if cap.poll() is None:cap.terminate();cap.wait()
    r=run(pcap,config,"loopback-lab",tshark)
    interval=dict(detector=kind,state="episode",source=", ".join(peers),target=target,vlan="",start=start,end=end)
    truth=dict(schema="hiot.reviewed-intervals.v1",segment="loopback-lab",capture_sha256=r["capture"]["sha256"],
               receipts=received,intervals=[interval])
    (out/"replay.json").write_text(json.dumps(r))
    (out/"review.json").write_text(json.dumps(truth))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("out",type=Path);p.add_argument("--dumpcap",required=True);p.add_argument("--tshark",required=True)
    p.add_argument("--only", choices=("udp","multi_udp","mqtt","recon"))
    a=p.parse_args()
    for kind in ([a.only] if a.only else ("udp","multi_udp","mqtt","recon")):
        record(kind,a.out,a.dumpcap,a.tshark,load(Path(__file__).with_name("development.json")))
        print(kind,"recorded",flush=True)


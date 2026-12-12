"""Audit benign exposure from original frame timestamps and protocols without detector outputs."""
import argparse
import csv
import hashlib
import subprocess
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

from ciciomt_udp import NS, save
from module2.sensor import tshark_fields


def review(path,tshark):
    fields="frame.number frame.time_epoch vlan.id frame.cap_len frame.len frame.protocols udp.dstport".split()
    occupancy, bad, bounds = defaultdict(set), defaultdict(set), {}
    protocols, ports = Counter(),Counter()
    frames=0
    with subprocess.Popen([tshark,*tshark_fields(path,fields,all_occurrences=True)],
                          stdout=subprocess.PIPE,text=True,encoding="utf8") as p:
        for num,stamp,vlan,cap,wire,layers,port in csv.reader(p.stdout,delimiter="\t"):
            ns=int(Decimal(stamp)*NS)
            frames+=1
            if int(num)!=frames:
                raise ValueError("Frame numbering mismatch")
            sec=ns//NS
            occupancy[vlan].add(sec)
            lo,hi=bounds.get(vlan,(ns,ns))
            bounds[vlan]=min(lo,ns),max(hi,ns)
            if cap!=wire:
                bad[vlan].add(sec)
            protocols.update(set(layers.split(":")))
            if port:
                ports[port]+=1
        if p.wait():
            raise ValueError("Independent review failed")
    seconds=set()
    for vlan,(lo,hi) in bounds.items():
        seconds.update(s for s in occupancy[vlan]-bad[vlan] if s*NS>=lo and (s+1)*NS<=hi)
    intervals=[]
    for sec in sorted(seconds):
        if intervals and intervals[-1][1]==sec:
            intervals[-1][1]+=1
        else:
            intervals.append([sec,sec+1])
    with path.open("rb") as f:
        sha=hashlib.file_digest(f,"sha256").hexdigest()
    return dict(file=path.name,sha256=sha,frames=frames,reviewed_seconds=len(seconds),
                reviewed_half_open_epoch_intervals=intervals,protocol_frames=dict(protocols.most_common(20)),
                udp_destination_ports=dict(ports.most_common(15)),capture_drops="unknown")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("capture",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--tshark",default="tshark")
    a=p.parse_args()
    save(a.output,review(a.capture,a.tshark))

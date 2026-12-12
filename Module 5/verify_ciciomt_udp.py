"""Verify the external UDP path against the unchanged core decoder and dashboard."""
import argparse
import inspect
import itertools
import json
import sqlite3
import struct
import sys
from contextlib import closing
from pathlib import Path

import replay
from dashboard import SCHEMA, ingest
from ciciomt_udp import SEGMENT, evaluate, events, frozen, records, save


def prefix(src,dst,limit):
    with src.open("rb") as f, dst.open("wb") as out:
        header=f.read(24)
        out.write(header)
        for raw,b,_,_ in itertools.islice(records(f,header),limit):
            out.write(raw+b)


def fixture(path):
    """Shuffled VLAN traffic, duplicate copies, truncated second, carry, gaps and grouping."""
    header=struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1)
    packets=[]
    def packet(sec,n,src=1,vlan=None,truncated=False):
        eth=bytes(12)+(b"\x08\x00" if vlan is None else struct.pack(">HHH",0x8100,vlan,0x0800))
        ip=bytes.fromhex("4500002400014000401100000a0000")+bytes([src])+bytes.fromhex("0a0000fa")
        b=eth+ip+struct.pack(">HHHHII",45001,45002,16,0,0,n)
        b=b.ljust(60,b"\0")
        packets.append(struct.pack("<IIII",sec,n,len(b),len(b)+int(truncated))+b)
    for s in [0,1,2,3,4,5,6,69,70,71]:
        for n in range(1,26 if s not in (0,71) else 2):
            for src in [1,2]:
                packet(s,n,src)
                packet(s,n,src,7)
    packet(3,77,truncated=True)
    packets.extend([packets[20],packets[80]])
    with path.open("wb") as f:
        f.write(header)
        f.writelines(packets[::2]+packets[1::2])


def compare(path,work,tshark,block,existing=False):
    lock=frozen()
    expected_bins=[]
    lines,first=inspect.getsourcelines(replay.replay)
    line=first+next(i for i,s in enumerate(lines) if "if score > h and" in s)
    mon=sys.monitoring
    tool=mon.PROFILER_ID
    def observe(code,lineno):
        if lineno!=line:
            return mon.DISABLE
        d=sys._getframe(1).f_locals
        if d["kind"] in ("udp","multi_udp"):
            expected_bins.append((d["vlan"],d["second"],d["kind"],d["src"],d["dst"],d["count"],
                                  d["score"],tuple(d["peers"])))
    mon.use_tool_id(tool,"frozen UDP bin evidence")
    mon.register_callback(tool,mon.events.LINE,observe)
    mon.set_local_events(tool,replay.replay.__code__,mon.events.LINE)
    try:
        reference=replay.run(path,lock["config"],SEGMENT,tshark)
    finally:
        mon.set_local_events(tool,replay.replay.__code__,0)
        mon.register_callback(tool,mon.events.LINE,None)
        mon.free_tool_id(tool)
    result=(json.loads((work/(path.stem+".json")).read_text()) if existing
            else evaluate(path,work,lock,tshark,block))
    ref=[e for e in reference["events"] if e["detector"] in ("udp","multi_udp")]
    def key(e):
        return e["time"],e["vlan"],e["detector"],e["source"],e["target"]
    with closing(sqlite3.connect(work/(path.stem+".sqlite"))) as db, closing(sqlite3.connect(":memory:")) as original:
        actual=list(events(db,lock["config"],expand=True))
        bins=[(*r[:7],tuple(json.loads(r[7]))) for r in db.execute("SELECT * FROM decisions")]
        assert sorted(expected_bins)==sorted(bins), "Per-key bin measurements or scores differ"
        assert sorted(ref,key=key)==sorted(actual,key=key), "Detector events or original supporting frames differ"
        original.executescript(SCHEMA)
        ingest(original,dict(reference,events=ref))
        query="SELECT label,source,target,vlan,first,latest FROM alerts ORDER BY 1,2,3,4,5"
        assert original.execute(query).fetchall()==db.execute(query).fetchall(), "Grouped alerts differ"
    assert result["capture"]["duplicate_frames"]==reference["duplicate_frames"]
    assert result["capture"]["sha256"]==reference["capture"]["sha256"]
    return dict(file=path.name,original_frames=result["capture"]["frames"],capture_sha256=result["capture"]["sha256"],
                timestamp_reversals=result["capture"]["backward_steps"],duplicate_frames=reference["duplicate_frames"],
                identical_bins=len(bins),identical_events=len(ref),identical_grouped=result["grouped"],
                standalone_chunk_frames=block,opening_target_sources=result["opening_target_sources"])


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("inputs",type=Path)
    p.add_argument("work",type=Path)
    p.add_argument("--tshark",default="tshark")
    p.add_argument("--check-full-benign",action="store_true",
                   help="Compare an already scored full benign recording with unmodified replay.run")
    a=p.parse_args()
    if a.check_full_benign:
        result=compare(a.inputs/"Benign_test.pcap",a.work,a.tshark,250000,existing=True)
        save(a.work/"full-benign-equivalence.json",result)
        print(result)
        sys.exit(0)
    dest=a.work/"verification"
    dest.mkdir(parents=True,exist_ok=True)
    tests=[]
    for name,limit in zip(frozen()["labels"],[30000,90000,200000]):
        path=dest/("prefix-"+name)
        prefix(a.inputs/name,path,limit)
        tests.append(compare(path,dest,a.tshark,20000))
        print(tests[-1],flush=True)
    assert len(tests[2]["opening_target_sources"])==4
    assert tests[1]["identical_grouped"]["udp"] and tests[2]["identical_grouped"]["multi_udp"]
    path=dest/"vlan-boundary.pcap"
    fixture(path)
    tests.append(compare(path,dest,a.tshark,100))
    assert tests[-1]["duplicate_frames"] and tests[-1]["identical_events"]
    save(a.work/"equivalence.json",tests)

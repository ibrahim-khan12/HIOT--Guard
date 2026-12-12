"""Bind external scores to reviewed captures and verify an original-packet alert example."""
import argparse
import csv
import hashlib
import json
import sqlite3
import struct
import subprocess
from contextlib import closing
from decimal import Decimal
from pathlib import Path

from ciciomt_udp import HERE, LABELS, NS, frames, frozen, save


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def original_packets(capture,tshark,selected,fields):
    query="frame.number in {"+",".join(map(str,sorted(selected)))+"}"
    options=[item for field in fields for item in ("-e",field)]
    data=subprocess.check_output([tshark,"-n","-r",str(capture),"-c",str(max(selected)),
                                 "-Y",query,"-T","fields",*options],text=True)
    packets=list(csv.DictReader(data.splitlines(),fieldnames=fields,delimiter="\t"))
    if {int(p["frame.number"]) for p in packets}!=set(selected):
        raise ValueError("Independent original frame lookup incomplete")
    return query,packets


def example(db, capture, tshark, expected):
    vlan,sec,src,dst,n,score,encoded,start=db.execute("""
        SELECT vlan,sec,src,dst,n,score,peers,start FROM decisions
        WHERE kind='multi_udp' AND opened AND dst=? ORDER BY sec LIMIT 1
    """,(expected,)).fetchone()
    digest=hashlib.sha256()
    total=0
    for (frame,) in frames(db,vlan,start,sec,dst,src):
        digest.update(struct.pack(">Q",frame))
        total+=1
    counts=db.execute("""SELECT src,count(*),min(frame),max(frame) FROM p
        JOIN flows ON flows.id=p.flow WHERE t>=? AND t<? AND dst=? AND vlan=? GROUP BY src ORDER BY src""",
        (sec*NS,(sec+1)*NS,dst,vlan)).fetchall()
    selected={frame:source for source,_,lo,hi in counts for frame in (lo,hi)}
    fields="frame.number frame.time_epoch ip.src ip.dst udp.srcport udp.dstport frame.len".split()
    query,packets=original_packets(capture,tshark,selected,fields)
    peers=json.loads(encoded)
    assert len(packets)==len(selected) and sorted(peers)==[r[0] for r in counts]
    assert sum(r[1] for r in counts)==n
    for p in packets:
        assert selected[int(p["frame.number"])]==p["ip.src"] and dst==p["ip.dst"]
        assert int(Decimal(p["frame.time_epoch"]))==sec and p["udp.dstport"]
    return dict(file=capture.name,detector="multi_udp",group_open_epoch=sec+1,vlan=vlan,
                trigger_second=sec,target=dst,cusum_score=score,datagrams=n,source_packet_counts=dict(
                    (src,count) for src,count,_,_ in counts),evidence_first_second=start,
                supporting_frames=total,all_supporting_frame_numbers_sha256_big_endian_uint64=digest.hexdigest(),
                original_capture_display_filter=query,independently_read_packets=packets)


def benign_openings(db,capture,tshark):
    """Inspect one original trigger-second packet per contributing peer at every alert opening."""
    results=[]
    wanted=set()
    for alert,kind,src,dst,vlan,first in db.execute(
            "SELECT id,label,source,target,vlan,first FROM alerts ORDER BY first,id"):
        refs=[]
        second=int(first)-1
        for peer in src.split(", "):
            row=db.execute("""SELECT min(frame) FROM p JOIN flows ON flows.id=p.flow
                WHERE t>=? AND t<? AND vlan=? AND src=? AND dst=?""",
                (second*NS,(second+1)*NS,vlan,peer,dst)).fetchone()
            if row[0] is None:
                raise ValueError("Benign opening lacks supporting packet")
            refs.append(row[0])
        wanted.update(refs)
        results.append(dict(alert=alert,rule=kind,sources=src,target=dst,first=first,frames=refs))
    packets={}
    if wanted:
        fields="frame.number ip.src ipv6.src ip.dst ipv6.dst udp.srcport udp.dstport frame.protocols".split()
        _, inspected=original_packets(capture,tshark,wanted,fields)
        for row in inspected:
            packets[int(row["frame.number"])]=row
    for r in results:
        for src,frame in zip(r["sources"].split(", "),r["frames"],strict=True):
            p=packets[frame]
            assert src==(p["ip.src"] or p["ipv6.src"]) and r["target"]==(p["ip.dst"] or p["ipv6.dst"])
    return dict(review="One sample packet per triggering source at each grouped opening; the benign label comes from the publisher.",
                openings=results,packets=list(packets.values()))

def package(inputs,work,out,tshark):
    lock=frozen()
    manifest=load(HERE/"results/ciciomt-udp-inputs.json")
    eq=load(work/"equivalence.json")
    assert len(eq)==4 and eq[2]["identical_grouped"]["multi_udp"] and eq[3]["duplicate_frames"]
    review=load(work/"benign-review.json")
    score=dict(dataset=manifest["dataset"],split=manifest["partition"],recordings=[],
               config_sha256=lock["config_sha256"],method=lock["method"],unit="original recording",
               equivalence=eq,benign_review=review,tshark=subprocess.check_output([tshark,"-v"],text=True).splitlines()[0])
    score["full_benign_reference_check"] = load(work/"full-benign-equivalence.json")
    attribution = {}
    for m in manifest["inputs"]:
        stem=Path(m["file"]).stem
        with (inputs/m["file"]).open("rb") as source:
            if hashlib.file_digest(source,"sha256").hexdigest() != m["sha256"]:
                raise ValueError(f"Original packet evidence has changed: {m['file']}")
        r=load(work/(stem+".json"))
        meta=r["capture"]
        for k in ("file","sha256","frames","bytes","first_epoch_ns","last_epoch_ns","span_seconds"):
            if m[k]!=meta[k]:
                raise ValueError(f"Manifest mismatch: {stem} {k}")
        assert meta["backward_steps"]>0 and m["label"]==r["label"]
        with closing(sqlite3.connect(work/(stem+".sqlite"))) as db:
            # A recording is one independent unit. Do not collapse overlapping
            # rules or count individual sources/second bins as independent tests.
            stats=db.execute("""SELECT count(*),sum(n) FROM bins""").fetchone()
            r["occupied_udp_flow_bins"],r["retained_udp_packets"]=stats
            r["alert_target_counts"] = [dict(rule=rule,target=dst,groups=groups) for rule,dst,groups
                in db.execute("SELECT label,target,count(*) FROM alerts GROUP BY label,target ORDER BY label,count(*) DESC,target")]
            r["excluded_udp_vlan_seconds"]=db.execute("""SELECT count(*) FROM
                (SELECT DISTINCT vlan,sec FROM bins) JOIN bounds USING(vlan) JOIN seconds USING(vlan,sec)
                WHERE bad OR sec*1000000000<lo OR (sec+1)*1000000000>hi""").fetchone()[0]
            r["usable_half_open_epoch_intervals"] = db.execute("""WITH usable AS (
                SELECT DISTINCT sec FROM seconds JOIN bounds USING(vlan)
                WHERE bad=0 AND sec*1000000000>=lo AND (sec+1)*1000000000<=hi),
                islands AS (SELECT sec,sec-row_number() OVER (ORDER BY sec) band FROM usable)
                SELECT min(sec),max(sec)+1 FROM islands GROUP BY band ORDER BY min(sec)""").fetchall()
            assert sum(hi-lo for lo,hi in r["usable_half_open_epoch_intervals"]) == r["usable_seconds"]
            for scope in r["exposure"]:
                complete=max(0,scope["hi"]//NS-((scope["lo"]+NS-1)//NS))
                scope["complete_empty_seconds"]=complete-(scope["occupied_seconds"]-scope["partial_occupied_seconds"])
            if m["label"]=="benign":
                assert review["sha256"]==meta["sha256"] and review["frames"]==meta["frames"]
                assert r["usable_seconds"]==review["reviewed_seconds"]
                check = score["full_benign_reference_check"]
                assert check["capture_sha256"] == meta["sha256"] and check["identical_grouped"] == r["grouped"]
                for (first,) in db.execute("SELECT first FROM alerts"):
                    assert any(lo<=first-1<hi for lo,hi in review["reviewed_half_open_epoch_intervals"])
                save(out/"ciciomt-udp-benign-openings.json",benign_openings(db,inputs/m["file"],tshark))
                hours=r["usable_seconds"]/3600
                r["reviewed_capture_hours"]=hours
                r["grouped_false_alerts_per_reviewed_hour"]={k:v/hours for k,v in r["grouped"].items()}
                r["combined_false_alerts_per_reviewed_hour"]=sum(r["grouped"].values())/hours
                r["expected_behavior_detected"]=sum(r["grouped"].values())==0
            else:
                kind="multi_udp" if "DDoS" in stem else "udp"
                label=LABELS[kind]
                r["expected_behavior_detected"]=any(a["label"]==label and a["target"]=="192.168.137.250"
                                                    for a in r["alert_pairs"])
                r["first_crossings_at_reviewed_target"] = {}
                for rule in ("udp", "multi_udp"):
                    hit = db.execute("""SELECT sec,vlan,src,dst,score FROM decisions WHERE kind=?
                        AND opened AND dst='192.168.137.250' ORDER BY sec,vlan,src LIMIT 1""",(rule,)).fetchone()
                    if hit:
                        sec,vlan,src,dst,value = hit
                        contributing = dict(db.execute("""SELECT src,n FROM bins WHERE sec=? AND vlan=?
                            AND dst=? AND (?='' OR src=?) ORDER BY src""",(sec,vlan,dst,src,src)))
                        r["first_crossings_at_reviewed_target"][rule] = dict(
                            epoch=sec+1,vlan=vlan,target=dst,score=value,trigger_second_source_counts=contributing)
                if kind=="multi_udp":
                    assert len(r["opening_target_sources"])==4
                    evidence=example(db,inputs/m["file"],tshark,"192.168.137.250")
                    save(out/"ciciomt-udp-packet-example.json",dict(capture_sha256=meta["sha256"],**evidence))
                else:
                    overlap = db.execute("""SELECT sec,vlan,dst FROM decisions WHERE kind='multi_udp'
                        AND opened ORDER BY sec,vlan,dst LIMIT 1""").fetchone()
                    if overlap:
                        sec,vlan,dst = overlap
                        contributors = db.execute("""SELECT src,count(*),min(frame) FROM p JOIN flows
                            ON flows.id=p.flow WHERE t>=? AND t<? AND vlan=? AND dst=? GROUP BY src ORDER BY src""",
                            (sec*NS,(sec+1)*NS,vlan,dst))
                        r["first_multi_source_overlap"] = dict(epoch=sec+1,target=dst,vlan=vlan,
                            sources=[dict(address=peer,datagrams=n,original_frame=frame)
                                     for peer,n,frame in contributors])
                        overlap = r["first_multi_source_overlap"]
                        selected={s["original_frame"]:s["address"] for s in overlap["sources"]}
                        fields="frame.number frame.time_epoch ip.src ip.dst udp.srcport udp.dstport frame.protocols".split()
                        _,packets=original_packets(inputs/m["file"],tshark,selected,fields)
                        for pkt in packets:
                            assert pkt["ip.src"]==selected[int(pkt["frame.number"])] and pkt["ip.dst"]==dst
                            assert int(Decimal(pkt["frame.time_epoch"]))==sec and pkt["udp.dstport"]
                        overlap["sample_packets"]=packets
        r["observed_udp_sources"] = len(r["sources"])
        r["observed_udp_targets"] = len(r["targets"])
        attribution[m["file"]] = {key:r.pop(key) for key in ("sources","targets","alert_pairs")}
        score["recordings"].append(r)
    save(out/"ciciomt-udp-attribution.json",attribution)
    save(out/"ciciomt-udp-scorecard.json",score)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("inputs",type=Path)
    p.add_argument("work",type=Path)
    p.add_argument("--output",type=Path,default=HERE/"results")
    p.add_argument("--tshark",default="tshark")
    a=p.parse_args()
    package(a.inputs,a.work,a.output,a.tshark)

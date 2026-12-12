"""Disk-backed UDP-only projection of core-replay-3 for classic CICIoMT PCAPs."""
import argparse
import csv
import hashlib
import itertools
import json
import os
import sqlite3
import struct
import subprocess
import tempfile
from contextlib import closing
from functools import lru_cache
from pathlib import Path

from dashboard import SCHEMA, ingest
from module2.pcap import MAGICS, complete_pcap
from module2.sensor import tshark_fields
from replay import LABELS

HERE = Path(__file__).resolve().parent
NS = 10**9
SEGMENT = "ciciomt-test"
FREEZE = HERE / "results/ciciomt-udp-freeze.json"
PROJECTION = "frame.number vlan.id ip.src ipv6.src ip.dst ipv6.dst udp.dstport tcp.dstport tcp.stream".split()


def frozen():
    if not __debug__:
        raise RuntimeError("Use normal Python execution so all evidence assertions are enabled")
    lock = json.loads(FREEZE.read_text())
    cfg = json.loads((HERE / "development.json").read_text())
    original = json.loads((HERE / "results/scorecard.json").read_text())
    digest = hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()
    if cfg != lock["config"] or digest != lock["config_sha256"] or digest != original["config_sha256"]:
        raise ValueError("Frozen configuration mismatch")
    if original["method_version"] != lock["method"]:
        raise ValueError("Method version mismatch")
    for name, sha in lock["source_sha256"].items():
        raw = (HERE / name).read_bytes()
        lf = raw.replace(b"\r\n", b"\n")
        if not any(hashlib.sha256(candidate).hexdigest() == sha
                   for candidate in (raw, lf, lf.replace(b"\n", b"\r\n"))):
            raise ValueError(f"Reference source changed: {name}")
    return lock


def save(path, value):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value, indent=2, allow_nan=False)+"\n", encoding="utf8")
    tmp.replace(path)


def records(stream, header):
    complete_pcap(header)
    endian = MAGICS[header[:4]]
    unpack = struct.Struct(endian+"IIII").unpack
    snap = struct.unpack_from(endian+"I", header, 16)[0]
    scale = 1 if header[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1000
    while raw := stream.read(16):
        sec, frac, cap, orig = unpack(raw)
        if cap > min(snap, orig) or frac*scale >= NS:
            raise ValueError("Invalid PCAP record")
        data = stream.read(cap)
        if len(data) != cap:
            raise ValueError("Incomplete PCAP")
        yield raw, data, sec*NS+frac*scale, cap != orig


def isolated_datagram(b):
    # Strictly standalone Ethernet/IPv4/UDP: DF, no options, eight application
    # bytes with a zero prefix. No fragment, TCP stream or embedded IP header.
    return (len(b) == 60 and b[12:15] == b"\x08\x00\x45" and b[16:18] == b"\x00\x24"
            and b[20:22] == b"\x40\x00" and b[23] == 17 and b[38:40] == b"\x00\x10"
            and b[42:46] == bytes(4))


def decode(db, capture, mapping, tshark):
    # TShark still decodes every packet. The map carries original frame numbers.
    fields = tshark_fields(capture, PROJECTION, all_occurrences=True)
    sql = """INSERT INTO p VALUES(?,?,?,?,?)
             ON CONFLICT(t,sig) DO UPDATE SET frame=excluded.frame,flow=excluded.flow
             WHERE excluded.frame < p.frame"""
    @lru_cache(4096)
    def flow(vlan, src, dst):
        db.execute("INSERT OR IGNORE INTO flows(vlan,src,dst) VALUES(?,?,?)", (vlan,src,dst))
        return db.execute("SELECT id FROM flows WHERE vlan=? AND src=? AND dst=?", (vlan,src,dst)).fetchone()[0]
    with subprocess.Popen([tshark,*fields],stdout=subprocess.PIPE,text=True,encoding="utf8") as proc:
        rows = csv.reader(proc.stdout, delimiter="\t")
        batch = []
        for n, pair in enumerate(itertools.zip_longest(mapping, rows), 1):
            meta, row = pair
            if meta is None or row is None or int(row[0]) != n:
                raise ValueError("Incomplete or reordered decoder output")
            frame, stamp, sig, cut = meta
            # Truncations have no complete-record fingerprint in core-replay-3.
            # Give each its own key in a namespace disjoint from 32-byte hashes.
            if cut:
                sig = frame.to_bytes(8, "big")
            _, vlan, ip, ip6, peer, peer6, udp, tcp, stream = row
            src, dst = ip or ip6, peer or peer6
            valid = udp and src and dst and not cut and "|" not in src+dst+udp+tcp+stream
            batch.append((stamp,sig,frame,flow(vlan,src if valid else "",dst if valid else ""),cut))
            if len(batch) == 8192:
                db.executemany(sql,batch)
                batch.clear()
        db.executemany(sql,batch)
        if proc.wait():
            raise RuntimeError("TShark projection failed")


def stage(db, path, tmp, tshark, block):
    db.executescript("""
        CREATE TABLE flows(id INTEGER PRIMARY KEY,vlan TEXT,src TEXT,dst TEXT,UNIQUE(vlan,src,dst));
        CREATE TABLE p(t INTEGER,sig BLOB,frame INTEGER,flow INTEGER,cut INTEGER,
                       PRIMARY KEY(t,sig)) WITHOUT ROWID;
    """)
    digest = hashlib.sha256()
    previous = None
    reversed_count = count = cuts = 0
    lo, hi = 2**63-1, 0
    # Context-sensitive traffic keeps its complete original packet order in one
    # bounded two-pass decode. Only independent datagrams can leave this lane.
    residual = tmp/"context.pcap"
    compact = tmp/"standalone.pcap"
    meta_format = struct.Struct("<QQ32s?")
    def mapping(file):
        while buf := file.read(meta_format.size):
            yield meta_format.unpack(buf)
    with path.open("rb") as f, residual.open("wb") as rest, (tmp/"map").open("w+b") as remap:
        header = f.read(24)
        digest.update(header)
        rest.write(header)
        ethernet = struct.unpack_from(MAGICS[header[:4]]+"I",header,20)[0] == 1
        slab = []
        def flush():
            with compact.open("wb") as out:
                out.write(header)
                out.writelines(record for record,_ in slab)
            decode(db,compact,(meta for _,meta in slab),tshark)
            slab.clear()
        for count,(raw,b,t,cut) in enumerate(records(f,header),1):
            record = raw+b
            digest.update(record)
            lo,hi = min(t,lo),max(t,hi)
            reversed_count += previous is not None and t < previous
            previous = t
            cuts += cut
            sig = hashlib.sha256(record).digest() if not cut else count.to_bytes(32,"big")
            meta = count,t,sig,cut
            if ethernet and not cut and isolated_datagram(b):
                slab.append((record,meta))
                if len(slab) == block:
                    flush()
            else:
                rest.write(record)
                remap.write(meta_format.pack(*meta))
                if rest.tell() > 128*1024**2:
                    raise ValueError("Context-dependent lane exceeds bounded two-pass capacity")
        if slab:
            flush()
        rest.flush()
        remap.seek(0)
        if rest.tell() > 24:
            decode(db,residual,mapping(remap),tshark)
    if not count:
        raise ValueError("Empty capture")
    unique = db.execute("SELECT count(*) FROM p").fetchone()[0]
    return dict(file=path.name,sha256=digest.hexdigest(),bytes=path.stat().st_size,frames=count,
                first_epoch_ns=lo,last_epoch_ns=hi,span_seconds=(hi-lo)/NS,
                backward_steps=reversed_count,truncated_frames=cuts,duplicate_frames=count-unique)


def prepare_bins(db):
    db.executescript("""
        CREATE TABLE seconds AS SELECT vlan,t/1000000000 sec,min(t) first,max(t) last,
            max(cut) bad,count(*) packets FROM p JOIN flows ON flows.id=p.flow GROUP BY vlan,sec;
        CREATE UNIQUE INDEX seconds_key ON seconds(vlan,sec);
        CREATE TABLE bounds AS SELECT vlan,min(first) lo,max(last) hi FROM seconds GROUP BY vlan;
        CREATE TABLE bins AS SELECT vlan,t/1000000000 sec,src,dst,count(*) n
            FROM p JOIN flows ON flows.id=p.flow WHERE src<>'' GROUP BY vlan,sec,dst,src;
        CREATE UNIQUE INDEX bin_key ON bins(vlan,sec,dst,src);
        CREATE TABLE decisions(vlan,sec,kind,src,dst,n,score,peers,opened,start);
    """)


def decisions(db, cfg):
    # Disk-backed history per key. Source sets and group counts come from the
    # entire second after global deduplication, independent of input slab size.
    db.execute("CREATE TEMP TABLE state(kind,vlan,src,dst,prev,score,start,PRIMARY KEY(kind,vlan,src,dst))")
    query = """SELECT b.vlan,b.sec,b.dst,b.src,b.n FROM bins b JOIN seconds USING(vlan,sec)
               JOIN bounds USING(vlan) WHERE bad=0 AND sec*1000000000>=lo AND (sec+1)*1000000000<=hi
               ORDER BY b.vlan,b.sec,b.dst,b.src"""
    def update(kind,vlan,sec,src,dst,n,peers):
        key = kind,vlan,src,dst
        state = db.execute("SELECT prev,score,start FROM state WHERE kind=? AND vlan=? AND src=? AND dst=?",key).fetchone()
        prev,score,start = state or (sec-1,0,sec)
        mu,k,h = cfg["cusum"][kind]
        if db.execute("SELECT 1 FROM seconds WHERE vlan=? AND sec>? AND sec<? AND bad=1 LIMIT 1",
                      (vlan,prev,sec)).fetchone():
            score = 0
        score = max(0,score-(sec-prev-1)*(mu+k))
        if not score:
            start = sec
        score = max(0,score+n-mu-k)
        opened = score > h and (kind=="udp" or len(peers)>=2)
        db.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (vlan,sec,kind,src,dst,n,score,json.dumps(peers),opened,start))
        db.execute("INSERT OR REPLACE INTO state VALUES(?,?,?,?,?,?,?)",(*key,sec,0 if opened else score,start))
    for (vlan,sec,dst), group in itertools.groupby(db.execute(query),lambda row:row[:3]):
        peers = []
        total = 0
        for _,_,_,src,n in group:
            update("udp",vlan,sec,src,dst,n,[src])
            peers.append(src)
            total += n
        update("multi_udp",vlan,sec,"",dst,total,peers)


def frames(db, vlan, start, sec, dst, src):
    # Empty source means all sources to this target over the accumulated evidence.
    return db.execute("""SELECT frame FROM p JOIN flows ON flows.id=p.flow WHERE t>=? AND t<?
                      AND vlan=? AND dst=? AND (?='' OR src=?) ORDER BY frame""",
                      (start*NS,(sec+1)*NS,vlan,dst,src,src))


def events(db,cfg,expand=False):
    for vlan,sec,kind,src,dst,n,score,encoded,_,start in db.execute(
            "SELECT * FROM decisions WHERE opened ORDER BY sec,vlan,kind,src,dst"):
        peers = json.loads(encoded)
        mu,k,h = cfg["cusum"][kind]
        yield dict(detector=kind,label=LABELS[kind],source=src or ", ".join(peers),target=dst,
                   segment=SEGMENT,vlan=vlan,time=str(sec+1),reason="CUSUM crossed threshold",
                   measurements=dict(count=n,score=score,baseline=mu,k=k,h=h,sources=peers),
                   **(dict(frames=[r[0] for r in frames(db,vlan,start,sec,dst,src)]) if expand else
                      dict(frame_selector=dict(vlan=vlan,start=start,end_exclusive=sec+1,target=dst,source=src))))


def evaluate(path, work, lock, tshark, block=250000):
    work.mkdir(parents=True,exist_ok=True)
    database = work/(path.stem+".sqlite")
    if database.exists():
        raise FileExistsError(database)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        staging = Path(tmp, "evidence.sqlite")
        with closing(sqlite3.connect(staging)) as db:
            db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-65536; PRAGMA temp_store=FILE;")
            meta = stage(db,path,Path(tmp),tshark,block)
            print("Decoded",path.name,meta["frames"],flush=True)
            prepare_bins(db)
            decisions(db,lock["config"])
            db.executescript(SCHEMA)
            report=dict(schema="hiot.replay.v1",capture=meta,segment=SEGMENT,method_version=lock["method"],
                        config_sha256=lock["config_sha256"],config=lock["config"])
            ingest(db,dict(**report,events=events(db,lock["config"])))
            db.commit()
            result = summarize(db,meta,lock)
        # Publish only a finished database. A concurrent writer cannot overwrite it.
        os.link(staging, database)
    return result


def summarize(db,meta,lock):
    db.row_factory = sqlite3.Row
    def rows(sql,*args):
        return [dict(r) for r in db.execute(sql,args)]
    exposure = rows("""SELECT vlan,lo,hi,count(*) occupied_seconds,
        sum(bad) truncated_seconds,
        sum(sec*1000000000<lo OR (sec+1)*1000000000>hi) partial_occupied_seconds,
        sum(bad=0 AND sec*1000000000>=lo AND (sec+1)*1000000000<=hi) usable_seconds
        FROM seconds JOIN bounds USING(vlan) GROUP BY vlan""")
    usable = db.execute("""SELECT count(distinct sec) FROM seconds JOIN bounds USING(vlan)
            WHERE bad=0 AND sec*1000000000>=lo AND (sec+1)*1000000000<=hi""").fetchone()[0]
    alert_counts = dict(db.execute("SELECT label,count(*) FROM alerts GROUP BY label"))
    groups = {kind:alert_counts.get(LABELS[kind],0) for kind in ("udp","multi_udp")}
    first = meta["first_epoch_ns"]//NS
    opening = rows("SELECT src,dst,n FROM bins WHERE sec=? AND dst=? ORDER BY src",first,"192.168.137.250")
    return dict(capture=meta,label=lock["labels"].get(meta["file"],"verification excerpt"),
                exposure=exposure,usable_seconds=usable,grouped=groups,opening_target_sources=opening,
                decision_counts=rows("SELECT kind,count(*) bins,sum(opened) crossings FROM decisions GROUP BY kind"),
                sources=[r[0] for r in db.execute("SELECT DISTINCT src FROM bins ORDER BY src")],
                targets=[r[0] for r in db.execute("SELECT DISTINCT dst FROM bins ORDER BY dst")],
                alert_pairs=rows("SELECT label,source,target,count(*) groups FROM alerts GROUP BY label,source,target ORDER BY label,source,target"),
                delay_seconds=None)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("capture",type=Path)
    cli.add_argument("--work",type=Path,required=True)
    cli.add_argument("--tshark",default="tshark")
    args=cli.parse_args()
    save_path=args.work/(args.capture.stem+".json")
    result=evaluate(args.capture,args.work,frozen(),args.tshark)
    save(save_path,result)
    print(result["grouped"],result["usable_seconds"])

"""Follow one Module 2 append-only capture or Spool segment. Pin packet evidence."""
import argparse
import hashlib
import json
import sqlite3
import tempfile
import time
from ipaddress import ip_address
from pathlib import Path

from config import registry
from dashboard import SCHEMA
from module2.pcap import snapshot
from guarded_replay import run


def poll(db, capture, evidence, config, segment, tshark, session, smb=None, enrich=None):
    key = hashlib.sha256(json.dumps([str(capture.resolve()), session, segment, config, smb],
                                   sort_keys=True).encode()).hexdigest()
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        copy = Path(tmp, "capture.pcap")
        facts = snapshot(capture, copy)
        prior = db.execute("SELECT metadata FROM recordings WHERE id=?", (key,)).fetchone()
        old = json.loads(prior[0])["capture"] if prior else None
        if old:
            if old["sha256"] == facts["sha256"]:
                return
            with copy.open("rb") as f:
                if hashlib.sha256(f.read(old["bytes"])).hexdigest() != old["sha256"]:
                    raise ValueError("Capture replaced or truncated; begin a new session")
        if not facts["frames"]:
            return
        report = run(copy, config, segment, tshark)
        events = report.pop("events")
        if smb:
            from smb_windows import extract
            from smb_detector import detect
            from signed_io import inspect
            windows = extract(copy, ip_address(smb["server"]), 445, tshark, verify_clock=True)
            signed = inspect(copy, windows, tshark) if smb.get("inspect_signed") else None
            scored = detect(smb["model"], windows, signed)
            for event in scored["events"]:
                event["segment"] = segment
                events.append(event)
            events.sort(key=lambda item: float(item["time"]))
            report["health"]["excluded_smb_windows"] = scored["health"]["excluded_windows"]
            report["smb_model_sha256"] = scored["config"].get("model_sha256", scored["config_sha256"])
            report["smb_method_version"] = scored["method_version"]
            report["smb_config_sha256"] = scored["config_sha256"]
        report.update(mode="live capture", session=session, processed_host_epoch=time.time())
        assets = registry("gns3") if segment == "hospital" else {}
        pending = []
        for event in events:
            identity = hashlib.sha256(json.dumps([key,event["detector"],event["source"],event["target"],
                event["vlan"],event["time"],event["frames"]]).encode()).hexdigest()
            if not db.execute("SELECT 1 FROM seen WHERE id=?", (identity,)).fetchone():
                pending.append((identity, event))
        context = enrich(copy, [event for _, event in pending], facts["sha256"]) if enrich and pending else {}
        with db:
            db.execute("INSERT OR REPLACE INTO recordings VALUES (?,?)", (key,json.dumps(report)))
            for identity, e in pending:
                if not db.execute("INSERT OR IGNORE INTO seen VALUES (?)",(identity,)).rowcount:
                    continue
                digest = facts["sha256"]
                dest = evidence / (digest+".pcap")
                if not dest.exists():
                    copy.replace(dest)
                peers = set(e["source"].split(", ")+[e["target"]])
                e["device_context"] = {ip:{"registry_name":assets[ip]["name"],"critical":assets[ip]["critical"],
                    "source":"lab registry","classification":"unassessed"} for ip in peers if ip in assets}
                for ip in peers & context.keys():
                    e["device_context"].setdefault(ip, {}).update({"classification": context[ip]})
                critical = sorted(ip for ip in peers if assets.get(ip,{}).get("critical"))
                base = "high" if e["detector"] in ("policy","arp") else "medium"
                severity = ("critical" if base=="high" else "high") if critical else base
                e.update(capture_sha256=digest, severity_reason={"base":base,"critical_assets":critical})
                t = float(e["time"])
                group = (key,e["label"],e["source"],e["target"],e["vlan"])
                previous = db.execute("""SELECT id FROM alerts WHERE recording=? AND label=?
                    AND source=? AND target=? AND vlan=? AND status!='resolved'
                    AND latest BETWEEN ? AND ? ORDER BY latest DESC LIMIT 1""",(*group,t-60,t)).fetchone()
                if previous:
                    alert=previous[0]
                    db.execute("UPDATE alerts SET latest=? WHERE id=?",(t,alert))
                else:
                    alert=db.execute("""INSERT INTO alerts
                        (recording,label,source,target,vlan,first,latest,created,severity)
                        VALUES (?,?,?,?,?,?,?,?,?)""",(*group,t,t,time.time(),severity)).lastrowid
                db.execute("INSERT INTO events VALUES (?,?)",(alert,json.dumps(e)))


def open_store(path):
    db=sqlite3.connect(path,timeout=10)
    db.executescript(SCHEMA+"CREATE TABLE IF NOT EXISTS seen(id TEXT PRIMARY KEY);")
    return db


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("capture",type=Path,help="Module 2 segment or growing classic PCAP")
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--evidence",type=Path,required=True)
    p.add_argument("--config",type=Path,required=True)
    p.add_argument("--segment",required=True)
    p.add_argument("--session",required=True)
    p.add_argument("--tshark",default="tshark")
    p.add_argument("--smb-training-report",type=Path)
    p.add_argument("--smb-server",type=ip_address)
    p.add_argument("--once",action="store_true")
    a=p.parse_args()
    if bool(a.smb_training_report) != bool(a.smb_server):
        p.error("Supply both the frozen SMB training report and the SMB server")
    smb = ({"server":str(a.smb_server),"inspect_signed":True,"model":json.loads(a.smb_training_report.read_text(encoding="utf-8-sig"))["model"]}
           if a.smb_server else None)
    a.evidence.mkdir(parents=True,exist_ok=True)
    db=open_store(a.database)
    config=json.loads(a.config.read_text(encoding="utf-8-sig"))
    try:
        while True:
            paths = sorted(a.capture.glob("segment-*.pcap")) if a.capture.is_dir() else [a.capture]
            for path in paths:
                try:
                    poll(db,path,a.evidence,config,a.segment,a.tshark,a.session,smb)
                except FileNotFoundError:
                    if not a.capture.is_dir():
                        raise
                    print("Module 2 rotated a segment before it could be read:", path.name, flush=True)
            if a.once: break
            time.sleep(1)
    finally:
        db.close()

"""Package verified lab results and pinned PCAPs for the evaluation dashboard."""
import argparse
import hashlib
import json
import os
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from dashboard import SCHEMA, ingest
from evaluate_core import load
from smb_detector import detect


def package(root, pilot, smb_score, training):
    final=root/"dashboard"
    final.mkdir(exist_ok=True)
    evidence=final/"evidence"
    evidence.mkdir(exist_ok=True)
    result=load(root/"core-results.json")
    browser=load(root/"live-hospital-02"/"browser-delivery.json")
    second=load(root/"live-hospital-02"/"demo.json")
    if browser["capture_sha256"]!=second["event"]["capture_sha256"] or browser["frame"] not in second["event"]["frames"]:
        raise ValueError("Browser proof does not match live event")
    result["first_live_demonstration"]=result["live"]
    result["live"]=browser
    result["smb"]=load(smb_score)
    frozen=load(root/"model-freeze.json")["Hash"].lower()
    if hashlib.sha256(training.read_bytes()).hexdigest()!=frozen:
        raise ValueError("Training report differs from the frozen model")
    model=load(training)["model"]

    def pin(path,digest):
        with path.open("rb") as stream:
            if hashlib.file_digest(stream,"sha256").hexdigest()!=digest:
                raise ValueError("Source packet evidence failed checksum: "+path.name)
        dest=evidence/(digest+".pcap")
        if not dest.exists():
            try:os.link(path,dest)
            except OSError:shutil.copyfile(path,dest)
        return dest

    live=root/"live-hospital-02"
    for path in (live/"evidence").glob("*.pcap"):
        pin(path,path.stem)
    database=final/"alerts.sqlite"
    if not database.exists():
        with closing(sqlite3.connect(live/"alerts.sqlite")) as source, closing(sqlite3.connect(database)) as dest:
            source.backup(dest)
    with closing(sqlite3.connect(database)) as db:
        db.executescript(SCHEMA)
        def add(report,path):
            digest=report["capture"]["sha256"]
            pin(path,digest)
            for event in report["events"]:
                event["capture_sha256"]=digest
            ingest(db,report)
        for name in ("loopback-01/udp","loopback-01/multi_udp","loopback-01/mqtt","loopback-retry/recon","handover-01"):
            folder=root/name
            add(load(folder/"replay.json"),folder/"traffic.pcap")
        for name in result["smb"]["test_recordings"]:
            windows=load(root/"smb"/name/"windows.json")
            if any(s["windows"] for s in windows["streams"]):
                r=detect(model,windows)
                add(r,pilot/name/"traffic.pcap")
    save(final/"evaluation.json",result)
    return result


def save(path, value):
    path.write_text(json.dumps(value,indent=2)+"\n",encoding="utf8")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("root",type=Path);p.add_argument("pilot",type=Path)
    p.add_argument("--smb-score",type=Path,required=True);p.add_argument("--publish-lab-results",type=Path)
    a=p.parse_args()
    result=package(a.root,a.pilot,a.smb_score,a.root/"training.json")
    if a.publish_lab_results:
        a.publish_lab_results.mkdir(exist_ok=True)
        save(a.publish_lab_results/"scorecard.json",result)
        save(a.publish_lab_results/"smb-training.json",load(a.root/"training.json"))


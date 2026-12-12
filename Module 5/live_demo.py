"""Run a bounded clinical demo on a closed, existing GNS3 hospital project."""
import argparse
import http.client
import json
import sqlite3
import threading
import time
import urllib.request
from pathlib import Path

from gns3 import GNS3
from module2.live import Spool
from module2.store import Store
from live_capture import open_store, poll


def demo(manifest, folder, tshark, port, enrich=None, config_path=None):
    lab = GNS3(manifest["server"], folder)
    lab.manifest = manifest
    pid = manifest["project_id"]
    base = "/projects/"+pid
    if lab.api(base)["status"] != "closed":
        raise ValueError("This demonstration opens and restores a closed hospital project")
    folder.mkdir(exist_ok=False, parents=True)
    from subprocess import Popen
    import sys
    database=folder/"alerts.sqlite"
    store=open_store(database)
    store.close()
    config_path = config_path or Path(__file__).with_name('development.json')
    config=json.loads(Path(config_path).read_text())
    dashboard=Popen([sys.executable,str(Path(__file__).with_name("dashboard.py")),"--serve","--follow",
                     "--port",str(port),"--database",str(database),"--evidence",str(folder/"evidence")])
    url=f"http://127.0.0.1:{port}/api/alerts"
    store=Store(folder/"monitoring.sqlite3")
    spool=Spool(folder/"spool","pump",folder.name,store,limit=8*1024**2,window=600)
    evidence=folder/"evidence"
    evidence.mkdir()
    stop=threading.Event()
    stream=None
    errors=[]
    threads=[]
    started_nodes=[]
    capturing=False
    opened=False
    def reader():
        try:
            while not stop.is_set():
                data=stream.read1(65536)
                if not data: break
                spool.feed(data)
        except Exception as err:
            if not stop.is_set():errors.append(str(err))
    def observer():
        db=open_store(database)
        try:
            while not stop.is_set():
                for path in sorted(spool.root.glob("segment-*.pcap")):
                    poll(db,path,evidence,config,"hospital",tshark,folder.name,enrich=enrich)
                stop.wait(.4)
        except Exception as err:
            errors.append(str(err))
        finally:
            db.close()
    link=base+"/links/"+manifest["links"]["pump"]
    try:
        if dashboard.poll() is not None: raise ValueError("Dashboard port unavailable")
        lab.api(base+"/open",{});opened=True
        lab.nodes={n["node_id"]:n for n in lab.api(base+"/nodes")}
        lab.computes={c["compute_id"]:c for c in lab.api("/computes")}
        for role in ("gateway","ehr","pacs","pump"):
            nid=manifest["nodes"][role]
            if lab.nodes[nid]["status"]!="started":
                lab.api(base+"/nodes/"+nid+"/start",{});started_nodes.append(nid)
        lab.nodes={n["node_id"]:n for n in lab.api(base+"/nodes")}
        for role in ("gateway","ehr","pacs","pump"):
            for attempt in range(30):
                try:
                    state=lab.agent(role,"/state")
                    break
                except (OSError, http.client.HTTPException):
                    if attempt==29:raise
                    time.sleep(.5)
        if lab.api(link).get("capturing"):raise ValueError("Capture link is occupied")
        lab.api(link+"/start_capture",{"capture_file_name":folder.name+"-pump.pcap","data_link_type":"DLT_EN10MB"})
        capturing=True
        stream=lab.stream("pump")
        for work in (reader,observer):
            thread=threading.Thread(target=work,daemon=True);thread.start();threads.append(thread)
        receipts=[]
        for i in range(66):
            receipts.append(lab.agent("pump","/action",{"action":"probe"}))
            if not receipts[-1].get("success"):raise ValueError("Clinical control failed")
            if i==0:benign_start=time.time()
            if i==64:benign_end=time.time()
            time.sleep(2)
        with urllib.request.urlopen(url,timeout=2) as reply:
            if json.load(reply): raise RuntimeError("Unexpected alert during normal control")
        onset=time.time()
        result=lab.agent("pump","/action",{"action":"anomaly"})
        if not any(item.get("success") for item in result):raise ValueError("No pump-to-PACS connection succeeded")
        deadline=time.monotonic()+(180 if enrich else 25)
        while time.monotonic()<deadline:
            if errors: raise RuntimeError(str(errors))
            with urllib.request.urlopen(url,timeout=2) as reply:alerts=json.load(reply)
            observed=time.time()
            matches=[a for a in alerts if a["label"]=="Unexpected device communication" and a["target"]=="10.77.30.30"]
            if matches:break
            time.sleep(.1)
        if not matches or errors:raise RuntimeError(f"No verified live alert: {errors}")
        alert=matches[0]
        with urllib.request.urlopen(url+"/"+str(alert["id"])) as reply:events=json.load(reply)
        if enrich:
            asset=events[0]["device_context"][alert["source"]]["classification"]
            if asset["capture_sha256"]!=events[0]["capture_sha256"] or asset["assessment_state"]!="current":
                raise RuntimeError("Dashboard returned mismatched device context")
        proof=dict(schema="hiot.live-demo.v1",onset=onset,first_api_observation=observed,
                   onset_to_api_seconds=observed-onset,clock_alignment="host onset and API receipt use the same clock; capture uses the VM clock",
                   benign_start=benign_start,benign_end=benign_end,normal_receipts=receipts,
                   scenario_receipts=result,alert=alert,event=events[0])
        (folder/"demo.json").write_text(json.dumps(proof,indent=2))
        # Keep serving the committed evidence through two browser refresh cycles.
        time.sleep(5)
        print("Verified live policy alert",alert["severity"],"API latency",observed-onset,flush=True)
    finally:
        stop.set()
        if stream:stream.close()
        for thread in threads:thread.join(5)
        try:
            if capturing:lab.api(link+"/stop_capture",{})
        finally:
            try:
                for nid in reversed(started_nodes):lab.api(base+"/nodes/"+nid+"/stop",{})
            finally:
                if opened:lab.api(base+"/close",{})
                dashboard.terminate();dashboard.wait()


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest",type=Path)
    p.add_argument("new_folder",type=Path)
    p.add_argument("--port",type=int,default=8777)
    p.add_argument("--tshark",default="tshark")
    p.add_argument("--config",type=Path,help="Detector profile, e.g. results/udp-guard-profile.json")
    a=p.parse_args()
    demo(json.loads(a.manifest.read_text()),a.new_folder,a.tshark,a.port,config_path=a.config)

"""Exercise the original Module 1 controller with the connected Module 5 observer."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import uuid

from classification_context import ClinicalContext
from config import CAPTURE_ROLES, NORMAL_ROLES, address, registry
from http.server import ThreadingHTTPServer
from module3.server import handler as inventory_handler
from evaluate_core import load
from gns3 import GNS3,request_json
from live_capture import open_store,poll
from replay import LABELS

ROOT=Path(__file__).resolve().parents[1]
TSHARK=r"C:\Program Files\Wireshark\tshark.exe"
ORIGINAL=Path("D:/FYP/module1-live-test")
OUT=ROOT/"runs"/os.environ.get("HIOT_SIX_OUT","module5-classification-six-20261203-01")
CHANNELS={"workstation-recon":("recon","workstation"),"pump-to-pacs":("policy","pump"),
          "udp-single":("udp","scenario_service"),"udp-dual":("multi_udp","scenario_service"),
          "mqtt-burst":("mqtt","scenario_service"),"arp-conflict":("arp","arp_observer")}


def wait_api(url,seconds=60):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:return request_json(url,timeout=2)
        except Exception:time.sleep(.5)
    raise TimeoutError(url)


def main():
    OUT.mkdir(parents=True,exist_ok=False)
    for port in (8890,8891,8803,8905):
        with socket.socket() as check:
            if check.connect_ex(('127.0.0.1',port))==0:
                raise RuntimeError(f'Test port {port} is already in use')
    state=OUT/"module2-service"
    state.mkdir()
    manifest=load(ORIGINAL/"runs/gns3-hospital-scenarios-v1-manifest.json")
    lab=GNS3(manifest["server"],OUT)
    wait_api(manifest['server']+'/v2/version',120)
    base="/projects/"+manifest["project_id"]
    previous=lab.api(base)
    if previous["status"]!="closed":raise ValueError("Scenario project is already open")
    original_nodes=lab.api(base+"/nodes")
    original_status={n["node_id"]:n.get("status","stopped") for n in original_nodes}
    config=load(ROOT/"Module 5/development.json")
    evidence=OUT/"evidence"
    evidence.mkdir()
    database=OUT/"alerts.sqlite"
    open_store(database).close()
    results={"schema":"hiot.original-six-live.v1","runs":[],"errors":[]}
    stop=threading.Event()
    api1="http://127.0.0.1:8890"
    api2="http://127.0.0.1:8891"
    api5="http://127.0.0.1:8803"
    def save():(OUT/"results.json").write_text(json.dumps(results,indent=2))
    with ExitStack() as stack:
        def restore():
            for url,body in ((api2+"/api/live",{"enabled":False}),(api1+"/api/action",{"action":"stop-lab"})):
                try:request_json(url,body,timeout=90)
                except Exception:pass
            for node in lab.api(base+"/nodes"):
                if node["status"]=="started" and original_status[node["node_id"]]!="started":
                    lab.api(base+"/nodes/"+node["node_id"]+"/stop",{})
            lab.api(base+"/close",{})
        def launch(args,name,cwd,env):
            log=stack.enter_context((OUT/(name+".log")).open("wb"))
            child=subprocess.Popen([sys.executable,*args],cwd=cwd,env=env,stdout=log,stderr=log)
            def close():
                child.terminate()
                try:child.wait(15)
                except subprocess.TimeoutExpired:child.kill();child.wait()
            stack.callback(close)
            return child
        env=dict(os.environ,PYTHONPATH=str(ORIGINAL),IOMT_TSHARK=r"C:\Program Files\Wireshark\tshark.exe")
        launch(["server.py","--port","8890","--monitor-port","8891"],"module1",ORIGINAL,env)
        sensor_manifest=ROOT/"runs/module4-stage2-pilot-20261124/pilot-manifest.json"
        sm=load(sensor_manifest)
        sensor_base="/projects/"+sm["project_id"]
        sensor_closed=lab.api(sensor_base)["status"]=="closed"
        if sensor_closed: lab.api(sensor_base+"/open",{})
        if sensor_closed: stack.callback(lambda: lab.api(sensor_base+"/close",{}))
        env_monitor=dict(os.environ,PYTHONPATH=str(ROOT))
        launch([str(ROOT/"Module 5/clinical_monitor.py"),"--state",str(state),
                "--manifest",str(ORIGINAL/"runs/gns3-hospital-scenarios-v1-manifest.json"),
                "--sensor-manifest",str(sensor_manifest),"--port","8891"],
               "module2",ROOT,env_monitor)
        launch([str(ROOT/"Module 5/dashboard.py"),"--serve","--follow","--port","8803","--database",str(database),
                "--evidence",str(evidence)],"dashboard",ROOT,os.environ.copy())
        wait_api(api1+"/api/status");wait_api(api2+"/api/ready");wait_api(api5+"/api/alerts")
        stack.callback(restore)
        request_json(api1+"/api/action",dict(action="start-gns3",url=manifest["server"],profile="scenarios-v1"),timeout=300)
        request_json(api2+"/api/live",{"enabled":True},timeout=60)
        request_json(api1+"/api/action",{"action":"normal"},timeout=90)
        lab.manifest=manifest
        lab.nodes={n['node_id']:n for n in lab.api(base+'/nodes')}
        lab.computes={c['compute_id']:c for c in lab.api('/computes')}
        results['scenario_actor_preflight']={role:lab.agent(role,'/scenario')
                                             for role in ('workstation','pump')}
        deadline=time.monotonic()+120
        while time.monotonic()<deadline:
            context=request_json(api2+"/api/capture-context")
            if context["collector"]["state"]=="running" and len(context["streams"])==17:break
            time.sleep(2)
        else:raise RuntimeError("Original Module 2 collectors did not become ready")
        results["capture_context"]=context
        history=ClinicalContext(OUT/"clinical-context",api2,context["scope"],state,TSHARK,
                    ROOT/"runs/module4-final-20261126/fitted",evidence,
                    {r:address(r,"gns3") for r in CAPTURE_ROLES}, registry=registry("gns3"))
        inventory_server=ThreadingHTTPServer(("127.0.0.1",8905),inventory_handler(history.store,history.assessment))
        threading.Thread(target=inventory_server.serve_forever,daemon=True).start()
        def close_inventory():
            inventory_server.shutdown();inventory_server.server_close()
        stack.callback(close_inventory)
        def inventory_snapshot():
            snapshot=request_json('http://127.0.0.1:8905/api/assets?limit=200')
            assets={a['ip']:a for a in snapshot['records']}
            mapping=registry('gns3')
            for role in (*NORMAL_ROLES,'pacs','ehr'):
                ip=address(role,'gns3')
                configured=assets[ip]['configured']
                if configured['match']!='ip_based_registry' or configured['records']!=[mapping[ip]]:
                    raise ValueError('Missing or incorrect registered device: '+ip)
            for ip,asset in assets.items():
                if ip not in mapping and (asset['configured']['records'] or asset['configured']['match']!='unregistered'):
                    raise ValueError('Unconfigured address was assigned a device identity: '+ip)
            return snapshot
        readers={}
        for role in sorted({role for _,role in CHANNELS.values()}):
            folder=OUT/role
            folder.mkdir()
            def enrich(pcap,events,digest,folder=folder):
                values=history.for_events(pcap,events,digest)
                (folder/(digest+".trace.json")).write_text(json.dumps(
                    dict(capture_sha256=digest,endpoints=values),indent=2))
                return values
            readers[role]=enrich
        clinical_samples=[]
        expected={"pump":"infusion_pump","modality":"ct","mri":"mri","ultrasound":"ultrasound",
                  "lab_analyzer":"lab_analyzer","ventilator":"ventilator","dialysis":"dialysis_machine",
                  "monitor":"unknown","ecg":"unknown","xray":"unknown"}
        def refresh_clinical():
            rows=history.refresh()
            sample={"host_epoch":time.time(),"collector":request_json(api2+"/api/capture-context")["collector"],
                    "endpoints":rows}
            clinical_samples.append(sample)
            (OUT/"clinical-samples.json").write_text(json.dumps(clinical_samples,indent=2))
            return rows
        until=time.monotonic()+260
        while time.monotonic()<until:
            rows=refresh_clinical()
            if all(rows.get(address(role,"gns3"),{}).get("category")==label
                   and rows.get(address(role,"gns3"),{}).get("assessment_state")=="current"
                   and rows.get(address(role,"gns3"),{}).get("observed_seconds",0)>=120
                   for role,label in expected.items()):
                results["normal_classification"]=rows
                results["normal_inventory"]=inventory_snapshot()
                save()
                print("Normal classification gate passed",flush=True)
                break
            time.sleep(8)
        else: raise RuntimeError("Normal clinical classification gate did not pass")
        def watch():
            db=open_store(database)
            try:
                refreshed=0
                while not stop.is_set():
                    if time.monotonic()-refreshed>=12:
                        refresh_clinical();refreshed=time.monotonic()
                    for role,enrich in readers.items():
                        for pcap in sorted((state/"live"/context["scope"]/role).glob("segment-*.pcap")):
                            if stop.is_set():break
                            try:
                                poll(db,pcap,evidence,config,"hospital",r"C:\Program Files\Wireshark\tshark.exe",
                                     OUT.name,enrich=enrich)
                            except FileNotFoundError:
                                if pcap.exists():raise
                    stop.wait(.4)
            except Exception as error:
                results["errors"].append(repr(error));save()
            finally:db.close()
        thread=threading.Thread(target=watch)
        thread.start()
        def finish_observer():stop.set();thread.join(180)
        stack.callback(finish_observer)
        time.sleep(2)
        results["normal_alerts"]=request_json(api5+"/api/alerts")
        save()
        for key,(kind,role) in CHANNELS.items():
            onset=time.time()
            # A refused start has emitted no scenario traffic. Wait for a healthy
            # collector and retry the same idempotent request if it degrades.
            token=uuid.uuid4().hex
            until=time.monotonic()+60
            while True:
                try:
                    record=request_json(api1+"/api/action",{"action":"run-scenario","scenario_id":key,"request_id":token},timeout=90)
                    break
                except RuntimeError as error:
                    if 'must be recording all capture links' not in str(error) or time.monotonic()>until:
                        raise
                    time.sleep(3)
            row=dict(scenario=key,run_id=record["run_id"],onset_host=onset,observations=[])
            results["runs"].append(row);save()
            deadline=time.monotonic()+110
            while time.monotonic()<deadline:
                status=request_json(api1+"/api/status")["scenarios"]
                latest=status["latest"]
                if latest and latest["run_id"]==record["run_id"]:record=latest
                for alert in request_json(api5+"/api/alerts"):
                    if alert["label"]!=LABELS[kind]:continue
                    for event in request_json(api5+"/api/alerts/"+str(alert["id"])):
                        lo=record.get("active_epoch",float("inf"));hi=record.get("active_end_epoch",0)
                        if not lo<=float(event["time"])<=hi:continue
                        expected=", ".join(sorted(record["expected_sources"].values()))
                        if kind=="arp":expected="10.77.90.20"
                        if event["source"]!=expected:continue
                        targets={item["ip"] for item in record["expected_destinations"].values()}
                        if kind!="arp" and event["target"] not in targets:continue
                        digest=event["capture_sha256"]
                        pin=evidence/(digest+".pcap")
                        if hashlib.sha256(pin.read_bytes()).hexdigest()!=digest:raise ValueError("Evidence mismatch")
                        trace=load(OUT/role/(digest+".trace.json"))
                        peers=set(event["source"].split(", ")+[event["target"]])
                        assessments={ip:trace["endpoints"].get(ip) for ip in peers}
                        if any(not value or value.get("alert_capture_sha256")!=digest for value in assessments.values()):
                            raise ValueError("Alert classification binding mismatch")
                        if key=="pump-to-pacs" and assessments["10.77.20.20"]["category"]!="infusion_pump":
                            raise ValueError("Pump classification lost during policy attack")
                        if not row["observations"]:
                            row["observations"].append(dict(alert=alert,event=event,assessments=assessments,
                                api_observed_host=time.time(),onset_to_api_seconds=time.time()-onset))
                if not status["active"] and record["status"] in ("completed","incomplete","cancelled") and (row["observations"] or results["errors"]):break
                time.sleep(.5)
            row["controller"]=record
            row["detected_live"]=bool(row["observations"])
            save()
            print(key,record["status"],"live",row["detected_live"],flush=True)
            if record['status'] != 'completed' or not row['detected_live']:
                raise RuntimeError('Scenario acceptance failed: '+key)
            if results["errors"]:raise RuntimeError(str(results["errors"]))
            runlog=OUT/(key+'.run.json')
            runlog.write_text(json.dumps(record,indent=2))
            for origin in ('module1','module2'):
                proof=OUT/(key+'.'+origin+'.json')
                command=[sys.executable,'-m','module2.scenario_evidence',str(runlog),'--output',str(proof),
                         '--evidence-folder',str(OUT/'corroboration-captures'/origin)]
                command+=['--module1'] if origin=='module1' else ['--state',str(state)]
                until=time.monotonic()+60
                while True:
                    checked=subprocess.run(command,cwd=ORIGINAL,env=env,capture_output=True,text=True,timeout=90)
                    if checked.returncode==0 or time.monotonic()>until:break
                    time.sleep(3)
                row[origin+'_packet_proof']=load(proof) if proof.exists() else {'passed':False,'error':checked.stderr}
                save()
        finish_observer()
        results["final_classification"]=refresh_clinical()
        results["final_inventory"]=inventory_snapshot()
        results["clinical_after"]=request_json(api1+"/api/action",{"action":"verify"},timeout=90)
        results["passed"]=all(r["detected_live"] and r["controller"]["status"]=="completed" for r in results["runs"]) and not results["errors"]
        save()


if __name__=="__main__":
    try:main()
    except Exception as error:
        (OUT/"failure.txt").write_text(repr(error))
        raise

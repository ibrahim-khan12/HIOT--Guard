"""Local hospital project status and bounded clinical presentation session."""
import concurrent.futures
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time
from urllib.request import urlopen
from uuid import uuid4

from config import ROLES, address
from .native import controller_status, MODULE1_ROOT
from .scenarios import IDS, cards, enqueue, requests

ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=MODULE1_ROOT
MANIFEST=ORIGINAL/"runs/gns3-hospital-scenarios-v1-manifest.json"
EXPECTED="395c79f3-d811-4dc5-8486-044d23664494"
WORK=ROOT/"runs/integrated-panel"
LAST=WORK/"current.json"
LOCK=threading.RLock()
child=None


def read(path, fallback=None):
    try: return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError,ValueError): return fallback


def get(url,timeout=1.8):
    try:
        with urlopen(url,timeout=timeout) as reply:
            return json.load(reply)
    except (OSError,ValueError): return None


def manifest():
    m=read(MANIFEST,{})
    if m.get("project_id")!=EXPECTED or m.get("server","").rstrip("/")!="http://192.168.209.142":
        return {}
    return m


def topology():
    m=manifest()
    base="http://192.168.209.142/v2/projects/"+EXPECTED
    project=get(base) if m else None
    opened=bool(project and project.get("status")=="opened")
    nodes={n["node_id"]:n for n in (get(base+"/nodes") or [])} if opened else {}
    links={l["link_id"]:l for l in (get(base+"/links") or [])} if opened else {}
    groups=[]
    for zone,num in (("staff",10),("medical",20),("services",30),("scenario",90)):
        switch=m.get("switches",{}).get(zone)
        members=[]
        actors={**ROLES}
        for role,suffix in (("burst_a","90.11"),("burst_b","90.12"),("scenario_service","90.20"),("arp_observer","90.30")):
            actors[role]={"name":role.replace("_"," "),"suffix":suffix,"zone":"scenario"}
        for role,a in actors.items():
            if a["zone"]!=zone: continue
            node=nodes.get(m.get("nodes",{}).get(role),{})
            link=m.get("links",{}).get(role)
            state=links.get(link,{})
            members.append(dict(role=role,name=a["name"],ip="10.77."+a["suffix"],status=node.get("status","Unobserved"),
                                capture=link,link_status=("Suspended" if state.get("suspend") else "Capturing" if state.get("capturing") else "Present") if state else "Unobserved"))
        groups.append(dict(name=zone,subnet=f"10.77.{num}.0/24",switch=nodes.get(switch,{}).get("name",zone+" switch"),
                           gateway_ip=f"10.77.{num}.1" if zone!="scenario" else None,nodes=members))
    return dict(project_id=EXPECTED,project_name=m.get("project_name","Hospital reference"),source=MANIFEST.name if m else "Hospital role configuration",
                mode="Live topology" if nodes and links else "Configured reference",refreshed_at=time.time(),
                project_state=project.get("status") if project else "Unavailable",segments=groups,
                gateway={"name":"Inline security gateway","status":nodes.get(m.get("nodes",{}).get("gateway"),{}).get("status","Unobserved")},
                note="Traffic between staff, medical and services subnets traverses the gateway. Same-switch traffic bypasses it; endpoint links provide local capture. The scenario switch is isolated.")


def current():
    info=read(LAST,{})
    name=info.get("folder","")
    return WORK/name if name.startswith("clinical-") and Path(name).name==name else None


def recorded_value(path, query, args=()):
    if not path.is_file():
        return None
    try:
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True, timeout=1)) as db:
            return db.execute(query,args).fetchone()[0]
    except (sqlite3.Error, IndexError, TypeError):
        return None


def live_status():
    if os.environ.get("HIOT_CONSOLE_OWNER_PORT")=="8935":
        value=get("http://127.0.0.1:8935/api/live",50)
        folder=current()
        if value is not None and folder and value.get("session")==folder.name:
            value["capture_time"]=recorded_value(folder/"module2-service/monitoring.sqlite3","SELECT max(json_extract(data,'$.last_packet_time')) FROM captures WHERE scope=?",(value.get("scope"),))
        return value
    def service_value(item):
        try:
            return controller_status() if item[0]==1 else get(f"http://127.0.0.1:{item[2]}"+item[3],5)
        except (OSError,ValueError,TimeoutError):
            return None
    urls=[(1,"Hospital controller",8890,"/api/status"),(2,"Passive monitor",8891,"/api/capture-context"),
          (3,"Registry and inventory",8905,"/api/assets?limit=1"),(5,"Alert observer",8835,"/api/recordings")]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        payload=list(pool.map(service_value,urls))
    loc=current()
    result=read(loc/"results.json",{}) if loc else {}
    ready=read(loc/"panel-ready.json",{}) if loc else {}
    ctx=payload[1] or {}; collector=ctx.get("collector",{})
    owned=bool(loc and child and child.poll() is None)
    config=read(ROOT/"Module 5/development.json",{})
    digest=hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()
    recording_meta=[r for r in (payload[3] or {}).values() if loc and r.get("session")==loc.name]
    active_digests={r.get("config_sha256") for r in recording_meta}
    expected_digest=read(ROOT/"Module 5/results/ciciomt-udp-freeze.json",{}).get("config_sha256")
    profile_verified=(active_digests=={digest} and digest==expected_digest)
    failure=(loc/"failure.txt").read_text() if loc and (loc/"failure.txt").is_file() else None
    covered=bool(owned and not failure and ready and profile_verified and ctx.get("project_id")==EXPECTED and ctx.get("scope")==ready.get("scope") and collector.get("state")=="running")
    available=bool(covered and not (loc/"panel-request.json").exists() and not (loc/"panel-stop.json").exists())
    now=time.time()
    services=[]
    rs=next(iter(reversed(result.get("runs",[]))),{})
    receipts=result.get("clinical_after",{}).get("result",{})
    scope=result.get("capture_context",{}).get("scope") or (ctx.get("scope") if owned and ctx.get("project_id")==EXPECTED else None)
    inventory=result.get("final_inventory") or result.get("normal_inventory") or {}
    last={1:max((entry.get("time",0) for entry in receipts.values()),default=rs.get("controller",{}).get("end_epoch")),
          3:max((r.get("last_seen") or 0 for r in inventory.get("records",[])),default=None)}
    if owned and ctx.get("project_id")==EXPECTED:
        endpoints=(payload[0] or {}).get("endpoints",{})
        times=[item["time"] for endpoint in endpoints.values() for item in endpoint.get("receipts",[]) if item.get("time")]
        last[1]=max([last[1] or 0,*times]) or None
        observed=[v["last_seen"] for v in (payload[2] or {}).get("records",[]) if v.get("scope")==scope and v.get("last_seen")]
        last[3]=max([last[3] or 0,*observed]) or None
    if loc:
        last[2]=recorded_value(loc/"module2-service/monitoring.sqlite3","SELECT max(updated) FROM captures WHERE scope=?",(scope,))
        last[5]=recorded_value(loc/"alerts.sqlite","SELECT max(json_extract(metadata,'$.processed_host_epoch')) FROM recordings WHERE json_extract(metadata,'$.session')=?",(loc.name,))
    for (module,name,port,_),value in zip(urls,payload):
        services.append(dict(module=module,name=name,state="API reachable" if value is not None else "Unavailable",
                             last_response=now if value is not None else None,last_data=last.get(module),source=f"127.0.0.1:{port}"))
    samples=loc/"clinical-samples.json" if loc else None
    sample_time=samples.stat().st_mtime if samples and samples.exists() else None
    assessment_live=bool(owned and payload[2] is not None and sample_time and now-sample_time<300)
    services.insert(3,dict(module=4,name="Category assessment",state="Current assessment" if assessment_live else "Recorded sample" if sample_time else "Unavailable",
                           last_data=sample_time,source="Scoped clinical assessor",last_response=now if assessment_live else None))
    obs=next(iter(rs.get("observations",[])),{})
    event=obs.get("event",{})
    packet_proof=bool(scope and rs.get("controller",{}).get("capture_scope")==scope
                      and all(rs.get(key+"_packet_proof",{}).get("passed") for key in ("module1","module2")))
    verified=bool(packet_proof and rs.get("detected_live") and event.get("frames"))
    status=rs.get("controller",{}).get("status") or ("Running" if owned and rs else "Preparing" if owned else "Idle")
    if ready and not rs:
        status="Normal traffic · waiting for clinical check" if owned else "Normal-only recording ended"
    scenario=dict(controller=status,outcome="Detected" if verified else "Completed · no matching alert observed" if packet_proof and status=="completed" else "Insufficient evidence",sources=event.get("source"),target=event.get("target"),
                  capture_sha256=event.get("capture_sha256") if verified else None,frames=event.get("frames",[])[:30] if verified else [],
                  classification=event.get("device_context",{}).get("10.77.20.20",{}).get("classification",{}).get("category"))
    if not rs:
        scenario["outcome"]="No scenario requested"
    return dict(project_id=EXPECTED,project_name=manifest().get("project_name","Hospital"),services=services,
        capture_state=collector.get("state","Unavailable"),session=loc.name if loc else None,scope=ctx.get("scope") or result.get("capture_context",{}).get("scope"),
        profile=config.get("version","Unavailable"),profile_digest=digest,profile_status="Active · verified from observer" if profile_verified and owned else "Configured for next clinical session" if digest==expected_digest else "Profile mismatch",
        normal_enabled=digest==expected_digest and not owned and not any(x is not None for x in payload),
        scenario_enabled=available,reason="Ready · select one bounded scenario" if available else "A scenario is in progress" if covered else "Requires the owned hospital session and running scoped capture",
        scenarios=cards(loc,result,enabled=available,owned=owned,failure=failure),
        scenario=scenario, receipts={k:bool(v.get("success")) for k,v in result.get("clinical_after",{}).get("result",{}).items()},
        stop_enabled=owned,finished=bool(result.get("passed")), indexed=bool(loc and (loc/"panel-clinical.json").is_file()), accepted_proofs=verified)


def normal_action():
    global child
    with LOCK:
        if not live_status()["normal_enabled"]: return dict(accepted=False,detail="A service or clinical session already occupies the rehearsal ports")
        if topology()["project_state"]!="closed": return dict(accepted=False,detail="Verified hospital project must be reachable and closed before starting a dedicated session")
        WORK.mkdir(parents=True,exist_ok=True)
        name="clinical-"+uuid4().hex
        env=dict(os.environ,PYTHONPATH=os.pathsep.join(str(p) for p in (ROOT,ROOT/"Module 3",ROOT/"Module 4",ROOT/"Module 5")),
                 HIOT_SIX_OUT=str(WORK/name),HIOT_PRACTICE="1")
        with (WORK/(name+".log")).open("xb") as log:
            child=subprocess.Popen([sys.executable,"-m","panel_console.rehearse"],env=env,cwd=ROOT,stdout=log,stderr=log)
        LAST.write_text(json.dumps(dict(folder=name)))
        return dict(accepted=True,detail="Preparing normal clinical traffic and scoped capture",session=name)


def scenario_action(name,request_id):
    with LOCK:
        if name not in IDS: return dict(accepted=False,detail="Unknown scenario")
        folder=current()
        if folder:
            for previous in requests(folder):
                if previous["request_id"]==request_id:
                    return dict(accepted=previous["scenario"]==name,detail="Request already recorded; no duplicate traffic dispatched")
        status=live_status()
        if not status["scenario_enabled"]: return dict(accepted=False,detail=status["reason"])
        try:
            enqueue(folder,name,request_id)
        except FileExistsError:
            return dict(accepted=False,detail="Wait for the current scenario to finish")
        return dict(accepted=True,detail="Queued "+name+" for the owned hospital recording")


def stop_action():
    with LOCK:
        if not live_status()["stop_enabled"]:
            return dict(accepted=False,detail="No practice session is owned by this console")
        (current()/"panel-stop.json").write_text("{}")
        return dict(accepted=True,detail="Ending practice and restoring the hospital testbed")

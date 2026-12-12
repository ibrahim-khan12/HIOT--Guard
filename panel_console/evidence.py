"""Read-only adapters for the three panel studies. Capture keys are scoped to a run."""
from collections import Counter, defaultdict
from contextlib import closing
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import sqlite3

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
MODULE = ROOT / "Module 5"
RESULTS = MODULE / "results"
HOSPITAL = ROOT / "runs/module5-registry-recheck-20261205-01"
UDP = ROOT / "runs/udp-guard-gns3-20261207-02"
RULES = {"workstation-recon":"recon", "pump-to-pacs":"policy", "udp-single":"udp",
         "udp-dual":"multi_udp", "mqtt-burst":"mqtt", "arp-conflict":"arp"}


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def pick(value, names):
    return {k:value[k] for k in names.split() if k in value}


def db_read(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def profile(cfg, digest):
    actual = hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()
    if actual != digest:
        raise ValueError("Stored profile digest differs from its configuration")
    return {"name":cfg["version"], "digest":digest, "config":cfg}


@lru_cache(maxsize=512)
def file_hash(path, size, updated):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def capture(files, path, sha, verify=True):
    if not isinstance(sha,str) or not re.fullmatch(r"[0-9a-f]{64}",sha) or not path.is_file():
        return None
    stat = path.stat()
    if verify and file_hash(path,stat.st_size,stat.st_mtime_ns) != sha:
        return None
    key = sha+".pcap"
    files[key] = path
    return key


def source(label,path):
    try:
        relative=str(path.relative_to(ROOT))
    except ValueError:
        relative="Downloads/"+path.name
    return dict(label=label,path=relative,local_only=not path.is_relative_to(RESULTS),available=path.exists())


def base(key,title,folder,scope,p):
    return dict(id=key,title=title,mode="Saved recording" if key=="hospital" else "Offline replay",
                recording=folder.name,scope=scope,profile=p,profiles=[p],assets=[],alerts=[],clinical=[],
                scenarios=[],captures=[],flows=[],sources=[],health={},evaluation={})


def assessment(c):
    if not c:
        return {"assessment_state":"unavailable","reason":"No matching Module 4 handoff for this recorded asset"}
    out = pick(c,"asset_id source_id scope endpoint assessment_state reason category decision_basis method model_version model_score assessment_scope workflows observation_start observation_end context_relation context_age_seconds context_max_age_seconds capture_sha256 alert_capture_sha256 inventory_revision")
    out["evidence"] = [pick(e,"protocol event frames completed_at capture_sha256 workflows") for e in c.get("evidence",[])[:4]]
    return out


def proof_refs(data):
    if isinstance(data,dict):
        if "frame" in data and "sha256" in data:
            yield data
        else:
            for v in data.values():
                yield from proof_refs(v)
    elif isinstance(data,list):
        for v in data:
            yield from proof_refs(v)


def get_flows(run,path):
    if not path.is_file():
        return
    with closing(db_read(path)) as db:
        scope=run["scope"]
        run["health"]["flow_count"]=db.execute("SELECT count(*) FROM canonical WHERE scope=?",(scope,)).fetchone()[0]
        run["health"]["integrity_findings"]=dict(db.execute("""SELECT json_extract(i.data,'$.kind'),count(*)
            FROM issues i JOIN captures c ON i.capture_id=c.id WHERE c.scope=? GROUP BY 1""",(scope,)))
        for row in db.execute("SELECT data FROM canonical WHERE scope=? ORDER BY start_time DESC LIMIT 60",(scope,)):
            run["flows"].append(pick(json.loads(row[0]),"flow_id capture_id scope start_time source_ip source_port destination_ip destination_port transport tcp_stream correlation_status observation_sources duration service"))
        run["health"]["monitor_last_recorded_epoch"]=db.execute("SELECT max(updated) FROM captures WHERE scope=?",(scope,)).fetchone()[0]


def clinical_folders():
    parent = ROOT / "runs/integrated-panel"
    return {loc.name:loc for loc in sorted(parent.glob("clinical-*"))
            if re.fullmatch(r"clinical-[0-9a-f]{32}", loc.name) and not loc.is_symlink()
            and any((loc/name).is_file() for name in ("panel-normal.json","panel-clinical.json"))}


def hospital(files, loc=HOSPITAL):
    main_study = loc == HOSPITAL
    preparing=not main_study and not (loc/"panel-clinical.json").is_file()
    verified=load(RESULTS/"runtime-evaluation-20261205.json") if main_study else load(loc/("panel-normal.json" if preparing else "panel-clinical.json"))
    result_path=loc/("panel-normal-results.json" if preparing else verified.get("results_file", "results.json"))
    facts=load(result_path)
    ctx=facts["capture_context"]; scope=ctx["scope"]
    if verified["recording"]!=loc.name or file_hash(result_path,result_path.stat().st_size,result_path.stat().st_mtime_ns)!=verified["source_sha256"][result_path.name]:
        raise ValueError("Hospital report does not match retained run")
    freeze=load(RESULTS/"ciciomt-udp-freeze.json")
    p=profile(freeze["config"],freeze["config_sha256"])
    run=base("hospital" if main_study else loc.name,"Main six-scenario hospital run" if main_study else "Hospital scenario rehearsal",loc,scope,p)
    run["mode"]="Clinical session · normal snapshot" if preparing else "Saved recording"
    run.update(project_id=ctx["project_id"],recording_instance=ctx["recording_instance"])
    run["sources"]=[source("Hospital controller and runtime evidence",loc/"results.json"),source("Grouped alert store",loc/"alerts.sqlite"),source("Module 2 observations",loc/"module2-service/monitoring.sqlite3"),source("Module 3 registry and assets",loc/"clinical-context/inventory.sqlite3"),source("Clinical evidence",loc/"module2-service/.module4-evidence"),source("Alert packets",loc/"evidence"),source("Module 1 and 2 packet proofs",loc/"corroboration-captures"),source("Runtime scorecard",RESULTS/"runtime-evaluation-20261205.json")]
    run["health"]=pick(ctx["collector"],"state expected_readers active_readers analysis_workers processing_mode window_seconds sources_with_errors stale_sources")
    run["evaluation"]=dict(recording=loc.name,normal_alerts=len(facts["normal_alerts"]),clinical_checks=verified["clinical_checks"],limitations=verified["limitations"],clinical_receipts={k:pick(v,"time operation success detail") for k,v in facts.get("clinical_after",{}).get("result",{}).items()})
    archives=load(RESULTS/"scorecard.json")["archived_normal"]
    run["evaluation"]["independent_benign"]={"seconds":next(iter(archives.values()))["benign_seconds"],"false_alerts":sum(v["benign_false_alerts"] for v in archives.values()),"source":"Separate archived normal pump capture"}
    if not main_study:
        run["sources"][-1]=source("Run-specific clinical evidence index",loc/("panel-normal.json" if preparing else "panel-clinical.json"))
        run["sources"][0]=source("Controller and runtime evidence",result_path)
        run["evaluation"].pop("independent_benign")
    cdir=loc/"module2-service/.module4-evidence"
    for asset in (facts.get("final_inventory") or facts["normal_inventory"])["records"]:
        if asset["scope"]!=scope: continue
        c=facts.get("final_classification",facts["normal_classification"]).get(asset["ip"],{})
        if any(c.get(k)!=asset[k] for k in ("scope","asset_id","source_id")) or c.get("endpoint")!=asset["ip"]:
            c={}
        category=assessment(c)
        if c.get("capture_sha256"):
            sha=c["capture_sha256"]
            category["capture_evidence"]=capture(files,cdir/(sha+".pcap"),sha)
        config=asset["configured"]
        run["assets"].append(dict(ip=asset["ip"],asset_id=asset["asset_id"],scope=scope,registry=config,
            name=", ".join(x["name"] for x in config["records"]) or asset["ip"],classification=category,
            observed=pick(asset,"source_id first_seen last_seen presence flow_count peer_count protocols observation_sources local_ports transports activity")))
    index=load(HERE/"hospital_clinical.json") if main_study else verified
    if index["recording"]!=loc.name: raise ValueError("Clinical index recording mismatch")
    for e in index["exchanges"]:
        if e["scope"]!=scope or facts["normal_classification"].get(e["sender"],{}).get("asset_id")!=e["asset_id"]:
            continue
        sha=e["capture_sha256"]
        run["clinical"].append(dict(e,evidence=capture(files,cdir/(sha+".pcap"),sha),phase="Normal hospital traffic"))
    get_flows(run,loc/"module2-service/monitoring.sqlite3")
    with closing(db_read(loc/"alerts.sqlite")) as db:
        metas={k:json.loads(v) for k,v in db.execute("SELECT id,metadata FROM recordings")}
        for a in db.execute("SELECT * FROM alerts ORDER BY first"):
            meta=metas[a["recording"]]
            if meta["session"]!=loc.name or meta["config_sha256"]!=p["digest"] or meta["config"]!=p["config"]:
                raise ValueError("Alert recording/profile mismatch")
            events=[]
            for (body,) in db.execute("SELECT body FROM events WHERE alert=? ORDER BY rowid",(a["id"],)):
                event=json.loads(body); sha=event["capture_sha256"]
                item=pick(event,"time detector label reason measurements frames source target segment vlan capture_sha256 severity_reason")
                item["evidence"]=capture(files,loc/"evidence"/(sha+".pcap"),sha)
                item["context"]={}
                for ip,d in event.get("device_context",{}).items():
                    detail=pick(d,"registry_name critical source")
                    c=d.get("classification") or {}
                    if isinstance(c,dict) and c.get("alert_capture_sha256")==sha and c.get("scope")==scope and c.get("endpoint")==ip:
                        detail["classification"]=assessment(c)
                        clinical_sha=c.get("capture_sha256")
                        if clinical_sha:
                            detail["classification"]["capture_evidence"]=capture(files,cdir/(clinical_sha+".pcap"),clinical_sha)
                    item["context"][ip]=detail
                events.append(item)
            run["alerts"].append(dict(dict(a),id=str(a["id"]),rule=events[0]["detector"],events=events,scope=scope,profile_digest=p["digest"],profile_name=p["name"]))
        for meta in metas.values():
            cap=meta["capture"]
            run["captures"].append(dict(cap,evidence=capture(files,loc/"evidence"/(cap["sha256"]+".pcap"),cap["sha256"]),scope=scope,health=meta.get("health",{}),last_processed=meta.get("processed_host_epoch")))
    for r in facts["runs"]:
        c=r["controller"]; name=r["scenario"]; proofs=[]
        if name not in RULES: raise ValueError("Unexpected scenario")
        scoped=(c["recording_instance"]==ctx["recording_instance"] and c["capture_scope"]==scope and c["project_id"]==ctx["project_id"] and c["run_id"]==r["run_id"] and c["scenario_id"]==name)
        for module in ("module1","module2"):
            proof_path=loc/f"{r.get('evidence_prefix', name)}.{module}.json"
            report=load(proof_path) if proof_path.is_file() else {}
            matches=report.get("passed") and report.get("capture_scope")==scope and report.get("run_id")==r["run_id"] and report.get("scenario_id")==name and report.get("capture_links")==c["capture_links"]
            by_sha=defaultdict(list)
            if matches:
                for ref in proof_refs(report):
                    by_sha[ref["sha256"]].append(ref["frame"])
            for sha,frames in by_sha.items():
                key=capture(files,loc/"corroboration-captures"/module/(sha+".pcap"),sha)
                proofs.append(dict(label=module.replace("module","Module ")+" packet corroboration",module=module,evidence=key,frames=sorted(set(frames)),sha256=sha))
        sources=set(c["expected_sources"].values())
        targets={x["ip"] for x in c["expected_destinations"].values()}
        if name=="arp-conflict": targets={c["expected_sources"]["scenario_service"]};sources=targets
        match=None
        for observation in r["observations"]:
            event=observation["event"]
            alert=next((a for a in run["alerts"] if a["id"]==str(observation["alert"]["id"])),None)
            if not scoped or not alert or alert["rule"]!=RULES[name] or set(event["source"].split(", "))!=sources or event["target"] not in targets: continue
            if not c["active_epoch"]<=float(event["time"])<=c["recovery_end_epoch"]: continue
            match=next((e for e in alert["events"] if e["capture_sha256"]==event["capture_sha256"] and e["frames"]==event["frames"] and e["time"]==event["time"] and e["source"]==event["source"] and e["target"]==event["target"] and e["evidence"]),None)
            if match: break
        coverage=scoped and all(any(f["module"]==m and f["evidence"] for f in proofs) for m in ("module1","module2"))
        outcome="Detected" if coverage and match else "Completed · no matching alert observed" if coverage and c["status"]=="completed" else "Insufficient evidence"
        run["scenarios"].append(dict(id=r.get("request_id", name) if not main_study else name,name=name,controller=c["status"],coverage="Packet corroborated" if coverage else "Insufficient evidence",outcome=outcome,
            alert_id=alert["id"] if coverage and match else None,evidence=match["evidence"] if coverage and match else None,
            proofs=proofs,run_id=c["run_id"],scope=scope,expected=RULES[name],active_epoch=c["active_epoch"],end_epoch=c["end_epoch"],
            sources=sorted(sources),targets=sorted(targets),profile_digest=p["digest"]))
    indexed={c["sha256"] for c in run["captures"] if c.get("evidence")}
    for key in files:
        sha=key.removesuffix(".pcap")
        if sha not in indexed:
            run["captures"].append(dict(sha256=sha,evidence=key,scope=scope,health={"source":"Retained packet evidence"}))
    return run

def udp(files):
    score=load(RESULTS/"udp-guard-gns3-scorecard.json")
    p=profile(load(RESULTS/"udp-guard-profile.json"),score["config_sha256"])
    run=base("udp","GNS3 UDP rate study",UDP,"guard-gns3",p)
    run["sources"]=[source("Study scorecard",RESULTS/"udp-guard-gns3-scorecard.json"),source("Original captures and detector output",UDP)]
    run["evaluation"]={"limitations":score["limitations"]}
    for case in score["cases"]:
        folder=UDP/case["case_folder"]; sha=case["capture_sha256"]
        result=load(folder/"result.json"); report=load(folder/"replay.json")
        if (report["capture"]["sha256"]!=sha or result["capture"]["sha256"]!=sha or
            report["config_sha256"]!=p["digest"] or report["config"]!=p["config"]):
            raise ValueError("UDP case identity mismatch")
        ev=capture(files,folder/"spool/segment-000001.pcap",sha)
        run["captures"].append(dict(report["capture"],evidence=ev,scope=case["case_folder"],health=report["health"]))
        for ex in result["clinical_packet_examples"]:
            if ex["capture_sha256"]==sha:
                run["clinical"].append(dict(ex,evidence=ev,scope=case["case_folder"],phase=case["kind"]+" · "+str(case["pps_per_source"])+" PPS"))
        found=None; groups={}
        for e in report["events"]:
            key=(e["detector"],e["source"],e["target"],e["vlan"])
            t=float(e["time"]); a=groups.get(key)
            if a is None or t-a["latest"]>60:
                a=dict(id=case["case_folder"]+"-"+str(len(run["alerts"])+1),rule=e["detector"],label=e["label"],source=e["source"],target=e["target"],
                       severity="high" if e["detector"] in ("policy","arp") else "medium",first=t,latest=t,status="open",scope=case["case_folder"],
                       events=[],profile_digest=p["digest"],profile_name=p["name"])
                groups[key]=a;run["alerts"].append(a)
            a["latest"]=t;a["events"].append(dict(e,capture_sha256=sha,evidence=ev,context={}))
            onset=result.get("packet_onset_epoch")
            delay=case.get("packet_clock_delay_seconds")
            if (found is None and e["detector"]=={"single":"udp","multi":"multi_udp"}.get(case["kind"])
                and e["target"]=="192.0.2.30" and set(e["source"].split(", "))==set(result["observed_udp_packets"])
                and onset is not None and delay is not None and abs((t-onset)-delay)<0.00001 and e.get("frames")):
                found=a["id"]
        run["scenarios"].append(dict(case,id=case["case_folder"],name=case["kind"]+" · "+str(case["pps_per_source"])+" PPS per sender",
            controller=result.get("status"),coverage="Original capture verified" if ev else "Insufficient evidence",
            outcome=("Insufficient evidence" if not ev else "Detected" if found else "Zero grouped alerts" if case["kind"]=="normal" and not groups else "Completed · no matching alert observed"),
            expected={"normal":"Quiet control","single":"Single-source UDP","multi":"Multi-source UDP"}[case["kind"]],alert_id=found,evidence=ev,proofs=[],profile_digest=p["digest"]))
    return run


def external(files):
    comp=load(RESULTS/"udp-guard-comparison.json")
    freeze=load(RESULTS/"ciciomt-udp-freeze.json")
    p=profile(load(RESULTS/"udp-guard-profile.json"),comp["config_sha256"])
    before=profile(freeze["config"],freeze["config_sha256"])
    run=base("external","CICIoMT2024 UDP comparison",Path("CICIoMT2024"),"ciciomt-test",p)
    run["profiles"]=[before,p]
    run["evaluation"]=pick(comp,"recordings limitations purpose")
    detailed=ROOT/"runs/udp-guard-20261207-final"
    run["sources"]=[source("UDP comparison",RESULTS/"udp-guard-comparison.json"),source("Revised event reports",detailed),source("Reviewed recording databases",ROOT/"runs/ciciomt-udp-reviewed")]
    for rec in comp["recordings"]:
        name=rec["file"]; sha=rec["capture_sha256"]; path=Path.home()/"Downloads"/name
        ev=capture(files,path,sha,verify=False)
        run["sources"].append(source(name,path))
        run["captures"].append(dict(sha256=sha,evidence=ev,scope=name,usable_seconds=rec["usable_seconds"]))
        rpt=detailed/(Path(name).stem+".json")
        if not rpt.exists():continue
        report=load(rpt)
        if report["config_sha256"]!=p["digest"] or report["capture"]["sha256"]!=sha:raise ValueError("External evidence identity mismatch")
        groups={}
        for event in report["events"]:
            k=(event["detector"],event["source"],event["target"],event["vlan"]); t=float(event["time"])
            a=groups.get(k)
            if not a or t-a["latest"]>60:
                a=dict(id=Path(name).stem+"-"+str(len(run["alerts"])+1),rule=k[0],label=event["label"],source=k[1],target=k[2],
                       first=t,status="open",severity="medium",scope=name,profile_digest=p["digest"],profile_name=p["name"],events=[])
                run["alerts"].append(a);groups[k]=a
            a["latest"]=t
            a["events"].append(dict(event,frames=event.get("frames",[]),capture_sha256=sha,evidence=ev))
    return run


@lru_cache(maxsize=5)
def _bundle(key, stage):
    files={}
    if key.startswith("clinical-"):
        run=hospital(files,clinical_folders()[key])
    else:
        run={"hospital":hospital,"udp":udp,"external":external}[key](files)
    return run,files


def bundle(key):
    # Promote a running session from its normal snapshot to its completed record.
    stage="fixed"
    if key.startswith("clinical-"):
        folder=clinical_folders()[key]
        index=folder/("panel-clinical.json" if (folder/"panel-clinical.json").is_file() else "panel-normal.json")
        stage=index.stat().st_mtime_ns
    return _bundle(key,stage)


def build_run(key):
    return bundle(key)[0]


def evidence_files(key):
    return bundle(key)[1]

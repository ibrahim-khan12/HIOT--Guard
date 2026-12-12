"""Collect preallocated encrypted SMB test sessions and score frozen models."""
import argparse
from contextlib import closing
from decimal import Decimal
import hashlib
import http.client
from ipaddress import ip_address
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

from dashboard import SCHEMA, ingest
from evaluate_core import load
from gns3 import GNS3, request_json
from pilot.summarize_windows import summarize
from smb_detector import detect, predict
from smb_windows import extract
from transfer_study import metrics


HERE = Path(__file__).resolve().parent
ALLOCATION = [
    dict(recording="compact-01",seed=710293,profile="compact",split="test"),
    dict(recording="medium-01",seed=529817,profile="medium",split="test"),
    dict(recording="demanding-01",seed=186743,profile="demanding",split="test"),
]


def file_hash(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source,"sha256").hexdigest()


def evaluate(folder, models, tshark):
    manifest = load(folder/"capture-manifest.json")
    truth = load(folder/"ground-truth.json")
    pcap = folder/"traffic.pcap"
    digest = file_hash(pcap)
    if digest != manifest["sha256"] or truth["result"] != "complete" or truth["transport"] != "encrypted":
        raise ValueError("Incomplete or mismatched encrypted recording")
    if any(digest in model["training_digests"]+model["validation_digests"] for model in models.values()):
        raise ValueError("Recording was used for development")
    features = extract(pcap,ip_address(manifest["server"]),445,tshark,verify_clock=True)
    (folder/"windows.json").write_text(json.dumps(features))
    labels = summarize(folder,tshark)
    (folder/"window-labels.json").write_text(json.dumps(labels))
    streams = {s["stream"]:s for s in features["streams"]}
    rows = []
    for label in labels["labels"]:
        stream = streams[label["stream"]]
        window = stream["windows"][label["window_index"]]
        row = dict(scenario=label["scenario"],start=label["start_epoch"],
                   end=str(Decimal(label["start_epoch"])+30),stream=label["stream"])
        row.update({name:predict(model,window["values"])[0] for name,model in models.items()})
        rows.append(row)
    clean = [r for r in rows if r["scenario"]!="mixed_or_transition"]
    benign_seconds = 30*sum(r["scenario"]!="mass_modify" for r in clean)
    results = {}
    for name,model in models.items():
        result = metrics(clean,name)
        result["reviewed_benign_seconds"] = benign_seconds
        result["false_positive_windows_per_benign_hour"] = result["false_positives"]*3600/benign_seconds if benign_seconds else None
        result["by_scenario"] = {
            scenario:dict(windows=sum(r["scenario"]==scenario for r in clean),
                          positive=sum(r["scenario"]==scenario and r[name] for r in clean))
            for scenario in ("document_access","bulk_copy","backup","batch_rename","mass_modify")}
        report = detect(model,features)
        # Use the dashboard's actual grouping and count only openings whose complete
        # contributing window lies inside a reviewed scenario.
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript(SCHEMA)
            ingest(db,report)
            openings = list(db.execute("SELECT first FROM alerts ORDER BY first"))
        benign_openings = modification_openings = unscored = 0
        for (stamp,) in openings:
            row = next((r for r in rows if float(r["end"])==stamp),None)
            if row is None or row["scenario"]=="mixed_or_transition":
                unscored += 1
            elif row["scenario"]=="mass_modify":
                modification_openings += 1
            else:
                benign_openings += 1
        result.update(benign_alert_openings=benign_openings,modification_alert_openings=modification_openings,
                      unscored_alert_openings=unscored,
                      false_alert_openings_per_benign_hour=benign_openings*3600/benign_seconds if benign_seconds else None)
        phase = next(p for p in truth["scenarios"] if p["name"]=="mass_modify")
        positives = [float(r["end"]) for r in clean if r["scenario"]=="mass_modify" and r[name]]
        mod_windows = result["by_scenario"]["mass_modify"]["windows"]
        result["modification_episode"] = "detected" if positives else "missed" if mod_windows else "excluded"
        result["clean_modification_delay_seconds"] = min(positives)-phase["start_epoch"] if positives else None
        results[name] = result
    return dict(recording=folder.name,digest=digest,profile=truth.get("file_profile"),seed=truth["seed"],
                file_sizes_bytes=truth.get("file_sizes_bytes"),pacing_seconds=truth["pacing_seconds"],
                capture_bytes=pcap.stat().st_size,encrypted_transform_frames=labels["encrypted_transform_frames"],
                clean_windows=len(clean),mixed_windows=len(rows)-len(clean),windows=rows,
                excluded_windows=sum(s["excluded_complete_windows"] for s in streams.values()),
                exclusion_reasons=[s["excluded_reasons"] for s in streams.values()],
                clock_proofs=[s["clock_proof"] for s in streams.values()],methods=results)


def aggregate(records):
    if len({record["digest"] for record in records}) != len(records):
        raise ValueError("Duplicate capture in independent evaluation")
    methods = {}
    for name in ("baseline","summary_tree"):
        values = [record["methods"][name] for record in records]
        totals = {key:sum(value[key] for value in values) for key in
                  ("hits","misses","false_positives","true_negatives","reviewed_benign_seconds",
                   "benign_alert_openings","modification_alert_openings","unscored_alert_openings")}
        tp,fp,fn = (totals[key] for key in ("hits","false_positives","misses"))
        def divide(numerator, denominator):
            return numerator/denominator if denominator else None
        totals.update(precision=divide(tp,tp+fp),recall=divide(tp,tp+fn),f1=divide(2*tp,2*tp+fp+fn),
                      false_positive_windows_per_benign_hour=divide(3600*fp,totals["reviewed_benign_seconds"]),
                      false_alert_openings_per_benign_hour=divide(3600*totals["benign_alert_openings"],totals["reviewed_benign_seconds"]),
                      episodes={state:sum(value["modification_episode"]==state for value in values)
                                for state in ("detected","missed","excluded")},
                      clean_modification_delay_seconds=[value["clean_modification_delay_seconds"] for value in values
                                                        if value["clean_modification_delay_seconds"] is not None])
        methods[name] = totals
    return dict(recordings=len(records),scored_recordings=sum(record["clean_windows"]>0 for record in records),
                clean_windows=sum(record["clean_windows"] for record in records),
                mixed_windows=sum(record["mixed_windows"] for record in records),
                excluded_windows=sum(record["excluded_windows"] for record in records),methods=methods,
                scope="Independent sessions on one synthetic lab client/server. Clean complete 30-second windows only. Models frozen before collection.",
                opening_policy="Dashboard grouping uses all positive windows. Openings in mixed windows are unscored. Window-positive rates and grouped-opening rates have different numerators.")


def run(root, tshark):
    root.mkdir(parents=True,exist_ok=True)
    artifacts = dict(baseline=HERE/"results"/"smb-training.json",
                     summary_tree=HERE.parent/"runs"/"module5-smb-transfer"/"summary-training.json")
    allocation = dict(schema="hiot.smb.independent-evaluation.v1",allocated_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
                      recordings=ALLOCATION,model_files={name:dict(path=str(path),sha256=file_hash(path)) for name,path in artifacts.items()},
                      worker_sha256=file_hash(HERE/"pilot"/"gns3_smb_worker.py"))
    plan = root/"allocation.json"
    if not plan.exists():
        if (root/"gns3-smb.json").exists():
            raise ValueError("Allocate before any lab provisioning")
        plan.write_text(json.dumps(allocation,indent=2))
    frozen = load(plan)
    for name,path in artifacts.items():
        if file_hash(path)!=frozen["model_files"][name]["sha256"]:
            raise ValueError("Frozen model changed")
    if file_hash(HERE/"pilot"/"gns3_smb_worker.py") != frozen["worker_sha256"]:
        raise ValueError("Frozen workload changed")
    models = {name:load(path)["model"] for name,path in artifacts.items()}
    runner = [sys.executable,str(HERE/"pilot"/"gns3_smb.py")]
    records = []
    try:
        for entry in frozen["recordings"]:
            if file_hash(HERE/"pilot"/"gns3_smb_worker.py") != frozen["worker_sha256"]:
                raise ValueError("Workload changed during evaluation")
            folder = root/entry["recording"]
            if not (folder/"traffic.pcap").exists():
                if folder.exists():
                    raise ValueError("Preserve the failed recording and allocate a new retry")
                subprocess.run(runner+["setup","--folder",str(root),"--preinstalled","--file-profile",entry["profile"]],check=True)
                manifest = load(root/"gns3-smb.json")
                lab = GNS3(manifest["server"],root)
                for _ in range(30):
                    nodes = {r:lab.api("/projects/"+manifest["project_id"]+"/nodes/"+manifest["nodes"][r]) for r in ("server","client")}
                    try:
                        states = [request_json("http://"+manifest["server"].split("://")[1]+":"+str(n["console"])+"/state",
                                  headers={"Authorization":"Bearer "+manifest["token"]}) for n in nodes.values()]
                    except (OSError,http.client.HTTPException):
                        time.sleep(1)
                        continue
                    if any(s["error"] for s in states):
                        raise RuntimeError("Pilot setup failed")
                    if all(s["ready"] and not s["busy"] for s in states):
                        break
                    time.sleep(1)
                else:
                    raise TimeoutError("Pilot readiness timed out")
                subprocess.run(runner+["capture","--folder",str(root),"--run-name",entry["recording"],
                                      "--seed",str(entry["seed"]),"--transport","encrypted"],check=True)
            report = evaluate(folder,models,tshark)
            if report["seed"] != entry["seed"] or report["profile"] != entry["profile"]:
                raise ValueError("Recording differs from its allocation")
            (folder/"evaluation.json").write_text(json.dumps(report,indent=2))
            records.append(report)
            (root/"evaluation.json").write_text(json.dumps(dict(allocation=frozen,recordings=records,
                                                               summary=aggregate(records)),indent=2))
            print(entry["recording"],report["clean_windows"],{k:v["modification_episode"] for k,v in report["methods"].items()},flush=True)
    finally:
        path = root/"gns3-smb.json"
        if path.exists():
            manifest = load(path)
            lab = GNS3(manifest["server"],root)
            base = "/projects/"+manifest["project_id"]
            for node in lab.api(base+"/nodes"):
                if node["status"]=="started":
                    lab.api(base+"/nodes/"+node["node_id"]+"/stop",{})
            lab.api(base+"/close",{})


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    parser.add_argument("--tshark",default=r"C:\Program Files\Wireshark\tshark.exe")
    args = parser.parse_args()
    run(args.folder,args.tshark)

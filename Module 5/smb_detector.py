"""Apply a frozen, inspectable SMB decision tree to raw packet-backed windows."""
import argparse
import csv
import hashlib
import json
from decimal import Decimal
from pathlib import Path
from check_splits import HEADER, validate
from train_smb import samples, SCENARIOS, SUMMARY_NAMES, summarize_vector
from evaluate_core import load


def predict(model, values):
    summary = model["schema"] == "hiot.smb.summary-tree.v1"
    if (not summary and model["schema"] != "hiot.smb.decision-tree.v1") or len(values)!=90:
        raise ValueError("Incompatible SMB model or features")
    if summary:
        values = summarize_vector(values)
    node=0
    path=[]
    for _ in range(len(model["left"])):
        if model["left"][node]==-1:return model["positive"][node],path
        i=model["feature"][node]
        threshold=model["threshold"][node]
        if not 0<=i<len(values):raise ValueError("Invalid split feature")
        left=values[i]<=threshold
        path.append(dict(second=None if summary else i//3,measurement=SUMMARY_NAMES[i] if summary else ["short_count","server_bytes","client_bytes"][i%3],
                         value=values[i],threshold=threshold,comparison="<=" if left else ">"))
        node=model["left" if left else "right"][node]
    raise ValueError("Invalid tree structure")


def detect(model,features, signed=None):
    if features["schema"]!="hiot.smb.raw.v2":raise ValueError("Unsupported feature layout")
    model_hash=hashlib.sha256(json.dumps(model,sort_keys=True).encode()).hexdigest()
    events=[]
    for stream in features["streams"]:
        for window in stream["windows"]:
            positive,reason=predict(model,window["values"])
            proof = (signed or {}).get((str(stream["stream"]), Decimal(window["start_epoch"])))
            measurements = {"decision_path":reason,"model_sha256":model_hash,"stream":stream["stream"]}
            frames = sorted({f for second in window["frames_by_second"] for f in second})
            explanation = "Window classified as simulated mass modification"
            if proof is not None:
                positive = proof["distinct_read_then_rewritten_files"] >= proof["minimum_files"]
                measurements = {k:v for k,v in proof.items() if k != "frames"}
                frames = proof["frames"]
                explanation = "Multiple files were read and then written at their original paths"
            if positive:
                events.append(dict(detector="smb",label="Suspected ransomware-like SMB activity",
                    source=stream["client"],target=stream["server"],segment="smb-pilot",vlan="",
                    time=str(Decimal(window["start_epoch"])+30),
                    reason=explanation, measurements=measurements, frames=frames))
    method = "smb-signed-or-tree-1" if signed is not None else "smb-tree-1"
    settings = {"version":method}
    config_hash = model_hash
    if signed is not None:
        from signed_io import MIN_FILES, METHOD
        settings.update(model_sha256=model_hash, signed_method=METHOD, minimum_files=MIN_FILES)
        config_hash = hashlib.sha256(json.dumps(settings,sort_keys=True).encode()).hexdigest()
    return dict(schema="hiot.replay.v1",segment="smb-pilot",method_version=method,
                config=settings,config_sha256=config_hash,
                capture={"sha256":features["capture_sha256"],"frames":features["capture_frames"]},
                health={"excluded_windows":sum(s["excluded_complete_windows"] for s in features["streams"])},
                duplicate_frames=sum(len(s["duplicate_frames"]) for s in features["streams"]),events=events)


def holdout(model, manifest, root):
    with manifest.open(encoding="utf-8-sig",newline="") as f:
        reader=csv.reader(f)
        if next(reader,None)!=HEADER:raise ValueError("Invalid manifest header")
        rows=list(reader)
    validate(rows)
    for split in ("train","validation"):
        key="training_digests" if split=="train" else "validation_digests"
        if set(model[key])!={r[1].strip().lower() for r in rows if r[4].strip()==split}:
            raise ValueError("Frozen model does not match the allocation")
    counts={s:{"windows":0,"positive":0} for s in sorted(SCENARIOS)}
    records=[]
    for recording,digest,_,_,split in rows:
        if split.strip()!="test":continue
        for x,s in samples(root/recording.strip(),digest.strip().lower()):
            counts[s]["windows"]+=1
            counts[s]["positive"]+=int(predict(model,x)[0])
        records.append(recording)
    tp=counts["mass_modify"]["positive"]
    fn=counts["mass_modify"]["windows"]-tp
    fp=sum(v["positive"] for k,v in counts.items() if k!="mass_modify")
    def ratio(a,b):return a/b if b else None
    return dict(test_recordings=records,by_scenario=counts,hits=tp,misses=fn,false_positive_windows=fp,
                precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),f1=ratio(2*tp,2*tp+fp+fn))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("training_report",type=Path)
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument("--windows",type=Path)
    group.add_argument("--manifest",type=Path)
    p.add_argument("--recordings",type=Path)
    args=p.parse_args()
    model=load(args.training_report)["model"]
    if args.manifest and not args.recordings:p.error("--manifest requires --recordings")
    result=detect(model,load(args.windows)) if args.windows else holdout(model,args.manifest,args.recordings)
    print(json.dumps(result,indent=2))

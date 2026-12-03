"""Score frozen SMB methods by recording and corroborate clinical overlap and delivery."""
import argparse
from collections import Counter
from decimal import Decimal
import hashlib
from ipaddress import ip_address
import json
from pathlib import Path
import subprocess

from evaluate_core import load
from pilot.summarize_windows import summarize
from signed_io import inspect
from smb_detector import detect, predict
from smb_windows import extract


def metrics(rows, method):
    hits = misses = false = negatives = 0
    for r in rows:
        actual = r["scenario"] == "mass_modify"
        positive = r[method]
        if actual and positive: hits += 1
        elif actual: misses += 1
        elif positive: false += 1
        else: negatives += 1
    def div(a,b):
        return a/b if b else None
    return dict(hits=hits, misses=misses, false_positives=false, true_negatives=negatives,
                precision=div(hits,hits+false), recall=div(hits,hits+misses),
                f1=div(2*hits,2*hits+false+misses))


def score(folder, tshark, frozen, candidate):
    capture = folder/"traffic.pcap"
    manifest = load(folder/"capture-manifest.json")
    with capture.open("rb") as f:
        digest = hashlib.file_digest(f,"sha256").hexdigest()
    if digest != manifest["sha256"] or manifest["workload_result"] != "complete":
        raise ValueError("Invalid capture or incomplete workload")
    for model in (frozen,candidate):
        if digest in model["training_digests"] + model["validation_digests"]:
            raise ValueError("Development capture in transfer evaluation")
    path = folder/"windows.json"
    if path.exists():
        features = load(path)
    else:
        features = extract(capture, ip_address(manifest["server"]),445,tshark,verify_clock=True)
        path.write_text(json.dumps(features))
    if features["capture_sha256"] != digest:
        raise ValueError("Stale feature file")
    truth = load(folder/"ground-truth.json")
    labels = summarize(folder,tshark)
    signed = inspect(capture, features, tshark) if truth["transport"] == "signed" else {}
    # Check the same production detector entry point that writes live alerts.
    events = detect(frozen, features, signed)["events"]
    positives = {(e["source"], e["target"], Decimal(e["time"])) for e in events}
    streams = {s["stream"]:s for s in features["streams"]}
    rows = []
    for label in labels["labels"]:
        s = streams[label["stream"]]
        x = s["windows"][label["window_index"]]["values"]
        start = Decimal(label["start_epoch"])
        proof = signed.get((str(s["stream"]), start))
        rows.append(dict(scenario=label["scenario"], start=str(start), stream=s["stream"],
                         baseline=predict(frozen,x)[0], summary_tree=predict(candidate,x)[0],
                         deployed=(s["client"],s["server"],start+30) in positives,
                         signed_files=proof["distinct_read_then_rewritten_files"] if proof else None))
    clean = [r for r in rows if r["scenario"] != "mixed_or_transition"]
    report = dict(recording=folder.name, digest=digest, transport=truth["transport"], seed=truth["seed"],
                  excluded_complete_windows=sum(s["excluded_complete_windows"] for s in streams.values()),
                  exclusion_reasons=[s["excluded_reasons"] for s in streams.values()],
                  clean=len(clean), mixed=len(rows)-len(clean), windows=rows,
                  metrics={m:metrics(clean,m) for m in ("baseline","summary_tree","deployed")})
    clinical = truth.get("clinical_receipts")
    if clinical is not None:
        frames = subprocess.check_output([tshark,"-n","-r",str(capture),"-d","tcp.port==11112,dicom",
               "-Y",'tcp contains "MSA|AA|" || dicom',"-T","fields","-e","frame.time_epoch","-e","tcp.srcport",
               "-e","tcp.dstport"],text=True)
        traffic = [(float(ts),{sp,dp}) for ts,sp,dp in (line.split("\t") for line in frames.splitlines())]
        per_phase = {}
        for phase in truth["scenarios"]:
            lo,hi = phase["start_epoch"],phase["end_epoch"]
            success = Counter(r["operation"] for r in clinical if lo<=r["time"]<=hi and r["success"])
            observed = [ports for ts,ports in traffic if lo<=ts<=hi]
            per_phase[phase["name"]] = dict(receipts=dict(success), hl7_ack_frames=sum("2575" in p for p in observed),
                                            dicom_frames=sum("11112" in p for p in observed))
        report["clinical"] = per_phase
        report["all_phases_clinically_verified"] = all(len(p["receipts"])>=2 and p["hl7_ack_frames"] and p["dicom_frames"] for p in per_phase.values())
        raw = load(folder/"live-observations.json")
        timeline = load(folder/"timeline.json")
        mod = next(p for p in truth["scenarios"] if p["name"] == "mass_modify")
        first = next((i for i,r in enumerate(timeline) if "mass_modify" in r["phases"]),None)
        delivered = []
        for item in raw["observations"]:
            e = item["event"]
            if e["detector"] != "smb":
                continue
            t = Decimal(e["time"])
            if not Decimal(str(mod["start_epoch"])) <= t-30 < t <= Decimal(str(mod["end_epoch"])):
                continue
            pin = folder/"evidence"/(e["capture_sha256"]+".pcap")
            trace = load(folder/(e["capture_sha256"]+".trace.json"))
            with pin.open("rb") as f:
                if hashlib.file_digest(f,"sha256").hexdigest() != e["capture_sha256"]:
                    raise ValueError("Live evidence mismatch")
            for ip in (e["source"],e["target"]):
                v=e["device_context"][ip]["classification"]
                if v!=trace["endpoints"][ip] or v["assessment_state"]!="current" or v["capture_sha256"]!=pin.stem:
                    raise ValueError("Stale SMB device classification")
            entry = dict(digest=pin.stem,frames=len(e["frames"]),before_workload_finish=item["observed"]<=raw["workload_finished_host"],
                         packet_delay_seconds=float(t)-mod["start_epoch"])
            if first is not None and first>0:
                entry["onset_to_api_seconds_bounds"]=[item["observed"]-timeline[first]["observed"],
                                                      item["observed"]-timeline[first-1]["requested"]]
            delivered.append(entry)
        report["live"] = dict(errors=raw["errors"], smb_observations=sum(r["event"]["detector"]=="smb" for r in raw["observations"]),
                              clean_modification_deliveries=delivered)
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("recordings",nargs="+",type=Path)
    p.add_argument("--summary-tree",type=Path,default=Path("runs/module5-smb-transfer/summary-training.json"))
    p.add_argument("--tshark",default=r"C:\Program Files\Wireshark\tshark.exe")
    a=p.parse_args()
    frozen=load(Path(__file__).parent/"results"/"smb-training.json")["model"]
    for folder in a.recordings:
        result=score(folder,a.tshark,frozen,load(a.summary_tree)["model"])
        (folder/"transfer-score.json").write_text(json.dumps(result,indent=2))
        print(folder.name, result["clean"], result["metrics"], result.get("live"),flush=True)

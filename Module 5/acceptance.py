"""Report the frozen core methods on new observations, with separate archival comparison."""
import argparse
import hashlib
import json

from pathlib import Path

from evaluate_core import LABELS, counts, load, metrics, score_recording
from replay import run


def report(root, tshark):
    here=Path(__file__).parent
    freeze=load(root/"core-freeze.json")
    for item in freeze:
        p=here/Path(item["Path"]).name
        if hashlib.sha256(p.read_bytes()).hexdigest()!=item["Hash"].lower():
            raise ValueError("Frozen source or settings changed")
    config=load(here/"development.json")
    digest=hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()
    demo=root/"live-hospital-01"
    receipt=load(demo/"demo.json")
    signals=receipt["normal_receipts"]
    if len(signals)!=34 or not all(s["success"] and "ACK" in s["detail"] for s in signals):
        raise ValueError("Clinical normal control receipts missing")
    trace=run(demo/"spool"/"segment-000001.pcap",config,"hospital",tshark)
    # Receipt times come from the hospital actor in the VM, sharing capture time.
    # Reserve two clinical operations at either boundary.
    start=signals[2]["time"];end=signals[-3]["time"]
    intervals=[dict(detector=kind,state="benign",start=start,end=end) for kind in LABELS]
    # This scenario is a policy violation on opening SYN. Independently read its
    # frame from the trace as ground truth, never from the detector output.
    import subprocess
    rows=subprocess.check_output([tshark,"-n","-r",str(demo/"spool"/"segment-000001.pcap"),
        "-Y","ip.src==10.77.20.20 && ip.dst==10.77.30.30 && tcp.dstport==11112 && tcp.flags.syn==1 && tcp.flags.ack==0",
        "-T","fields","-e","frame.time_epoch","-e","frame.number"],text=True).splitlines()
    if not rows or not all(r["success"] for r in receipt["scenario_receipts"]):
        raise ValueError("Policy scenario not corroborated")
    t,frame=rows[0].split()
    if int(frame) not in receipt["event"]["frames"]:raise ValueError("Live event frame mismatch")
    pin=demo/"evidence"/(receipt["event"]["capture_sha256"]+".pcap")
    if hashlib.sha256(pin.read_bytes()).hexdigest()!=pin.stem:raise ValueError("Pinned live evidence mismatch")
    intervals.append(dict(detector="policy",state="episode",source="10.77.20.20",target="10.77.30.30",vlan="",
                          start=float(t),end=float(trace["capture"]["last_epoch"])))
    truth=dict(schema="hiot.reviewed-intervals.v1",segment="hospital",capture_sha256=trace["capture"]["sha256"],
               intervals=intervals)
    pairs=[("hospital-pump",trace,truth)]
    for name,path in (("single-source telemetry","loopback-01/udp"),("two-source telemetry","loopback-01/multi_udp"),
                      ("MQTT telemetry","loopback-01/mqtt"),("dependency failures","loopback-retry/recon"),
                      ("address handover","handover-01")):
        folder=root/path
        pairs.append((name,load(folder/"replay.json"),load(folder/"review.json")))
    totals={k:counts() for k in LABELS}
    for name,r,l in pairs:
        if r["config_sha256"]!=digest or r["method_version"]!="core-replay-3":
            raise ValueError("Frozen method mismatch")
        score_recording(r,l,totals)
    archived=load(root/"core-test"/"evaluation.json")
    if archived["config_sha256"]!=digest:raise ValueError("Archive does not share the frozen configuration")
    normal=load(root/"archived-normal.json")
    endurance=load(root.parent/"evaluation-readiness-20261130"/"sustained-clean-captures.json")
    if not endurance["passed"] or normal["config_sha256"]!=digest:
        raise ValueError("Normal exposure lacks a verified workload or matching settings")
    controls={k:counts() for k in LABELS}
    reviewed=[dict(detector=k,state="benign",start=endurance["started"],end=endurance["finished"]) for k in LABELS]
    score_recording(normal,dict(schema="hiot.reviewed-intervals.v1",segment="hospital",
                    capture_sha256=normal["capture"]["sha256"],intervals=reviewed),controls)
    return dict(schema="hiot.core-evaluation.v1",split="Fresh controlled behavior tests",method_version="core-replay-3",
                config_sha256=digest,detectors={k:metrics(v) for k,v in totals.items()},
                recordings=[dict(link=n,capture=r["capture"],health=r["health"],processing_seconds=r["processing_seconds"])
                            for n,r,_ in pairs], archived_session=archived["detectors"],
                archived_normal={k:metrics(v) for k,v in controls.items()},
                archived_normal_capture=normal["capture"],
                live=dict(onset_to_api_seconds=receipt["onset_to_api_seconds"],frame=int(frame),
                          capture_sha256=pin.stem,severity=receipt["alert"]["severity"]),
                reviewed_normal=dict(source="HL7 pump with confirmed receipts",seconds=end-start),
                notes="Thresholds frozen before testing. Positive labels denote observed behavior, including legitimate IP handover and unavailable application dependencies.")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("root",type=Path)
    p.add_argument("--tshark",required=True);a=p.parse_args()
    result=report(a.root,a.tshark)
    (a.root/"core-results.json").write_text(json.dumps(result,indent=2))
    for kind,r in result["detectors"].items():
        print(kind,r["hits"],r["misses"],r["false_alerts"],r["benign_seconds"],r["delay_seconds"])


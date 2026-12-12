"""Replay the retained clinical/300 PPS captures and serve the Module 5 panel demo."""
import argparse
import csv
import hashlib
import json
import os
from collections import Counter
from contextlib import closing
from decimal import Decimal
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile

from dashboard import SCHEMA, ingest, serve
from guarded_replay import run
from module4.evidence_v2 import packets
from module4.forwarding_study import exchanges
from udp_guard import config_digest

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def checked(condition, message):
    if not condition:
        raise ValueError(message)


def packet_samples(capture, tshark, event):
    """Find one original triggering-second packet per named sender."""
    peers = set(event["measurements"]["sources"])
    refs = set(event["frames"])
    second = int(event["time"]) - 1
    fields = "frame.number frame.time_epoch ip.src ip.dst udp.srcport udp.dstport frame.len".split()
    args = [item for field in fields for item in ("-e", field)]
    output = subprocess.check_output([tshark, "-n", "-r", str(capture), "-Y", "udp", "-T", "fields", *args], text=True)
    sample = {}
    for row in csv.DictReader(output.splitlines(), fieldnames=fields, delimiter="\t"):
        source = row["ip.src"]
        if (source in peers and source not in sample and int(row["frame.number"]) in refs
                and int(Decimal(row["frame.time_epoch"])) == second and row["ip.dst"] == event["target"]):
            sample[source] = row
    checked(set(sample) == peers, "Could not verify contributing senders against the original frames")
    return list(sample.values())


def prepare(db, evidence, tshark):
    study = load(RESULTS / "udp-guard-gns3-scorecard.json")
    comparison = load(RESULTS / "udp-guard-comparison.json")
    baseline = load(RESULTS / "ciciomt-udp-freeze.json")
    profile = load(RESULTS / "udp-guard-profile.json")
    digest = config_digest(profile)
    checked(study["config_sha256"] == comparison["config_sha256"] == digest, "Evaluation profile mismatch")
    checked(study["profile"] == comparison["profile"] == profile["udp_guard"], "UDP settings mismatch")
    root = HERE.parent / study["source_run"]
    db.executescript(SCHEMA)
    demo = dict(schema="hiot.udp-panel.v1", profile=profile, config_sha256=digest,
                original_method=baseline["method"], original_config_sha256=baseline["config_sha256"],
                external=next(r for r in comparison["recordings"] if "original_false_alerts" in r),
                study_cases=study["cases"], cases=[])
    for case in study["cases"]:
        if case["kind"] != "normal" and case["pps_per_source"] != 300:
            continue
        folder = root / case["case_folder"]
        sha = case["capture_sha256"]
        capture = evidence / (sha + ".pcap")
        shutil.copyfile(folder / "spool" / "segment-000001.pcap", capture)
        report = run(capture, profile, "guard-gns3", tshark)
        checked(report["capture"]["sha256"] == sha, "Capture hash mismatch in "+folder.name)
        saved = load(folder / "replay.json")
        checked(saved["config_sha256"] == digest and saved["method_version"] == report["method_version"]
                and saved["events"] == report["events"], "Replay differs from original study in "+folder.name)
        clinical = exchanges(packets(capture, tshark), sha)
        counts = dict(Counter(t.protocol for t in clinical))
        checked(counts == case["accepted_clinical_exchanges"], "Clinical packet counts differ in "+folder.name)
        examples = [next(t.evidence() for t in clinical if t.protocol == protocol) for protocol in ("HL7/MLLP","DICOM")]
        for event in report["events"]:
            event["capture_sha256"] = sha
        report["session"] = "Clinical control" if case["kind"] == "normal" else case["kind"].title() + " · 300 PPS per sender"
        ingest(db, report)
        entry = dict(case, clinical_examples=examples)
        if case["kind"] == "normal":
            checked(not report["events"], "Unexpected normal control event")
        else:
            kind = "udp" if case["kind"] == "single" else "multi_udp"
            first = min((e for e in report["events"] if e["detector"] == kind and e["target"] == "192.0.2.30"),
                        key=lambda e: Decimal(e["time"]))
            alert = db.execute("""SELECT a.id FROM alerts a JOIN recordings r ON r.id=a.recording
                                  WHERE json_extract(r.metadata,'$.capture.sha256')=? AND a.label=?
                                  AND a.source=? AND a.target=? AND a.vlan=? AND a.first=?""",
                               (sha, first["label"], first["source"], first["target"], first["vlan"], float(first["time"]))).fetchone()
            checked(alert is not None, "Grouped replay alert missing")
            entry.update(alert_id=alert[0], packet_samples=packet_samples(capture, tshark, first))
        demo["cases"].append(entry)
    checked(sorted(c["kind"] for c in demo["cases"]) == ["multi","normal","single"], "Incomplete demo")
    return demo


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8815)
    parser.add_argument("--tshark", default=os.environ.get("TSHARK") or shutil.which("tshark") or "C:/Program Files/Wireshark/tshark.exe")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder, closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        evidence = Path(folder)
        evaluation = prepare(db, evidence, args.tshark)
        print(f"Verified panel demo at http://127.0.0.1:{args.port}/#evaluation", flush=True)
        serve(db, args.port, evaluation, evidence)

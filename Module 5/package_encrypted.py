"""Publish completed independent SMB measurements and their packet evidence."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3

from dashboard import ingest
from encrypted_evaluation import aggregate, file_hash
from evaluate_core import load
from smb_detector import detect


def publish(root, base_panel, out):
    allocation = load(root/"allocation.json")
    records = [load(root/entry["recording"]/"evaluation.json") for entry in allocation["recordings"]]
    summary = aggregate(records)
    report = dict(allocation=allocation,recordings=records,summary=summary)
    for name,item in allocation["model_files"].items():
        if file_hash(Path(item["path"])) != item["sha256"]:
            raise ValueError("Frozen model changed")
    out.mkdir(parents=True,exist_ok=False)
    evidence = out/"evidence"
    evidence.mkdir()
    model = load(Path(allocation["model_files"]["baseline"]["path"]))["model"]
    with closing(sqlite3.connect(base_panel/"alerts.sqlite")) as src, closing(sqlite3.connect(out/"alerts.sqlite")) as db:
        src.backup(db)
        for path in (base_panel/"evidence").glob("*.pcap"):
            if file_hash(path) != path.stem:
                raise ValueError("Existing panel evidence mismatch")
            try:
                os.link(path,evidence/path.name)
            except OSError:
                shutil.copyfile(path,evidence/path.name)
        for entry,record in zip(allocation["recordings"],records):
            folder = root/entry["recording"]
            path = folder/"traffic.pcap"
            if file_hash(path) != record["digest"]:
                raise ValueError("New evidence mismatch")
            replay = detect(model,load(folder/"windows.json"))
            for event in replay["events"]:
                event["capture_sha256"] = record["digest"]
            ingest(db,replay)
            if replay["events"]:
                target = evidence/(record["digest"]+".pcap")
                try:
                    os.link(path,target)
                except OSError:
                    shutil.copyfile(path,target)
    evaluation = load(base_panel/"evaluation.json")
    evaluation["encrypted_independent"] = report
    (out/"evaluation.json").write_text(json.dumps(evaluation,indent=2))
    (root/"evaluation.json").write_text(json.dumps(report,indent=2))
    (Path(__file__).parent/"results"/"encrypted-independent.json").write_text(json.dumps(report,indent=2))
    lines = ["# Independent encrypted SMB evaluation", "",
             "Three sessions were assigned to testing and both models were frozen before collection. A capture-quality retry was allocated after the demanding run failed the clock check.",
             "The same lab client and server ran independently seeded workloads. Each session used one persistent encrypted SMB connection.", "",
             "| Recording | Profile | Clean windows | Excluded windows | Modification episode | False positive windows | Benign reviewed seconds |",
             "|---|---|---:|---:|---|---:|---:|"]
    for record in records:
        score = record["methods"]["baseline"]
        lines.append(f"| {record['recording']} | {record['profile']} | {record['clean_windows']} | {record['excluded_windows']} | "
                     f"{score['modification_episode']} | {score['false_positives']} | {score['reviewed_benign_seconds']} |")
    lines += ["", "## Frozen baseline", "", "```json", json.dumps(summary["methods"]["baseline"],indent=2), "```", "",
              "False positive windows count individual positive 30-second windows wholly inside benign scenarios.",
              "Grouped alert openings use the dashboard's 60-second grouping across all positive windows.",
              "Openings in transition windows are unscored. An alert may open during a transition and later gain evidence inside a reviewed phase.",
              "A missed modification episode has at least one clean modification window and zero positive clean modification windows.",
              "Capture exclusions are reported separately from misses. Detection delay uses packet time at the end of the first positive clean modification window.",
              "Exposure covers reviewed clean benign windows. This small simulation study does not establish performance against real ransomware.",
              "", "## Frozen summary-tree comparison", "", "```json", json.dumps(summary["methods"]["summary_tree"],indent=2), "```", ""]
    (out/"RESULTS.md").write_text("\n".join(lines))


if __name__=="__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    p.add_argument("out",type=Path)
    p.add_argument("--base-panel",type=Path,default=Path("runs/module5-panel-results"))
    a = p.parse_args()
    publish(a.root,a.base_panel,a.out)

"""Assemble a read-only evidence package from completed live and transfer tests."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3

from dashboard import SCHEMA
from evaluate_core import load


def merge(source, dst, evidence):
    with closing(sqlite3.connect((source/"alerts.sqlite").resolve().as_uri()+"?mode=ro",uri=True)) as src:
        src.row_factory=sqlite3.Row
        with dst:
            dst.executemany("INSERT INTO recordings VALUES (?,?)",src.execute("SELECT * FROM recordings"))
            for alert in src.execute("SELECT * FROM alerts ORDER BY id"):
                cols=[k for k in alert.keys() if k!="id"]
                new_id=dst.execute("INSERT INTO alerts ("+",".join(cols)+") VALUES ("+
                                   ",".join("?" for _ in cols)+")",[alert[k] for k in cols]).lastrowid
                for (body,) in src.execute("SELECT body FROM events WHERE alert=? ORDER BY rowid",(alert["id"],)):
                    digest=json.loads(body)["capture_sha256"]
                    pin=source/"evidence"/(digest+".pcap")
                    if not (evidence/pin.name).exists():
                        with pin.open("rb") as f:
                            if hashlib.file_digest(f,"sha256").hexdigest()!=digest:
                                raise ValueError("Evidence digest mismatch")
                        try:
                            os.link(pin,evidence/pin.name)
                        except OSError:
                            shutil.copyfile(pin,evidence/pin.name)
                    dst.execute("INSERT INTO events VALUES (?,?)",(new_id,body))


def package(runs, out):
    here=Path(__file__).resolve().parent
    evaluation=load(here/"results"/"scorecard.json")
    pump=runs/"module5-connected-verified-02"
    proof=load(pump/"demo.json")
    browser=load(pump/"browser.json")
    if browser["hash"]!=proof["event"]["capture_sha256"]:
        raise ValueError("Browser evidence mismatch")
    live=[dict(kind="policy",delay=proof["onset_to_api_seconds"],digest=browser["hash"],
               frame_count=len(proof["event"]["frames"]), source="Hospital pump", folder=pump.name)]
    sources=[pump]
    controls=runs/"module5-controls-03"
    for kind in ("recon","udp","multi_udp","mqtt","arp"):
        source=controls/kind
        r=load(source/"result.json")
        live.append(dict(kind=kind,delay=r["observed_by_seconds"],digest=r["evidence"],frame_count=len(r["frames"]),
                         source="Isolated live control",folder=str(source.relative_to(runs))))
        sources.append(source)
    transfers=[]
    for parent in ("module5-smb-transfer","module5-clinical-smb"):
        for path in sorted((runs/parent).glob("*/transfer-score.json")):
            r=load(path)
            if r.get("live",{}).get("clean_modification_deliveries"):
                sources.append(path.parent)
            transfers.append(r)
    study=dict(live=live,transfers=transfers,external=load(runs/"module5-external-setup"/"summary.json"),
               hospital_browser_seconds=browser["visible"]-proof["onset"],
               repeat_controls=[load(p) for p in sorted((runs/"module5-controls-02").glob("*/result.json"))],
               normal_seconds=load(controls/"normal"/"result.json")["reviewed_benign_seconds"],
               failures=["First handover recording lacked a claim from the original owner.",
                         "Encrypted transfer-02 capture stopped before workload completion."],
               summary_tree_validation_f1=max(c["validation_window_f1"] for c in
                   load(runs/"module5-smb-transfer"/"summary-training.json")["candidates"]))
    if len({r["digest"] for r in transfers})!=len(transfers):
        raise ValueError("Duplicate transfer capture")
    study["completion"] = "Six core rules verified live. Signed SMB corroboration tested. Encrypted SMB discrimination remains experimental."
    evaluation["followup"]=study
    out.mkdir(exist_ok=False,parents=True)
    evidence=out/"evidence"
    evidence.mkdir()
    with closing(sqlite3.connect(out/"alerts.sqlite")) as db:
        db.executescript(SCHEMA)
        for source in sources:
            merge(source,db,evidence)
    (out/"evaluation.json").write_text(json.dumps(evaluation,indent=2))
    (here/"results"/"followup.json").write_text(json.dumps(study,indent=2))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("out",type=Path)
    p.add_argument("--runs",type=Path,default=Path("runs"))
    a=p.parse_args()
    package(a.runs,a.out)

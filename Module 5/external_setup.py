"""Evaluate the frozen rules on all audited IoT Sentinel setup recordings."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from dashboard import SCHEMA, ingest
from evaluate_core import load
from replay import run


def evaluate(manifest, frozen, tshark, out):
    metadata = load(manifest)
    archive = Path(metadata["archive"])
    if hashlib.sha256(archive.read_bytes()).hexdigest() != metadata["archive_sha256"]:
        raise ValueError("Publisher archive mismatch")
    here = Path(__file__).parent
    for item in load(frozen):
        if hashlib.sha256((here / Path(item["Path"]).name).read_bytes()).hexdigest() != item["Hash"].lower():
            raise ValueError("Core settings changed")
    config = load(here / "development.json")
    out.mkdir(parents=True, exist_ok=False)
    def score(row):
        with TemporaryDirectory(dir=out) as temp, ZipFile(archive) as bundle:
            pcap = Path(temp)/"setup.pcap"
            pcap.write_bytes(bundle.read(row["member"]))
            report = run(pcap, config, "iot-sentinel", tshark)
        facts = report["capture"]
        if facts["sha256"] != row["sha256"] or facts["frames"] != row["frames"]:
            raise ValueError("Publisher recording mismatch")
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript(SCHEMA)
            ingest(db, report)
            alerts = dict(db.execute("SELECT label, count(*) FROM alerts GROUP BY label"))
        return dict(id=row["id"], group=row["target_mac"], member=row["member"], sha256=row["sha256"],
                    first=float(facts["first_epoch"]), last=float(facts["last_epoch"]), alerts=alerts,
                    health=report["health"], config_sha256=report["config_sha256"])
    with ThreadPoolExecutor(2) as pool, (out/"recordings.jsonl").open("x") as log:
        rows = []
        for row in pool.map(score, metadata["records"]):
            log.write(json.dumps(row)+"\n")
            log.flush()
            rows.append(row)
    unique = {row["sha256"]:row for row in rows}
    exposure = sum(row["last"]-row["first"] for row in unique.values()) / 3600
    counts = Counter()
    for row in unique.values():
        counts.update(row["alerts"])
    result = dict(archive_sha256=metadata["archive_sha256"], recordings=len(rows), unique_captures=len(unique),
                  mac_groups=len({r["group"] for r in rows}), capture_hours=exposure,
                  grouped_alerts=dict(counts), alerts_per_capture_hour=sum(counts.values())/exposure,
                  config_sha256=rows[0]["config_sha256"],
                  scope="Device setup traffic. Hospital outbound policy is inapplicable. Related device sessions repeat.")
    (out/"summary.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    p.add_argument("--manifest", type=Path, default=Path("runs/sentinel-full-20261117/manifest.json"))
    p.add_argument("--freeze", type=Path, default=Path("runs/module5-independent/core-freeze.json"))
    p.add_argument("--tshark", default=r"C:\Program Files\Wireshark\tshark.exe")
    a=p.parse_args()
    evaluate(a.manifest,a.freeze,a.tshark,a.out)

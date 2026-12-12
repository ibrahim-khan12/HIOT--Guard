"""One connected pump policy test using the deployed Module 2 sensor and Modules 3–5."""
import argparse
import getpass
import json
import os
from pathlib import Path
import time
from urllib.parse import urlparse

from module2.discovery import snapshot
from module2.pipeline import Pipeline
from module2.sensor import Sensor
from module2.store import Store as Monitoring
from module3.input import stage
from module3.store import Store as Inventory
from module3.classification import LiveClassification, handoff, inventory_version
from live_demo import demo


def context_reader(sensor, folder, tshark, source, *, model_root=None):
    versions = sensor.inspect(sensor.image())
    model_root = model_root or Path(__file__).resolve().parents[1] / 'runs/module4-final-20261126/fitted'
    root = folder / "module2"
    def enrich(pcap, events, digest):
        monitoring = Monitoring(root / "monitoring.sqlite3")
        record = Pipeline(monitoring, root, sensor).import_file(pcap, source, folder.name,
                                                                logical_id="connected-snapshot")
        if record["sha256"] != digest:
            raise RuntimeError("Module 2 digest mismatch")
        inventory = Inventory(folder / "inventory.sqlite3")
        with stage(snapshot(monitoring, folder.name), scope=folder.name) as (db, header):
            inventory.apply(db, header)
        assessment = LiveClassification(inventory, folder.name, root, tshark, window=120,
                                        model_root=model_root)
        assessment.once()
        endpoints = {ip for event in events for ip in [*event["source"].split(", "), event["target"]]}
        result = {}
        for asset in inventory.assets(scope=folder.name, limit=500)["records"]:
            if asset["ip"] in endpoints:
                asset["classification"] = assessment.for_asset(inventory, asset)
                with inventory.connect() as db:
                    value = handoff(asset, inventory_version(db, asset["source_id"], asset["scope"]))
                result[asset["ip"]] = value
        with monitoring.connect() as db:
            flows = [json.loads(row[0]) for row in db.execute(
                "SELECT data FROM canonical WHERE scope=?", (folder.name,))]
        if source == "pump":
            if not any(f["source_ip"] == "10.77.20.20" and f["destination_ip"] == "10.77.30.30" for f in flows):
                raise RuntimeError("Missing Module 2 pump-to-PACS flow")
            if result.keys() != endpoints or any(v["assessment_state"] != "current" for v in result.values()):
                raise RuntimeError("Missing current pump or PACS assessment")
        if any(v["assessment_state"] == "current" and v.get("capture_sha256") != digest
               for v in result.values()):
            raise RuntimeError("Module 4 assessment belongs to another capture")
        trace = dict(sensor=versions, flows=flows, capture_id=record["capture_id"],
                     capture_sha256=digest, endpoints=result)
        (folder / (digest + ".trace.json")).write_text(json.dumps(trace, indent=2))
        return result
    return enrich


def integration(manifest, folder, tshark, port, sensor_state, config_path=None):
    sensor = Sensor(urlparse(manifest["server"]).hostname, sensor_state, persistent=True)
    try:
        demo(manifest, folder, tshark, port, enrich=context_reader(sensor, folder, tshark, "pump"), config_path=config_path)
    finally:
        sensor.close()


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest",type=Path,default=Path("runs/gns3-hospital-v2-manifest.json"))
    p.add_argument("--sensor-state",type=Path,default=Path("runs/module2"))
    p.add_argument("--folder",type=Path)
    p.add_argument("--port",type=int,default=8791)
    p.add_argument("--prompt",action="store_true",help="Read the SSH password without echoing or saving it")
    p.add_argument("--tshark",default=r"C:\Program Files\Wireshark\tshark.exe")
    p.add_argument("--config",type=Path,help="Detector profile, e.g. results/udp-guard-profile.json")
    a=p.parse_args()
    if a.prompt:os.environ["GNS3_SSH_PASSWORD"]=getpass.getpass("Module 2 sensor SSH password: ")
    path=a.folder or Path("runs")/time.strftime("module5-connected-%Y%m%d-%H%M%S")
    integration(json.loads(a.manifest.read_text()),path,a.tshark,a.port,a.sensor_state,a.config)
    print("Capture-matched five-module proof:",path/"demo.json")

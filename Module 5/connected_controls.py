"""Run bounded service, telemetry and handover controls through Modules 1–5."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import sys
import threading
import time
import urllib.request
from urllib.parse import urlparse
from uuid import uuid4

from connected_demo import context_reader
from evaluate_core import load
from gns3 import GNS3
from live_capture import open_store, poll
from module2.live import Spool
from module2.sensor import Sensor
from module2.store import Store
from replay import LABELS


ROLES = {"primary": "192.0.2.10", "secondary": "192.0.2.20", "receiver": "192.0.2.30"}
CONTROLS = ("normal", "recon", "udp", "multi_udp", "mqtt", "arp")
HERE = Path(__file__).resolve().parent


def prepare(lab, sensor, project, folder):
    base = "/projects/" + project
    switch = lab.api(base + "/nodes", dict(compute_id="local", name="switch", node_type="ethernet_switch"))
    fixture = sensor.root + "/telemetry-" + uuid4().hex + ".py"
    sensor.sftp.put(str(HERE / "pilot" / "telemetry_fixture.py"), fixture)
    containers = {}
    links = {}
    for index, (role, ip) in enumerate(ROLES.items()):
        node = lab.api(base + "/nodes", dict(compute_id="local", name=role, node_type="docker", console_type="none",
                      properties=dict(image="iomt-hospital:2", adapters=1, start_command="sleep 7200")))
        link = lab.api(base + "/links", dict(nodes=[
            dict(node_id=switch["node_id"], adapter_number=0, port_number=index),
            dict(node_id=node["node_id"], adapter_number=0, port_number=0)]))
        links[role] = link["link_id"]
        lab.api(base + "/nodes/" + node["node_id"] + "/start", {})
        name = shlex.quote("GNS3." + role + "." + project)
        containers[role] = name
        sensor.run("docker cp " + shlex.quote(fixture) + " " + name + ":/tmp/telemetry.py")
        sensor.run(f"docker exec {name} ip address add {ip}/24 dev eth0")
        sensor.run(f"docker exec {name} ip link set eth0 up")
    sensor.sftp.remove(fixture)
    sensor.run("docker exec -d " + containers["receiver"] + " python /tmp/telemetry.py serve")
    lab.manifest = dict(project_id=project, links=links)
    (folder / "topology.json").write_text(json.dumps(lab.manifest, indent=2))
    return containers


def check_control(kind, lab, sensor, containers, folder, port, tshark):
    folder.mkdir()
    evidence = folder / "evidence"
    evidence.mkdir()
    database = folder / "alerts.sqlite"
    open_store(database).close()
    spool = Spool(folder / "spool", "receiver", folder.name, Store(folder / "spool.sqlite"),
                  limit=8*1024**2, window=600)
    config = load(HERE / "development.json")
    enrich = context_reader(sensor, folder, tshark, "receiver")
    link = "/projects/{project_id}/links/".format(**lab.manifest) + lab.manifest["links"]["receiver"]
    url = f"http://127.0.0.1:{port}"

    def get(path):
        with urllib.request.urlopen(url + path, timeout=5) as response:
            return response.read()

    def action(role, operation):
        return json.loads(sensor.run(f"docker exec {containers[role]} python /tmp/telemetry.py {operation}"))

    with ExitStack() as cleanup:
        dashboard = subprocess.Popen([sys.executable, str(HERE / "dashboard.py"), "--serve", "--follow",
                        "--port", str(port), "--database", str(database), "--evidence", str(evidence)],
                        stdout=subprocess.DEVNULL, stderr=cleanup.enter_context((folder / "dashboard.log").open("wb")))
        def close_dashboard():
            dashboard.terminate()
            dashboard.wait(timeout=10)
        cleanup.callback(close_dashboard)
        for _ in range(50):
            if dashboard.poll() is not None:
                raise RuntimeError("Dashboard failed to start")
            try:
                if json.loads(get("/api/alerts")) == []:
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("Expected a fresh dashboard")
        lab.api(link + "/start_capture", dict(capture_file_name=folder.name+".pcap", data_link_type="DLT_EN10MB"))
        cleanup.callback(lab.api, link + "/stop_capture", {})
        stream = lab.stream("receiver")
        stop = threading.Event()
        errors = []
        def reader():
            try:
                while not stop.is_set():
                    chunk = stream.read1(65536)
                    if not chunk:
                        break
                    spool.feed(chunk)
            except Exception as error:
                if not stop.is_set():
                    errors.append(repr(error))
        def observe():
            db = open_store(database)
            try:
                while not stop.is_set():
                    for path in spool.root.glob("segment-*.pcap"):
                        poll(db, path, evidence, config, "controls", tshark, folder.name, enrich=enrich)
                    stop.wait(.2)
            except Exception as error:
                errors.append(repr(error))
            finally:
                db.close()
        workers = [threading.Thread(target=fn) for fn in (reader, observe)]
        for worker in workers:
            worker.start()
        def stop_workers():
            stop.set()
            stream.close()
            for worker in workers:
                worker.join()
        cleanup.callback(stop_workers)
        if kind == "arp":
            for role in ("primary", "receiver"):
                sensor.run(f"docker exec {containers[role]} ip neigh flush dev eth0")
        action("primary", "warmup")
        time.sleep(1.2)
        onset = time.monotonic()
        receipts = []
        expected_src = ROLES["primary"]
        expected_dst = ROLES["receiver"]
        if kind == "arp":
            # Move the original address only after the previous owner releases it.
            sensor.run(f"docker exec {containers['primary']} ip addr del {expected_src}/24 dev eth0")
            sensor.run(f"docker exec {containers['secondary']} ip addr del {ROLES['secondary']}/24 dev eth0")
            sensor.run(f"docker exec {containers['secondary']} ip addr add {expected_src}/24 dev eth0")
            sensor.run(f"docker exec {containers['receiver']} ip neigh flush dev eth0")
            receipts.append(action("secondary", "warmup"))
            expected_dst = expected_src
        elif kind == "multi_udp":
            with ThreadPoolExecutor(2) as pool:
                receipts.extend(pool.map(lambda role: action(role, "telemetry"), ("primary", "secondary")))
            expected_src += ", " + ROLES["secondary"]
        else:
            receipts.append(action("primary", "telemetry" if kind == "udp" else kind))
        (folder / "receipts.json").write_text(json.dumps(receipts, indent=2))
        time.sleep(1.1)
        role = "secondary" if kind == "arp" else "primary"
        action(role, "warmup")
        outcome = dict(kind=kind, receipts=receipts, severity=None)
        for _ in range(450):
            if errors:
                raise RuntimeError(str(errors))
            alerts = json.loads(get("/api/alerts"))
            recordings = json.loads(get("/api/recordings"))
            if kind == "normal":
                # The processed snapshot must cover the final receipt in capture time.
                if any(float(r["capture"]["last_epoch"]) >= receipts[-1]["end"] for r in recordings.values()):
                    if alerts:
                        raise ValueError("Alerts during the normal control")
                    outcome["reviewed_benign_seconds"] = receipts[0]["end"] - receipts[0]["start"]
                    break
            else:
                matches = [a for a in alerts if (a["label"], a["source"], a["target"]) ==
                           (LABELS[kind], expected_src, expected_dst)]
                if matches:
                    alert = matches[0]
                    event = json.loads(get("/api/alerts/" + str(alert["id"])))[0]
                    digest = event["capture_sha256"]
                    if hashlib.sha256(get("/evidence/" + digest + ".pcap")).hexdigest() != digest:
                        raise ValueError("Dashboard evidence digest mismatch")
                    trace = load(folder / (digest + ".trace.json"))
                    peers = set(expected_src.split(", ") + [expected_dst])
                    for ip in peers:
                        value = event["device_context"][ip]["classification"]
                        if value != trace["endpoints"][ip] or value.get("capture_sha256") != digest or value["assessment_state"] != "current":
                            raise ValueError("Missing capture-matched device assessment for " + ip)
                    flow_peers = {ip for f in trace["flows"] for ip in (f["source_ip"], f["destination_ip"])}
                    if not peers <= flow_peers or not event["frames"]:
                        raise ValueError("Missing capture-matched flow or packet evidence")
                    outcome.update(alert=alert, evidence=digest, frames=event["frames"], severity=alert["severity"],
                                   observed_by_seconds=round(time.monotonic()-onset, 3),
                                   other_alerts=[a for a in alerts if a["id"] != alert["id"]])
                    break
            time.sleep(.2)
        else:
            raise TimeoutError("Expected observation missing: " + kind)
        (folder / "result.json").write_text(json.dumps(outcome, indent=2))
        print(kind, "verified", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--only", nargs="+", choices=CONTROLS, default=CONTROLS)
    parser.add_argument("--port", type=int, default=8796)
    parser.add_argument("--server", default="http://192.168.209.142")
    parser.add_argument("--sensor-state", type=Path, default=Path("runs/module2"))
    parser.add_argument("--tshark", default=r"C:\Program Files\Wireshark\tshark.exe")
    args = parser.parse_args()
    args.folder.mkdir(parents=True, exist_ok=False)
    lab = GNS3(args.server, args.folder)
    with ExitStack() as cleanup:
        sensor = Sensor(urlparse(args.server).hostname, args.sensor_state, persistent=True)
        cleanup.callback(sensor.close)
        project = lab.api("/projects", dict(name="Module 5 controls " + uuid4().hex[:10]))["project_id"]
        cleanup.callback(lab.api, "/projects/" + project + "/close", {})
        containers = prepare(lab, sensor, project, args.folder)
        for kind in CONTROLS:
            if kind in args.only:
                check_control(kind, lab, sensor, containers, args.folder / kind, args.port, args.tshark)


if __name__ == "__main__":
    main()

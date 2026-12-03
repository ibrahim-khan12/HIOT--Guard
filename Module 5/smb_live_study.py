"""Observe the Module 1 capture while the compact SMB workload is running."""
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.request
from urllib.parse import urlparse

from connected_demo import context_reader
from evaluate_core import load
from live_capture import open_store, poll
from module2.live import Spool
from module2.sensor import Sensor
from module2.store import Store


@contextmanager
def observe(lab, folder, port):
    here = Path(__file__).resolve().parent
    tshark = r"C:\Program Files\Wireshark\tshark.exe"
    evidence = folder / "evidence"
    evidence.mkdir()
    db_path = folder / "alerts.sqlite"
    open_store(db_path).close()
    model = load(here / "results" / "smb-training.json")["model"]
    smb = dict(server="10.89.0.2", model=model, inspect_signed=True)
    spool = Spool(folder / "spool", "smb", folder.name, Store(folder/"spool.sqlite"),
                  limit=30*1024**2, window=600)
    record = dict(observations=[], errors=[])
    stop = threading.Event()
    def fetch(path):
        with urllib.request.urlopen(f"http://127.0.0.1:{port}" + path, timeout=15) as reply:
            return reply.read()
    with ExitStack() as stack:
        sensor = Sensor(urlparse(lab.url).hostname, Path("runs/module2"), persistent=True)
        stack.callback(sensor.close)
        enrich = context_reader(sensor, folder, tshark, "smb")
        log = stack.enter_context((folder/"dashboard.log").open("wb"))
        dashboard = subprocess.Popen([sys.executable, str(here/"dashboard.py"), "--serve", "--follow",
                       "--port", str(port), "--database", str(db_path), "--evidence", str(evidence)],
                       stdout=log, stderr=log)
        def finish_dashboard():
            dashboard.terminate()
            dashboard.wait()
        stack.callback(finish_dashboard)
        for _ in range(50):
            if dashboard.poll() is not None:
                raise RuntimeError("Dashboard startup failed")
            try:
                if json.loads(fetch("/api/alerts")) == []:
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("Expected a fresh dashboard")
        stream = lab.stream("capture")
        def read():
            try:
                while not stop.is_set():
                    chunk = stream.read1(65536)
                    if not chunk:
                        break
                    spool.feed(chunk)
            except Exception as exc:
                if not stop.is_set():
                    record["errors"].append(repr(exc))
        def watch():
            db = open_store(db_path)
            seen = set()
            try:
                while True:
                    final_snapshot = stop.is_set()
                    for path in spool.root.glob("segment-*.pcap"):
                        poll(db, path, evidence, load(here/"development.json"), "clinical-smb", tshark,
                             folder.name, smb=smb, enrich=enrich)
                    for alert in json.loads(fetch("/api/alerts")):
                        for event in json.loads(fetch("/api/alerts/"+str(alert["id"]))):
                            observed = time.time()
                            key = event["capture_sha256"], event["time"]
                            if key in seen:
                                continue
                            digest = event["capture_sha256"]
                            if hashlib.sha256(fetch("/evidence/"+digest+".pcap")).hexdigest() != digest:
                                raise ValueError("Dashboard evidence download mismatch")
                            record["observations"].append(dict(observed=observed, alert=alert, event=event))
                            seen.add(key)
                    if final_snapshot:
                        break
                    stop.wait(3)
            except Exception as exc:
                record["errors"].append(repr(exc))
            finally:
                db.close()
        workers = [threading.Thread(target=fn) for fn in (read, watch)]
        for worker in workers:
            worker.start()
        try:
            yield
        finally:
            record["workload_finished_host"] = time.time()
            stop.set()
            stream.close()
            for worker in workers:
                worker.join()
            (folder/"live-observations.json").write_text(json.dumps(record, indent=2))

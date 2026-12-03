"""Limited management endpoint for an isolated disposable SMB pilot node."""
import json
import os
import subprocess
import threading
import time
import random
import shutil
import tempfile
import uuid
import pty
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROLE = os.environ["SMB_PILOT_ROLE"]
TOKEN = os.environ["SMB_PILOT_TOKEN"]
NAT = os.environ["SMB_PILOT_NAT"]
CLINICAL = os.environ.get("SMB_PILOT_CLINICAL") == "1"
PROFILE = os.environ.get("SMB_PILOT_PROFILE", "original")
PROFILES = {
    "compact": ((1024,2048,4096), (.38,.55)),
    "medium": ((4096,8192,16384), (.14,.28)),
    "demanding": ((16384,32768,65536), (.12,.22)),
}
clinical_agents = []
STATE = {"ready": False, "error": None, "role": ROLE, "busy": False, "scenarios": []}


def command(args, input_data=None, timeout=240):
    result = subprocess.run(args, input=input_data, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stderr[-300:]}")
    return result.stdout


def setup():
    try:
        address = "10.89.0.2/24" if ROLE == "server" else "10.89.0.3/24"
        command(["ip", "addr", "replace", address, "dev", "eth0"])
        command(["ip", "link", "set", "eth0", "up"])
        binary = "smbd" if ROLE == "server" else "smbclient"
        if not shutil.which(binary):
            from ipaddress import IPv4Address
            gateway = str(IPv4Address(NAT))
            setup_address = gateway.rsplit(".", 1)[0] + (".21/24" if ROLE == "server" else ".22/24")
            command(["ip", "addr", "replace", setup_address, "dev", "eth1"])
            command(["ip", "link", "set", "eth1", "up"])
            command(["ip", "route", "replace", "default", "via", gateway])
            Path("/etc/resolv.conf").write_text("nameserver " + gateway + "\n")
        STATE["diagnostics"] = {
            "route": command(["ip", "route"]),
            "dns": Path("/etc/resolv.conf").read_text(),
            "smbd": shutil.which("smbd"),
            "smbclient": shutil.which("smbclient")}
        if ROLE == "server":
            if not shutil.which("smbd"):
                command(["apt-get", "-o", "Acquire::ForceIPv4=true", "-o",
                         "Acquire::http::Timeout=40", "-o", "Acquire::Retries=2", "update"], timeout=420)
                command(["apt-get", "-o", "Acquire::ForceIPv4=true", "-o", "Acquire::Retries=2", "install", "-y", "--no-install-recommends", "samba"], timeout=600)
            root = Path("/tmp/hiot-smb-share")
            root.mkdir(exist_ok=True)
            command(["chmod", "0777", str(root)])
            if subprocess.run(["id", "-u", "pilot"], capture_output=True).returncode:
                command(["useradd", "-M", "-s", "/usr/sbin/nologin", "pilot"])
            command(["smbpasswd", "-s", "-a", "pilot"], input_data="pilotpass\npilotpass\n")
            Path("/tmp/hiot-smb.conf").write_text(
                "[global]\nserver role = standalone server\ninterfaces = 10.89.0.2/24\n"
                "bind interfaces only = yes\nmap to guest = never\n"
                "[pilot]\npath = /tmp/hiot-smb-share\nread only = no\n"
                "valid users = pilot\nforce user = root\nsmb encrypt = if_required\n")
            command(["testparm", "-s", "/tmp/hiot-smb.conf"])
            subprocess.Popen(["smbd", "--foreground", "--no-process-group", "-s",
                              "/tmp/hiot-smb.conf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            if not shutil.which("smbclient"):
                command(["apt-get", "-o", "Acquire::ForceIPv4=true", "-o",
                         "Acquire::http::Timeout=40", "-o", "Acquire::Retries=2", "update"], timeout=420)
                command(["apt-get", "-o", "Acquire::ForceIPv4=true", "-o", "Acquire::Retries=2", "install", "-y", "--no-install-recommends", "smbclient"], timeout=600)
        if CLINICAL:
            from agent import Agent
            roles = ("ehr", "pacs") if ROLE == "server" else ("pump", "modality")
            for role in roles:
                actor = Agent(role, "gns3")
                command(["ip", "addr", "add", actor.ip + "/16", "dev", "eth0"])
                if ROLE == "server":
                    actor.start_services()
                clinical_agents.append(actor)
        STATE["ready"] = True
    except Exception as error:
        STATE["error"] = str(error)


def workload(seed, transport):
    """Run bounded SMB client operations against disposable files."""
    stop = threading.Event()
    clinical_thread = None
    try:
        root = Path(tempfile.mkdtemp(prefix="smb-pilot-"))
        folder = "hiot-pilot-" + uuid.uuid4().hex
        rng = random.Random(seed)
        profile = PROFILES.get(PROFILE)
        sizes = profile[0] if profile else ((1024,2048,4096) if CLINICAL else (4096,16384,65536,131072))
        bounds = profile[1] if profile else ((.38,.55) if CLINICAL else (.09,.24))
        pace = rng.uniform(*bounds)
        STATE.update(seed=seed, transport=transport, pacing_seconds=pace, file_profile=PROFILE)
        paths = []
        for index in range(8):
            path = root / f"dummy-{index:02d}.bin"
            path.write_bytes(rng.randbytes(rng.choice(sizes)))
            paths.append(path)
        STATE["file_sizes_bytes"] = [path.stat().st_size for path in paths]
        log_path = root / "smbclient.log"
        if CLINICAL:
            STATE["clinical_receipts"] = []
            def clinical_traffic():
                while not stop.is_set():
                    for actor in clinical_agents:
                        STATE["clinical_receipts"].append(actor.normal_once())
                    stop.wait(7)
            clinical_thread = threading.Thread(target=clinical_traffic, daemon=True)
            clinical_thread.start()
        with log_path.open("w") as log:
            master, slave = pty.openpty()
            client = subprocess.Popen(
                ["smbclient", "//10.89.0.2/pilot", "-U", "pilot%pilotpass",
                 "--client-protection=" + ("encrypt" if transport == "encrypted" else "sign")],
                stdin=slave, stdout=slave, stderr=slave, close_fds=True)
            os.close(slave)
            def read_output():
                while True:
                    try:
                        data = os.read(master, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    log.write(data.decode(errors="replace"))
                    log.flush()
            reader = threading.Thread(target=read_output, daemon=True)
            reader.start()
            serial = 0

            def smb(script):
                nonlocal serial
                serial += 1
                marker = root / f"ack-{serial}"
                os.write(master, (script + "\n!touch " + str(marker) + "\n").encode())
                deadline = time.monotonic() + 20
                while not marker.exists():
                    if client.poll() is not None:
                        raise RuntimeError("Persistent SMB client exited: " + log_path.read_text()[-500:])
                    if time.monotonic() > deadline:
                        raise TimeoutError("Persistent SMB command timed out: " + script + ": " + log_path.read_text()[-500:])
                    time.sleep(0.02)
                marker.unlink()

            try:
                smb("mkdir " + folder)
                smb("mkdir " + folder + "/copies")
                smb("mkdir " + folder + "/backups")
                for path in paths:
                    smb(f"put {path} {folder}/{path.name}")
                scenarios = ["document_access", "bulk_copy", "backup", "batch_rename", "mass_modify"]
                rng.shuffle(scenarios)
                for name in scenarios:
                    entry = {"name": name, "start_epoch": time.time(), "operations": 0}
                    STATE["scenarios"].append(entry)
                    until = time.monotonic() + 60
                    while time.monotonic() < until:
                        path = paths[entry["operations"] % len(paths)]
                        remote = folder + "/" + path.name
                        if name == "document_access":
                            smb(f"get {remote} {root / 'readback.bin'}")
                        elif name in ("bulk_copy", "backup"):
                            target = "copies" if name == "bulk_copy" else "backups"
                            smb(f"get {remote} {root / 'readback.bin'}")
                            smb(f"put {root / 'readback.bin'} {folder}/{target}/{path.name}")
                        elif name == "batch_rename":
                            smb(f"rename {remote} {remote}.renamed")
                            smb(f"rename {remote}.renamed {remote}")
                        else:
                            smb(f"get {remote} {root / 'readback.bin'}")
                            data = (root / "readback.bin").read_bytes()
                            path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
                            smb(f"put {path} {remote}")
                        entry["operations"] += 1
                        time.sleep(rng.uniform(0.5, 1.5) * pace)
                    entry["end_epoch"] = time.time()
                smb("ls " + folder)
            finally:
                if client.poll() is None:
                    os.write(master, b"quit\n")
                    client.wait(timeout=10)
                os.close(master)
                reader.join(timeout=2)
        log_text = log_path.read_text()
        if "NT_STATUS" in log_text or "failed" in log_text.lower():
            raise RuntimeError("SMB operation error: " + log_text[-500:])
        STATE["result"] = "complete"
    except Exception as error:
        STATE["error"] = str(error)
        STATE["result"] = "failed"
    finally:
        stop.set()
        if clinical_thread:
            clinical_thread.join()
        STATE["busy"] = False


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer " + TOKEN or self.path != "/state":
            self.send_error(404)
            return
        data = json.dumps({**STATE, "observed_vm_epoch": time.time()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.headers.get("Authorization") != "Bearer " + TOKEN or self.path != "/run" or ROLE != "client":
            self.send_error(404)
            return
        try:
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 256:
                raise ValueError()
            params = json.loads(self.rfile.read(size))
            seed = params.get("seed", 42)
            transport = params.get("transport", "encrypted")
            if transport not in ("encrypted", "signed"):
                raise ValueError()
            if type(seed) is not int or not 0 <= seed <= 2147483647:
                raise ValueError()
        except (TypeError, ValueError, AttributeError):
            self.send_error(400)
            return
        if not STATE["ready"] or STATE["busy"]:
            self.send_error(409)
            return
        STATE.update(busy=True, scenarios=[], error=None, result=None)
        threading.Thread(target=workload, args=(seed,transport), daemon=True).start()
        self.send_response(202)
        self.end_headers()

    def log_message(self, *_):
        pass


threading.Thread(target=setup, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()




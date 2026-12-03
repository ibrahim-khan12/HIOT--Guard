"""Provision an isolated GNS3 SMB pilot; never alters the hospital project."""
import argparse
import base64
import json
import secrets
import time
import urllib.request
import hashlib
import http.client
from contextlib import ExitStack
from pathlib import Path

from gns3 import GNS3, request_json

IMAGE = "iomt-hospital:2"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("setup", "status", "capture", "recover"))
    parser.add_argument("--server", default="http://192.168.209.142")
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--run-name", default="first-encrypted-run",
                        help="New output directory name for a capture")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--preinstalled", action="store_true", help="Use hiot-smb-pilot:1 built from Dockerfile.smb")
    parser.add_argument("--clinical", action="store_true", help="Set up compact SMB sessions alongside ordinary Module 1 HL7 and DICOM")
    parser.add_argument("--file-profile", choices=("original","compact","medium","demanding"), default="original")
    parser.add_argument("--live", action="store_true", help="Observe the compact clinical run through Modules 2–5 and HTTP")
    parser.add_argument("--dashboard-port", type=int, default=8798)
    parser.add_argument("--transport", choices=("encrypted","signed"), default="encrypted")
    args = parser.parse_args()
    if Path(args.run_name).name != args.run_name or args.run_name in ("", ".", ".."):
        raise ValueError("Run name must be a single directory name")
    args.folder.mkdir(parents=True, exist_ok=True)
    manifest_path = args.folder / "gns3-smb.json"
    lab = GNS3(args.server, args.folder)
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf8"))
        if manifest["server"] != args.server:
            raise ValueError("GNS3 address differs from saved pilot")
    elif args.action == "setup":
        project = lab.api("/projects", {"name": "HIoT Module 5 isolated SMB pilot " + time.strftime("%Y%m%d-%H%M%S"),
                                        "auto_close": False})
        manifest = {"schema": "hiot.smb.gns3.v1", "server": args.server,
                    "project_id": project["project_id"], "token": secrets.token_hex(24),
                    "nodes": {}, "links": {}}
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf8")
    else:
        raise ValueError("Run setup first")

    def save():
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf8")

    def api(path, data=None):
        return lab.api("/projects/" + manifest["project_id"] + path, data, timeout=60)

    if api("").get("status") != "opened":
        api("/open", {})

    if args.action == "setup":
        nat = "" if args.preinstalled else next(i["ip_address"] for i in lab.api("/compute/network/interfaces") if i["id"] == "virbr0")
        source = Path(__file__).with_name("gns3_smb_worker.py").read_bytes()
        encoded = base64.b64encode(source).decode()
        for role in ("server", "client"):
            properties = {"image": "hiot-smb-pilot:1" if args.preinstalled else IMAGE, "adapters": 2, "console_http_port": 8080,
                          "start_command": f"python -u -c \"import base64;exec(base64.b64decode('{encoded}'))\"",
                          "environment": f"SMB_PILOT_ROLE={role}\nSMB_PILOT_TOKEN={manifest['token']}\nSMB_PILOT_NAT={nat}\nSMB_PILOT_CLINICAL={int(args.clinical)}\nSMB_PILOT_PROFILE={args.file_profile}"}
            if role not in manifest["nodes"]:
                node = api("/nodes", {"compute_id": "local", "name": "smb-" + role,
                          "node_type": "docker", "console_type": "http",
                          "properties": properties})
                manifest["nodes"][role] = node["node_id"]
                save()
            else:
                api("/nodes/" + manifest["nodes"][role] + "/stop", {})
                request = urllib.request.Request(
                    args.server + f"/v2/projects/{manifest['project_id']}/nodes/{manifest['nodes'][role]}",
                    data=json.dumps({"properties": properties}).encode(), method="PUT",
                    headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(request, timeout=30):
                    pass
        if "setup_switch" not in manifest["nodes"]:
            manifest["nodes"]["setup_switch"] = api("/nodes", {"compute_id": "local",
                "name": "smb-setup-switch", "node_type": "ethernet_switch"})["node_id"]
            save()
        if "nat" not in manifest["nodes"]:
            manifest["nodes"]["nat"] = api("/nodes", {"compute_id": "local",
                "name": "smb-setup-nat", "node_type": "nat"})["node_id"]
            save()
        links = {"capture": [("client", 0, 0), ("server", 0, 0)],
                 "client_setup": [("client", 1, 0), ("setup_switch", 0, 0)],
                 "server_setup": [("server", 1, 0), ("setup_switch", 0, 1)],
                 "nat_setup": [("nat", 0, 0), ("setup_switch", 0, 2)]}
        for name, ends in links.items():
            if name not in manifest["links"]:
                link = api("/links", {"nodes": [{"node_id": manifest["nodes"][role],
                    "adapter_number": adapter, "port_number": port} for role, adapter, port in ends]})
                manifest["links"][name] = link["link_id"]
                save()
        for role in ("server", "client"):
            api("/nodes/" + manifest["nodes"][role] + "/start", {})
        print("Isolated pilot project started. Use status to monitor package setup.")
    elif args.action == "status":
        for role in ("server", "client"):
            node = api("/nodes/" + manifest["nodes"][role])
            host = args.server.split("://", 1)[1].split(":")[0]
            result = request_json(f"http://{host}:{node['console']}/state",
                                  headers={"Authorization": "Bearer " + manifest["token"]}, timeout=10)
            print(json.dumps({"role": role, **result}, indent=2))
    elif args.action == "capture":
        output = args.folder / args.run_name
        host = args.server.split("://", 1)[1].split(":")[0]
        nodes = {role: api("/nodes/" + manifest["nodes"][role]) for role in ("server", "client")}
        urls = {role: f"http://{host}:{node['console']}" for role, node in nodes.items()}
        headers = {"Authorization": "Bearer " + manifest["token"]}
        states = {role: request_json(url + "/state", headers=headers)
                  for role, url in urls.items()}
        if any(not state["ready"] or state["error"] or state["busy"] for state in states.values()):
            raise RuntimeError("Both SMB nodes must be ready")
        output.mkdir(exist_ok=False)
        filename = args.run_name + ".pcap"
        link = "/links/" + manifest["links"]["capture"]
        api(link + "/start_capture", {"capture_file_name": filename, "data_link_type": "DLT_EN10MB"})
        monitor = ExitStack()
        timeline = []
        try:
            if args.live:
                from smb_live_study import observe
                lab.manifest = manifest
                monitor.enter_context(observe(lab, output, args.dashboard_port))
            request_json(urls["client"] + "/run", {"seed": args.seed, "transport": args.transport}, headers=headers)
            deadline = time.monotonic() + 360
            while True:
                try:
                    requested = time.time()
                    state = request_json(urls["client"] + "/state", headers=headers)
                except (OSError, http.client.HTTPException):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(2)
                    continue
                timeline.append(dict(requested=requested, observed=time.time(),
                                     vm=state.get("observed_vm_epoch"),
                                     phases=[s["name"] for s in state["scenarios"]]))
                if not state["busy"]:
                    break
                if time.monotonic() > deadline:
                    raise TimeoutError("SMB workload exceeded six minutes")
                time.sleep(3)
        finally:
            try:
                monitor.close()
            finally:
                (output / "timeline.json").write_text(json.dumps(timeline))
                api(link + "/stop_capture", {})
        (output / "ground-truth.json").write_text(json.dumps(state, indent=2), encoding="utf8")
        url = args.server + f"/v2/projects/{manifest['project_id']}/files/project-files/captures/" + filename
        digest = hashlib.sha256()
        total = 0
        with urllib.request.urlopen(url, timeout=60) as source, (output / "traffic.pcap").open("wb") as target:
            while chunk := source.read(1024 * 1024):
                total += len(chunk)
                if total > 1024**3:
                    raise ValueError("Pilot capture exceeds 1 GiB limit")
                target.write(chunk)
                digest.update(chunk)
        (output / "capture-manifest.json").write_text(
            json.dumps({"bytes": total, "sha256": digest.hexdigest(), "server": "10.89.0.2",
                        "port": 445, "workload_result": state.get("result"),
                        "scenarios": state["scenarios"]}, indent=2), encoding="utf8")
        print(json.dumps({"result": state.get("result"), "bytes": total, "scenarios": state["scenarios"]}))
        if state.get("result") != "complete":
            raise RuntimeError("Pilot workload failed: " + str(state.get("error")))
    else:
        output = args.folder / args.run_name
        filename = args.run_name + ".pcap"
        if not output.is_dir() or (output / "traffic.pcap").exists():
            raise ValueError("Recovery needs an existing run without a downloaded capture")
        link = api("/links/" + manifest["links"]["capture"])
        if link.get("capture_file_name") != filename or link.get("capturing"):
            raise ValueError("Recorded capture does not match a stopped run")
        client = api("/nodes/" + manifest["nodes"]["client"])
        host = args.server.split("://", 1)[1].split(":")[0]
        state = request_json(f"http://{host}:{client['console']}/state",
                             headers={"Authorization": "Bearer " + manifest["token"]})
        state = {**state, "result": "failed", "recovery_note": "Recording stopped before workload completion was verified"}
        url = args.server + f"/v2/projects/{manifest['project_id']}/files/project-files/captures/" + filename
        digest = hashlib.sha256()
        total = 0
        with urllib.request.urlopen(url, timeout=60) as source, (output / "traffic.pcap").open("xb") as target:
            while chunk := source.read(1024 * 1024):
                total += len(chunk)
                if total > 1024**3:
                    raise ValueError("Pilot capture exceeds 1 GiB limit")
                target.write(chunk)
                digest.update(chunk)
        (output / "ground-truth.json").write_text(json.dumps(state, indent=2), encoding="utf8")
        (output / "capture-manifest.json").write_text(
            json.dumps({"bytes": total, "sha256": digest.hexdigest(), "server": "10.89.0.2",
                        "port": 445, "workload_result": state.get("result"),
                        "scenarios": state["scenarios"]}, indent=2), encoding="utf8")
        print(json.dumps({"result": state.get("result"), "bytes": total}))


if __name__ == "__main__":
    main()



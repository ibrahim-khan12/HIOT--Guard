"""Fixed, sequential presentation controls for the existing isolated lab scenarios."""
import json
import os
import re

CATALOG = (
    ("workstation-recon", "Workstation reconnaissance", "Reconnaissance alert", "workstation"),
    ("pump-to-pacs", "Pump-to-PACS communication", "Communication-policy alert", "pump"),
    ("udp-single", "Single-source UDP burst", "Single-source UDP alert", "scenario_service"),
    ("udp-dual", "Two-source UDP burst", "Multi-source UDP alert", "scenario_service"),
    ("mqtt-burst", "MQTT publishing burst", "MQTT publishing alert", "scenario_service"),
    ("arp-conflict", "Conflicting ARP claims", "ARP-conflict alert", "arp_observer"),
)
IDS = {item[0] for item in CATALOG}


def atomic_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2), encoding="utf-8")
    temporary.replace(path)


def requests(folder):
    """One outstanding request; retain completed requests for retry deduplication."""
    pending = folder / "panel-request.json"
    if pending.is_file():
        yield json.loads(pending.read_text())
    for path in (folder / "scenario-requests").glob("*.json"):
        yield json.loads(path.read_text())


def enqueue(folder, name, request_id):
    if name not in IDS or not re.fullmatch(r"[a-f0-9-]{36}", request_id):
        raise ValueError("Use a listed scenario and UUID request ID")
    for previous in requests(folder):
        if previous["request_id"] == request_id:
            if previous["scenario"] != name:
                raise ValueError("Request ID belongs to another scenario")
            return False
    # Publish complete JSON atomically; the worker must never read a half-written request.
    temporary = folder / (request_id + ".request.tmp")
    try:
        with temporary.open("x", encoding="utf-8") as target:
            json.dump(dict(scenario=name, request_id=request_id), target)
        os.link(temporary, folder / "panel-request.json")
    finally:
        temporary.unlink(missing_ok=True)
    return True


def complete_request(folder, request_id):
    pending = folder / "panel-request.json"
    request = json.loads(pending.read_text())
    if request["request_id"] != request_id:
        raise ValueError("Scenario request changed during execution")
    archive = folder / "scenario-requests"
    archive.mkdir(exist_ok=True)
    pending.replace(archive / (request_id + ".json"))


def cards(folder, result, *, enabled, owned, failure=None):
    rows = []
    index_path = folder / "panel-clinical.json" if folder else None
    published = json.loads(index_path.read_text()).get("request_ids", []) if index_path and index_path.is_file() else []
    pending = next(iter(requests(folder)), None) if folder and (folder / "panel-request.json").is_file() else None
    for name, title, expected, role in CATALOG:
        latest = next((r for r in reversed(result.get("runs", [])) if r["scenario"] == name), {})
        controller = latest.get("controller", {})
        completed = latest.get("phase") == "complete" or ("phase" not in latest and bool(controller))
        scope = result.get("capture_context", {}).get("scope")
        covered = bool(controller and controller.get("capture_scope") == scope and scope
                       and controller.get("run_id") == latest.get("run_id")
                       and all(latest.get(m + "_packet_proof", {}).get("passed")
                               and latest[m + "_packet_proof"].get("run_id") == latest.get("run_id")
                               and latest[m + "_packet_proof"].get("capture_scope") == scope
                               for m in ("module1", "module2")))
        observation = next(iter(latest.get("observations", [])), {})
        event = observation.get("event", {})
        indexed = not latest.get("request_id") or latest["request_id"] in published
        verified = bool(completed and indexed and covered and latest.get("detected_live") and event.get("frames"))
        active = bool(pending and pending.get("scenario") == name)
        phase = latest.get("phase", "complete" if completed else "not-run")
        if active and latest.get("request_id") != pending["request_id"]:
            phase = "queued"
            latest, controller, event, verified, covered = {}, {}, {}, False, False
        if active and failure:
            phase = "failed"
        rows.append(dict(id=name, title=title, expected=expected, role=role, enabled=enabled,
                         progress=phase if owned or not active else "interrupted",
                         controller=controller.get("status", "Not run"),
                         coverage="Packet corroborated" if covered else "Not verified",
                         outcome="Detected" if verified else "Indexing evidence" if completed and covered and not indexed else "Completed · no matching alert observed" if completed and covered else "Not yet verified",
                         request_id=latest.get("request_id"), run_id=latest.get("run_id"),
                         recorded_scenario_id=latest.get("request_id") or name,
                         alert_id=str(observation["alert"]["id"]) if verified else None,
                         capture_sha256=event.get("capture_sha256") if verified else None,
                         endpoint=event.get("target") if verified else None,
                         error=failure if active else latest.get("error")))
    return rows

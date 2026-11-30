"""Check one isolated GNS3 clinical request through the live Modules 2–4 APIs.

Run normal generators in a separate rehearsal, pause them, then save two fresh
pump/CT probe replies. This script checks the matching time window and stores
only protocol/capture references, not clinical payload bytes.
"""

import argparse
import json
from pathlib import Path
import time
from urllib.parse import urlencode
from urllib.request import urlopen


ACTORS = {
    "pump": ("10.77.20.20", "10.77.30.40", "HL7/MLLP"),
    "modality": ("10.77.20.30", "10.77.30.30", "DICOM"),
}


def read_json(url):
    with urlopen(url, timeout=20) as response:
        return json.load(response)


def trace_actor(role, probe, module2_url, module3_url, scope, assets):
    source, destination, protocol = ACTORS[role]
    assert probe["replies"][role]["success"] is True, role
    query = urlencode({"scope": scope, "q": source, "protocol": protocol, "limit": 100})
    flows = read_json(f"{module2_url}/api/flows?{query}")["records"]
    matches = [flow for flow in flows if flow["source_ip"] == source
               and flow["destination_ip"] == destination
               and probe["started"] - 2 <= flow["start_time"] <= probe["finished"] + 2]
    assert len(matches) == 1, f"{role}: expected one captured flow in the isolated probe window, got {len(matches)}"
    flow = matches[0]
    references = [{"protocol": item["protocol"], "frame": item["frame"],
                   "capture_id": item["capture_id"], "parser_status": item["parser_status"]}
                  for item in flow["evidence"] if item["protocol"] == protocol]
    assert references and all(item["parser_status"] == "confirmed" for item in references), role

    listed = next(item for item in assets if item["ip"] == source and item["scope"] == scope)
    detail_url = f"{module3_url}/api/assets/{listed['asset_id']}"
    deadline = time.monotonic() + 30
    while True:
        asset = read_json(detail_url)
        assessment = asset["classification"]
        if assessment["state"] == "current" or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert asset["presence"] == "observed_transmitting" and asset["last_seen"] >= probe["started"], role
    return {
        "actor": role,
        "probe_success": True,
        "source": source,
        "destination": destination,
        "module2": {"flow_id": flow["flow_id"], "start_time": flow["start_time"],
                    "capture_id": flow["capture_id"], "protocol": protocol,
                    "confirmed_frames": references},
        "module3": {"asset_id": asset["asset_id"], "presence": asset["presence"],
                    "last_seen": asset["last_seen"], "flow_count": asset["flow_count"]},
        "module4": {"state": assessment["state"], "category": assessment.get("category"),
                    "reason": assessment.get("reason"), "assessment_scope": assessment.get("assessment_scope"),
                    "window_seconds": assessment.get("window_seconds"),
                    "observed_seconds": assessment.get("observed_seconds"),
                    "workflows": assessment.get("workflows", []),
                    "packet_evidence_count": len(assessment.get("evidence", []))},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probes", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--actor", choices=ACTORS, action="append",
                        help="Check one actor; omit to require both pump and modality")
    parser.add_argument("--module2", default="http://127.0.0.1:8878")
    parser.add_argument("--module3", default="http://127.0.0.1:8879")
    args = parser.parse_args()
    probe = json.loads(args.probes.read_text(encoding="utf-8"))
    monitor = read_json(args.module2 + "/api/status")
    assert monitor["live"] and monitor["collector"]["state"] == "running"
    assert monitor["collector"]["active_readers"] == monitor["collector"]["expected_readers"] == 13
    inventory = read_json(args.module3 + "/api/assets?limit=200")
    assert inventory["total"] <= len(inventory["records"]), "Inventory response was paginated"
    scope = monitor["scope"]
    selected_actors = args.actor or list(ACTORS)
    report = {
        "passed": False,
        "generated_at": time.time(),
        "source": "fresh isolated GNS3 clinical probes during live Module 2 capture",
        "scope": scope,
        "probe_started": probe["started"],
        "probe_finished": probe["finished"],
        "collector": {"state": monitor["collector"]["state"],
                      "active_readers": monitor["collector"]["active_readers"]},
        "actors": [trace_actor(role, probe, args.module2, args.module3, scope, inventory["records"])
                   for role in selected_actors],
        "limitations": ["Temporal matching is unambiguous only while normal generators are paused.",
                        "Module 4 live workflow assessment is not the 120-second final classifier study.",
                        "An unknown physical category is a valid current result; no Module 5 detector is included."],
    }
    report["passed"] = all(actor["module4"]["state"] == "current" for actor in report["actors"])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(f"Traced {len(report['actors'])} fresh probes through Modules 2–4: {args.output}")
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

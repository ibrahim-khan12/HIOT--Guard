"""Offline evidence check for one numbered, single-sender UDP trial."""
from collections import Counter
import json
import math
import ipaddress
import re
import subprocess
from pathlib import Path

from config import tshark_path
from .pcap import complete_pcap


def packet_ids(path, run, src, dst, port, start, end, expected_hash=None):
    # Decode the same bytes we hash, even if a live capture rotates.
    with Path(path).open("rb") as stream:
        data = stream.read(32 * 1024 * 1024 + 1)
    if len(data) > 32 * 1024 * 1024:
        raise ValueError("Test capture exceeds the 32 MiB verification limit")
    _, info = complete_pcap(data)
    if expected_hash and info["sha256"] != expected_hash:
        raise ValueError("The retained capture has changed since the inventory snapshot")
    display = (f"ip.src=={src} && ip.dst=={dst} && udp.dstport=={port}"
               f" && frame.time_epoch >= {start:.9f} && frame.time_epoch <= {end:.9f}")
    result = subprocess.run([tshark_path(), "-n", "-r", "-", "-Y", display, "-T", "fields",
                             "-e", "udp.payload"], input=data, capture_output=True, check=True, timeout=45)
    ids = []
    for line in result.stdout.decode("ascii").splitlines():
        payload = bytes.fromhex(line.replace(":", ""))
        match = re.fullmatch(rb"HIOT1\|([a-f0-9]{32})\|(baseline|burst)\|([0-9]{3})\.*", payload)
        if len(payload) == 128 and match and match[1].decode() == run:
            ids.append(f"{match[2].decode()}-{int(match[3]):03}")
    return ids, info["sha256"]


def log_ids(phases):
    ids = []
    for phase in ("baseline", "burst"):
        for n in phases.get(phase, []):
            if type(n) != int or not 0 <= n <= 999:
                raise ValueError("Invalid packet sequence in application receipt")
            ids.append(f"{phase}-{n:03}")
    return ids


def compare_ids(sent, received, captured):
    if not sent or len(sent) != len(set(sent)):
        raise ValueError("Expected a nonempty sender log with distinct packet IDs")
    expected, receiver, capture = set(sent), set(received), set(captured)
    return {"expected": len(sent), "received_unique": len(receiver), "captured_unique": len(expected & capture),
            "missing_ids": sorted(expected - capture), "unexpected_ids": sorted(capture - expected),
            "receiver_missing_ids": sorted(expected - receiver), "receiver_unexpected_ids": sorted(receiver - expected),
            "received_but_missing_from_capture": sorted(receiver - capture),
            "duplicate_capture_packets": len(captured) - len(capture)}


def check_stream(store, source, context, run, receiver_capture=None, sender_capture=None, archive=None):
    scope, token = run["capture_scope"], run["run_id"]
    if (not re.fullmatch("[0-9a-f]{32}", token) or run["scenario_id"] != "udp-single"
            or run["status"] != "completed" or context["scope"] != scope or context["project_id"] != run["project_id"]
            or run.get("recording_instance", context.get("recording_instance")) != context.get("recording_instance")
            or any(context["links"].get(role) != run["capture_links"][role] for role in ("burst_a", "scenario_service"))):
        raise ValueError("Expected a completed numbered UDP trial on the matching project, links and scope")
    src = str(ipaddress.IPv4Address(run["expected_sources"]["burst_a"]))
    service = run["expected_destinations"]["scenario_service"]
    dst = str(ipaddress.IPv4Address(service["ip"]))
    port, = service["ports"]
    if type(port) != int or not 1 <= port <= 65535:
        raise ValueError("Invalid UDP destination port")
    start, end = run["start_epoch"], run["active_end_epoch"]
    if not all(type(n) in (int,float) and math.isfinite(n) for n in (start,end)) or end <= start:
        raise ValueError("Invalid numbered stream window")
    with store.connect() as db:
        rows = db.execute("SELECT data FROM captures WHERE source=? AND scope=?", (source, scope))
        captures = [c for (raw,) in rows if (c := json.loads(raw)).get("observation_source") == "scenario_service"
                    and c.get("raw_retained") and c.get("first_packet_time") is not None
                    and c.get("last_packet_time") is not None and c["first_packet_time"] <= run["start_epoch"]
                    and c["last_packet_time"] >= run["active_end_epoch"]]
    if not captures:
        raise ValueError("No retained receiver-link capture covers the whole trial")
    cap = max(captures, key=lambda c: (c["last_packet_time"], c["capture_id"]))
    args = (token, src, dst, port, start, end)
    path = Path(cap["raw_capture"])
    if not path.is_file() and archive and re.fullmatch("[0-9a-f]{64}", cap["sha256"]):
        path = Path(archive) / (cap["sha256"]+".pcap")
    captured, digest = packet_ids(path, *args, expected_hash=cap["sha256"])
    result = run["agents"]["burst_a"]["result"]
    references = {}
    def receipt(ids, path, name):
        if ids is not None:
            return log_ids(ids)
        if not path:
            raise ValueError(f"This historical trial needs the original {name}-link capture")
        values, references[name] = packet_ids(path, *args)
        return values
    sent = receipt(result.get("sent_ids"), sender_capture, "sender")
    received = receipt(run.get("received_ids", {}).get(src), receiver_capture, "receiver")
    report = compare_ids(sent, received, captured)
    for name, ids, counts in (("sender", sent, result["sent"]), ("receiver", received, run["receiver"][src])):
        observed = Counter(i.split("-")[0] for i in ids)
        # Disagreement is evidence. Preserve it even when the capture has gaps.
        report[name+"_counts"] = counts
        report[name+"_counts_agree"] = all(observed[p] == counts[p] for p in ("baseline", "burst"))
    report.update(source_id=source, scope=scope, project_id=context["project_id"], run_id=token,
                  link_id=run["capture_links"]["scenario_service"], start=run["start_epoch"],
                  end=run["active_end_epoch"], capture_id=cap["capture_id"], capture_sha256=digest,
                  sender_ip=src, receiver_ip=dst, port=port, reference_capture_hashes=references)
    return report

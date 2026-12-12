"""Normalize Zeek records and packet-backed DICOM/HL7 evidence."""
from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from collections import defaultdict
from bisect import bisect_left, bisect_right

from . import SCHEMA_VERSION
from .sensor import FIELDS
from .pcap import packet_fingerprints

MEASUREMENT_KINDS = {
    b"LAB_RATE": "flow_rate",
    b"HEART_RATE": "heart_rate",
    b"ECG_HEART_RATE": "heart_rate",
    b"GLUCOSE": "glucose",
    b"RESPIRATORY_RATE": "respiratory_rate",
    b"BLOOD_FLOW": "blood_flow",
}
DICOM_UID = re.compile(r"(?:^|\()([0-9]+(?:\.[0-9]+)+)\)?$")


def dicom_request_contexts(path):
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as source:
        contexts = {}
        for frame, pdu_types, values in csv.reader(source, delimiter="\t", quotechar='"'):
            # A frame containing different PDU types cannot safely attribute a context.
            if set(pdu_types.split("|")) != {"0x01"}:
                continue
            uids = {match[1] for value in values.split("|")
                    if (match := DICOM_UID.search(value.strip())) and len(match[1]) <= 64}
            if uids:
                contexts[int(frame)] = sorted(uids)
    return contexts


def identity(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def packet_rows(path):
    issues, rows = [], []
    with Path(path).open(encoding="utf-8") as source:
        for number, values in enumerate(csv.reader(source, delimiter="\t", quotechar='"'), 1):
            if len(values) == len(FIELDS)-2:
                values += ["", ""]  # Historical TSVs predate optional Ethernet fields.
            if len(values) != len(FIELDS):
                issues.append({"kind": "malformed_packet_row", "line": number})
                continue
            row = dict(zip(FIELDS, values))
            try:
                src, dst = row["ip.src"] or row["ipv6.src"], row["ip.dst"] or row["ipv6.dst"]
                if not src or not dst:
                    continue
                ipaddress.ip_address(src)
                ipaddress.ip_address(dst)
                row.update(source_ip=src, destination_ip=dst, timestamp=float(row["frame.time_epoch"]),
                           frame=int(row["frame.number"]),
                           source_port=int(row["tcp.srcport"] or row["udp.srcport"] or 0),
                           destination_port=int(row["tcp.dstport"] or row["udp.dstport"] or 0))
                if int(row["frame.cap_len"]) < int(row["frame.len"]):
                    issues.append({"kind": "truncated_packet", "frame": row["frame"]})
                rows.append(row)
            except (ValueError, KeyError):
                issues.append({"kind": "invalid_packet_fields", "line": number})
    return rows, issues


def endpoints(row):
    return (row["source_ip"], row["source_port"], row["destination_ip"], row["destination_port"])


def reassemble(segments, limit=1024 * 1024):
    """Rebuild a single TCP direction; never join bytes across a gap."""
    if not segments:
        return [], []
    anchor = segments[0][0]
    ordered = sorted((((seq - anchor + 2**31) % 2**32 - 2**31, data, frame)
                      for seq, data, frame in segments), key=lambda x: (x[0], x[2]))
    if sum(len(data) for _, data, _ in ordered) > limit:
        return [], [{"kind": "reassembly_limit", "limit_bytes": limit}]
    chunks, issues, buffer, spans, start, first_frame = [], [], bytearray(), [], None, None
    for seq, data, frame in ordered:
        if start is None:
            start, first_frame = seq, frame
        end = start + len(buffer)
        if seq > end:
            chunks.append((bytes(buffer), first_frame, spans))
            issues.append({"kind": "tcp_gap", "frame": frame, "missing_bytes": seq - end})
            buffer, spans, start, first_frame = bytearray(), [], seq, frame
            end = seq
        overlap = max(0, end - seq)
        if overlap:
            existing = bytes(buffer[seq-start:seq-start+min(overlap, len(data))])
            if existing != data[:len(existing)]:
                issues.append({"kind": "conflicting_tcp_overlap", "frame": frame})
                # A conflicting stream has no trustworthy medical-message interpretation.
                return [], issues
        if overlap < len(data):
            spans.append((len(buffer), len(buffer)+len(data)-overlap, frame, overlap))
            buffer.extend(data[overlap:])
    chunks.append((bytes(buffer), first_frame, spans))
    return chunks, issues


def hl7_messages(chunks):
    messages, issues = [], []
    for chunk in chunks:
        data, frame = chunk[:2]
        spans = chunk[2] if len(chunk) > 2 else [(0, len(data), frame, 0)]
        offset = 0
        while True:
            begin = data.find(b"\x0b", offset)
            if begin < 0:
                break
            supporting = [s for s in spans if s[0] <= begin < s[1]]
            message_frame = supporting[0][2] if supporting else frame
            end = data.find(b"\x1c\x0d", begin + 1)
            if end < 0:
                issues.append({"kind": "incomplete_mllp_message", "frame": message_frame})
                break
            segments = data[begin+1:end].split(b"\r")
            msh = segments[0].split(b"|")
            if len(msh) < 12 or msh[0] != b"MSH":
                issues.append({"kind": "malformed_hl7_msh", "frame": message_frame})
            else:
                try:
                    metadata = {"sender": msh[2].decode("ascii")[:80],
                                "message_type": msh[8].decode("ascii")[:40]}
                    if msh[8].split(b"^", 1)[0] == b"ORU":
                        kinds = set()
                        for segment in segments[1:]:
                            if segment.startswith(b"OBX|"):
                                parts = segment.split(b"|", 4)
                                if len(parts) < 4:
                                    continue
                                kind = MEASUREMENT_KINDS.get(parts[3].split(b"^", 1)[0])
                                if kind:
                                    kinds.add(kind)
                        if kinds:
                            metadata["measurement_kinds"] = sorted(kinds)
                    # Persist only the allowlisted observation kind from OBX.
                    messages.append({"frame": message_frame, "protocol": "HL7/MLLP", "parser_status": "confirmed",
                                     "metadata": metadata,
                                     "message_offset": begin,
                                     "frame_payload_offset": begin-supporting[0][0]+supporting[0][3] if supporting else None,
                                     "supporting_frames": list(dict.fromkeys(s[2] for s in spans if s[0] < end+2 and s[1] > begin))})
                except UnicodeDecodeError:
                    issues.append({"kind": "non_ascii_hl7_metadata", "frame": message_frame})
            offset = end + 2
    return messages, issues


def normalize(folder, capture_id, source_id, scope):
    folder = Path(folder)
    rows, issues = packet_rows(folder / "packets.tsv")
    request_contexts = dicom_request_contexts(folder / "dicom-contexts.tsv")
    syns, stream_rows = defaultdict(list), defaultdict(list)
    for row in rows:
        if row["tcp.stream"]:
            stream_rows[row["tcp.stream"]].append(row)
        if row["tcp.flags.syn"].lower() in ("1", "true") and row["tcp.flags.ack"].lower() in ("0", "false"):
            syns[endpoints(row)].append(row)
    flows = []
    log = folder / "conn.log"
    for number, line in enumerate(log.read_text().splitlines() if log.exists() else [], 1):
        if not line.strip():
            continue
        try:
            conn = json.loads(line)
            origin = (conn["id.orig_h"], int(conn["id.orig_p"]), conn["id.resp_h"], int(conn["id.resp_p"]))
            ts = float(conn["ts"])
            matches = [r for r in syns[origin] if abs(r["timestamp"] - ts) < 0.25] if conn["proto"] == "tcp" else []
            syn = min(matches, key=lambda r: abs(r["timestamp"] - ts)) if matches else None
            identifier = identity(capture_id, *origin, conn["proto"], ts)
            flows.append({"schema_version": SCHEMA_VERSION, "observation_id": identifier,
                          "capture_id": capture_id, "observation_source": source_id, "scope": scope,
                          "start_time": ts, "source_ip": origin[0], "source_port": origin[1] if conn["proto"] in ("tcp", "udp") else None,
                          "destination_ip": origin[2], "destination_port": origin[3] if conn["proto"] in ("tcp", "udp") else None, "transport": conn["proto"],
                          "service": conn.get("service"), "connection_state": conn.get("conn_state", "unknown"),
                          "duration": conn.get("duration"), "origin_packets": conn.get("orig_pkts", 0),
                          "response_packets": conn.get("resp_pkts", 0), "origin_bytes": conn.get("orig_bytes", 0),
                          "response_bytes": conn.get("resp_bytes", 0), "missed_bytes": conn.get("missed_bytes", 0),
                          "zeek_uid": conn["uid"], "tcp_stream": syn["tcp.stream"] if syn else None,
                          "correlation_key": identity(scope, *origin, conn["proto"], syn["tcp.seq_raw"]) if syn else None,
                          "correlation_status": "syn_fingerprint" if syn else "observation_only",
                          "evidence": []})
        except (ValueError, KeyError, TypeError):
            issues.append({"kind": "malformed_zeek_record", "line": number})

    raw_path = folder / "input.pcap"
    exact_packets = packet_fingerprints(raw_path) if raw_path.exists() else {}
    packet_index, ip_index = defaultdict(list), defaultdict(list)
    for row in rows:
        packet_index[endpoints(row)].append(row)
        ip_index[(row["source_ip"], row["destination_ip"])].append(row)
    def timed_index(groups):
        return {key: (sorted(values, key=lambda r:r["timestamp"]), sorted(r["timestamp"] for r in values))
                for key, values in groups.items()}
    packet_index, ip_index = timed_index(packet_index), timed_index(ip_index)
    def observed_between(index, key, begin, end):
        values, times = index.get(key, ([], []))
        return values[bisect_left(times, begin):bisect_right(times, end)]
    for flow in flows:
        if flow["correlation_key"]:
            continue
        relevant = []
        begin, end = flow["start_time"]-.000001, flow["start_time"]+(flow["duration"] or 0)+.000001
        if flow["transport"] in ("tcp", "udp"):
            index = packet_index
            origin = (flow["source_ip"], flow["source_port"], flow["destination_ip"], flow["destination_port"])
            reverse = (origin[2], origin[3], origin[0], origin[1])
        else:
            index = ip_index
            origin, reverse = (flow["source_ip"], flow["destination_ip"]), (flow["destination_ip"], flow["source_ip"])
        for row in observed_between(index, origin, begin, end) + observed_between(index, reverse, begin, end):
            if row["frame"] in exact_packets:
                relevant.append(exact_packets[row["frame"]])
        if relevant and len(relevant) == flow["origin_packets"] + flow["response_packets"]:
            flow["correlation_key"] = identity(scope, "exact-recorded-packets", flow["transport"], sorted(relevant))
            flow["correlation_status"] = "exact_packet_replay"

    by_endpoints = defaultdict(list)
    for flow in flows:
        if flow["transport"] == "tcp":
            by_endpoints[(flow["source_ip"], flow["source_port"], flow["destination_ip"], flow["destination_port"])].append(flow)

    def find_flow(row):
        key = endpoints(row)
        reverse = (key[2], key[3], key[0], key[1])
        candidates = [f for f in by_endpoints[key] + by_endpoints[reverse]
                      if f["start_time"] - .25 <= row["timestamp"] <= f["start_time"] + (f["duration"] or 0) + 2]
        if not candidates:
            return None

        # TShark and Zeek analyze the same capture, so tcp.stream is a stronger
        # within-capture connection identity than a nearest-start-time heuristic.
        stream = row.get("tcp.stream", "").strip()
        if stream:
            matches = [f for f in candidates if f.get("tcp_stream") == stream]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                issues.append({"kind": "ambiguous_tcp_flow_correlation", "frame": row["frame"],
                               "tcp_stream": stream, "candidate_count": len(matches)})
                return None
            if any(f.get("tcp_stream") is not None for f in candidates):
                issues.append({"kind": "tcp_stream_correlation_mismatch", "frame": row["frame"],
                               "tcp_stream": stream, "candidate_count": len(candidates)})
                return None

        # If stream identity is unavailable, only use the tuple/time fallback
        # when exactly one flow is possible. Never choose a nearest flow silently.
        if len(candidates) == 1:
            return candidates[0]
        issues.append({"kind": "ambiguous_tcp_flow_correlation", "frame": row["frame"],
                       "tcp_stream": stream or None, "candidate_count": len(candidates)})
        return None

    def add(flow, row, item):
        item.update(timestamp=row["timestamp"], capture_id=capture_id, observation_id=flow["observation_id"])
        forward = (flow["source_ip"], flow["source_port"], flow["destination_ip"], flow["destination_port"])
        if forward[:2] != forward[2:]:
            item["direction"] = "originator" if endpoints(row) == forward else "responder"
        item["evidence_id"] = identity(capture_id, flow["observation_id"], item["frame"], item["protocol"], item.get("message_offset"), item["metadata"])
        flow["evidence"].append(item)

    for row in rows:
        calling, called = row["dicom.assoc.ae.calling"].strip(), row["dicom.assoc.ae.called"].strip()
        if calling or called:
            flow = find_flow(row)
            if not calling or not called:
                issues.append({"kind": "incomplete_dicom_association", "frame": row["frame"]})
            elif flow:
                metadata = {"calling_ae": calling, "called_ae": called,
                            "abstract_syntax": row["dicom.pctx.abss.syntax"]}
                if row["frame"] in request_contexts:
                    metadata["requested_abstract_syntax_uids"] = request_contexts[row["frame"]]
                add(flow, row, {"frame": row["frame"], "protocol": "DICOM", "parser_status": "confirmed",
                                "metadata": metadata})

    for stream, packets in stream_rows.items():
        frames = {r["frame"]: r for r in packets}
        directions = defaultdict(list)
        for row in packets:
            if not row["tcp.payload"]:
                continue
            try:
                payload = bytes.fromhex(row["tcp.payload"].replace(":", ""))
                directions[endpoints(row)].append((int(row["tcp.seq_raw"]), payload, row["frame"]))
            except ValueError:
                issues.append({"kind": "invalid_tcp_payload", "frame": row["frame"]})
        for direction, segments in directions.items():
            if 2575 not in (direction[1], direction[3]) and not any(b"MSH|" in data or data.startswith(b"\x0b") for _, data, _ in segments):
                continue
            chunks, stream_issues = reassemble(segments)
            messages, message_issues = hl7_messages(chunks)
            issues.extend({**issue, "tcp_stream": stream} for issue in stream_issues + message_issues)
            for item in messages:
                row = frames[item["frame"]]
                flow = find_flow(row)
                if flow:
                    add(flow, row, item)
    for flow in flows:
        medical_port = flow["transport"] == "tcp" and bool({flow["source_port"], flow["destination_port"]} & {2575, 11112})
        # Link observations are not authenticated IP-to-MAC mappings. In particular,
        # a routed destination's Ethernet address can be the next hop's address.
        groups = {}
        begin = flow["start_time"] - .000001
        end = flow["start_time"] + (flow["duration"] or 0) + .000001
        if flow["transport"] in ("tcp", "udp"):
            key = (flow["source_ip"], flow["source_port"], flow["destination_ip"], flow["destination_port"])
            candidates = observed_between(packet_index, key, begin, end) + observed_between(packet_index, (key[2], key[3], key[0], key[1]), begin, end)
        else:
            key = (flow["source_ip"], flow["destination_ip"])
            candidates = observed_between(ip_index, key, begin, end) + observed_between(ip_index, key[::-1], begin, end)
        for row in candidates:
            if flow["transport"] == "tcp" and not row.get("tcp.srcport"):
                continue
            if flow["transport"] == "udp" and not row.get("udp.srcport"):
                continue
            if flow["transport"] not in ("tcp", "udp") and (row.get("tcp.srcport") or row.get("udp.srcport")):
                continue
            for direction, field in (("source", "eth.src"), ("destination", "eth.dst")):
                mac = row.get(field, "").lower()
                if not mac:
                    continue
                group = (direction, mac, row["source_ip"], row["destination_ip"])
                if group not in groups:
                    groups[group] = {"mac": mac, "ethernet_direction": direction,
                        "network_source_ip": row["source_ip"], "network_destination_ip": row["destination_ip"],
                        "capture_id": capture_id, "observation_id": flow["observation_id"],
                        "observation_source": source_id, "frame": row["frame"], "timestamp": row["timestamp"],
                        "last_frame": row["frame"], "last_timestamp": row["timestamp"],
                        "association": "link_observation_only"}
                else:
                    groups[group].update(last_frame=row["frame"], last_timestamp=row["timestamp"])
        flow["link_layer_evidence"] = list(groups.values())
        flow["protocol_status"] = "confirmed" if flow["evidence"] else "unconfirmed" if medical_port else "not_identified"
        if medical_port and not flow["evidence"] and flow["origin_bytes"]+flow["response_bytes"] > 0:
            issues.append({"kind": "unconfirmed_medical_protocol", "observation_id": flow["observation_id"],
                           "detail": "Service port carried bytes, but no validated DICOM association or HL7/MLLP metadata was found"})
    unique_syns = {(*endpoints(r), r["tcp.seq_raw"]) for packets in syns.values() for r in packets}
    return flows, issues, {"packet_rows": len(rows), "independent_unique_syns": len(unique_syns),
                           "reference_syn_sample": [list(item) for item in sorted(unique_syns)[:5]],
                           "zeek_flows": len(flows), "confirmed_protocol_events": sum(len(f["evidence"]) for f in flows)}

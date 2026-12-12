"""Offline passive detection from a single Module 2 capture and segment."""
import argparse
import csv
import hashlib
import json
import math
import subprocess
import tempfile
from collections import Counter, defaultdict
from decimal import Decimal
import time
from pathlib import Path

from module2.pcap import packet_fingerprints
from module2.sensor import tshark_fields
from smb_windows import snapshot_capture

FIELDS = """frame.number frame.time_epoch frame.cap_len frame.len vlan.id ip.src ipv6.src
ip.dst ipv6.dst tcp.stream tcp.srcport tcp.dstport tcp.flags.syn tcp.flags.ack
tcp.flags.reset tcp.analysis.lost_segment udp.srcport udp.dstport mqtt.msgtype
arp.opcode arp.src.proto_ipv4 arp.src.hw_mac""".split()

LABELS = {"recon": "Suspected reconnaissance", "policy": "Unexpected device communication",
          "udp": "Abnormal UDP burst", "multi_udp": "Multi-source UDP burst",
          "mqtt": "Abnormal MQTT publishing", "arp": "ARP address conflict"}


def replay(rows, config, segment):
    events, issues = [], Counter()
    broker_ports = {str(port) for port in config["mqtt_broker_ports"]}
    scopes = defaultdict(list)
    for row in rows:
        stamp = Decimal(row["frame.time_epoch"])
        if not stamp.is_finite() or stamp < 0:
            raise ValueError("Invalid packet timestamp")
        scopes[row["vlan.id"]].append((stamp, int(row["frame.number"]), row))

    for vlan, packets in scopes.items():
        packets.sort(key=lambda p: p[:2])
        first, last = packets[0][0], packets[-1][0]
        attempts, claims, scores, services = {}, {}, Counter(), defaultdict(set)
        bins = defaultdict(list)
        bad_streams = {p["tcp.stream"] for _, _, p in packets if p["tcp.analysis.lost_segment"]
                       or p["frame.len"] != p["frame.cap_len"]}
        bad_seconds = {int(t) for t, _, p in packets if p["frame.len"] != p["frame.cap_len"]}
        if bad_seconds:
            issues["seconds_with_truncation"] += len(bad_seconds)

        def emit(kind, src, dst, t, reason, measures, frames):
            events.append(dict(detector=kind, label=LABELS[kind], source=src, target=dst,
                               segment=segment, vlan=vlan, time=str(t), reason=reason,
                               measurements=measures, frames=sorted(set(frames))))

        outcomes = []
        for t, frame, p in packets:
            if p["frame.len"] != p["frame.cap_len"]:
                continue
            src, dst = p["ip.src"] or p["ipv6.src"], p["ip.dst"] or p["ipv6.dst"]
            mac, ip = p["arp.src.hw_mac"].lower(), p["arp.src.proto_ipv4"]
            if p["arp.opcode"] in ("1", "2") and ip and ip != "0.0.0.0" and mac:
                old = claims.get(ip)
                if old and old[0] != mac and t-old[1] <= config["arp_seconds"]:
                    change = [segment, vlan, ip, old[0], mac]
                    if change not in config["approved_changes"]:
                        emit("arp", ip, ip, t, "Two sender MACs claimed this address",
                             {"previous_mac": old[0], "current_mac": mac}, [old[2], frame])
                claims[ip] = mac, t, frame
            stream = p["tcp.stream"]
            syn, ack = p["tcp.flags.syn"] in ("1", "True"), p["tcp.flags.ack"] in ("1", "True")
            udp = bool(p["udp.dstport"])
            if not src or not dst or "|" in src+dst+p["udp.dstport"]+p["tcp.dstport"]+stream:
                continue
            port = p["udp.dstport"] if udp else p["tcp.dstport"]
            if udp or (syn and not ack):
                rules = config["outbound_policy"].get(segment, {}).get(vlan, {}).get(src)
                service = [dst, "udp" if udp else "tcp", int(port)]
                if rules is not None and service not in rules:
                    emit("policy", src, dst, t, "Outbound service outside approved list",
                         {"observed": service, "approved": rules}, [frame])
            if udp:
                bins[int(t)].append(("udp", src, dst, frame, 1))
            publishes = p["mqtt.msgtype"].split("|").count("3")
            if publishes and p["tcp.dstport"] in broker_ports and stream not in bad_streams:
                bins[int(t)].append(("mqtt", src, dst, frame, publishes))
            if not stream or stream in bad_streams:
                continue
            if syn and not ack:
                attempts.setdefault(stream, dict(src=src, dst=dst, port=port, time=t,
                                                 frames=[frame], synack=False, done=False))
            a = attempts.get(stream)
            if not a or a["done"]:
                continue
            reverse = dst == a["src"] and src == a["dst"]
            if reverse and syn and ack:
                a["synack"] = True
                a["frames"].append(frame)
            elif reverse and p["tcp.flags.reset"] in ("1", "True"):
                outcomes.append((t, frame, "refused", a))
                a["done"] = True
            elif src == a["src"] and ack and not syn and p["tcp.flags.reset"] not in ("1", "True") and a["synack"]:
                outcomes.append((t, frame, "completed", a))
                a["done"] = True

        issues["tcp_streams_with_incomplete_evidence"] += len(bad_streams - {""})
        for a in attempts.values():
            if not a["done"]:
                deadline = a["time"] + config["timeout_seconds"]
                if config["verified_bidirectional"] and deadline <= last and not bad_seconds:
                    outcomes.append((deadline, a["frames"][0], "timeout", a))
                else:
                    issues["unresolved_connections"] += 1
        histories = defaultdict(list)
        last_outcome = {}
        for t, frame, outcome, a in sorted(outcomes, key=lambda item: item[:2]):
            src = a["src"]
            service = a["dst"], a["port"]
            if src in last_outcome and t-last_outcome[src] > config["recon_idle_seconds"]:
                services[src].clear()
                histories[src].clear()
                scores[src] = 0
            if service in services[src]:
                continue
            last_outcome[src] = t
            services[src].add(service)
            normal, scan = config["failure_probabilities"]
            weight = math.log((1-scan)/(1-normal) if outcome == "completed" else scan/normal)
            scores[src] = max(0, scores[src]+weight)
            histories[src].extend(a["frames"]+[frame])
            if scores[src] == 0:
                histories[src].clear()
            if scores[src] > config["recon_h"]:
                emit("recon", src, a["dst"], t, "Sequential service-outcome score crossed threshold",
                     {"outcome": outcome, "score": scores[src], "h": config["recon_h"],
                      "distinct_services": len(services[src])}, histories[src])
                scores[src] = 0
                histories[src].clear()

        rates = {}
        for second, entries in sorted(bins.items()):
            if second < first or second+1 > last or second in bad_seconds:
                issues["excluded_rate_bins"] += 1
                continue
            groups = defaultdict(list)
            for kind, src, dst, frame, n in entries:
                groups[kind, src, dst].append((src, frame, n))
                if kind == "udp":
                    groups["multi_udp", "", dst].append((src, frame, n))
            for key, group in groups.items():
                kind, src, dst = key
                mu, k, h = config["cusum"][kind]
                prev, score, evidence = rates.get(key, (second-1, 0, []))
                if any(prev < gap < second for gap in bad_seconds):
                    score = 0
                score = max(0, score-(second-prev-1)*(mu+k))
                if not score:
                    evidence = []
                count = sum(n for _, _, n in group)
                score = max(0, score+count-mu-k)
                evidence.extend(f for _, f, _ in group)
                peers = sorted({s for s, _, _ in group})
                if score > h and (kind != "multi_udp" or len(peers) >= 2):
                    emit(kind, src or ", ".join(peers), dst, second+1, "CUSUM crossed threshold",
                         dict(count=count, score=score, baseline=mu, k=k, h=h, sources=peers), evidence)
                    score = 0
                rates[key] = second, score, evidence if score else []
    return sorted(events, key=lambda event: Decimal(event["time"])), dict(issues)


def run(path, config, segment, tshark):
    started = time.monotonic()
    with tempfile.TemporaryDirectory() as tmp:
        capture = Path(tmp, "capture.pcap")
        meta = snapshot_capture(path, capture, 128*1024**2)
        fingerprints = packet_fingerprints(capture)
        fields = tshark_fields(capture, FIELDS, all_occurrences=True)
        table = Path(tmp, "packets.tsv")
        with table.open("wb") as out:
            subprocess.run([tshark, *fields], stdout=out, check=True)
        with table.open(encoding="utf8", newline="") as data:
            seen, rows = set(), []
            for row in csv.DictReader(data, delimiter="\t", fieldnames=FIELDS):
                identity = fingerprints.get(int(row["frame.number"]))
                if identity and identity in seen:
                    continue
                seen.add(identity)
                rows.append(row)
        times = [Decimal(row["frame.time_epoch"]) for row in rows]
        meta["first_epoch"] = str(min(times)) if times else None
        meta["last_epoch"] = str(max(times)) if times else None
        events, issues = replay(rows, config, segment)
    return dict(schema="hiot.replay.v1", method_version="core-replay-3", capture=meta, segment=segment, config=config,
                config_sha256=hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest(),
                processing_seconds=time.monotonic()-started, duplicate_frames=meta["frames"]-len(rows), health=issues, events=events)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--segment", required=True)
    parser.add_argument("--tshark", default="tshark")
    parser.add_argument("--context", type=Path, help="JSON array of Module 4 handoffs for this recording and segment")
    args = parser.parse_args()
    report = run(args.capture, json.loads(args.config.read_text()), args.segment, args.tshark)
    contexts = {}
    if args.context:
        for item in json.loads(args.context.read_text(encoding="utf-8-sig")):
            if item["schema_version"] != "hiot.module4.endpoint-context.v1":
                raise ValueError("Unexpected context schema")
            if item.get("capture_sha256") != report["capture"]["sha256"]:
                continue
            if item["endpoint"] in contexts:
                raise ValueError("Ambiguous endpoint handoff")
            contexts[item["endpoint"]] = {k: item.get(k) for k in (
                "asset_id", "scope", "assessment_state", "reason", "model_score", "category")}
    for event in report["events"]:
        peers = event["source"].split(", ") + [event["target"]]
        event["device_context"] = {ip: contexts.get(ip, {"category": "unknown"}) for ip in peers}
    print(json.dumps(report))






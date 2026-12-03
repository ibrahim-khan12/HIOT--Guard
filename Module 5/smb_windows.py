"""Offline IPv4/IPv6 SMB TCP burst measurements on a configured server port."""
import argparse
import csv
import gzip
import hashlib
import json
import subprocess
import struct
import tempfile
from collections import defaultdict
from decimal import Decimal
from ipaddress import ip_address
from pathlib import Path

from module2.pcap import MAGICS, complete_pcap
from module2.sensor import tshark_fields


FIELDS = ("frame.number", "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
          "tcp.srcport", "tcp.dstport", "tcp.stream", "tcp.seq_raw", "tcp.len",
          "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin", "tcp.flags.reset",
          "frame.cap_len", "frame.len")
WIDTH = 30


def measure(rows, server, port, verify_clock=False):
    """Finalize only windows whose exchanges are resolved within the observed prefix."""
    expected = {}
    received = set()
    closed = set()
    seconds = defaultdict(lambda: [0, 0, 0])
    evidence = defaultdict(list)
    reasons = set()
    ambiguous_frames = []
    bursts = []
    duplicates = []
    first = Decimal(rows[0]["frame.time_epoch"])
    previous = first
    safe_until = None
    issues = []

    def invalidate(reason, second, frame):
        nonlocal safe_until
        # An interrupted exchange can affect the second in which its request began.
        affected = min(second, bursts[0][0][0]) if bursts else second
        safe_until = affected if safe_until is None else min(safe_until, affected)
        reasons.add(reason)
        issues.append({"reason": reason, "frame": frame, "affected_from_second": affected})

    def finish_exchange():
        if len(bursts) != 2:
            invalidate("unpaired_payload", bursts[0][0][0], bursts[0][0][1])
            return
        request, response = bursts
        if len(request) == len(response) == 1:
            second = response[0][0]
            seconds[second][0] += 1
            evidence[second].extend([request[0][1], response[0][1]])
        else:
            ambiguous_frames.append([request[0][1], response[-1][1]])
            for group, column in ((request, 2), (response, 1)):
                for second, frame, length in group:
                    seconds[second][column] += length
                    evidence[second].append(frame)

    clock_proof = None
    if verify_clock:
        clock_proof = clock_equivalence(rows)
    for row in rows:
        timestamp = Decimal(row["frame.time_epoch"])
        frame = int(row["frame.number"])
        second = int(timestamp - first)
        if timestamp < previous and not (clock_proof and clock_proof["equivalent"]):
            invalidate("nonmonotonic_capture", 0, frame)
        previous = timestamp
        src = row["ip.src"] or row["ipv6.src"]
        outbound = ip_address(src) == server and int(row["tcp.srcport"]) == port
        seq, length, frame = (int(row[f]) for f in ("tcp.seq_raw", "tcp.len", "frame.number"))
        if row["frame.cap_len"] != row["frame.len"]:
            invalidate("truncated_frame", second, frame)
        if row["tcp.flags.reset"] in ("1", "True"):
            invalidate("reset_connection", second, frame)
        if row["tcp.flags.syn"] in ("1", "True"):
            if not expected and (outbound or row["tcp.flags.ack"] in ("1", "True")):
                invalidate("missing_opening_syn", 0, frame)
            expected.setdefault(outbound, (seq + 1) % 2**32)
            if length:
                invalidate("data_on_syn", second, frame)
        if length:
            key = outbound, seq, length
            if key in received:
                duplicates.append(frame)
            else:
                if expected.get(outbound) != seq:
                    invalidate("sequence_gap_overlap_or_reordering", second, frame)
                expected[outbound] = (seq + length) % 2**32
                received.add(key)
                if not outbound and len(bursts) == 2:
                    finish_exchange()
                    bursts.clear()
                if outbound and not bursts:
                    invalidate("orphan_response", second, frame)
                else:
                    if not bursts or (outbound and len(bursts) == 1):
                        bursts.append([])
                    bursts[-1].append((second, frame, length))
        if row["tcp.flags.fin"] in ("1", "True"):
            if (seq + length) % 2**32 != expected.get(outbound):
                invalidate("missing_bytes_at_close", second, frame)
            closed.add(outbound)
    if bursts:
        if closed == {False, True}:
            finish_exchange()
        else:
            invalidate("unresolved_final_exchange", bursts[0][0][0], bursts[0][0][1])
    if rows[0]["tcp.flags.syn"] not in ("1", "True"):
        invalidate("missing_opening_syn", 0, int(rows[0]["frame.number"]))
    duration = int(previous - first)
    if duration > 86400:
        invalidate("offline_stream_exceeds_one_day", 0, int(rows[-1]["frame.number"]))
    windows = []
    cutoff = duration if safe_until is None else min(duration, safe_until)
    for start in range(0, cutoff - WIDTH + 1, WIDTH):
        bins = range(start, start + WIDTH)
        windows.append({"start_epoch": str(first + start),
                        "values": [value for s in bins for value in seconds[s]],
                        "frames_by_second": [evidence[s] for s in bins]})
    return {"clock_proof": clock_proof, "client": rows[0]["ip.src"] or rows[0]["ipv6.src"],
            "server": str(server), "stream": rows[0]["tcp.stream"], "boundary_frames": [int(rows[0]["frame.number"]),
            int(rows[-1]["frame.number"])], "excluded_reasons": sorted(reasons),
            "issues": issues, "safe_prefix_seconds": max(0, cutoff),
            "connection_closed": closed == {False, True},
            "observed_seconds": str(previous-first),
            "excluded_complete_windows": duration//WIDTH - len(windows),
            "duplicate_frames": duplicates, "multipacket_or_pipelined_frame_ranges": ambiguous_frames,
            "partial_tail_seconds": str(previous-first-duration//WIDTH*WIDTH),
            "windows": windows}


def clock_equivalence(rows):
    """Prove clock sorting preserves burst membership and each frame's measurement bin."""
    stamps = [Decimal(r["frame.time_epoch"]) for r in rows]
    order = sorted(range(len(rows)), key=stamps.__getitem__)
    high = stamps[0]
    worst = Decimal(0)
    for stamp in stamps:
        high = max(high, stamp)
        worst = max(worst, high-stamp)
    def signature(indices):
        result = []
        for i in indices:
            r = rows[i]
            if not int(r["tcp.len"]):
                continue
            direction = (r["ip.src"], r["ipv6.src"], r["tcp.srcport"])
            if not result or result[-1][0] != direction:
                result.append((direction, set()))
            result[-1][1].add(i)
        return result
    # Within one burst, TCP sequence order is checked in capture order. Every
    # packet keeps its own timestamp; only the exchange grouping could change.
    same = (order[0] == 0 and order[-1] == len(rows)-1 and worst <= Decimal("0.005")
            and all(int(stamps[i]-stamps[0]) == int(stamps[j]-stamps[0])
                    for i,j in enumerate(order)) and signature(order) == signature(range(len(rows))))
    return {"equivalent": same, "max_inversion_seconds": str(worst),
            "reordered_positions": sum(i != j for i,j in enumerate(order))}


def snapshot_capture(path, destination, max_bytes):
    """Stream a classic capture, checking every record and the gzip CRC through EOF."""
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    digest = hashlib.sha256()
    size = 24
    frames = 0
    with opener(path, "rb") as source, destination.open("wb") as target:
        header = source.read(24)
        complete_pcap(header)
        endian = MAGICS[header[:4]]
        snaplen = struct.unpack_from(endian + "I", header, 16)[0]
        target.write(header)
        digest.update(header)
        while record := source.read(16):
            if len(record) != 16:
                raise ValueError("Truncated PCAP record header")
            _, _, captured, original = struct.unpack(endian + "IIII", record)
            size += 16 + captured
            if captured > snaplen or captured > original or size > max_bytes:
                raise ValueError("Invalid record size or offline input limit exceeded")
            packet = source.read(captured)
            if len(packet) != captured:
                raise ValueError("Truncated PCAP payload")
            target.write(record)
            target.write(packet)
            digest.update(record)
            digest.update(packet)
            frames += 1
    return {"sha256": digest.hexdigest(), "bytes": size, "frames": frames}


def extract(path, server, port, tshark, max_bytes=4 * 1024**3, verify_clock=False):
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = Path(tmp, "capture.pcap")
        meta = snapshot_capture(path, snapshot, max_bytes)
        args = tshark_fields(snapshot, FIELDS, display_filter=f"tcp.port == {port}")
        table = Path(tmp, "packets.tsv")
        with table.open("w", encoding="utf8") as output:
            subprocess.run([tshark, *args], check=True, stdout=output, stderr=subprocess.PIPE)
        streams = defaultdict(list)
        with table.open(encoding="utf8", newline="") as source:
            for row in csv.DictReader(source, delimiter="\t", fieldnames=FIELDS):
                endpoints = [(row["ip.src"] or row["ipv6.src"], row["tcp.srcport"]),
                             (row["ip.dst"] or row["ipv6.dst"], row["tcp.dstport"])]
                if any(addr and ip_address(addr) == server and int(p) == port for addr, p in endpoints):
                    streams[row["tcp.stream"]].append(row)
    return {"schema": "hiot.smb.raw.v2", "capture_sha256": meta["sha256"],
            "capture_frames": meta["frames"], "capture_bytes": meta["bytes"],
            "author_model_transform_verified": False,
            "layout": "second-major: short_count, server_bytes, client_bytes",
            "streams": [measure(rows, server, port, verify_clock) for rows in streams.values()]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--server", type=ip_address, required=True)
    parser.add_argument("--port", type=int, default=445, choices=range(1, 65536), metavar="PORT")
    parser.add_argument("--tshark", default="tshark")
    parser.add_argument("--verify-clock", action="store_true")
    args = parser.parse_args()
    print(json.dumps(extract(args.pcap, args.server, args.port, args.tshark, verify_clock=args.verify_clock)))


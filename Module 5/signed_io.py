"""Corroborate read-then-rewrite behavior using visible signed SMB operations."""
import csv
from decimal import Decimal
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from module2.sensor import tshark_fields


MIN_FILES = 3
METHOD = "signed-read-rewrite-v2"
FIELDS = ("frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "ipv6.src",
          "tcp.srcport", "smb2.cmd", "smb2.flags.response", "smb2.flags.signature",
          "smb2.nt_status", "smb2.response_to", "smb2.sesid", "smb2.tid",
          "smb2.filename", "smb2.header.transform.signature")


def corroborate(features, rows):
    """Return decisions only for admitted windows containing inspectable signed traffic."""
    windows = {}
    streams = {}
    for stream in features["streams"]:
        if not stream["windows"]:
            continue
        key = str(stream["stream"])
        start = Decimal(stream["windows"][0]["start_epoch"])
        streams[key] = start, stream["server"]
        for window in stream["windows"]:
            index = int((Decimal(window["start_epoch"]) - start) / 30)
            windows[key, index] = dict(visible=False, opaque=False, reads={}, rewritten={})
    pending = {}
    for row in rows:
        key = row["tcp.stream"]
        if key not in streams:
            continue
        origin, server = streams[key]
        elapsed = Decimal(row["frame.time_epoch"]) - origin
        index = int(elapsed // 30)
        window = windows.get((key, index))
        if window is None or elapsed < 0:
            continue
        if row["smb2.header.transform.signature"]:
            window["opaque"] = True
            continue
        cmd = row["smb2.cmd"]
        # A server may acknowledge an asynchronous request with unsigned STATUS_PENDING.
        # Its later signed final response determines whether the I/O succeeded.
        if row["smb2.flags.response"] in ("True", "1") and row["smb2.nt_status"] == "0x00000103":
            continue
        commands = set(cmd.split("|"))
        if not all(flag in ("True", "1") for flag in row["smb2.flags.signature"].split("|")) or "|" in cmd:
            if commands.intersection(("8", "9")):
                window["opaque"] = True
            continue
        window["visible"] = True
        if cmd not in ("8", "9"):
            continue
        frame = int(row["frame.number"])
        response = row["smb2.flags.response"] in ("True", "1")
        peer = row["ip.src"] or row["ipv6.src"]
        if not response and peer != server:
            name = row["smb2.filename"]
            if not name or "|" in name:
                window["opaque"] = True
                continue
            path = (row["smb2.sesid"], row["smb2.tid"], name)
            pending[key, frame] = index, cmd, path
        elif response and peer == server:
            ref = row["smb2.response_to"]
            if not ref.isdigit():
                window["opaque"] = True
                continue
            request = pending.pop((key, int(ref)), None)
            if row["smb2.nt_status"] != "0x00000000" or not request or request[:2] != (index, cmd):
                continue
            path = request[2]
            if cmd == "8":
                window["reads"][path] = (int(ref), frame)
            elif path in window["reads"] and window["reads"][path][1] < int(ref):
                window["rewritten"][path] = (*window["reads"][path], int(ref), frame)
    result = {}
    for (key, index), window in windows.items():
        if window["visible"] and not window["opaque"]:
            witnesses = window["rewritten"]
            start = streams[key][0] + 30*index
            result[key, start] = dict(distinct_read_then_rewritten_files=len(witnesses),
                                     minimum_files=MIN_FILES, method=METHOD,
                                     frames=sorted({f for group in witnesses.values() for f in group}))
    return result


def inspect(pcap, features, tshark):
    if not any(s["windows"] for s in features["streams"]):
        return {}
    with TemporaryDirectory() as temp:
        table = Path(temp) / "signed.tsv"
        args = tshark_fields(pcap, FIELDS, all_occurrences=True,
                             display_filter="smb2 && (smb2.flags.signature == 1 || smb2.header.transform.signature || smb2.cmd == 8 || smb2.cmd == 9)")
        with table.open("wb") as out:
            subprocess.run([tshark, *args], stdout=out, stderr=subprocess.PIPE, check=True)
        with table.open(encoding="utf8", newline="") as source:
            return corroborate(features, csv.DictReader(source, delimiter="\t", fieldnames=FIELDS))

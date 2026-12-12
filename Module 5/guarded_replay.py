"""Replay entry point for the optional, versioned sustained UDP profile."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import time

import replay as original
from udp_guard import VERSION, config_digest, row_events, validate


def replay(rows, config, segment):
    if 'udp_guard' not in config:
        return original.replay(rows, config, segment)
    validate(config)
    rows = list(rows)
    events, issues = original.replay(rows, config, segment)
    events = [e for e in events if e['detector'] not in ('udp', 'multi_udp')]
    events.extend(row_events(rows, config, segment))
    return sorted(events, key=lambda e: original.Decimal(e['time'])), issues


def read_capture(path, tshark):
    # The original decoder is version-pinned by the external baseline. Reuse its
    # packet contracts here while leaving its frozen source verifiable.
    with TemporaryDirectory() as tmp:
        capture = Path(tmp, 'capture.pcap')
        meta = original.snapshot_capture(path, capture, 128*1024**2)
        fingerprints = original.packet_fingerprints(capture)
        table = Path(tmp, 'packets.tsv')
        with table.open('wb') as output:
            subprocess.run([tshark, *original.tshark_fields(capture, original.FIELDS, all_occurrences=True)],
                           stdout=output, check=True)
        rows, seen = [], set()
        with table.open(encoding='utf8', newline='') as source:
            for row in csv.DictReader(source, delimiter='\t', fieldnames=original.FIELDS):
                identity = fingerprints.get(int(row['frame.number']))
                if identity and identity in seen:
                    continue
                seen.add(identity)
                rows.append(row)
        stamps = [original.Decimal(r['frame.time_epoch']) for r in rows]
        meta['first_epoch'] = str(min(stamps)) if stamps else None
        meta['last_epoch'] = str(max(stamps)) if stamps else None
    return rows, meta


def run(path, config, segment, tshark):
    if 'udp_guard' not in config:
        return original.run(path, config, segment, tshark)
    validate(config)
    started = time.monotonic()
    rows, meta = read_capture(path, tshark)
    events, issues = replay(rows, config, segment)
    return dict(schema='hiot.replay.v1', method_version=VERSION, capture=meta, segment=segment,
        config=config, config_sha256=config_digest(config), events=events, health=issues,
        duplicate_frames=meta['frames']-len(rows), processing_seconds=time.monotonic()-started)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('capture', type=Path)
    cli.add_argument('--config', type=Path, required=True)
    cli.add_argument('--segment', required=True)
    cli.add_argument('--tshark', default='tshark')
    args = cli.parse_args()
    print(json.dumps(run(args.capture, json.loads(args.config.read_text()), args.segment, args.tshark)))

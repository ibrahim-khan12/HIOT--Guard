"""Calibrate on separate setup captures, then run a frozen UDP regression study."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from decimal import Decimal
import hashlib
import json
import math
from pathlib import Path
import sqlite3

from guarded_replay import read_capture
from udp_guard import VERSION, config_digest, database_events, grouped, row_events, validate

HERE = Path(__file__).resolve().parent


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf8') as stream:
        json.dump(data, stream, indent=2, allow_nan=False)


def maxima(rows):
    bounds, bad, bins = {}, set(), defaultdict(Counter)
    for r in rows:
        t, vlan = Decimal(r['frame.time_epoch']), r['vlan.id']
        lo, hi = bounds.get(vlan, (t, t))
        bounds[vlan] = min(lo, t), max(hi, t)
        if r['frame.len'] != r['frame.cap_len']:
            bad.add((vlan, int(t)))
            continue
        src, dst = r['ip.src'] or r['ipv6.src'], r['ip.dst'] or r['ipv6.dst']
        if r['udp.dstport'] and src and dst and '|' not in src+dst+r['udp.dstport']+r['tcp.dstport']+r['tcp.stream']:
            bins[vlan, int(t), dst][src] += 1
    single = target = 0
    for (vlan, sec, _), counts in bins.items():
        lo, hi = bounds[vlan]
        if sec < lo or sec+1 > hi or (vlan, sec) in bad:
            continue
        single = max(single, max(counts.values()))
        target = max(target, sum(counts.values()))
    return single, target


def calibrate(manifest, out, tshark):
    metadata = json.loads(manifest.read_text())
    grouped_rows = defaultdict(list)
    for row in metadata['records']:
        grouped_rows[row['target_mac']].append(row)
    groups = sorted(grouped_rows, key=lambda group: hashlib.sha256(group.encode()).hexdigest())
    # Entire device groups remain on one side. Choose the longest recording
    # using pre-existing capture metadata before inspecting any packet rates.
    dev_groups = set(groups[:math.ceil(len(groups)*0.7)])
    selected = [max(grouped_rows[g], key=lambda r: (r['last_packet_time']-r['first_packet_time'], r['id']))
                for g in groups]

    def inspect(row):
        rows, meta = read_capture(Path(row['pcap']), tshark)
        if meta['sha256'] != row['sha256']:
            raise ValueError('Development capture hash mismatch')
        return row, rows, meta

    profile = json.loads((HERE/'development.json').read_text())
    development, heldout = [], []
    peak_single = peak_target = 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        for row, rows, meta in pool.map(inspect, selected):
            entry = dict(id=row['id'], group=row['target_mac'], member=row['member'],
                         sha256=meta['sha256'], pcap=row['pcap'])
            if row['target_mac'] in dev_groups:
                single, target = maxima(rows)
                peak_single, peak_target = max(peak_single, single), max(peak_target, target)
                development.append(dict(entry, peak_source_pps=single, peak_target_pps=target))
            else:
                # Rates and outcomes from this side do not influence selection.
                heldout.append(entry)
    source_floor = max(250, math.ceil(peak_single*1.25))
    profile['version'] = VERSION
    profile['udp_guard'] = dict(udp_pps=source_floor,
        multi_udp_pps=max(2*source_floor, math.ceil(peak_target*1.25)),
        source_pps=50, source_share=0.05, consecutive_seconds=3)
    validate(profile)
    freeze = dict(method=VERSION, config_sha256=config_digest(profile),
        selection='125% of development maximum observed source/target PPS, with engineering floors 250/500 PPS; three consecutive seconds; source minimum 50 PPS and 5% share.',
        development=development, heldout=heldout,
        limitation='Existing setup recordings previously evaluated with v3; group-separated from v4 calibration. Fresh independent attack recordings are still required.',
        source_sha256={n: hashlib.sha256((HERE/n).read_bytes()).hexdigest()
                       for n in ('udp_guard.py', 'guarded_replay.py', 'udp_guard_study.py')})
    save(out/'profile.json', profile)
    save(out/'freeze.json', freeze)
    # Open validation rates only after writing the frozen configuration.
    validation = []
    for row in heldout:
        rows, meta = read_capture(Path(row['pcap']), tshark)
        report = dict(schema='hiot.replay.v1', method_version=VERSION, capture=meta, segment='iot-sentinel',
            config_sha256=config_digest(profile), config=profile,
            events=row_events(rows, profile, 'iot-sentinel'))
        validation.append(dict(row, grouped=grouped(report)))
    save(out/'validation.json', validation)
    print(json.dumps(dict(profile=profile['udp_guard'], development_groups=len(development),
                          validation_groups=len(heldout), validation_alerts=sum(sum(a['groups'] for a in r['grouped']) for r in validation))))


def score(database, profile_path, output):
    config = json.loads(profile_path.read_text())
    validate(config)
    freeze = json.loads(profile_path.with_name('freeze.json').read_text())
    if freeze['config_sha256'] != config_digest(config):
        raise ValueError('Profile differs from freeze')
    for name, digest in freeze['source_sha256'].items():
        if hashlib.sha256((HERE/name).read_bytes()).hexdigest() != digest:
            raise ValueError('Inference source differs from freeze: '+name)
    with closing(sqlite3.connect(database.resolve().as_uri()+'?mode=ro', uri=True)) as db:
        baseline = json.loads(db.execute('SELECT metadata FROM recordings').fetchone()[0])
        if baseline['method_version'] != 'core-replay-3':
            raise ValueError('Expected original external replay bins')
        events = list(database_events(db, config, baseline['segment']))
        report = dict(schema='hiot.replay.v1', method_version=VERSION, capture=baseline['capture'],
            segment=baseline['segment'], config=config, config_sha256=config_digest(config), events=events)
        result = dict(report, grouped=grouped(report),
            purpose='retrospective regression on previously inspected CICIoMT test files',
            evidence_database=str(database.resolve()),
            evidence_query='SELECT p.frame FROM p JOIN flows f ON f.id=p.flow WHERE p.t>=start*1e9 AND p.t<end_exclusive*1e9 AND f.vlan=vlan AND f.dst=target AND f.src IN sources ORDER BY p.frame')
    save(output, result)
    print(json.dumps(dict(file=baseline['capture']['file'], events=len(events), grouped=result['grouped'])))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    calibration = subs.add_parser('calibrate')
    calibration.add_argument('--manifest', type=Path, default=Path('runs/sentinel-full-20261117/manifest.json'))
    calibration.add_argument('--out', type=Path, required=True)
    calibration.add_argument('--tshark', default='C:/Program Files/Wireshark/tshark.exe')
    scoring = subs.add_parser('score')
    scoring.add_argument('--database', type=Path, required=True)
    scoring.add_argument('--profile', type=Path, required=True)
    scoring.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'calibrate':
        calibrate(args.manifest, args.out, args.tshark)
    else:
        score(args.database, args.profile, args.output)

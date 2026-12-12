"""Versioned UDP burst rules with sustained traffic and material contributors."""
from collections import Counter, defaultdict
from contextlib import closing
from decimal import Decimal
import hashlib
import json
import math
import sqlite3

from replay import LABELS

VERSION = 'udp-guard-1'


def validate(config):
    guard = config['udp_guard']
    for name in ('udp_pps', 'multi_udp_pps', 'source_pps', 'consecutive_seconds'):
        value = guard[name]
        if type(value) is not int or value < 1:
            raise ValueError('UDP guard requires positive integer ' + name)
    share = guard['source_share']
    if type(share) not in (int, float) or not math.isfinite(share) or not 0 < share <= 0.5:
        raise ValueError('UDP source share must be in (0, 0.5]')
    for kind in ('udp', 'multi_udp'):
        values = config['cusum'][kind]
        if len(values) != 3 or any(type(x) not in (int, float) or not math.isfinite(x) or x < 0 for x in values):
            raise ValueError('Invalid UDP CUSUM parameters')
    return guard


class Detector:
    def __init__(self, config):
        self.guard = validate(config)
        self.config = config
        self.states = {}

    def update(self, vlan, second, target, counts):
        """Consume one complete, untruncated target-second in event-time order."""
        g = self.guard
        total = sum(counts.values())
        qualified = sorted(src for src, n in counts.items()
                           if n >= g['source_pps'] and n >= total * g['source_share'])
        groups = [('udp', src, [src]) for src in sorted(counts)]
        groups.append(('multi_udp', '', qualified))
        events = []
        for kind, src, peers in groups:
            key = vlan, kind, src, target
            previous, streak, score, start, prior_peers = self.states.get(key, (second-2, 0, 0, second, []))
            minimum = g[kind + '_pps']
            continued = previous == second-1
            if kind == 'multi_udp' and continued:
                stable = sorted(set(peers).intersection(prior_peers))
                if len(stable) >= 2:
                    peers = stable
                else:
                    continued = False
            count = sum(counts[p] for p in peers)
            if count < minimum or (kind == 'multi_udp' and len(peers) < 2):
                self.states.pop(key, None)
                continue
            if not continued:
                streak, score, start = 0, 0, second
            mu, k, h = self.config['cusum'][kind]
            score = max(0, score+count-mu-k)
            streak += 1
            if streak >= g['consecutive_seconds'] and score > h:
                events.append(dict(detector=kind, label=LABELS[kind], source=src or ', '.join(peers),
                    target=target, vlan=vlan, time=str(second+1), reason='Sustained UDP rate with material contributors',
                    measurements=dict(count=count, observed_target_count=total, score=score,
                        baseline=mu, k=k, h=h, sources=peers,
                        source_counts={p: counts[p] for p in peers},
                        excluded_source_counts={p: counts[p] for p in sorted(counts) if p not in peers},
                        minimum_pps=minimum, consecutive_seconds=streak,
                        source_minimum_pps=g['source_pps'], source_minimum_share=g['source_share']),
                    frame_selector=dict(vlan=vlan, start=min(start, second-g['consecutive_seconds']+1), end_exclusive=second+1,
                                        target=target, sources=peers)))
                score = 0
                start = second+1
            self.states[key] = second, streak, score, start, peers
        return events


def row_events(rows, config, segment):
    bounds, bad, bins = {}, set(), defaultdict(Counter)
    frames = []
    for r in rows:
        stamp = Decimal(r['frame.time_epoch'])
        if not stamp.is_finite() or stamp < 0:
            raise ValueError('Invalid packet timestamp')
        vlan, sec = r['vlan.id'], int(stamp)
        lo, hi = bounds.get(vlan, (stamp, stamp))
        bounds[vlan] = min(lo, stamp), max(hi, stamp)
        if r['frame.len'] != r['frame.cap_len']:
            bad.add((vlan, sec))
            continue
        src, dst = r['ip.src'] or r['ipv6.src'], r['ip.dst'] or r['ipv6.dst']
        if (r['udp.dstport'] and src and dst
                and '|' not in src+dst+r['udp.dstport']+r['tcp.dstport']+r['tcp.stream']):
            bins[vlan, sec, dst][src] += 1
            frames.append((vlan, sec, src, dst, int(r['frame.number'])))
    engine, events = Detector(config), []
    for (vlan, sec, dst), counts in sorted(bins.items()):
        lo, hi = bounds[vlan]
        if sec < lo or sec+1 > hi or (vlan, sec) in bad:
            continue
        events.extend(engine.update(vlan, sec, dst, counts))
    for event in events:
        selector = event.pop('frame_selector')
        event['segment'] = segment
        event['frames'] = sorted(f for vlan, sec, src, dst, f in frames
            if vlan == selector['vlan'] and selector['start'] <= sec < selector['end_exclusive']
            and dst == selector['target'] and src in selector['sources'])
    return sorted(events, key=lambda e: (Decimal(e['time']), e['vlan'], e['detector'], e['source'], e['target']))


def database_events(db, config, segment):
    import itertools
    engine = Detector(config)
    query = '''SELECT b.vlan,b.sec,b.dst,b.src,b.n FROM bins b
        JOIN seconds USING(vlan,sec) JOIN bounds USING(vlan)
        WHERE bad=0 AND sec*1000000000>=lo AND (sec+1)*1000000000<=hi
        ORDER BY b.vlan,b.sec,b.dst,b.src'''
    for (vlan, sec, dst), group in itertools.groupby(db.execute(query), lambda row: row[:3]):
        counts = {src: n for _, _, _, src, n in group}
        for event in engine.update(vlan, sec, dst, counts):
            yield dict(event, segment=segment)


def grouped(report):
    from dashboard import SCHEMA, ingest
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript(SCHEMA)
        ingest(db, report)
        return [dict(zip(('rule', 'source', 'target', 'groups'), row)) for row in db.execute(
            'SELECT label,source,target,count(*) FROM alerts GROUP BY label,source,target ORDER BY 1,2,3')]


def config_digest(config):
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()

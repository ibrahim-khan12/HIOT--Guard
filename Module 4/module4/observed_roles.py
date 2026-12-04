"""Packet-backed endpoint activities reported alongside exact category decisions."""
from collections import defaultdict

from .evidence_v2 import contiguous, reference


def health_check_references(prefix, endpoint, digest):
    """Require two separate, successful HTTP health checks initiated by the endpoint."""
    streams = defaultdict(list)
    for packet in prefix:
        if packet['stream'] != '':
            streams[packet['stream']].append(packet)
    refs = []
    for group in streams.values():
        outgoing = [p for p in group if p['src'] == endpoint]
        incoming = [p for p in group if p['dst'] == endpoint]
        if not any(p['syn'] and not p['ack'] for p in outgoing):
            continue
        if not any(p['syn'] and p['ack'] for p in incoming):
            continue
        # Only assemble small candidate exchanges. A split request line is valid.
        if not any(p['payload'][:1] == b'G' for p in outgoing):
            continue
        if (any(p['captured'] < p['length'] for p in group)
                or sum(len(p['payload']) for p in group) > 16384):
            continue
        request, request_marks, request_quality = contiguous(outgoing)
        reply, reply_marks, reply_quality = contiguous(incoming)
        if any(request_quality.values()) or any(reply_quality.values()):
            continue
        request_line = request.partition(b'\r\n')[0]
        if request_line not in (b'GET /health HTTP/1.0', b'GET /health HTTP/1.1'):
            continue
        request_end = request.find(b'\r\n\r\n')
        reply_end = reply.find(b'\r\n\r\n')
        status = reply.partition(b'\r\n')[0].split(b' ', 2)
        if (request_end < 0 or request_end + 4 != len(request) or reply_end < 0
                or status[:2] not in ([b'HTTP/1.0', b'200'], [b'HTTP/1.1', b'200'])):
            continue
        sent = reference(request_marks, 0, len(request))
        if min(t for _, t in reply_marks[:reply_end + 4]) < sent['completed_at']:
            continue
        received = reference(reply_marks, 0, reply_end + 4)
        refs.append({'protocol': 'HTTP', 'event': 'successful_health_check',
                     'capture_sha256': digest, 'frames': sorted(set(sent['frames'] + received['frames'])),
                     'completed_at': received['completed_at']})
        if len(refs) == 2:
            return refs
    return []

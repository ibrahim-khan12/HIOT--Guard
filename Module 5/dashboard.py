"""Review passive replay results in a local browser. Uses only the standard library."""
import argparse
import hashlib
import json
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from collections import Counter


DETECTORS = {
    "recon": ("Reconnaissance", "Scores distinct service connection outcomes."),
    "policy": ("Communication policy", "Checks observed destinations and services against approved communication."),
    "udp": ("UDP burst", "Measures one-second packet counts for each source and destination."),
    "multi_udp": ("Multi-source UDP", "Combines simultaneous senders to one destination."),
    "mqtt": ("MQTT publishing", "Counts decoded PUBLISH messages sent toward the broker."),
    "arp": ("ARP conflict", "Checks whether different sender MACs claim the same address."),
    "smb": ("SMB modification", "Evaluates complete 30-second SMB traffic windows."),
}


def summary(db, follow):
    recordings = [json.loads(row[0]) for row in db.execute("SELECT metadata FROM recordings")]
    alerts = {row["id"]:dict(row) for row in db.execute("SELECT * FROM alerts")}
    detectors = {kind:dict(name=name,description=description,events=0,alerts=set(),latest=None)
                 for kind,(name,description) in DETECTORS.items()}
    endpoints = {}
    for alert in alerts.values():
        for ip in set(alert["source"].split(", ") + [alert["target"]]):
            endpoint = endpoints.setdefault(ip,dict(ip=ip,alerts=set(),registry_names=set(),
                                                     critical=None,latest=None,classification=None))
            endpoint["alerts"].add(alert["id"])
    for row in db.execute("SELECT alert,body FROM events"):
        event = json.loads(row["body"])
        kind = event.get("detector")
        if kind in detectors:
            item = detectors[kind]
            item["events"] += 1
            item["alerts"].add(row["alert"])
            stamp = float(event["time"])
            item["latest"] = max(item["latest"] or stamp,stamp)
        for ip,context in event.get("device_context",{}).items():
            endpoint = endpoints.get(ip)
            if endpoint is None:
                continue
            if context.get("registry_name"):
                endpoint["registry_names"].add(context["registry_name"])
            stamp = float(event["time"])
            if context.get("critical") is not None and stamp >= endpoint.get("registry_observed",0):
                endpoint.update(critical=context["critical"],registry_observed=stamp)
            if endpoint["latest"] is None or stamp >= endpoint["latest"]:
                endpoint.update(latest=stamp,classification=context.get("classification"),
                                context_capture=event.get("capture_sha256"))
    for endpoint in endpoints.values():
        related = [alerts[key] for key in endpoint["alerts"]]
        endpoint.update(alerts=len(related),unresolved=sum(a["status"]!="resolved" for a in related),
                        registry_names=sorted(endpoint["registry_names"]),
                        detectors=sorted({a["label"] for a in related}),
                        last_observed=max(a["latest"] for a in related))
    for item in detectors.values():
        item["alerts"] = len(item["alerts"])
    return dict(detectors=detectors,endpoints=sorted(endpoints.values(),key=lambda e:(-e["unresolved"],e["ip"])),
                statuses=dict(Counter(a["status"] for a in alerts.values())),
                severities=dict(Counter(a["severity"] for a in alerts.values())),
                events=sum(item["events"] for item in detectors.values()),
                updates_enabled=follow,server_observed_epoch=time.time(),
                latest_processing_epoch=max((r.get("processed_host_epoch") or 0 for r in recordings),default=0) or None)

SCHEMA = """
CREATE TABLE IF NOT EXISTS recordings (id TEXT PRIMARY KEY, metadata TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, recording TEXT NOT NULL,
    label TEXT, source TEXT, target TEXT, vlan TEXT, first REAL, latest REAL, created REAL,
    severity TEXT, status TEXT DEFAULT 'open', resolution TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS events (alert INTEGER, body TEXT);
"""


def ingest(db, report):
    if report["schema"] != "hiot.replay.v1":
        raise ValueError("Unsupported replay schema")
    key = json.dumps([report["capture"]["sha256"], report["config_sha256"], report["segment"], report.get("method_version")])
    recording = hashlib.sha256(key.encode()).hexdigest()
    metadata = {k: v for k, v in report.items() if k != "events"}
    with db:
        if not db.execute("INSERT OR IGNORE INTO recordings VALUES (?,?)",
                          (recording, json.dumps(metadata))).rowcount:
            return
        groups = {}
        for event in report["events"]:
            t = float(event["time"])
            group = tuple(event[k] for k in ("label", "source", "target", "vlan"))
            prior = groups.get(group)
            if prior and t-prior[1] <= 60:
                alert = prior[0]
                db.execute("UPDATE alerts SET latest=? WHERE id=?", (t, alert))
            else:
                severity = "high" if event["detector"] in ("policy", "arp") else "medium"
                alert = db.execute("""INSERT INTO alerts
                    (recording,label,source,target,vlan,first,latest,created,severity)
                    VALUES (?,?,?,?,?,?,?,?,?)""", (recording, *group, t, t, time.time(), severity)).lastrowid
            db.execute("INSERT INTO events VALUES (?,?)", (alert, json.dumps(event)))
            groups[group] = alert, t


def serve(db, port, evaluation=None, evidence=None, follow=False):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, content, mime="application/json", status=200):
            payload = content if isinstance(content, bytes) else json.dumps(content).encode()
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/":
                page=Path(__file__).with_name("security.html").read_bytes()
                if follow:
                    page=page.replace(b"<body>",b'<body data-follow="true">',1)
                self.reply(page, "text/html; charset=utf-8")
            elif path.startswith("/evidence/") and evidence is not None:
                import re
                name=path.removeprefix("/evidence/")
                if not re.fullmatch(r"[a-f0-9]{64}\.pcap",name):
                    return self.send_error(404)
                artifact=evidence/name
                if not artifact.is_file():
                    return self.send_error(404)
                data=artifact.read_bytes()
                if hashlib.sha256(data).hexdigest()!=name[:-5]:
                    return self.send_error(409)
                return self.reply(data,"application/vnd.tcpdump.pcap")
            elif path == "/api/evaluation":
                self.reply(evaluation)
            elif path == "/api/summary":
                with db:
                    db.execute("BEGIN")
                    self.reply(summary(db,follow))
            elif path == "/api/recordings":
                self.reply({k: {**json.loads(v), "evidence_download": evidence is not None} for k, v in db.execute("SELECT * FROM recordings")})
            elif path == "/api/alerts":
                self.reply([dict(r) for r in db.execute("SELECT * FROM alerts ORDER BY latest DESC")])
            elif path.startswith("/api/alerts/") and path[12:].isdigit():
                self.reply([json.loads(r[0]) for r in db.execute(
                    "SELECT body FROM events WHERE alert=? ORDER BY rowid", (path[12:],))])
            else:
                self.send_error(404)

        def do_POST(self):
            path = self.path
            if self.headers.get("Origin") != f"http://127.0.0.1:{port}":
                return self.send_error(403)
            if not path.startswith("/api/alerts/") or not path[12:].isdigit():
                return self.send_error(404)
            try:
                length = int(self.headers["Content-Length"])
                if not 0 < length <= 8192:
                    raise ValueError()
                body = json.loads(self.rfile.read(length))
                state, reason = body["status"], body.get("reason", "").strip()
                if state not in ("acknowledged", "resolved") or (state == "resolved" and not reason):
                    raise ValueError()
            except (ValueError, TypeError, KeyError, AttributeError):
                return self.send_error(400)
            with db:
                changed = db.execute("""UPDATE alerts SET status=?,resolution=? WHERE id=?
                    AND status!='resolved' AND status!=?""", (state, reason, path[12:], state)).rowcount
            self.reply({"changed": bool(changed)}, status=200 if changed else 409)

    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--import-report", type=Path, action="append", default=[])
    parser.add_argument("--evidence", type=Path, help="Directory of verified, digest-named packet evidence")
    parser.add_argument("--evaluation", type=Path, help="Saved independent scoring report")
    parser.add_argument("--follow", action="store_true", help="Poll for incoming live observations in the browser")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    db = sqlite3.connect(args.database)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    for path in args.import_report:
        ingest(db, json.loads(path.read_text(encoding="utf-8-sig")))
    if args.serve:
        result = json.loads(args.evaluation.read_text(encoding="utf-8-sig")) if args.evaluation else None
        if result is not None and result.get("schema") not in ("hiot.core-evaluation.v1", "hiot.runtime-evaluation.v1"):
            parser.error("Unsupported evaluation report")
        serve(db, args.port, result, args.evidence, args.follow)






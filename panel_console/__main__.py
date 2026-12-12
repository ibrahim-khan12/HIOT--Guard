"""One loopback entry point for the HIoT-Guard panel console."""
import argparse
import hashlib
import json
import re
import shutil
import sqlite3
import time
import os
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import evidence, live
from . import native
from .methods import methods

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TITLES = {"hospital":"Six-scenario hospital run", "udp":"GNS3 UDP rate study",
          "external":"External UDP comparison", "live":"Live hospital testbed"}


def titles():
    return {**TITLES, **{k: "Clinical rehearsal · " + k[9:17] for k in evidence.clinical_folders()}}


def snapshot(key):
    return evidence.build_run(key)


def identity(run, alert):
    return json.dumps([run["id"], run["recording"], alert["id"], alert.get("first"),
                       alert.get("profile_digest"), [e.get("capture_sha256") for e in alert.get("events", [])]],
                      sort_keys=True)


def init_reviews(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS reviews(identity TEXT PRIMARY KEY, status TEXT, reason TEXT)")


def presentation(run, path):
    with closing(sqlite3.connect(path)) as db:
        states = dict((key, (state, reason)) for key, state, reason in db.execute("SELECT * FROM reviews"))
    alerts = []
    for alert in run.get("alerts", []):
        state = states.get(identity(run, alert))
        alerts.append(dict(alert, status=state[0], resolution=state[1]) if state else alert)
    return dict(run, alerts=alerts)


def serve(port, review_path):
    init_reviews(review_path)
    class Handler(BaseHTTPRequestHandler):
        def reply(self, code, data, typ="application/json"):
            body = data if isinstance(data, bytes) else json.dumps(data, allow_nan=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", typ)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def route(self):
            u = urlsplit(self.path)
            args = parse_qs(u.query)
            return u.path, {k:v[0] for k,v in args.items() if len(v)==1}

        def do_GET(self):
            path, q = self.route()
            key = q.get("run","hospital")
            try:
                if path.startswith("/module/"):
                    return native.respond(self,path,q)
                if key not in titles():
                    return self.reply(404, {"error":"Unknown run"})
                if path in ("/","/console.css","/console.js","/presentation.js","/enhancements.js"):
                    if path in ("/presentation.js","/enhancements.js"):
                        return self.reply(200,(HERE/path[1:]).read_bytes(),"text/javascript; charset=utf-8")
                    name,typ = {"/":("index.html","text/html"),"/console.js":("console.js","text/javascript"),
                                "/console.css":("console.css","text/css")}[path]
                    return self.reply(200,(HERE/name).read_bytes(),typ+"; charset=utf-8")
                if path == "/asset-theme.css":
                    page = (ROOT/"Module 3/module3/index.html").read_text(encoding="utf-8-sig")
                    return self.reply(200,page.split("<style>",1)[1].split("</style>",1)[0].encode(),"text/css")
                if path == "/api/runs":
                    return self.reply(200,titles())
                if path == "/api/live":
                    return self.reply(200,live.live_status())
                if path == "/api/flow-capture":
                    from .flow_evidence import retained_capture
                    folder=live.current()
                    file=retained_capture(folder/"module2-service",q.get("scope",""),q.get("capture","")) if folder else None
                    if not file:
                        return self.reply(404,{"error":"Original flow capture unavailable or outside the selected scope"})
                    self.send_response(200)
                    self.send_header("Content-Type","application/octet-stream")
                    self.send_header("Content-Disposition",'attachment; filename="'+file.name+'"')
                    self.send_header("Content-Length",str(file.stat().st_size))
                    self.end_headers()
                    with file.open("rb") as source: shutil.copyfileobj(source,self.wfile)
                    return
                if path == "/api/topology":
                    return self.reply(200,live.topology())
                if key == "live":
                    if path == "/api/methods":
                        config=live.read(ROOT/"Module 5/development.json",{})
                        rows=methods("hospital",config)
                        return self.reply(200,rows)
                    return self.reply(409, {"error":"Live status is supplied by the connected services"})
                if path == "/api/run":
                    return self.reply(200,presentation(snapshot(key),review_path))
                if path == "/api/methods":
                    run = snapshot(key)
                    profiles = [run["profile"],*run.get("profiles",[])]
                    requested = q.get("profile") or run["profile"]["digest"]
                    profile = next((p for p in profiles if p["digest"]==requested),None)
                    if not profile:
                        return self.reply(404,{"error":"Profile outside selected recording"})
                    return self.reply(200, methods("hospital" if key.startswith("clinical-") else key,profile["config"]))
                if path == "/api/evidence":
                    ref = q.get("id","")
                    file = evidence.evidence_files(key).get(ref)
                    if not file or not Path(file).is_file():
                        return self.reply(404,{"error":"Evidence unavailable for this run"})
                    with Path(file).open("rb") as source:
                        if ref.endswith(".pcap"):
                            if hashlib.file_digest(source,"sha256").hexdigest()+".pcap" != ref:
                                return self.reply(409,{"error":"Capture checksum mismatch"})
                            source.seek(0)
                        self.send_response(200)
                        self.send_header("Content-Type","application/octet-stream")
                        self.send_header("Content-Disposition",'attachment; filename="'+re.sub(r'[^\w.-]','_',Path(file).name)+'"')
                        self.send_header("Content-Length",str(Path(file).stat().st_size))
                        self.end_headers()
                        shutil.copyfileobj(source,self.wfile)
                    return
                self.reply(404,{"error":"Unknown page"})
            except (BrokenPipeError,ConnectionResetError):
                pass
            except Exception as err:
                self.log_error("GET %s: %s",path,type(err).__name__)
                self.reply(503,{"error":"Selected evidence or service is unavailable. Check the presenter prerequisites."})

        def do_POST(self):
            path,q = self.route()
            origin=f"http://127.0.0.1:{self.server.server_port}"
            if self.headers.get("Origin")!=origin or self.headers.get("Host")!=origin.split("//")[1]:
                return self.reply(403,{"error":"Use the local console for this action"})
            try:
                size=int(self.headers.get("Content-Length","0"))
                if not 0<size<=4096:
                    raise ValueError()
                data=json.loads(self.rfile.read(size))
                if not isinstance(data,dict):
                    raise ValueError()
                key=q.get("run")
                if path.startswith("/module/"):
                    return native.review(self,path,data)
                if path=="/api/action" and key=="live":
                    if os.environ.get("HIOT_CONSOLE_OWNER_PORT")=="8935":
                        request=Request("http://127.0.0.1:8935/api/action?run=live",data=json.dumps(data).encode(),headers={"Content-Type":"application/json","Origin":"http://127.0.0.1:8935"},method="POST")
                        try:
                            with urlopen(request,timeout=60) as upstream:
                                return self.reply(200,json.load(upstream))
                        except HTTPError as error:
                            return self.reply(error.code,json.load(error))
                    if data.get("action")=="normal":
                        result=live.normal_action()
                    elif data.get("action")=="stop":
                        result=live.stop_action()
                    elif data.get("action") in live.IDS and re.fullmatch(r"[a-f0-9-]{36}",str(data.get("request_id",""))):
                        result=live.scenario_action(data["action"],data["request_id"])
                    else:
                        raise ValueError()
                    return self.reply(200 if result["accepted"] else 409,result)
                if path!="/api/review" or key=="live" or key not in titles():
                    return self.reply(404,{"error":"Unknown review"})
                run=snapshot(key)
                alert=next((a for a in run["alerts"] if str(a["id"])==str(data.get("id"))),None)
                if not alert:
                    return self.reply(404,{"error":"Alert outside selected run"})
                status=data.get("status")
                reason=str(data.get("reason","")).strip()
                if status not in ("acknowledged","resolved") or (status=="resolved" and not reason):
                    raise ValueError()
                with closing(sqlite3.connect(review_path)) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    ident=identity(run,alert)
                    previous=db.execute("SELECT status FROM reviews WHERE identity=?",(ident,)).fetchone()
                    current=previous[0] if previous else alert.get("status","open")
                    if current in (status,"resolved"):
                        return self.reply(409,{"error":"Alert state has already changed"})
                    db.execute("INSERT OR REPLACE INTO reviews VALUES(?,?,?)",(ident,status,reason))
                self.reply(200,{"status":status})
            except (ValueError,TypeError):
                self.reply(400,{"error":"Invalid request or missing resolution reason"})
            except Exception as err:
                self.log_error("POST %s: %s",path,type(err).__name__)
                self.reply(503,{"error":"The service could not verify or complete the action"})

    server=ThreadingHTTPServer(("127.0.0.1",port), Handler)
    print(f"HIoT-Guard console: http://127.0.0.1:{server.server_port}/",flush=True)
    server.serve_forever()


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=8935)
    parser.add_argument("--reviews",type=Path,default=ROOT/"runs/integrated-panel/reviews.sqlite")
    args=parser.parse_args()
    serve(args.port,args.reviews)

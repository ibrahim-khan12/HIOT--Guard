"""Mount the five original presentation views with read-only, fixed upstreams."""
from pathlib import Path
import os
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


import json
import re
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError

ROOT = Path(__file__).resolve().parents[1]
MODULE1_ROOT = Path(os.environ.get('HIOT_MODULE1_ROOT', str(ROOT.parent/'module1-live-test'))).resolve()
CONTROLLER_POOL=ThreadPoolExecutor(max_workers=1)
CONTROLLER_LOCK=threading.Lock()
controller_future=None
controller_checked=0


def controller_status():
    # Share the expensive controller snapshot across the shell and module views.
    global controller_future,controller_checked
    with CONTROLLER_LOCK:
        if controller_future is None or (controller_future.done() and time.monotonic()-controller_checked>3):
            controller_future=CONTROLLER_POOL.submit(read_controller)
            controller_checked=time.monotonic()
        future=controller_future
    return future.result(timeout=45)


def read_controller():
    global controller_checked
    with urlopen("http://127.0.0.1:8890/api/status",timeout=40) as response:
        value=json.load(response)
        controller_checked=time.monotonic()
        return value
VIEWS = {
    "1": (MODULE1_ROOT/"index.html", 8890, r"status"),
    "2": (ROOT/"module2/index.html", 8891, r"status|flows|summary|captures|export\.jsonl"),
    "3": (ROOT/"Module 3/module3/index.html", 8905, r"status|assets(?:/[\w-]+(?:/[\w-]+)?)?|events|export\.jsonl|classification-review|module4-evaluation"),
    "4": (ROOT/"Module 3/module3/index.html", 8905, r"status|assets(?:/[\w-]+(?:/[\w-]+)?)?|events|export\.jsonl|classification-review|module4-evaluation"),
    "5": (ROOT/"Module 5/security.html", 8835, r"alerts(?:/\d+)?|evaluation|recordings|summary"),
}


def respond(handler, path, query):
    match = re.fullmatch(r"/module/([1-5])/(.*)", path)
    if not match:
        return handler.reply(404, {"error":"Unknown module"})
    number, resource = match.groups()
    page, port, allowed = VIEWS[number]
    prefix = "/module/" + number
    if resource in ("module-content.css","module-content.js","presentation.js","native-insights.js"):
        file=Path(__file__).with_name(resource)
        return handler.reply(200,file.read_bytes(),"text/css" if resource.endswith(".css") else "text/javascript")
    if resource=="mounted":
        return handler.reply(200,{"mounted":True})
    if resource == "" or (number in ("3","4") and resource=="app.js"):
        source = page if not resource else page.with_name("app.js")
        content = source.read_text(encoding="utf-8-sig").replace("/api/", prefix+"/api/").replace('src="/app.js"', 'src="'+prefix+'/app.js"')
        if not resource:
            content=content.replace("</head>",'<link rel="stylesheet" href="'+prefix+'/module-content.css"></head>')
            content=content.replace("</body>",'<script src="'+prefix+'/presentation.js"></script><script src="'+prefix+'/module-content.js"></script><script src="'+prefix+'/native-insights.js"></script></body>')
        if not resource and number=="1":
            content=content.replace("</head>","<style>#scenarioPanel,.toolbar:has([data-action]),#sessionPanel select,#connect,#stop,#gns3Url,#policyAlert{display:none!important}</style></head>")
        if not resource and number=="2":
            content=content.replace("</head>","<style>#start,#stop{display:none!important}</style></head>")
        if number=="5":
            content=content.replace("<body>",'<body data-follow="true">',1).replace("'/evidence/","'http://127.0.0.1:8835/evidence/")
        return handler.reply(200,content.encode(),("text/javascript" if resource else "text/html")+"; charset=utf-8")
    if not resource.startswith("api/") or not re.fullmatch(allowed,resource[4:]):
        return handler.reply(404,{"error":"Unavailable in the telemetry view"})
    try:
        if number=="1":
            source=controller_status()
            public={k:source.get(k) for k in ("mode","observeOnly","capture","monitor")}
            public["endpoints"]={role:{k:v for k,v in state.items() if k in ("running","counters","receipts","results","role","ip")} for role,state in source.get("endpoints",{}).items()}
            public["project"]={k:v for k,v in (source.get("project") or {}).items() if k in ("project_name","capture_sources")}
            latest=(source.get("scenarios") or {}).get("latest") or {}
            public["scenarios"]={"latest":{k:latest[k] for k in ("scenario_id","status","active_epoch","active_end_epoch","end_epoch") if k in latest}}
            last=source.get("lastResult") or {}
            if last.get("operation")=="verify":public["lastResult"]=last
            return handler.reply(200,public)
        with urlopen(f"http://127.0.0.1:{port}/"+resource+("?"+urlencode(query) if query else ""),timeout=40 if number=="1" else 10) as response:
            handler.send_response(200)
            handler.send_header("Content-Type",response.headers.get_content_type())
            handler.send_header("Cache-Control","no-store")
            if response.headers.get("Content-Disposition"):
                handler.send_header("Content-Disposition",response.headers["Content-Disposition"])
            handler.end_headers()
            shutil.copyfileobj(response,handler.wfile)
    except (ConnectionAbortedError,ConnectionResetError,BrokenPipeError):
        return
    except HTTPError as err:
        return handler.reply(err.code,{"error":"Module service could not return that observation"})
    except (OSError, URLError):
        return handler.reply(503,{"error":"Module service is offline or waiting for telemetry"})


def review(handler,path,data):
    match=re.fullmatch(r"/module/5/api/alerts/(\d+)",path)
    if not match:
        return handler.reply(404,{"error":"Unknown module action"})
    if data.get("status") not in ("acknowledged","resolved") or (data["status"]=="resolved" and not str(data.get("reason","")).strip()):
        return handler.reply(400,{"error":"A resolution requires a reason"})
    request=Request("http://127.0.0.1:8835/api/alerts/"+match[1],data=json.dumps(data).encode(),
                    headers={"Content-Type":"application/json","Origin":"http://127.0.0.1:8835"},method="POST")
    try:
        with urlopen(request,timeout=10) as response:
            return handler.reply(200,json.load(response))
    except HTTPError as error:
        return handler.reply(error.code,{"error":"The alert state could not be changed"})
    except OSError:
        return handler.reply(503,{"error":"Alert service unavailable"})

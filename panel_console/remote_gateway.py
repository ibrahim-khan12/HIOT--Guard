"""Authenticated read-only bridge for the teammate dashboard; never exposes lab control."""
import argparse
import hashlib
import hmac
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

LIMIT = 4 * 1024 * 1024 - 32768
ROOT_FILES = {"/", "/console.css", "/console.js", "/presentation.js", "/enhancements.js", "/asset-theme.css"}
ROOT_APIS = {"/api/runs", "/api/live", "/api/run", "/api/methods", "/api/topology", "/api/evidence", "/api/flow-capture"}
MODULE_RESOURCES = r"(?:|mounted|app\.js|module-content\.(?:css|js)|presentation\.js|native-insights\.js)"
MODULE_APIS = r"(?:status|flows|summary|captures|assets(?:/[\w-]+(?:/[\w-]+)?)?|events|classification-review|module4-evaluation|alerts(?:/\d+)?|evaluation|recordings)"


def allowed(path):
    return path in ROOT_FILES | ROOT_APIS or bool(re.fullmatch(
        rf"/module/[1-5]/(?:{MODULE_RESOURCES}|api/{MODULE_APIS})", path)) or bool(
        re.fullmatch(r"/remote-evidence/[a-f0-9]{64}\.pcap", path))


def scrub(value):
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items()
                if not re.search(r"token|password|secret|credential|authorization", k, re.I)}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    return value


VIEWER_SCRIPT = b'''<script>(()=>{
const deny=()=>Promise.resolve(new Response(JSON.stringify({error:'View-only teammate dashboard. Run scenarios from the presenter laptop.'}),{status:403,headers:{'Content-Type':'application/json'}}));
const original=window.fetch;window.fetch=(url,options={})=>String(options.method||url?.method||'GET').toUpperCase()==='GET'?original(url,options):deny();
const lock=()=>document.querySelectorAll('button').forEach(b=>{if(/^(Run |Start |End practice|Acknowledge|Resolve)/i.test(b.textContent.trim())){b.disabled=true;b.title='Presenter controls are available on the local console only'}});
addEventListener('DOMContentLoaded',()=>{const label=document.createElement('div');label.textContent='LIVE SHARED VIEW | Presenter controls run locally';label.style.cssText='padding:8px 20px;background:#13303b;color:#bce6e4;font:14px system-ui';document.body.prepend(label);lock();new MutationObserver(lock).observe(document.body,{childList:true,subtree:true})});
})();</script>'''


def serve(port, token_file):
    token = Path(token_file).read_text().strip()
    if len(token) < 32:
        raise ValueError('Bridge token must contain at least 32 characters')

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass  # Never log Authorization or query strings.

        def reply(self, status, body, mime='application/json', disposition=None):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            if disposition:
                self.send_header('Content-Disposition', disposition)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + token) or self.headers.get('X-HIoT-Role') != 'presenter':
                return self.reply(403, {'error': 'Presenter authentication required'})
            if self.command != 'POST' or self.path != '/api/action?run=live':
                return self.reply(403, {'error': 'Only bounded practice actions are available'})
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 4096:
                    raise ValueError()
                data = json.loads(self.rfile.read(size))
                from .scenarios import IDS
                if data.get('action') not in IDS | {'normal', 'stop'}:
                    raise ValueError()
                request = Request('http://127.0.0.1:8936/api/action?run=live', data=json.dumps(data).encode(), headers={'Content-Type':'application/json', 'Origin':'http://127.0.0.1:8936'}, method='POST')
                with urlopen(request, timeout=55) as response:
                    return self.reply(200, scrub(json.load(response)))
            except HTTPError as error:
                return self.reply(error.code, scrub(json.load(error)))
            except (ValueError, TypeError):
                return self.reply(400, {'error':'Invalid bounded practice request'})
            except OSError:
                return self.reply(503, {'error':'Presenter lab is unavailable'})

        do_PUT = do_POST
        do_DELETE = do_POST
        do_PATCH = do_POST

        def do_GET(self):
            if not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + token):
                return self.reply(401, {'error': 'Bridge authentication required'})
            url = urlsplit(self.path)
            if url.scheme or url.netloc or len(self.path) > 8192 or not allowed(url.path):
                return self.reply(404, {'error': 'Unavailable in the shared view'})
            packet = url.path.startswith('/remote-evidence/')
            upstream = ('http://127.0.0.1:8835/evidence/' + url.path.rsplit('/', 1)[-1]) if packet else 'http://127.0.0.1:8936' + self.path
            try:
                with urlopen(Request(upstream), timeout=55) as response:
                    body = response.read(LIMIT + 1)
                    mime = response.headers.get('Content-Type', 'application/octet-stream')
                    disposition = response.headers.get('Content-Disposition')
                if len(body) > LIMIT:
                    return self.reply(413, {'error': 'Evidence exceeds the shared-view download limit. Inspect the original on the presenter laptop.'})
                if packet and hashlib.sha256(body).hexdigest() != url.path.rsplit('/', 1)[-1][:-5]:
                    return self.reply(409, {'error': 'Evidence checksum mismatch'})
                if 'application/json' in mime:
                    data = scrub(json.loads(body))
                    if url.path == '/api/live' and self.headers.get('X-HIoT-Role') != 'presenter':
                        for key in ('normal_enabled', 'scenario_enabled', 'stop_enabled'):
                            data[key] = False
                        data['reason'] = 'View-only teammate dashboard. Presenter runs scenarios locally.'
                        for card in data.get('scenarios', []):
                            card['enabled'] = False
                    body = json.dumps(data).encode()
                elif 'text/html' in mime:
                    body = body.replace(b'http://127.0.0.1:8835/evidence/', b'/remote-evidence/')
                    if self.headers.get('X-HIoT-Role') != 'presenter':
                        body = body.replace(b'</head>', VIEWER_SCRIPT + b'</head>')
                return self.reply(200, body, mime, disposition)
            except HTTPError as error:
                return self.reply(error.code, {'error': 'Requested observation is unavailable'})
            except (URLError, OSError, ValueError):
                return self.reply(503, {'error': 'Presenter laptop or lab service is unavailable'})

    print(f'Read-only bridge: http://127.0.0.1:{port}', flush=True)
    ThreadingHTTPServer(('127.0.0.1', port), Handler).serve_forever()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8937)
    parser.add_argument('--token-file', required=True)
    args = parser.parse_args()
    serve(args.port, args.token_file)

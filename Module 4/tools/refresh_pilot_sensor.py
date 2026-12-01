"""Refresh only the saved isolated pilot's analysis worker after code changes."""
import base64
import json
from pathlib import Path
import sys
import urllib.request

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from gns3 import GNS3
from module4.gns3_pilot_sensor import WORKER


def main():
    manifest=json.loads((ROOT/'runs/module4-stage2-pilot-20261124/pilot-manifest.json').read_text())
    lab=GNS3(manifest['server'],ROOT/'runs')
    base='/projects/'+manifest['project_id']
    closed=lab.api(base)['status']!='opened'
    if closed:lab.api(base+'/open',{})
    try:
        path=base+'/nodes/'+manifest['nodes']['sensor']
        node=lab.api(path)
        if node.get('status')=='started':
            raise ValueError('The isolated sensor is running; finish its current analysis before refreshing')
        code=base64.b64encode(WORKER.encode()).decode()
        command='python3 -u -c "import base64;exec(base64.b64decode(\''+code+'\'))"'
        request=urllib.request.Request(lab.url+'/v2'+path,
            data=json.dumps({'properties':{'start_command':command}}).encode(),method='PUT',
            headers={'Content-Type':'application/json',**lab.headers})
        with urllib.request.urlopen(request,timeout=30):pass
        print('Refreshed stopped isolated analysis worker')
    finally:
        if closed:lab.api(base+'/close',{})


if __name__=='__main__':main()

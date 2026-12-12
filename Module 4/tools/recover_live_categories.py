"""Recover owned captures and restore a verification run after interruption."""
import argparse
import json
from pathlib import Path
import sys
import urllib.request

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from config import NORMAL_ROLES,CAPTURE_ROLES
from gns3 import GNS3


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('folder',type=Path);a=p.parse_args()
    prior=json.loads((a.folder/'prior-lab-state.json').read_text())
    states=json.loads((a.folder/'actor-states.json').read_text())
    manifest=json.loads((ROOT/'runs/gns3-hospital-v2-manifest.json').read_text())
    lab=GNS3(manifest['server'],ROOT/'runs');lab.manifest=manifest
    base='/projects/'+manifest['project_id']
    if lab.api(base)['status']!='opened':lab.api(base+'/open',{})
    captures={};errors=[]
    for role in CAPTURE_ROLES:
        link=manifest['links'][role]
        info=lab.api(base+'/links/'+link)
        expected=a.folder.name+'-'+role+'.pcap'
        if info.get('capture_file_name')!=expected:
            raise ValueError('Capture ownership differs for '+role+'; recovery stopped')
        if info.get('capturing'):lab.api(base+'/links/'+link+'/stop_capture',{})
        target=a.folder/(role+'.pcap')
        if not target.exists():
            with urllib.request.urlopen(lab.url+'/v2'+base+'/files/project-files/captures/'+expected,timeout=60) as response:
                raw=response.read(32*1024*1024+1)
                if len(raw)>32*1024*1024:raise ValueError('Capture exceeds recovery bound')
                target.write_bytes(raw)
        captures[role]=target.stat().st_size
    lab.nodes={n['node_id']:n for n in lab.api(base+'/nodes')};lab.computes={c['compute_id']:c for c in lab.api('/computes')}
    for role in NORMAL_ROLES:
        if lab.nodes[manifest['nodes'][role]].get('status')=='started':
            lab.agent(role,'/action',{'action':'start' if states[role]['running'] else 'stop'})
    for nid in reversed(prior['started_by_test']):lab.api(base+'/nodes/'+nid+'/stop',{})
    if prior['closed']:lab.api(base+'/close',{})
    sm=json.loads((ROOT/'runs/module4-stage2-pilot-20261124/pilot-manifest.json').read_text())
    # This analysis project was opened only for the acceptance transport.
    lab.api('/projects/'+sm['project_id']+'/close',{})
    result={'completed':True,'restored_project_closed':prior['closed'],'recovered_after_interruption':True,'capture_bytes':captures}
    (a.folder/'cleanup.json').write_text(json.dumps(result,indent=2))
    print(json.dumps(result),flush=True)


if __name__=='__main__':main()

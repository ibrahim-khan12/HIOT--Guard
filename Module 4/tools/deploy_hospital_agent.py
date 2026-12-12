"""Deploy reviewed local actor sources through GNS3 node startup configuration."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from gns3 import GNS3


def actor_sources(root, profile=None):
    source = {name: (root / name).read_bytes() for name in ('agent.py', 'config.py')}
    scenario_actor = b'from scenario_actor import' in source['agent.py']
    if profile == 'scenarios-v1' and not scenario_actor:
        raise ValueError('Scenario projects require --source-root pointing to the scenario controller sources')
    if scenario_actor:
        source.update({name: (root / name).read_bytes()
                       for name in ('scenario_actor.py', 'scenario_profile.py')})
        source['agent.py'] = source['agent.py'].replace(
            b'OBX|1|NM|{observation}||', b'OBX|1|NM|{observation}^Measurement^99HIOT||')
    return source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, default=ROOT / 'runs/gns3-hospital-v2-manifest.json')
    parser.add_argument('--source-root', type=Path, default=ROOT)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    manifest = json.loads(args.manifest.read_text())
    source = actor_sources(args.source_root, manifest.get('profile'))
    from config import ROLES
    manifest['nodes'] = {role: nid for role, nid in manifest['nodes'].items() if role in ROLES}
    lab = GNS3(manifest['server'], ROOT / 'runs')
    base = '/projects/' + manifest['project_id']
    closed = lab.api(base)['status'] != 'opened'
    if closed:
        lab.api(base + '/open', {})
    prior, changed = {}, []

    def update(nid, command):
        req = urllib.request.Request(lab.url + '/v2' + base + '/nodes/' + nid,
             data=json.dumps({'properties': {'start_command': command}}).encode(), method='PUT',
             headers={'Content-Type': 'application/json', **lab.headers})
        with urllib.request.urlopen(req, timeout=30):
            pass

    try:
        nodes = {n['node_id']: n for n in lab.api(base + '/nodes')}
        if any(nodes[nid].get('status') == 'started' for nid in manifest['nodes'].values()):
            raise ValueError('Pause existing work and stop the hospital actors before deployment')
        if any(link.get('capturing') for link in lab.api(base + '/links')):
            raise ValueError('A hospital capture is occupied; deployment was not performed')
        for name, data in source.items():
            (args.output / name).write_bytes(data)
        bootstrap = 'import base64,runpy,sys\nfrom pathlib import Path\np=Path("/tmp/hiot-reviewed-app");p.mkdir(exist_ok=True)\n'
        for name, data in source.items():
            bootstrap += f'(p/{name!r}).write_bytes(base64.b64decode({base64.b64encode(data).decode()!r}))\n'
        bootstrap += 'sys.path.insert(0,str(p));runpy.run_path(str(p/"agent.py"),run_name="__main__")\n'
        command = 'python -u -c "import base64;exec(base64.b64decode(\'' + base64.b64encode(bootstrap.encode()).decode() + '\'))"'
        prior = {role: nodes[nid]['properties']['start_command'] for role, nid in manifest['nodes'].items()}
        (args.output / 'prior-start-commands.json').write_text(json.dumps(prior, indent=2))
        for role, nid in manifest['nodes'].items():
            update(nid, command)
            changed.append(role)
        (args.output / 'deployment.json').write_text(json.dumps({
            'project_id': manifest['project_id'], 'roles': changed,
            'source_sha256': {name: hashlib.sha256(data).hexdigest() for name, data in source.items()},
            'startup_command_sha256': hashlib.sha256(command.encode()).hexdigest()}, indent=2))
        print('Deployed source startup configuration for', len(changed), 'stopped hospital actors')
    except Exception:
        for role in changed:
            update(manifest['nodes'][role], prior[role])
        raise
    finally:
        if closed:
            lab.api(base + '/close', {})


if __name__ == '__main__':
    main()

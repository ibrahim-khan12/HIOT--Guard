"""Start the read-only sharing bridge and temporary tunnel; secrets stay in runs/."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / 'runs/remote-share'


def main():
    FOLDER.mkdir(parents=True, exist_ok=True)
    settings = FOLDER / 'credentials.json'
    if not settings.exists():
        settings.write_text(json.dumps({'username': 'team', 'viewer_password': secrets.token_urlsafe(24),
                                        'bridge_token': secrets.token_urlsafe(48)}, indent=2))
    values = json.loads(settings.read_text())
    token = FOLDER / 'bridge-token.txt'
    token.write_text(values['bridge_token'])
    # The viewer password may be shared separately; the bridge token must never be shared.
    (FOLDER / 'TEAM-ACCESS.txt').write_text('Username: team\nPassword: ' + values['viewer_password'] + '\n\nLive view only. Presenter runs scenarios locally.\n')
    environment = dict(os.environ, PYTHONPATH=str(ROOT))
    commands = {
        'bridge': [sys.executable, '-m', 'panel_console.remote_gateway', '--token-file', str(token)],
        'tunnel': [str(FOLDER / 'cloudflared.exe'), 'tunnel', '--url', 'http://127.0.0.1:8937', '--no-autoupdate'],
    }
    if (FOLDER / 'processes.json').exists():
        raise SystemExit('Sharing process record exists. Check existing processes before starting another tunnel.')
    processes = {}
    try:
        for name, command in commands.items():
            with (FOLDER / (name + '.log')).open('w') as log:
                process = subprocess.Popen(command, cwd=ROOT, env=environment, stdout=log, stderr=log,
                                           creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
                processes[name] = process.pid
    finally:
        (FOLDER / 'processes.json').write_text(json.dumps(processes))
    print('Read-only bridge and temporary tunnel started. Credentials remain in runs/remote-share/.')


if __name__ == '__main__':
    main()

"""Run Module 2 using the existing isolated Zeek analysis worker."""
import argparse
import http.client
from pathlib import Path
import time

from module2.live import Live
from module2.server import serve
from module2.store import Store
from module4.gns3_pilot_sensor import PilotSensor


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state', type=Path, required=True)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--sensor-manifest', type=Path, required=True)
    p.add_argument('--port', type=int, default=8891)
    p.add_argument('--tshark', default=r'C:\Program Files\Wireshark\tshark.exe')
    args = p.parse_args()
    class Sensor:
        def __init__(self):
            self.transport = PilotSensor(args.sensor_manifest, args.tshark)
        def analyze(self, *a):
            for attempt in range(3):
                try:
                    return self.transport.analyze(*a)
                except (OSError, http.client.HTTPException):
                    if attempt == 2:
                        raise
                    time.sleep(.5 * (attempt + 1))
        def connected(self): return True
        def close(self): pass
    store = Store(args.state / 'monitoring.sqlite3')
    live = Live(store, args.state, Sensor, args.manifest, interval=5, workers=4, window=180)
    serve(store, live, args.port)

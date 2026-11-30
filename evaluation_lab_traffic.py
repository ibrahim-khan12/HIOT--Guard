"""Drive real synthetic GNS3 actors for a repeatable Modules 1–4 demo.

The GNS3 nodes make clinical requests; this helper does not insert observations
or predictions into Modules 2–4. Use only on the isolated hospital lab.
"""

import argparse
import json
from pathlib import Path
import time

from config import NORMAL_ROLES
from gns3 import GNS3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start-normal", "pause-normal", "probe", "probe-all"))
    parser.add_argument("--server", required=True, help="Private GNS3 controller URL")
    parser.add_argument("--output", type=Path, help="New JSON report path for probe")
    args = parser.parse_args()
    if args.action in ("probe", "probe-all") and args.output is None:
        parser.error("--output is required for a traceable probe")
    lab = GNS3(args.server, Path("runs"))
    lab.build()
    lab.start()
    if args.action in ("probe", "probe-all"):
        roles = ("pump", "modality") if args.action == "probe" else NORMAL_ROLES
        started = time.time()
        replies = {role: lab.agent(role, "/action", {"action": "probe"}) for role in roles}
        finished = time.time()
        report = {"source": "isolated GNS3 hospital actors", "started": started,
                  "finished": finished, "replies": replies}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
        success = all(reply.get("success") is True for reply in replies.values())
        print(f"Clinical probes: {sum(bool(reply.get('success')) for reply in replies.values())}/{len(roles)}; {args.output}")
        if not success:
            raise SystemExit(1)
    else:
        command = "start" if args.action == "start-normal" else "stop"
        replies = {role: lab.agent(role, "/action", {"action": command}) for role in NORMAL_ROLES}
        print(f"{args.action}: {len(replies)} GNS3 actors")


if __name__ == "__main__":
    main()

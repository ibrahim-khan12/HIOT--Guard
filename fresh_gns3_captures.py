"""Rotate only the known hospital actor links to uniquely named GNS3 PCAPs.

The old capture files remain in the GNS3 project. Stop any active Module 1/2
capture readers before running this, then start a new monitoring scope.
"""

import argparse
import json
from pathlib import Path
import re
import time

from config import CAPTURE_ROLES
from gns3 import GNS3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, help="Private GNS3 controller URL")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prefix", default=time.strftime("evaluation-%Y%m%d-%H%M%S"))
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9-]{8,80}", args.prefix):
        parser.error("Capture prefix must be a unique 8–80 character name")
    lab = GNS3(args.server, Path("runs"))
    manifest = lab.build()
    if not manifest.get("complete") or set(CAPTURE_ROLES) - set(manifest.get("links", {})):
        raise RuntimeError("The prepared hospital manifest is incomplete")
    project = manifest["project_id"]
    links = []
    for role in CAPTURE_ROLES:
        link_id = manifest["links"][role]
        info = lab.api(f"/projects/{project}/links/{link_id}")
        links.append({"role": role, "link_id": link_id,
                      "prior_capturing": bool(info.get("capturing")),
                      "prior_file": info.get("capture_file_name"),
                      "new_file": f"{args.prefix}-{role}.pcap"})
    for item in links:
        if item["prior_capturing"]:
            lab.api(f"/projects/{project}/links/{item['link_id']}/stop_capture", {})
    for item in links:
        lab.api(f"/projects/{project}/links/{item['link_id']}/start_capture",
                {"capture_file_name": item["new_file"], "data_link_type": "DLT_EN10MB"})
    report = {"project_id": project, "server": args.server, "rotated_at": time.time(),
              "old_files_preserved": True, "links": links}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(f"Started {len(links)} new GNS3 capture files; old files preserved: {args.output}")


if __name__ == "__main__":
    main()

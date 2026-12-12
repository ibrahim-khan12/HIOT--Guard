"""Assign clean 30-second SMB windows to the pilot's recorded scenarios."""
import argparse
import json
import subprocess
from collections import Counter
from decimal import Decimal
from pathlib import Path


WIDTH = Decimal(30)


def summarize(folder, tshark, window_file="windows.json"):
    manifest = json.loads((folder / "capture-manifest.json").read_text())
    truth = json.loads((folder / "ground-truth.json").read_text())
    extracted = json.loads((folder / window_file).read_text())
    if manifest["sha256"] != extracted["capture_sha256"]:
        raise ValueError("Capture digest does not match extracted windows")
    if manifest["workload_result"] != "complete" or truth["result"] != "complete":
        raise ValueError("Pilot workload did not complete")
    scenarios = truth["scenarios"]
    if len(scenarios) != 5 or any("end_epoch" not in item for item in scenarios):
        raise ValueError("Five completed scenarios are required")
    transport = subprocess.run(
        [tshark, "-n", "-r", str(folder / "traffic.pcap"),
         "-Y", "smb2.header.transform.signature", "-T", "fields",
         "-e", "frame.number", "-e", "tcp.stream"],
        capture_output=True, text=True, check=True)
    transformed = [line.split("\t") for line in transport.stdout.splitlines() if line]
    signed = truth.get("transport") == "signed"
    if signed:
        signed_io = subprocess.run([tshark,"-n","-r",str(folder/"traffic.pcap"),"-Y",
            "smb2.flags.signature == 1 && (smb2.cmd == 8 || smb2.cmd == 9)", "-T","fields","-e","frame.number"],
            check=True,capture_output=True,text=True)
        if transformed or not signed_io.stdout.strip():
            raise ValueError("Expected signed visible SMB reads/writes without encryption")
    if not signed and not transformed:
        raise ValueError("No encrypted SMB transform frames in capture")
    labels = []
    counts = Counter()
    for stream in extracted["streams"]:
        for index, window in enumerate(stream["windows"]):
            start = Decimal(window["start_epoch"])
            end = start + WIDTH
            contained = [item["name"] for item in scenarios
                         if Decimal(str(item["start_epoch"])) <= start
                         and end <= Decimal(str(item["end_epoch"]))]
            label = contained[0] if len(contained) == 1 else "mixed_or_transition"
            counts[label] += 1
            frames = [frame for second in window["frames_by_second"] for frame in second]
            labels.append({"stream": stream["stream"], "window_index": index,
                           "start_epoch": str(start), "end_epoch": str(end),
                           "scenario": label,
                           "contributing_frame_count": len(set(frames)),
                           "contributing_frame_bounds": [min(frames), max(frames)] if frames else None,
                           "stream_boundary_frames": stream["boundary_frames"]})
    return {"schema": "hiot.smb.pilot.labels.v1",
            "capture_sha256": manifest["sha256"],
            "capture_frames": extracted["capture_frames"],
            "encrypted_transform_frames": len(transformed),
            "encrypted_streams": sorted({item[1] for item in transformed}),
            "first_encrypted_frame": int(transformed[0][0]) if transformed else None,
            "last_encrypted_frame": int(transformed[-1][0]) if transformed else None,
            "streams": len(extracted["streams"]),
            "admissible_windows": len(labels),
            "clean_window_counts": {name: counts[name] for name in
                                    ("document_access", "bulk_copy", "backup",
                                     "batch_rename", "mass_modify")},
            "mixed_or_transition_windows": counts["mixed_or_transition"],
            "labels": labels}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--tshark", default="tshark")
    parser.add_argument("--window-file", default="windows.json")
    args = parser.parse_args()
    print(json.dumps(summarize(args.folder, args.tshark, args.window_file), indent=2))


if __name__ == "__main__":
    main()



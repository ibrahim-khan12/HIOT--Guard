"""Generate disposable SMB workload files beneath an explicitly selected share."""
import argparse
import hashlib
import json
import random
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCENARIOS = ("document_access", "bulk_copy", "backup", "batch_rename", "mass_modify")


def execute(share, output, duration=60, file_count=64, file_bytes=65536):
    if not share.is_dir():
        raise ValueError("Share must already exist and be mounted by the operator")
    if duration < 1 or not 1 <= file_count <= 256 or not 1024 <= file_bytes <= 1048576:
        raise ValueError("Invalid bounded pilot parameters")
    output.mkdir(parents=True, exist_ok=False)
    run_id = uuid.uuid4().hex
    root = share / ("hiot-pilot-" + run_id)
    root.mkdir()
    files = root / "dummy"
    copies = root / "copies"
    backups = root / "backups"
    for folder in (files, copies, backups):
        folder.mkdir()
    rng = random.Random(42)
    paths = [files / f"dummy-{i:04d}.bin" for i in range(file_count)]
    for path in paths:
        path.write_bytes(rng.randbytes(file_bytes))
    manifest = {"schema": "hiot.smb.pilot.v1", "run_id": run_id,
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "root": str(root), "file_count": file_count, "file_bytes": file_bytes,
                "scenario_seconds": duration, "status": "running",
                "transport_validation": "pending", "medical_overlap_validation": "pending",
                "scenarios": [], "initial_sha256": {
                    p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}}
    manifest_path = output / "ground-truth.json"

    def save():
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf8")

    save()
    try:
        with (output / "operations.jsonl").open("w", encoding="utf8") as log:
            for scenario in SCENARIOS:
                entry = {"name": scenario, "start_epoch": time.time(),
                         "expected_behavior": "controlled_mass_modification" if scenario == "mass_modify" else "benign",
                         "operations": 0, "status": "running"}
                manifest["scenarios"].append(entry)
                save()
                until = time.monotonic() + duration
                while time.monotonic() < until:
                    path = paths[entry["operations"] % len(paths)]
                    started = time.time()
                    if scenario == "document_access":
                        with path.open("rb") as source:
                            amount = len(source.read(4096))
                        time.sleep(0.1)
                    elif scenario in ("bulk_copy", "backup"):
                        destination = copies if scenario == "bulk_copy" else backups
                        content = path.read_bytes()
                        (destination / path.name).write_bytes(content)
                        amount = len(content)
                    elif scenario == "batch_rename":
                        renamed = path.with_suffix(".renamed")
                        path.rename(renamed)
                        renamed.rename(path)
                        amount = 0
                    else:
                        content = path.read_bytes()
                        replacement = rng.randbytes(len(content))
                        path.write_bytes(replacement)
                        amount = len(replacement)
                    entry["operations"] += 1
                    log.write(json.dumps({"scenario": scenario, "path": path.name,
                                          "start_epoch": started, "end_epoch": time.time(),
                                          "bytes_processed": amount}) + "\n")
                log.flush()
                entry.update(status="complete", end_epoch=time.time())
                save()
        manifest["final_sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
        manifest["status"] = "complete"
    except BaseException as error:
        manifest["status"] = "failed"
        manifest["error"] = str(error)
        raise
    finally:
        save()
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--share", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--duration", type=int, default=60)
    args = parser.parse_args()
    result = execute(args.share, args.output, args.duration)
    print(json.dumps({"run_id": result["run_id"], "status": result["status"],
                      "scenarios": len(result["scenarios"])}))
